//! Who is allowed in, when Wiremap is not simply listening on the loopback address.
//!
//! The local case is unchanged and is still the default: bound to 127.0.0.1, with a token
//! minted at start-up and handed over in the address the engine prints. Nothing on the
//! machine but the person at it can reach that, and the token dies with the process.
//!
//! Deploying it on a box you reach across a network is a different problem, and it is the
//! reason for this module: a name and a password that survive restarts, a session cookie
//! so the password is sent once rather than on every request, and a refusal to do any of
//! it over plain HTTP — a password crossing a network in the clear is exactly the finding
//! Wiremap's own inspector is built to show you.
//!
//! What is deliberately *not* here: no password is ever written down, logged, or printed.
//! Only an Argon2id hash is stored, in a file readable by its owner alone.

use anyhow::{anyhow, bail, Context, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a session stays good without being used again.
const SESSION_IDLE: Duration = Duration::from_secs(12 * 60 * 60);
/// The name of the cookie a signed-in browser carries.
pub const COOKIE: &str = "wiremap_session";
/// Failed attempts from one address before it is made to wait.
const FREE_ATTEMPTS: u32 = 5;
/// How long the wait is, doubling with each failure past the allowance, up to this.
const MAX_LOCKOUT: Duration = Duration::from_secs(15 * 60);

/// What is kept on disk: a name, and a hash that a password can be checked against.
#[derive(Serialize, Deserialize, Clone)]
pub struct Credentials {
    pub username: String,
    /// An Argon2id PHC string. The password itself is not recoverable from it.
    hash: String,
}

pub fn credentials_path() -> Result<PathBuf> {
    Ok(crate::paths::data_dir()?.join("credentials.json"))
}

impl Credentials {
    /// Hash a password and keep it, replacing whatever was there.
    ///
    /// Written readable by its owner only, and written whole to a temporary file that is
    /// then renamed, so an interrupted write cannot leave a half-file that locks you out.
    pub fn save(username: &str, password: &str) -> Result<PathBuf> {
        let username = username.trim();
        if username.is_empty() {
            bail!("the user name cannot be empty");
        }
        // Long enough that the Argon2 cost and the lockout below are doing useful work.
        if password.chars().count() < 12 {
            bail!("the password must be at least 12 characters");
        }
        let salt = SaltString::generate(&mut rand::thread_rng());
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow!("the password could not be hashed: {e}"))?
            .to_string();
        let me = Credentials { username: username.to_string(), hash };

        let path = credentials_path()?;
        let tmp = path.with_extension("json.new");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&me)?)?;
        restrict(&tmp)?;
        std::fs::rename(&tmp, &path)?;
        Ok(path)
    }

    pub fn load() -> Result<Option<Credentials>> {
        let path = credentials_path()?;
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("{} could not be read", path.display()))?;
        let me: Credentials = serde_json::from_str(&text)
            .with_context(|| format!("{} is not a credentials file Wiremap wrote", path.display()))?;
        Ok(Some(me))
    }

    /// Whether these are different credentials from those, without putting either hash
    /// where it can be compared by anything but this.
    pub fn differs_from(&self, other: &Credentials) -> bool {
        self.username != other.username || self.hash != other.hash
    }

    /// Whether this name and password are the ones stored.
    ///
    /// The password is verified even when the name is wrong, so that a wrong name and a
    /// wrong password take the same time to refuse and the reply does not say which of
    /// the two was wrong.
    pub fn verify(&self, username: &str, password: &str) -> bool {
        let parsed = match PasswordHash::new(&self.hash) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let password_ok = Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();
        password_ok && username == self.username
    }
}

#[cfg(unix)]
fn restrict(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

/// Signed-in browsers, and how often each address has got it wrong.
///
/// Sessions are kept here rather than signed into the cookie, so that signing out, and
/// changing the password, really do end them: a signed cookie stays good until it expires
/// however much you would like it not to.
pub struct Sessions {
    live: Mutex<HashMap<String, Instant>>,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Default for Sessions {
    fn default() -> Self {
        Sessions { live: Mutex::new(HashMap::new()), failures: Mutex::new(HashMap::new()) }
    }
}

impl Sessions {
    /// Start a session and return the value to put in the cookie.
    pub fn open(&self) -> String {
        let id = random_id();
        let mut live = self.live.lock().unwrap();
        live.retain(|_, last| last.elapsed() < SESSION_IDLE);
        live.insert(id.clone(), Instant::now());
        id
    }

    /// Whether this cookie names a live session, which also refreshes it.
    pub fn touch(&self, id: &str) -> bool {
        let mut live = self.live.lock().unwrap();
        match live.get_mut(id) {
            Some(last) if last.elapsed() < SESSION_IDLE => {
                *last = Instant::now();
                true
            }
            Some(_) => {
                live.remove(id);
                false
            }
            None => false,
        }
    }

    pub fn close(&self, id: &str) {
        self.live.lock().unwrap().remove(id);
    }

    /// End every session. Used when the password changes.
    pub fn close_all(&self) {
        self.live.lock().unwrap().clear();
    }

    /// How much longer this address must wait before another attempt is looked at.
    pub fn must_wait(&self, who: &str) -> Option<Duration> {
        let failures = self.failures.lock().unwrap();
        let (count, last) = failures.get(who).copied()?;
        let wait = lockout(count);
        (last.elapsed() < wait).then(|| wait - last.elapsed())
    }

    pub fn note_failure(&self, who: &str) {
        let mut failures = self.failures.lock().unwrap();
        failures.retain(|_, (_, at)| at.elapsed() < MAX_LOCKOUT * 2);
        let e = failures.entry(who.to_string()).or_insert((0, Instant::now()));
        e.0 = e.0.saturating_add(1);
        e.1 = Instant::now();
    }

    pub fn note_success(&self, who: &str) {
        self.failures.lock().unwrap().remove(who);
    }
}

/// Nothing for the first few failures, then a doubling wait. Guessing a 12-character
/// password one try at a time is hopeless anyway; this is for the case where it is not
/// twelve random characters.
fn lockout(failures: u32) -> Duration {
    if failures <= FREE_ATTEMPTS {
        return Duration::ZERO;
    }
    let steps = (failures - FREE_ATTEMPTS).min(16);
    let secs = 2u64.saturating_pow(steps);
    Duration::from_secs(secs).min(MAX_LOCKOUT)
}

fn random_id() -> String {
    let mut rng = rand::thread_rng();
    (0..48)
        .map(|_| {
            const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            CHARS[rng.gen_range(0..CHARS.len())] as char
        })
        .collect()
}

/// The value of one cookie out of a `Cookie:` header.
pub fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k.trim() == name).then(|| v.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_is_never_stored_only_a_hash_of_it() {
        let salt = SaltString::generate(&mut rand::thread_rng());
        let hash = Argon2::default()
            .hash_password(b"correct horse battery", &salt)
            .unwrap()
            .to_string();
        let c = Credentials { username: "ada".into(), hash };
        let written = serde_json::to_string(&c).unwrap();
        assert!(
            !written.contains("correct horse battery"),
            "the password itself must not reach the file"
        );
        assert!(written.contains("argon2"), "what is stored is an Argon2 hash");
    }

    #[test]
    fn the_right_name_and_password_are_accepted_and_nothing_else_is() {
        let salt = SaltString::generate(&mut rand::thread_rng());
        let hash = Argon2::default()
            .hash_password(b"correct horse battery", &salt)
            .unwrap()
            .to_string();
        let c = Credentials { username: "ada".into(), hash };
        assert!(c.verify("ada", "correct horse battery"));
        assert!(!c.verify("ada", "Correct horse battery"), "the password is exact");
        assert!(!c.verify("grace", "correct horse battery"), "the name has to match too");
        assert!(!c.verify("ada", ""));
    }

    #[test]
    fn a_session_is_good_until_it_is_closed() {
        let s = Sessions::default();
        let id = s.open();
        assert!(s.touch(&id));
        assert!(!s.touch("not a session"));
        s.close(&id);
        assert!(!s.touch(&id), "signing out really ends it");

        // Changing the password turns everyone out, which a cookie signed and handed to
        // the browser could not do.
        let a = s.open();
        let b = s.open();
        s.close_all();
        assert!(!s.touch(&a) && !s.touch(&b));
    }

    #[test]
    fn guessing_is_slowed_down_after_a_few_failures() {
        let s = Sessions::default();
        assert!(s.must_wait("10.0.0.1").is_none(), "an honest mistake is not punished");
        for _ in 0..FREE_ATTEMPTS {
            s.note_failure("10.0.0.1");
        }
        assert!(s.must_wait("10.0.0.1").is_none(), "the allowance is used up but not passed");
        s.note_failure("10.0.0.1");
        assert!(s.must_wait("10.0.0.1").is_some(), "past it, the address waits");

        // One address being made to wait does not shut anyone else out.
        assert!(s.must_wait("10.0.0.2").is_none());

        // Getting it right clears the record.
        s.note_success("10.0.0.1");
        assert!(s.must_wait("10.0.0.1").is_none());
    }

    #[test]
    fn the_wait_grows_and_then_stops_growing() {
        assert_eq!(lockout(FREE_ATTEMPTS), Duration::ZERO);
        assert_eq!(lockout(FREE_ATTEMPTS + 1), Duration::from_secs(2));
        assert_eq!(lockout(FREE_ATTEMPTS + 2), Duration::from_secs(4));
        assert!(lockout(FREE_ATTEMPTS + 3) < lockout(FREE_ATTEMPTS + 4));
        // It cannot run away to days: an honest person locked out for ever is a worse
        // outcome than a slow guesser.
        assert_eq!(lockout(1_000), MAX_LOCKOUT);
    }

    #[test]
    fn one_cookie_is_picked_out_of_the_header() {
        assert_eq!(cookie_value("wiremap_session=abc", COOKIE), Some("abc"));
        assert_eq!(cookie_value("other=1; wiremap_session=abc; x=2", COOKIE), Some("abc"));
        assert_eq!(cookie_value(" wiremap_session = abc ", COOKIE), Some("abc"));
        assert_eq!(cookie_value("other=1", COOKIE), None);
        assert_eq!(cookie_value("", COOKIE), None);
        // A cookie whose name merely ends with ours is a different cookie.
        assert_eq!(cookie_value("not_wiremap_session=abc", COOKIE), None);
    }

    #[test]
    fn a_short_password_is_refused_before_anything_is_written() {
        let dir = tempdir("short-password");
        std::env::set_var("WIREMAP_DATA_DIR", &dir);
        let e = Credentials::save("ada", "short").unwrap_err().to_string();
        assert!(e.contains("12 characters"), "got: {e}");
        assert!(!credentials_path().unwrap().exists(), "nothing was written");
        std::env::remove_var("WIREMAP_DATA_DIR");
    }

    fn tempdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wiremap-auth-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
