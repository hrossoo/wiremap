//! What stands between a deployed Wiremap and whoever finds the port.
//!
//! These are the tests worth having for this feature, because every one of them is a way
//! someone gets in. The refusals are tested first: the combinations Wiremap will not
//! start in are the ones where captures, or the password protecting them, would cross a
//! network readable by anyone on it, and a refusal that quietly stopped working would
//! not show up anywhere else.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use wiremap_engine::api::{self, ServeConfig, TlsFiles};
use wiremap_engine::auth::Credentials;

const PASSWORD: &str = "correct horse battery staple";

/// One test at a time, each with its own data directory.
///
/// The directory is chosen with an environment variable, which belongs to the process
/// rather than to the test, so two of these running at once point the same engine at two
/// different places and delete each other's credentials. Holding the lock for the length
/// of the test is what makes "its own directory" true rather than merely intended.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Isolated {
    dir: PathBuf,
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Isolated {
    fn drop(&mut self) {
        std::env::remove_var("WIREMAP_DATA_DIR");
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn isolated(name: &str) -> Isolated {
    // A test that panicked while holding the lock poisoned it; the next test still wants
    // to run, and it is about to replace the directory anyway.
    let guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("wiremap-deployed-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("WIREMAP_DATA_DIR", &dir);
    Isolated { dir, _guard: guard }
}

fn somewhere_else() -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)))
}

fn a_certificate(dir: &std::path::Path) -> TlsFiles {
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = dir.join("t.crt");
    let key = dir.join("t.key");
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    TlsFiles { cert, key }
}

#[tokio::test]
async fn it_will_not_listen_on_a_network_address_without_tls() {
    let _dir = isolated("no-tls");
    Credentials::save("ada", PASSWORD).unwrap();

    let e = api::serve_with(ServeConfig {
        bind: somewhere_else(),
        tls: None,
        ..Default::default()
    })
    .await
    .expect_err("it must not start")
    .to_string();

    // The message has to say what to do instead, or the next thing tried is worse.
    assert!(e.contains("without TLS"), "got: {e}");
    assert!(e.contains("SSH tunnel") || e.contains("--tls-cert"), "got: {e}");
}

#[tokio::test]
async fn it_will_not_listen_on_a_network_address_with_nobody_to_sign_in_as() {
    let _dir = isolated("no-password");
    // No credentials saved: a TLS port with no password is a public port.
    let tls = a_certificate(&_dir.dir);

    let e = api::serve_with(ServeConfig {
        bind: somewhere_else(),
        tls: Some(tls),
        ..Default::default()
    })
    .await
    .expect_err("it must not start")
    .to_string();

    assert!(e.contains("sign in as"), "got: {e}");
    assert!(e.contains("set-password"), "the message must say how: {e}");
}

#[tokio::test]
async fn asking_for_a_login_without_setting_one_is_refused_rather_than_ignored() {
    let _dir = isolated("require-no-password");
    let e = api::serve_with(ServeConfig { require_login: true, ..Default::default() })
        .await
        .expect_err("it must not start")
        .to_string();
    // Starting anyway, without the password that was asked for, is the dangerous
    // outcome: you would believe it was protected.
    assert!(e.contains("set-password"), "got: {e}");
}

#[tokio::test]
async fn the_local_default_still_needs_no_password_at_all() {
    let _dir = isolated("local-default");
    let (running, handle) = api::serve_with(ServeConfig::default())
        .await
        .expect("the ordinary local case must keep working");
    assert!(running.addr.ip().is_loopback(), "the default is this machine only");
    assert!(!running.login_required);
    assert!(!running.tls);
    assert!(running.url().contains("token="), "locally the token is in the address");
    handle.abort();
}

/// Everything a browser does, against a running engine that wants a password.
#[tokio::test]
async fn signing_in_is_the_only_way_through_and_it_can_be_undone() {
    let _dir = isolated("end-to-end");
    Credentials::save("ada", PASSWORD).unwrap();

    let (running, handle) = api::serve_with(ServeConfig {
        require_login: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let base = format!("http://{}", running.addr);
    assert!(running.login_required);
    assert!(
        !running.url().contains("token="),
        "the start-up token must not be offered as a way in when there is a password"
    );

    // The start-up token is not a second way in. It is printed to a terminal and may
    // sit in a log or a process listing, so where a password is required it must be
    // refused — otherwise the password is decoration.
    let host = base.trim_start_matches("http://").to_string();
    let (code, _, _) = request(
        &base,
        format!(
            "GET /api/sessions HTTP/1.1\r\nHost: {host}\r\nx-wiremap-token: {}\r\n\
             Connection: close\r\n\r\n",
            running.token
        ),
    )
    .await;
    assert_eq!(code, 401, "the start-up token must not open a password-protected engine");

    let (code, _, _) = request(
        &base,
        format!(
            "GET /api/sessions?token={} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
            running.token
        ),
    )
    .await;
    assert_eq!(code, 401, "nor in the query string");

    // Nothing without a cookie.
    let r = get(&base, "/api/sessions", None).await;
    assert_eq!(r.0, 401, "the API is closed");
    assert!(r.1.contains("login_required"), "and says why: {}", r.1);

    // The interface itself redirects rather than loading and failing silently.
    assert_eq!(get(&base, "/", None).await.0, 303, "the page sends you to sign in");

    // The wrong password does not get in, and does not say which half was wrong.
    let (code, body, _) = post(&base, "/api/auth/login", r#"{"username":"ada","password":"wrong"}"#, None).await;
    assert_eq!(code, 401);
    assert!(!body.contains("password") || !body.contains("user"), "got: {body}");

    // The right one does, and hands back a cookie with the flags that matter.
    let (code, _, cookie) = post(
        &base,
        "/api/auth/login",
        &format!(r#"{{"username":"ada","password":"{PASSWORD}"}}"#),
        None,
    )
    .await;
    assert_eq!(code, 200);
    let cookie = cookie.expect("a session cookie");
    assert!(cookie.contains("HttpOnly"), "a script must not be able to read it");
    assert!(cookie.contains("Secure"), "it must not travel over plain HTTP");
    assert!(cookie.contains("SameSite=Strict"), "another site must not be able to send it");

    let jar = cookie.split(';').next().unwrap().to_string();
    assert_eq!(get(&base, "/api/sessions", Some(&jar)).await.0, 200, "now it opens");
    assert_eq!(get(&base, "/", Some(&jar)).await.0, 200, "and so does the interface");

    // A cookie travels whoever caused the request, so a write has to prove where it came
    // from. Without an Origin header it is refused.
    let (code, _, _) = post(&base, "/api/sessions", r#"{"name":"x"}"#, Some(&jar)).await;
    assert_eq!(code, 403, "a write with no Origin is not Wiremap's own page");

    // Signing out really ends it, rather than waiting for the cookie to expire.
    let (code, _, _) = post_with_origin(&base, "/api/auth/logout", "", Some(&jar), &base).await;
    assert_eq!(code, 200);
    assert_eq!(
        get(&base, "/api/sessions", Some(&jar)).await.0,
        401,
        "the old cookie is dead"
    );

    handle.abort();
}

/// Changing the password is how somebody is shut out. If it only takes effect at the
/// next restart, the old password still opens the door and the sessions opened with it
/// are still running, which is the opposite of what was asked for.
#[tokio::test]
async fn changing_the_password_takes_effect_without_a_restart() {
    let _dir = isolated("change-live");
    Credentials::save("ada", PASSWORD).unwrap();

    let (running, handle) =
        api::serve_with(ServeConfig { require_login: true, ..Default::default() })
            .await
            .unwrap();
    let base = format!("http://{}", running.addr);

    let (code, _, cookie) = post(
        &base,
        "/api/auth/login",
        &format!(r#"{{"username":"ada","password":"{PASSWORD}"}}"#),
        None,
    )
    .await;
    assert_eq!(code, 200);
    let jar = cookie.unwrap().split(';').next().unwrap().to_string();
    assert_eq!(get(&base, "/api/sessions", Some(&jar)).await.0, 200);

    // The engine is still running; only the file on disk changes.
    Credentials::save("ada", "an entirely different password").unwrap();

    let (code, _, _) = post(
        &base,
        "/api/auth/login",
        &format!(r#"{{"username":"ada","password":"{PASSWORD}"}}"#),
        None,
    )
    .await;
    assert_eq!(code, 401, "the old password must stop working at once");

    let (code, _, _) = post(
        &base,
        "/api/auth/login",
        r#"{"username":"ada","password":"an entirely different password"}"#,
        None,
    )
    .await;
    assert_eq!(code, 200, "and the new one must work at once");

    assert_eq!(
        get(&base, "/api/sessions", Some(&jar)).await.0,
        401,
        "whoever was signed in under the old password is turned out"
    );
    handle.abort();
}

/// Enough wrong answers and the address is made to wait. Which address that is, and
/// whether a header can change it, is decided by `client_key` and tested where that
/// lives: every connection here comes from the loopback address, so this file cannot
/// tell the two apart.
#[tokio::test]
async fn enough_wrong_answers_and_you_are_made_to_wait() {
    let _dir = isolated("lockout");
    Credentials::save("ada", PASSWORD).unwrap();
    let (running, handle) =
        api::serve_with(ServeConfig { require_login: true, ..Default::default() })
            .await
            .unwrap();
    let base = format!("http://{}", running.addr);
    let wrong = r#"{"username":"ada","password":"wrong"}"#;

    for _ in 0..8 {
        post(&base, "/api/auth/login", wrong, None).await;
    }
    let (code, body, _) = post(&base, "/api/auth/login", wrong, None).await;
    assert_eq!(code, 429, "it stops answering guesses");
    assert!(body.contains("seconds"), "and says how long: {body}");

    // The right password is refused too while the wait is on, or the wait would only
    // slow down someone who never gets it right.
    let (code, _, _) = post(
        &base,
        "/api/auth/login",
        &format!(r#"{{"username":"ada","password":"{PASSWORD}"}}"#),
        None,
    )
    .await;
    assert_eq!(code, 429, "the wait applies to the attempt, not to the answer");
    handle.abort();
}

#[tokio::test]
async fn a_changed_password_is_the_one_that_is_checked() {
    let _dir = isolated("changed");
    Credentials::save("ada", PASSWORD).unwrap();
    Credentials::save("ada", "a completely different one").unwrap();
    let c = Credentials::load().unwrap().unwrap();
    assert!(!c.verify("ada", PASSWORD), "the old password stops working");
    assert!(c.verify("ada", "a completely different one"));
}

// ------------------------------------------------------------------ a tiny HTTP client
//
// Written by hand rather than pulled in, because the whole point is to see exactly what
// goes over the wire: which headers were sent, and what came back.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn request(base: &str, raw: String) -> (u16, String, Option<String>) {
    let addr = base.trim_start_matches("http://");
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    // The server keeps the connection open, so read until it goes quiet rather than to
    // the end of the stream.
    loop {
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout(std::time::Duration::from_millis(400), s.read(&mut chunk)).await
        {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break,
        }
        if let Some(done) = complete(&buf) {
            if done {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let code = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let cookie = text.lines().find_map(|l| {
        l.strip_prefix("set-cookie: ")
            .or_else(|| l.strip_prefix("Set-Cookie: "))
            .map(|v| v.trim().to_string())
    });
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (code, body, cookie)
}

/// Whether the whole body named by `content-length` has arrived.
fn complete(buf: &[u8]) -> Option<bool> {
    let text = String::from_utf8_lossy(buf);
    let (head, body) = text.split_once("\r\n\r\n")?;
    let len: usize = head
        .lines()
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().ok()))
        .flatten()?;
    Some(body.len() >= len)
}

async fn get(base: &str, path: &str, cookie: Option<&str>) -> (u16, String) {
    let host = base.trim_start_matches("http://");
    let c = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
    let (code, body, _) = request(
        base,
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{c}\r\n"),
    )
    .await;
    (code, body)
}

async fn post(base: &str, path: &str, body: &str, cookie: Option<&str>) -> (u16, String, Option<String>) {
    post_raw(base, path, body, cookie, None).await
}

async fn post_with_origin(
    base: &str,
    path: &str,
    body: &str,
    cookie: Option<&str>,
    origin: &str,
) -> (u16, String, Option<String>) {
    post_raw(base, path, body, cookie, Some(origin)).await
}

async fn post_raw(
    base: &str,
    path: &str,
    body: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
) -> (u16, String, Option<String>) {
    let host = base.trim_start_matches("http://");
    let c = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
    let o = origin.map(|o| format!("Origin: {o}\r\n")).unwrap_or_default();
    request(
        base,
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n{c}{o}\r\n{body}",
            body.len()
        ),
    )
    .await
}
