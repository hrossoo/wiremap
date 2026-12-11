//! The local HTTP and WebSocket API the user interface talks to.
//!
//! The server binds to the loopback address only and requires a token minted at start-up,
//! so nothing else on the network — or in another browser tab — can read captures.

use crate::capture::{Current as CurrentCapture, CaptureStatus};
use crate::model::Model;
use crate::session::{BuildProgress, SourceKind, Store};
use crate::tools;
use anyhow::Result;
use axum::extract::{
    ws::{Message, WebSocket, WebSocketUpgrade},
    DefaultBodyLimit, Path, Query, Request, State,
};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::broadcast;

pub struct AppState {
    pub store: Store,
    pub capture: CurrentCapture,
    pub token: String,
    pub events: broadcast::Sender<String>,
    /// Models held in memory, so repeated reads of a large session are instant.
    pub models: std::sync::Mutex<HashMap<String, Arc<Model>>>,
    /// Set when this engine is reachable from somewhere other than the machine it runs
    /// on, and a name and password are therefore required. `None` is the local case: a
    /// loopback address and the start-up token, which is the default and unchanged.
    pub login: Option<Login>,
}

/// What a deployment needs that a local run does not.
pub struct Login {
    /// Re-read from disk on every sign-in attempt, rather than held from start-up.
    /// `set-password` writes the file while the engine is running, and a password that
    /// does not take effect until somebody remembers to restart the service is not a
    /// changed password — the old one still opens the door.
    pub credentials: std::sync::Mutex<crate::auth::Credentials>,
    pub sessions: crate::auth::Sessions,
}

impl Login {
    /// The credentials as they are now, turning everyone out if they have changed.
    ///
    /// Changing the password is how you shut out someone who should no longer be in, so
    /// the sessions opened under the old one cannot be left running.
    fn current(&self) -> crate::auth::Credentials {
        let mut held = self.credentials.lock().unwrap();
        match crate::auth::Credentials::load() {
            Ok(Some(fresh)) => {
                if fresh.differs_from(&held) {
                    self.sessions.close_all();
                    *held = fresh;
                }
            }
            // Unreadable or deleted: keep what we had rather than letting anyone in, or
            // locking out the person who is already signed in because of a typo in a
            // file that can be fixed.
            Ok(None) | Err(_) => {}
        }
        held.clone()
    }
}

type Shared = Arc<AppState>;

/// An error carried back to the UI as a readable message rather than a status code alone.
pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

fn server_error(e: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

type ApiResult<T> = std::result::Result<T, ApiError>;

// ---------------------------------------------------------------- events

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Event {
    /// A session's model is being built.
    BuildProgress {
        session: String,
        source: String,
        packets: u64,
        total: Option<u64>,
    },
    /// A session's model changed and should be re-read.
    ModelChanged { session: String },
    /// A live capture's state, sent while one is running.
    Capture { status: CaptureStatus },
    SessionsChanged,
}

fn emit(state: &Shared, event: Event) {
    if let Ok(text) = serde_json::to_string(&event) {
        let _ = state.events.send(text);
    }
}

// ---------------------------------------------------------------- auth

async fn require_token(
    State(state): State<Shared>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    let from_header = headers
        .get("x-wiremap-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let from_query = req.uri().query().and_then(|q| {
        q.split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == "token")
            .map(|(_, v)| v.to_string())
    });
    let supplied = from_header.or(from_query);
    // Constant-time comparison is unnecessary for a loopback token, but a length check
    // first avoids leaking anything through an early mismatch.
    let token_ok = matches!(
        supplied, Some(ref t) if t.len() == state.token.len() && *t == state.token
    );

    // A deployment is reached by signing in; the start-up token is no use to someone who
    // cannot read the terminal the engine was started in, and is not accepted there.
    if let Some(login) = &state.login {
        let signed_in = headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|c| crate::auth::cookie_value(c, crate::auth::COOKIE))
            .is_some_and(|id| login.sessions.touch(id));
        if !signed_in {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "Not signed in.",
                    "login_required": true,
                })),
            )
                .into_response();
        }
        // A cookie travels on every request the browser makes, including ones another
        // site caused. Anything that changes something must therefore prove it came from
        // Wiremap's own page rather than from a link somewhere else.
        let authority = req.uri().authority().map(|a| a.as_str().to_string());
        if !is_same_origin(&headers, req.method(), authority.as_deref()) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "This request did not come from Wiremap's own page."
                })),
            )
                .into_response();
        }
        return next.run(req).await;
    }

    if token_ok {
        return next.run(req).await;
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "This request needs Wiremap's session token. Open the address \
                      Wiremap printed when it started."
        })),
    )
        .into_response()
}

/// Whether a request that changes something came from Wiremap's own page.
///
/// A read is let through without this: it carries nothing back to another site that the
/// browser's own rules do not already stop. A write is checked against `Origin`, and
/// refused when it is missing, because a cookie is sent whoever caused the request.
///
/// Where the page is is asked for twice, because HTTP/2 does not have a `Host` header —
/// it carries the authority as a pseudo-header, which arrives here on the URI instead.
/// TLS negotiates HTTP/2, so reading only the header refuses every write in exactly the
/// deployment this check exists for.
fn is_same_origin(
    headers: &HeaderMap,
    method: &axum::http::Method,
    authority: Option<&str>,
) -> bool {
    use axum::http::Method;
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .or(authority);
    let Some(host) = host else { return false };
    // `https://host:port` against `host:port`.
    origin
        .split_once("://")
        .is_some_and(|(_, rest)| rest == host)
}

#[cfg(test)]
mod lockout_tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_visitor_cannot_hand_themselves_a_fresh_allowance() {
        // The header is the one part of a request its sender chooses. Believed from
        // anyone, a new value on every guess means the wait never arrives at all.
        let forged = headers(&[("x-forwarded-for", "203.0.113.9")]);
        let also_forged = headers(&[("x-forwarded-for", "203.0.113.10")]);
        assert_eq!(
            client_key(ip("198.51.100.4"), &forged),
            client_key(ip("198.51.100.4"), &also_forged),
            "the same connection is the same client whatever it claims"
        );
        assert_eq!(client_key(ip("198.51.100.4"), &forged), "198.51.100.4");
    }

    #[test]
    fn two_visitors_are_counted_apart() {
        let none = HeaderMap::new();
        assert_ne!(
            client_key(ip("198.51.100.4"), &none),
            client_key(ip("198.51.100.5"), &none),
            "one person mistyping their password must not lock out anyone else"
        );
    }

    #[test]
    fn behind_a_proxy_the_forwarded_address_is_the_one_counted() {
        // A proxy on this machine is the only thing whose word is taken for this, and
        // taking it is what keeps one person's mistake from locking out everybody who
        // shares the proxy.
        let a = headers(&[("x-forwarded-for", "203.0.113.9")]);
        let b = headers(&[("x-forwarded-for", "203.0.113.10")]);
        assert_ne!(client_key(ip("127.0.0.1"), &a), client_key(ip("127.0.0.1"), &b));
        assert_eq!(client_key(ip("127.0.0.1"), &a), "forwarded:203.0.113.9");

        // An empty header falls back to the connection rather than becoming one shared
        // bucket that everyone lands in.
        let empty = headers(&[("x-forwarded-for", "")]);
        assert_eq!(client_key(ip("127.0.0.1"), &empty), "127.0.0.1");
    }

    #[test]
    fn a_visitor_cannot_hide_behind_their_own_forwarded_header() {
        // What a proxy hands over is not one address but a trail, and the proxy writes
        // its own observation at the END of it: nginx's `$proxy_add_x_forwarded_for`
        // appends to whatever arrived. So a visitor who sends a header of their own is
        // first in the list and the truth is last. Reading the front of the list means
        // reading text the guesser chose, and a fresh one each time is unlimited guesses
        // through a proxy — the exact bypass that trusting the header at all was meant to
        // close.
        let forged = headers(&[("x-forwarded-for", "203.0.113.9, 198.51.100.77")]);
        let forged_again = headers(&[("x-forwarded-for", "203.0.113.10, 198.51.100.77")]);
        assert_eq!(
            client_key(ip("127.0.0.1"), &forged),
            "forwarded:198.51.100.77",
            "the last entry is the one the proxy wrote"
        );
        assert_eq!(
            client_key(ip("127.0.0.1"), &forged),
            client_key(ip("127.0.0.1"), &forged_again),
            "changing the part the visitor controls must not change the count"
        );

        // HAProxy's `forwardfor` adds a line of its own rather than extending one, so the
        // trail can arrive as several headers. The last line is the nearest proxy's.
        let mut two_lines = HeaderMap::new();
        let name = axum::http::HeaderName::from_static("x-forwarded-for");
        two_lines.append(&name, "203.0.113.9".parse().unwrap());
        two_lines.append(&name, "198.51.100.77".parse().unwrap());
        assert_eq!(
            client_key(ip("127.0.0.1"), &two_lines),
            "forwarded:198.51.100.77",
            "a second header line does not get to replace the proxy's own"
        );
    }
}

#[cfg(test)]
mod origin_tests {
    use super::*;
    use axum::http::Method;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn a_write_from_wiremaps_own_page_is_allowed_over_either_http_version() {
        // HTTP/1.1: the page is named by the Host header.
        let h = headers(&[("origin", "https://box.example:8800"), ("host", "box.example:8800")]);
        assert!(is_same_origin(&h, &Method::POST, None));

        // HTTP/2, which TLS negotiates: there is no Host header at all, and the
        // authority arrives on the URI. Reading the header alone refused every write a
        // deployed Wiremap made, which is the one case this check is for.
        let h = headers(&[("origin", "https://box.example:8800")]);
        assert!(is_same_origin(&h, &Method::POST, Some("box.example:8800")));
    }

    #[test]
    fn a_write_caused_by_another_site_is_not() {
        let h = headers(&[("origin", "https://somewhere.else"), ("host", "box.example:8800")]);
        assert!(!is_same_origin(&h, &Method::POST, None));
        assert!(!is_same_origin(&h, &Method::POST, Some("box.example:8800")));

        // A port is part of where a page is: another service on the same host is another
        // site as far as this is concerned.
        let h = headers(&[("origin", "https://box.example:9999"), ("host", "box.example:8800")]);
        assert!(!is_same_origin(&h, &Method::POST, None));

        // No Origin at all is refused rather than assumed friendly.
        let h = headers(&[("host", "box.example:8800")]);
        assert!(!is_same_origin(&h, &Method::POST, None));

        // And with nothing to compare against, nothing is let through.
        let h = headers(&[("origin", "https://box.example:8800")]);
        assert!(!is_same_origin(&h, &Method::POST, None));
    }

    #[test]
    fn reading_is_not_checked_this_way() {
        let h = HeaderMap::new();
        assert!(is_same_origin(&h, &Method::GET, None));
        assert!(is_same_origin(&h, &Method::HEAD, None));
    }
}

// ---------------------------------------------------------------- routes

pub fn router(state: Shared) -> Router {
    let api = Router::new()
        .route("/doctor", get(doctor))
        .route("/interfaces", get(interfaces))
        .route("/sessions", get(list_sessions).post(create_session))
        // Not `/sessions/order`, which would sit in the same place as a session's own id
        // and leave the two to be told apart by luck.
        .route("/session-order", put(put_session_order))
        .route("/sessions/:id", get(get_session).patch(patch_session))
        .route("/sessions/:id", delete(delete_session))
        .route("/sessions/:id/model", get(get_model))
        .route("/sessions/:id/layout", get(get_layout).put(put_layout))
        .route("/sessions/:id/sources", post(add_source_by_path))
        .route("/sessions/:id/sources/upload", put(upload_source))
        .route("/sessions/:id/sources/:sid", delete(remove_source))
        .route("/sessions/:id/packets", get(packets))
        .route("/sessions/:id/packet", get(packet_detail))
        .route("/sessions/:id/objects", get(objects))
        .route("/sessions/:id/objects/file", get(object_file))
        .route("/sessions/:id/reveal", get(reveal))
        .route("/sessions/:id/carve", post(carve))
        .route("/sessions/:a/overlap/:b", get(overlap))
        .route("/capture/start", post(capture_start))
        .route("/capture/stop", post(capture_stop))
        .route("/capture/status", get(capture_status))
        .route("/ws", get(ws_upgrade))
        // Captures can be large; the body is streamed to disk rather than buffered.
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(state.clone(), require_token))
        .with_state(state.clone());

    Router::new()
        .route("/api/health", get(|| async { "ok" }))
        // Signing in cannot itself require being signed in.
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/state", get(auth_state))
        .route("/login", get(login_page))
        .nest("/api", api)
        .fallback(get(serve_ui))
        .with_state(state)
}

// ---------------------------------------------------------------- signing in

#[derive(serde::Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

/// Whether this engine wants a name and password, and whether this browser has given
/// them. Asked before anything else, so the interface knows which it is looking at.
async fn auth_state(State(s): State<Shared>, headers: HeaderMap) -> Json<serde_json::Value> {
    let Some(login) = &s.login else {
        return Json(serde_json::json!({ "login_required": false, "signed_in": true }));
    };
    let signed_in = headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| crate::auth::cookie_value(c, crate::auth::COOKIE))
        .is_some_and(|id| login.sessions.touch(id));
    Json(serde_json::json!({ "login_required": true, "signed_in": signed_in }))
}

async fn login(
    State(s): State<Shared>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Response {
    let Some(login) = &s.login else {
        // Nothing to sign in to: this engine is the local kind.
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "This Wiremap does not use a name and password."
        }))).into_response();
    };

    let who = client_key(peer.ip(), &headers);
    if let Some(wait) = login.sessions.must_wait(&who) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": format!(
                    "Too many failed attempts. Try again in {} seconds.",
                    wait.as_secs().max(1)
                )
            })),
        )
            .into_response();
    }

    // Read afresh, so a password changed since start-up is the one that is checked.
    let credentials = login.current();
    if !credentials.verify(&body.username, &body.password) {
        login.sessions.note_failure(&who);
        // Which of the two was wrong is not said, because saying it tells someone
        // guessing that a name exists.
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "That name and password were not accepted." })),
        )
            .into_response();
    }

    login.sessions.note_success(&who);
    let id = login.sessions.open();
    // Secure always, never conditionally on how this request arrived: off the loopback
    // address the engine refuses to start without TLS, and on it browsers count 127.0.0.1
    // as trustworthy and keep the cookie anyway (checked in Chromium). HttpOnly, so a
    // script cannot read it. SameSite=Strict, so another site cannot send it for you.
    let cookie = format!(
        "{}={id}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        crate::auth::COOKIE,
        12 * 60 * 60
    );
    (
        StatusCode::OK,
        [(axum::http::header::SET_COOKIE, cookie)],
        Json(serde_json::json!({ "signed_in": true })),
    )
        .into_response()
}

async fn logout(State(s): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(login) = &s.login {
        if let Some(id) = headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|c| crate::auth::cookie_value(c, crate::auth::COOKIE))
        {
            login.sessions.close(id);
        }
    }
    let cleared = format!(
        "{}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
        crate::auth::COOKIE
    );
    (
        StatusCode::OK,
        [(axum::http::header::SET_COOKIE, cleared)],
        Json(serde_json::json!({ "signed_in": false })),
    )
        .into_response()
}

/// Which client an attempt came from, for counting failures.
///
/// The address the connection actually came from is the only part a visitor cannot
/// choose, so it is what the count is kept against. `X-Forwarded-For` is read only when
/// the connection came from this machine, which is what a reverse proxy in front of
/// Wiremap looks like; taken from anyone, it is a header an attacker can change on every
/// attempt, and the wait never arrives.
///
/// Without it, a proxy makes every attempt look like one client and the first person to
/// mistype their password locks out everybody behind it.
///
/// Which entry is taken matters as much as whether the header is trusted at all. A proxy
/// *appends* what it saw to whatever arrived, so a client that sends its own
/// `X-Forwarded-For` ends up first in the list and the proxy's honest observation last —
/// nginx's usual `$proxy_add_x_forwarded_for` joins them with a comma, HAProxy's
/// `forwardfor` adds a second header line. Reading the first entry would therefore read
/// the attacker's own text, and varying it would hand out unlimited attempts. The last
/// entry of the last line is the only one written by the proxy we are trusting.
fn client_key(peer: std::net::IpAddr, headers: &HeaderMap) -> String {
    if peer.is_loopback() {
        if let Some(forwarded) = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .next_back()
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return format!("forwarded:{forwarded}");
        }
    }
    peer.to_string()
}

async fn login_page() -> Response {
    axum::response::Html(include_str!("login.html")).into_response()
}

async fn doctor() -> Json<serde_json::Value> {
    let s = tools::status();
    Json(serde_json::json!({
        "tools": s,
        "geo": crate::geo::status(),
        "formats": crate::configs::parsers()
            .iter()
            .map(|p| serde_json::json!({ "format": p.format(), "label": p.label() }))
            .collect::<Vec<_>>(),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn interfaces() -> ApiResult<Json<Vec<tools::Interface>>> {
    Ok(Json(tools::list_interfaces()?))
}

async fn list_sessions(State(s): State<Shared>) -> ApiResult<Json<serde_json::Value>> {
    let list = s.store.list()?;
    Ok(Json(serde_json::json!({ "sessions": list })))
}

#[derive(Deserialize)]
struct NewSession {
    #[serde(default)]
    name: String,
}

async fn create_session(
    State(s): State<Shared>,
    Json(body): Json<NewSession>,
) -> ApiResult<Json<serde_json::Value>> {
    let meta = s.store.create(&body.name)?;
    emit(&s, Event::SessionsChanged);
    Ok(Json(serde_json::to_value(meta).map_err(server_error)?))
}

#[derive(Deserialize)]
struct SessionOrder {
    order: Vec<String>,
}

/// Stores the order somebody arranged the session list into.
///
/// The whole list is sent, not a move, so two windows cannot interleave half a change
/// each. Ids that name nothing are dropped rather than refused: a session deleted in
/// another window should not make saving the order fail.
async fn put_session_order(
    State(s): State<Shared>,
    Json(body): Json<SessionOrder>,
) -> ApiResult<Json<serde_json::Value>> {
    // A list longer than this is not an arrangement, it is a mistake or a flood.
    const MOST: usize = 10_000;
    let mut ids = body.order;
    ids.truncate(MOST);
    let kept = s.store.save_order(&ids)?;
    emit(&s, Event::SessionsChanged);
    Ok(Json(serde_json::json!({ "order": kept })))
}

async fn get_session(
    State(s): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let meta = s.store.load_meta(&id)?;
    Ok(Json(serde_json::to_value(meta).map_err(server_error)?))
}

#[derive(Deserialize)]
struct SessionPatch {
    name: Option<String>,
    notes: Option<String>,
}

async fn patch_session(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Json(body): Json<SessionPatch>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut meta = s.store.load_meta(&id)?;
    if let Some(n) = body.name {
        meta = s.store.rename(&id, &n)?;
    }
    if let Some(n) = body.notes {
        meta = s.store.set_notes(&id, &n)?;
    }
    emit(&s, Event::SessionsChanged);
    Ok(Json(serde_json::to_value(meta).map_err(server_error)?))
}

async fn delete_session(
    State(s): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    // A running capture writing into this session must be stopped first, or dumpcap
    // would keep writing into a directory that no longer exists.
    if let Some(c) = s.capture.get() {
        if c.session() == id && c.status().running {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "A capture is still running in this session. Stop it before deleting.".into(),
            ));
        }
    }
    s.store.delete(&id)?;
    s.models.lock().unwrap().remove(&id);
    emit(&s, Event::SessionsChanged);
    Ok(StatusCode::NO_CONTENT)
}

/// Builds (or returns) a session's model, off the async runtime since it is CPU-bound.
async fn model_of(state: &Shared, id: &str) -> ApiResult<Arc<Model>> {
    // The lock is taken and released inside its own block: a std::sync guard held
    // across an await would make this future non-Send.
    let cached = {
        let guard = state.models.lock().expect("the model cache lock is never poisoned");
        guard.get(id).cloned()
    };
    if let Some(m) = cached {
        return Ok(m);
    }
    let st = state.clone();
    let id_owned = id.to_string();
    let model = tokio::task::spawn_blocking(move || {
        let id2 = id_owned.clone();
        let st2 = st.clone();
        st.store.model(&id_owned, move |p: BuildProgress| {
            emit(
                &st2,
                Event::BuildProgress {
                    session: id2.clone(),
                    source: p.source,
                    packets: p.packets,
                    total: p.total,
                },
            );
        })
    })
    .await
    .map_err(server_error)?
    .map_err(ApiError::from)?;

    let arc = Arc::new(model);
    {
        let mut guard = state.models.lock().expect("the model cache lock is never poisoned");
        guard.insert(id.to_string(), arc.clone());
    }
    Ok(arc)
}

#[derive(Deserialize)]
struct ModelQuery {
    /// Most conversations to send. The rest are counted but left out.
    #[serde(default)]
    max_flows: Option<usize>,
    /// Pass full=true to get everything, for an export rather than for drawing.
    #[serde(default)]
    full: Option<bool>,
}

async fn get_model(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<ModelQuery>,
) -> ApiResult<Json<Arc<Model>>> {
    let model = model_of(&s, &id).await?;
    if q.full.unwrap_or(false) {
        return Ok(Json(model));
    }
    let max_flows = q.max_flows.unwrap_or(5_000).clamp(100, 200_000);
    if model.flows.len() <= max_flows && model.timeline.by_link.len() <= 800 {
        return Ok(Json(model));
    }
    Ok(Json(Arc::new(model.trimmed(max_flows, 800))))
}

async fn get_layout(
    State(s): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(s.store.load_layout(&id)?))
}

/// Saves part of a session's layout without disturbing the rest of it.
///
/// The layout holds several unrelated things — where devices were dragged to, how big the
/// panels were made — written by different parts of the interface at different moments.
/// Storing the body as sent would mean whichever wrote last erased what the other had
/// saved: arrange the map, drag a panel, and the arrangement is gone. Top-level keys are
/// therefore merged into what is already there. Nothing nested is merged, so a key is
/// still replaced whole, which is what lets an empty `pinned` mean "unpin everything".
async fn put_layout(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<StatusCode> {
    let merged = merged_layout(s.store.load_layout(&id)?, body);
    s.store.save_layout(&id, &merged)?;
    Ok(StatusCode::NO_CONTENT)
}

fn merged_layout(held: serde_json::Value, incoming: serde_json::Value) -> serde_json::Value {
    match (held, incoming) {
        (serde_json::Value::Object(mut held), serde_json::Value::Object(incoming)) => {
            for (k, v) in incoming {
                held.insert(k, v);
            }
            serde_json::Value::Object(held)
        }
        // Nothing stored yet, or either side is not an object: take what was sent.
        (_, incoming) => incoming,
    }
}

#[cfg(test)]
mod layout_tests {
    use super::merged_layout;
    use serde_json::json;

    #[test]
    fn saving_one_part_of_the_layout_leaves_the_others_alone() {
        // Two different parts of the interface write here, at different moments: the map
        // when a device is dragged, the window when a panel is resized. Storing the body
        // as sent meant the second erased the first — arrange the map, drag a panel, and
        // the arrangement was gone.
        let held = json!({ "pinned": { "ip:10.0.0.5": { "x": 10, "y": 20 } } });
        let after = merged_layout(held, json!({ "panes": { "inspector": 420 } }));

        assert_eq!(after["pinned"]["ip:10.0.0.5"]["x"], 10, "the pinned device survived");
        assert_eq!(after["panes"]["inspector"], 420, "and the panel size was stored");

        // And the other way round.
        let back = merged_layout(after, json!({ "pinned": { "ip:10.0.0.6": { "x": 1, "y": 2 } } }));
        assert_eq!(back["panes"]["inspector"], 420, "the panel size survived in its turn");
        assert_eq!(
            back["pinned"].as_object().map(|o| o.len()),
            Some(1),
            "a key is replaced whole, not merged into"
        );
    }

    #[test]
    fn an_empty_value_still_clears_what_it_names() {
        // Unpinning everything is saved as an empty set of pinned devices. If keys were
        // merged all the way down, that would not clear anything and the button would do
        // nothing at all.
        let held = json!({ "pinned": { "a": { "x": 1, "y": 2 } }, "panes": { "tables": 300 } });
        let after = merged_layout(held, json!({ "pinned": {} }));

        assert_eq!(after["pinned"], json!({}), "the pins are gone");
        assert_eq!(after["panes"]["tables"], 300, "the panel size is not");
    }

    #[test]
    fn a_layout_that_was_never_an_object_is_simply_replaced() {
        assert_eq!(merged_layout(json!(null), json!({ "panes": { "tables": 1 } }))["panes"]["tables"], 1);
        assert_eq!(merged_layout(json!("rubbish"), json!({ "a": 1 }))["a"], 1);
    }
}

#[derive(Deserialize)]
struct AddByPath {
    path: String,
    #[serde(default)]
    kind: Option<String>,
}

/// Adds a file already on this machine, which is how a drop onto the desktop window
/// arrives: the window hands over a real path rather than the bytes.
async fn add_source_by_path(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Json(body): Json<AddByPath>,
) -> ApiResult<Json<serde_json::Value>> {
    let kind = match body.kind.as_deref() {
        Some("config") => SourceKind::Config,
        _ => SourceKind::Capture,
    };
    let p = std::path::PathBuf::from(&body.path);
    let source = s.store.add_file_source(&id, &p, kind)?;
    s.models.lock().unwrap().remove(&id);
    emit(&s, Event::ModelChanged { session: id });
    Ok(Json(serde_json::to_value(source).map_err(server_error)?))
}

#[derive(Deserialize)]
struct UploadQuery {
    filename: String,
    #[serde(default)]
    kind: Option<String>,
}

/// Receives a dropped file's bytes, streaming them to disk so a large capture never
/// has to fit in memory.
async fn upload_source(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<UploadQuery>,
    req: Request,
) -> ApiResult<Json<serde_json::Value>> {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;

    // Make sure the session exists before writing anything.
    s.store.load_meta(&id)?;

    let staging = crate::paths::data_dir().map_err(ApiError::from)?.join("incoming");
    tokio::fs::create_dir_all(&staging).await.map_err(server_error)?;
    let tmp = staging.join(format!("up-{}", uuid::Uuid::new_v4().simple()));

    let mut file = tokio::fs::File::create(&tmp).await.map_err(server_error)?;
    let mut stream = req.into_body().into_data_stream();
    let mut written: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
        written += chunk.len() as u64;
        if let Err(e) = file.write_all(&chunk).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(server_error(e));
        }
    }
    file.flush().await.map_err(server_error)?;
    drop(file);

    if written == 0 {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "That file is empty.".into(),
        ));
    }

    // Name the staged file as the user named it, so it keeps its name in the session.
    let named = staging.join(crate::session::public_filename(&q.filename));
    let _ = tokio::fs::rename(&tmp, &named).await;
    let final_path = if named.exists() { named } else { tmp };

    let kind = match q.kind.as_deref() {
        Some("config") => SourceKind::Config,
        _ => SourceKind::Capture,
    };
    let result = s.store.add_file_source(&id, &final_path, kind);
    let _ = tokio::fs::remove_file(&final_path).await;
    let source = result?;

    s.models.lock().unwrap().remove(&id);
    emit(&s, Event::ModelChanged { session: id });
    Ok(Json(serde_json::to_value(source).map_err(server_error)?))
}

async fn remove_source(
    State(s): State<Shared>,
    Path((id, sid)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    s.store.remove_source(&id, &sid)?;
    s.models.lock().unwrap().remove(&id);
    emit(&s, Event::ModelChanged { session: id });
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PacketQuery {
    /// Which source's capture to read. Left out, the session's first capture is used.
    #[serde(default)]
    source: Option<String>,
    /// A TCP stream index, which is how a flow's packets are found.
    #[serde(default)]
    stream: Option<u32>,
    /// A specific frame.
    #[serde(default)]
    frame: Option<u64>,
    /// A protocol group id, as the model lists them: `tls`, `dns`, `http`.
    #[serde(default)]
    protocol: Option<String>,
    /// An address, so a device's own packets can be listed.
    #[serde(default)]
    address: Option<String>,
    /// A display filter typed by the user, combined with the rest.
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    /// Rows to skip, for paging through a long result.
    #[serde(default)]
    offset: Option<usize>,
}

/// Picks the capture a packet request refers to.
fn capture_source(
    meta: &crate::session::SessionMeta,
    wanted: Option<&str>,
) -> ApiResult<crate::session::Source> {
    let found = match wanted {
        Some(want) => meta.sources.iter().find(|x| x.id == want),
        None => meta
            .sources
            .iter()
            .find(|x| x.kind.is_packets() && x.error.is_none()),
    };
    found.cloned().ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            match wanted {
                Some(w) => format!("this session has no source called {w}"),
                None => "this session holds no capture to read packets from".to_string(),
            },
        )
    })
}

/// Builds one display filter from the parts a request asked for.
///
/// Everything is combined with `and`, so asking for TLS and for one device's address
/// gives that device's TLS packets rather than both sets.
fn packet_filter(q: &PacketQuery, protocols: &[crate::protocols::ProtocolGroup]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(f) = q.frame {
        parts.push(format!("frame.number=={f}"));
    }
    if let Some(st) = q.stream {
        parts.push(format!("tcp.stream=={st}"));
    }
    if let Some(p) = &q.protocol {
        // The filter comes from the model's own protocol list, so an unknown group is
        // ignored rather than being pasted into a filter.
        if let Some(group) = protocols.iter().find(|g| g.id == *p) {
            parts.push(group.filter.clone());
        } else {
            let (_, _, _, filter, _) = crate::protocols::category_of(p);
            parts.push(filter);
        }
    }
    if let Some(a) = &q.address {
        // Parsed first: an address is the one part of this that comes from a capture.
        if let Ok(ip) = a.parse::<std::net::IpAddr>() {
            parts.push(format!("ip.addr=={ip} || ipv6.addr=={ip}"));
        } else if let Some(mac) = crate::model::Mac::parse(a) {
            parts.push(format!("eth.addr=={mac}"));
        }
    }
    if let Some(f) = q.filter.as_ref().map(|f| f.trim()).filter(|f| !f.is_empty()) {
        parts.push(f.to_string());
    }
    if parts.is_empty() {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|p| format!("({p})"))
            .collect::<Vec<_>>()
            .join(" && "),
    )
}

/// Packets are fetched on demand rather than held in the model, which is what keeps a
/// multi-gigabyte capture usable.
async fn packets(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<PacketQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let meta = s.store.load_meta(&id)?;
    let source = capture_source(&meta, q.source.as_deref())?;
    let path = s.store.path_of(&id, &source)?;

    // The protocol list is needed to turn a group id into a filter, and it is already
    // built, so this costs nothing beyond the model that is usually in memory.
    let protocols = match model_of(&s, &id).await {
        Ok(m) => m.protocols.clone(),
        Err(_) => Vec::new(),
    };
    let filter = packet_filter(&q, &protocols).unwrap_or_else(|| "frame".to_string());
    let limit = q.limit.unwrap_or(500).clamp(1, 5_000);
    let offset = q.offset.unwrap_or(0).min(5_000_000);
    let shown = filter.clone();

    let rows = tokio::task::spawn_blocking(move || {
        crate::ingest::packet_rows(&path, &filter, limit, offset)
    })
    .await
    .map_err(server_error)?
    .map_err(ApiError::from)?;
    Ok(Json(serde_json::json!({
        "packets": rows,
        "filter": shown,
        "source": source.id,
        "offset": offset,
    })))
}

#[derive(Deserialize)]
struct DetailQuery {
    #[serde(default)]
    source: Option<String>,
    frame: u64,
    /// Ask for the packet's bytes as well as its fields.
    #[serde(default)]
    bytes: Option<bool>,
    /// Ask for the credentials in it too, which is a deliberate act.
    #[serde(default)]
    reveal: Option<bool>,
}

/// One packet in full: the field tree Wireshark would show, and its bytes on request.
async fn packet_detail(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<DetailQuery>,
) -> ApiResult<Json<crate::ingest::PacketDetail>> {
    let meta = s.store.load_meta(&id)?;
    let source = capture_source(&meta, q.source.as_deref())?;
    let path = s.store.path_of(&id, &source)?;
    let (frame, bytes, reveal) = (
        q.frame,
        q.bytes.unwrap_or(false),
        q.reveal.unwrap_or(false),
    );
    let detail = tokio::task::spawn_blocking(move || {
        crate::ingest::packet_detail(&path, frame, bytes, reveal)
    })
    .await
    .map_err(server_error)?
    .map_err(ApiError::from)?;
    Ok(Json(detail))
}

#[derive(Deserialize)]
struct ObjectQuery {
    #[serde(default)]
    source: Option<String>,
    /// Extract even from a very large capture, which the interface asks about first.
    #[serde(default)]
    force: Option<bool>,
}

/// The files that crossed the network, and which way each one went.
async fn objects(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<ObjectQuery>,
) -> ApiResult<Json<crate::objects::ObjectReport>> {
    let meta = s.store.load_meta(&id)?;
    let model = model_of(&s, &id).await?;
    let captures: Vec<crate::session::Source> = match q.source.as_deref() {
        Some(want) => vec![capture_source(&meta, Some(want))?],
        None => meta
            .sources
            .iter()
            .filter(|x| x.kind.is_packets() && x.error.is_none())
            .cloned()
            .collect(),
    };
    if captures.is_empty() {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "this session holds no capture to look for files in".into(),
        ));
    }

    let force = q.force.unwrap_or(false);
    let mut jobs = Vec::new();
    for src in &captures {
        jobs.push((src.id.clone(), s.store.path_of(&id, src)?, s.store.objects_dir(&id, &src.id)?));
    }

    let combined = tokio::task::spawn_blocking(move || {
        let hosts = crate::objects::HostIndex::of(&model);
        let mut all = crate::objects::ObjectReport {
            transfers: Vec::new(),
            extracted: 0,
            bytes_extracted: 0,
            unmatched: 0,
            extraction_skipped: false,
            note: String::new(),
            truncated: false,
        };
        for (source_id, path, cache) in jobs {
            match crate::objects::report(&path, &source_id, &cache, &hosts, force) {
                Ok(r) => {
                    all.transfers.extend(r.transfers);
                    all.extracted += r.extracted;
                    all.bytes_extracted += r.bytes_extracted;
                    all.unmatched += r.unmatched;
                    all.extraction_skipped |= r.extraction_skipped;
                    all.truncated |= r.truncated;
                    if !r.note.is_empty() {
                        all.note = r.note;
                    }
                }
                Err(e) => tracing::warn!("files could not be read from {source_id}: {e:#}"),
            }
        }
        all
    })
    .await
    .map_err(server_error)?;
    Ok(Json(combined))
}

#[derive(Deserialize)]
struct ObjectFileQuery {
    source: String,
    /// The extracted file, as the listing named it: `http/report.csv`.
    file: String,
}

/// Hands over one extracted file.
async fn object_file(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<ObjectFileQuery>,
) -> ApiResult<Response> {
    let meta = s.store.load_meta(&id)?;
    let source = capture_source(&meta, Some(&q.source))?;
    let cache = s.store.objects_dir(&id, &source.id)?;
    let path = crate::objects::resolve(&cache, &q.file).map_err(|e| {
        ApiError(StatusCode::NOT_FOUND, format!("{e:#}"))
    })?;
    let bytes = tokio::fs::read(&path).await.map_err(server_error)?;
    // Named after the file itself, but as an attachment and as bytes: a page pulled out
    // of a capture must never be rendered by the browser showing it.
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "object.bin".into());
    let safe: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._- ".contains(c) { c } else { '_' })
        .take(120)
        .collect();
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{safe}\""),
            ),
            (
                header::HeaderName::from_static("x-content-type-options"),
                "nosniff".to_string(),
            ),
        ],
        bytes,
    )
        .into_response())
}

#[derive(Deserialize)]
struct RevealQuery {
    source: String,
    frame: u64,
}

/// Reads one credential back out of the capture, on explicit request.
///
/// Secrets are deliberately not stored in the model, so this is the only way to see one,
/// and it reads the file the user already holds.
async fn reveal(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<RevealQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let meta = s.store.load_meta(&id)?;
    let source = meta
        .sources
        .iter()
        .find(|x| x.id == q.source)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such source".into()))?;
    let path = s.store.path_of(&id, source)?;
    let frame = q.frame;
    let found = tokio::task::spawn_blocking(move || crate::ingest::reveal_secret(&path, frame))
        .await
        .map_err(server_error)?
        .map_err(ApiError::from)?;
    Ok(Json(serde_json::json!({ "secret": found })))
}

#[derive(Deserialize)]
struct CarveRequest {
    /// Which source's capture to carve from. Left out, every capture in the session is
    /// carved and the results merged.
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    streams: Vec<u32>,
}

/// Writes out just the packets for a selection, as a capture file to download.
async fn carve(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Json(body): Json<CarveRequest>,
) -> ApiResult<Response> {
    let meta = s.store.load_meta(&id)?;
    let sources: Vec<_> = meta
        .sources
        .iter()
        .filter(|x| x.kind.is_packets() && x.error.is_none())
        .filter(|x| body.source.as_ref().is_none_or(|want| &x.id == want))
        .cloned()
        .collect();
    if sources.is_empty() {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "This session has no capture to carve from.".into(),
        ));
    }

    let mut parts = Vec::new();
    if !body.addresses.is_empty() {
        parts.push(crate::export::filter_for_addresses(&body.addresses)?);
    }
    if !body.streams.is_empty() {
        parts.push(crate::export::filter_for_streams(&body.streams)?);
    }
    if parts.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Choose at least one device or conversation to carve.".into(),
        ));
    }
    let filter = parts
        .iter()
        .map(|p| format!("({p})"))
        .collect::<Vec<_>>()
        .join(" || ");

    let paths: Vec<std::path::PathBuf> = sources
        .iter()
        .map(|src| s.store.path_of(&id, src))
        .collect::<anyhow::Result<_>>()?;
    let work = crate::paths::data_dir().map_err(ApiError::from)?.join("incoming");
    tokio::fs::create_dir_all(&work).await.map_err(server_error)?;
    let stem = format!("carve-{}", uuid::Uuid::new_v4().simple());

    let (bytes, packets) = tokio::task::spawn_blocking(move || -> anyhow::Result<(Vec<u8>, u64)> {
        let mut carved = Vec::new();
        for (i, p) in paths.iter().enumerate() {
            let out = work.join(format!("{stem}-{i}.pcapng"));
            crate::export::carve(p, &out, &filter)?;
            carved.push(out);
        }
        let merged = work.join(format!("{stem}.pcapng"));
        let refs: Vec<&std::path::Path> = carved.iter().map(|p| p.as_path()).collect();
        crate::export::merge(&refs, &merged)?;
        let packets = crate::tools::capture_info(&merged).packets.unwrap_or(0);
        let bytes = std::fs::read(&merged)?;
        for p in carved {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_file(&merged);
        Ok((bytes, packets))
    })
    .await
    .map_err(server_error)?
    .map_err(ApiError::from)?;

    if packets == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "No packets matched that selection, so there is nothing to save.".into(),
        ));
    }

    let name = format!(
        "{}-selection.pcapng",
        meta.name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_lowercase()
    );
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/vnd.tcpdump.pcap".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (
                header::HeaderName::from_static("x-wiremap-packets"),
                packets.to_string(),
            ),
        ],
        bytes,
    )
        .into_response())
}

async fn overlap(
    State(s): State<Shared>,
    Path((a, b)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    // Both models must exist; build them if not.
    let ma = model_of(&s, &a).await?;
    let mb = model_of(&s, &b).await?;
    let o = crate::session::overlap_of(&ma, &mb);
    Ok(Json(serde_json::to_value(o).map_err(server_error)?))
}

#[derive(Deserialize)]
struct CaptureStart {
    session: String,
    interface: String,
}

async fn capture_start(
    State(s): State<Shared>,
    Json(body): Json<CaptureStart>,
) -> ApiResult<Json<CaptureStatus>> {
    let status = s.capture.start(&s.store, &body.session, &body.interface)?;
    emit(
        &s,
        Event::Capture {
            status: status.clone(),
        },
    );
    // Push the growing model to the UI while the capture runs.
    let st = s.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(900)).await;
            let Some(c) = st.capture.get() else { break };
            let status = c.status();
            let running = status.running;
            emit(&st, Event::Capture { status });
            if !running {
                break;
            }
        }
    });
    Ok(Json(status))
}

async fn capture_stop(State(s): State<Shared>) -> ApiResult<Json<CaptureStatus>> {
    let st = s.clone();
    let status = tokio::task::spawn_blocking(move || st.capture.stop(&st.store))
        .await
        .map_err(server_error)?
        .map_err(ApiError::from)?;
    s.models.lock().unwrap().remove(&status.session);
    emit(
        &s,
        Event::ModelChanged {
            session: status.session.clone(),
        },
    );
    emit(&s, Event::SessionsChanged);
    Ok(Json(status))
}

/// While a capture runs its model lives in memory, so the map can update without the
/// capture having to stop first.
async fn capture_status(State(s): State<Shared>) -> ApiResult<Json<serde_json::Value>> {
    match s.capture.get() {
        None => Ok(Json(serde_json::json!({ "running": false }))),
        Some(c) => {
            let status = c.status();
            let model = c.model();
            Ok(Json(serde_json::json!({
                "running": status.running,
                "status": status,
                "model": model,
            })))
        }
    }
}

async fn ws_upgrade(State(s): State<Shared>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| ws_loop(socket, s))
}

async fn ws_loop(mut socket: WebSocket, state: Shared) {
    let mut rx = state.events.subscribe();
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_)) => break,
                    Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => {}
                }
            }
            event = rx.recv() => {
                match event {
                    Ok(text) => {
                        if socket.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        }
    }
}

// ---------------------------------------------------------------- the UI

/// The built interface, compiled into the binary so the app is one file.
#[cfg(feature = "embed-ui")]
mod embedded {
    pub static FILES: include_dir::Dir<'_> =
        include_dir::include_dir!("$CARGO_MANIFEST_DIR/../ui/dist");
}

async fn serve_ui(State(state): State<Shared>, req: Request) -> Response {
    let path = req.uri().path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };

    // A browser that has not signed in is sent to the sign-in page rather than handed an
    // interface that will fail every request it makes and not say why.
    if let Some(login) = &state.login {
        let signed_in = req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|c| crate::auth::cookie_value(c, crate::auth::COOKIE))
            .is_some_and(|id| login.sessions.touch(id));
        if !signed_in {
            return (
                StatusCode::SEE_OTHER,
                [(header::LOCATION, "/login")],
            )
                .into_response();
        }
    }

    // In development the interface is served by Vite, so point there instead of 404ing.
    #[cfg(not(feature = "embed-ui"))]
    {
        let _ = &state;
        if path == "index.html" {
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                format!(
                    "<!doctype html><meta charset=utf-8><title>Wiremap engine</title>\
                     <body style=\"font:15px/1.6 system-ui;margin:3rem auto;max-width:34rem;\
                     color:#e7e9ee;background:#14161c\">\
                     <h1 style=\"font-size:1.2rem\">Wiremap engine is running</h1>\
                     <p>This build does not include the interface. Start it with \
                     <code>npm run dev</code> in <code>ui/</code>, then open \
                     <a style=\"color:#7cc6ff\" href=\"http://localhost:5173/?token={}\">\
                     http://localhost:5173/</a>.</p>\
                     <p>The API is on this port under <code>/api</code>.</p></body>",
                    state.token
                ),
            )
                .into_response();
        }
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    #[cfg(feature = "embed-ui")]
    {
        let _ = &state;
        let file = embedded::FILES
            .get_file(path)
            .or_else(|| embedded::FILES.get_file("index.html"));
        match file {
            Some(f) => {
                let mime = mime_for(f.path().extension().and_then(|e| e.to_str()).unwrap_or(""));
                (StatusCode::OK, [(header::CONTENT_TYPE, mime)], f.contents()).into_response()
            }
            None => (StatusCode::NOT_FOUND, "not found").into_response(),
        }
    }
}

#[cfg(feature = "embed-ui")]
fn mime_for(ext: &str) -> &'static str {
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------- start-up

pub struct Running {
    pub addr: SocketAddr,
    pub token: String,
    /// Whether the address below is `https`, and whether a name and password are wanted.
    pub tls: bool,
    pub login_required: bool,
}

/// Written by hand, and without the token: a `#[derive(Debug)]` here would put a live
/// credential into any log line or test failure that printed this.
impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running")
            .field("addr", &self.addr)
            .field("token", &"<not shown>")
            .field("tls", &self.tls)
            .field("login_required", &self.login_required)
            .finish()
    }
}

impl Running {
    /// The address to open. The token is only part of it in the local case; a deployment
    /// is entered by signing in, and a token in a URL would defeat that.
    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        if self.login_required {
            format!("{scheme}://{}", self.addr)
        } else {
            format!("{scheme}://{}/?token={}", self.addr, self.token)
        }
    }
}

/// How the server should be reachable.
#[derive(Default)]
pub struct ServeConfig {
    pub port: Option<u16>,
    /// Left out, this is the loopback address, which is the default and wants no
    /// password. Set to anything else, a name and password become compulsory and so
    /// does TLS — see `check`.
    pub bind: Option<std::net::IpAddr>,
    pub tls: Option<TlsFiles>,
    /// Ask for a name and password even on the loopback address. Off by default, where
    /// the start-up token is enough; worth turning on where other people have accounts
    /// on the same machine, since the loopback address is shared by everyone on it.
    pub require_login: bool,
}

pub struct TlsFiles {
    pub cert: std::path::PathBuf,
    pub key: std::path::PathBuf,
}

impl ServeConfig {
    fn addr(&self) -> std::net::IpAddr {
        self.bind.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    }

    fn is_local_only(&self) -> bool {
        self.addr().is_loopback()
    }

    /// Refuse the combinations that would put captures, or a password, on a network in
    /// the clear. These are checked before anything is opened, so a mistake is a message
    /// at start-up rather than an exposure nobody notices.
    fn check(&self, credentials: &Option<crate::auth::Credentials>) -> Result<()> {
        if self.is_local_only() {
            if self.require_login && credentials.is_none() {
                anyhow::bail!(
                    "--require-login was asked for, but there is nobody to sign in as.\n\n\
                     Set a name and password first:\n\n    wiremap-engine set-password\n"
                );
            }
            return Ok(());
        }
        if self.tls.is_none() {
            anyhow::bail!(
                "refusing to listen on {} without TLS.\n\nCaptures, and the password \
                 protecting them, would cross the network in the clear. Pass --tls-cert \
                 and --tls-key, or leave --bind out and reach it over an SSH tunnel.",
                self.addr()
            );
        }
        if credentials.is_none() {
            anyhow::bail!(
                "refusing to listen on {} with nobody to sign in as.\n\nSet a name and \
                 password first:\n\n    wiremap-engine set-password\n",
                self.addr()
            );
        }
        Ok(())
    }
}

/// Starts the server on the loopback address, choosing a free port unless one is given.
pub async fn serve(port: Option<u16>) -> Result<(Running, tokio::task::JoinHandle<()>)> {
    serve_with(ServeConfig { port, ..Default::default() }).await
}

/// Starts the server as the configuration asks, after checking that what it asks for is
/// not a way of putting captures on a network unprotected.
pub async fn serve_with(cfg: ServeConfig) -> Result<(Running, tokio::task::JoinHandle<()>)> {
    let credentials = crate::auth::Credentials::load()?;
    cfg.check(&credentials)?;

    // Signing in is for the deployed case. Locally the start-up token is what is used,
    // whether or not a password happens to have been set.
    let wants_login = !cfg.is_local_only() || cfg.require_login;
    let login = wants_login
        .then(|| {
            credentials.map(|credentials| Login {
                credentials: std::sync::Mutex::new(credentials),
                sessions: crate::auth::Sessions::default(),
            })
        })
        .flatten();
    let login_required = login.is_some();

    let token = random_token();
    let (tx, _) = broadcast::channel(256);
    let state: Shared = Arc::new(AppState {
        store: Store::open()?,
        capture: CurrentCapture::default(),
        token: token.clone(),
        events: tx,
        models: std::sync::Mutex::new(HashMap::new()),
        login,
    });

    let bind = SocketAddr::new(cfg.addr(), cfg.port.unwrap_or(0));
    let app = router(state);

    match cfg.tls {
        None => {
            let listener = tokio::net::TcpListener::bind(bind).await?;
            let addr = listener.local_addr()?;
            let handle = tokio::spawn(async move {
                let app = app.into_make_service_with_connect_info::<SocketAddr>();
                if let Err(e) = axum::serve(listener, app).await {
                    tracing::error!("the server stopped: {e}");
                }
            });
            Ok((Running { addr, token, tls: false, login_required }, handle))
        }
        Some(files) => {
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&files.cert, &files.key)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "the certificate ({}) and key ({}) could not be read: {e}",
                        files.cert.display(),
                        files.key.display()
                    )
                })?;
            // Bound before the task starts, so a port already in use is an error here
            // rather than a line in a log nobody reads.
            let listener = std::net::TcpListener::bind(bind)?;
            listener.set_nonblocking(true)?;
            let addr = listener.local_addr()?;
            let handle = tokio::spawn(async move {
                match axum_server::from_tcp_rustls(listener, tls) {
                    Ok(server) => {
                        let app = app.into_make_service_with_connect_info::<SocketAddr>();
                        if let Err(e) = server.serve(app).await {
                            tracing::error!("the server stopped: {e}");
                        }
                    }
                    Err(e) => tracing::error!("the server could not start: {e}"),
                }
            });
            Ok((Running { addr, token, tls: true, login_required }, handle))
        }
    }
}

fn random_token() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..32)
        .map(|_| {
            const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
            CHARS[rng.gen_range(0..CHARS.len())] as char
        })
        .collect()
}
