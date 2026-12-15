//! Router-level integration: the DiscourseConnect entry and the session
//! endpoints, exercised through the real axum router (no live database:
//! lazy pools, and these paths never touch Postgres).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hmac::Mac as _;
use http_body_util::BodyExt as _;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;

use warren_connect::admins::Allowlist;
use warren_connect::attach::AttachStore;
use warren_connect::auth_v2::{AuthV2, StoredKeySet};
use warren_connect::forum_api::ForumApi;
use warren_connect::intake::RateLimiter;
use warren_connect::nonces::NonceStore;
use warren_connect::routes::{AppState, LOGIN_COOKIE, LegacyApproval, ReportState, router};
use warren_connect::sessions::{BrowserSecret, SessionStore};
use warren_connect::store::{IdentityStore, MemoryIdentity, SubscriptionStatus};

mod forum_vector;
mod forum_vector_v2;
use forum_vector::{assert_answer, assert_signed_by_the_contract, observe, verify_at_vector_clock};

const CONNECT_SECRET: &[u8] = b"a-test-connect-secret-32-bytes!!";

const HANDLE_SECRET: &[u8] = b"a-test-handle-secret-32-bytes!!!";

fn test_state() -> Arc<AppState> {
    state_with(HANDLE_SECRET, None)
}

/// A state under `handle_secret`, whose identity store knows `paid_ss58` as
/// an ever-paid wallet when one is given. Legacy approvals are denied and no
/// Discourse database is wired, as in a deployment that sets neither.
fn state_with(handle_secret: &[u8], paid_ss58: Option<&str>) -> Arc<AppState> {
    build_state(Setup {
        handle_secret,
        paid_ss58,
        ..Setup::default()
    })
}

/// The knobs the login suite turns.
struct Setup<'a> {
    handle_secret: &'a [u8],
    paid_ss58: Option<&'a str>,
    legacy: LegacyApproval,
    /// Forum staff by username; `None` is a Discourse database not wired.
    forum_staff: Option<&'a [(&'a str, bool)]>,
    /// `WARREN_ADMIN_PUBKEYS`.
    admins: &'a str,
    /// `PUBLIC_HOST`, which the handoff URL names.
    public_host: &'a str,
    /// The replay store's global cap; `None` is the deployed one.
    nonce_cap: Option<usize>,
    /// Wire both Discourse roles, to a database that never answers, so the
    /// notification routes run as far as their first Discourse read.
    discourse_wired: bool,
    /// Build the Postgres form of the identity store over databases that
    /// never answer, instead of the in-memory one.
    unreachable_identity: bool,
    /// Enable the in-app report, against a forum nobody listens on: the
    /// suite only drives it as far as its gate.
    report: bool,
    /// Registered key sets of accounts, by address.
    key_sets: Vec<(String, StoredKeySet)>,
    /// The authentication `/v2` half; `None` is a random secret under the
    /// per-account rule.
    auth_v2: Option<AuthV2>,
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Self {
            handle_secret: HANDLE_SECRET,
            paid_ss58: None,
            legacy: LegacyApproval::Deny,
            forum_staff: None,
            admins: "",
            public_host: "connect.test",
            nonce_cap: None,
            discourse_wired: false,
            unreachable_identity: false,
            report: false,
            key_sets: Vec::new(),
            auth_v2: None,
        }
    }
}

fn build_state(setup: Setup<'_>) -> Arc<AppState> {
    let lazy = PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(250))
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool never dials at build time");
    let memory = MemoryIdentity::default();
    if let Some(ss58) = setup.paid_ss58 {
        memory.subscriptions.lock().expect("mutex").insert(
            ss58.to_owned(),
            SubscriptionStatus {
                ever_paid: true,
                active: true,
                expires_at_unix: Some(4_102_444_800),
            },
        );
    }
    memory
        .key_sets
        .lock()
        .expect("mutex")
        .extend(setup.key_sets);
    *memory.forum_staff.lock().expect("mutex") = setup.forum_staff.map(|staff| {
        staff
            .iter()
            .map(|(name, is_staff)| ((*name).to_owned(), *is_staff))
            .collect()
    });
    Arc::new(AppState {
        connect_secret: CONNECT_SECRET.to_vec(),
        handle_secret: setup.handle_secret.to_vec(),
        public_host: setup.public_host.into(),
        internal_token: "test-internal-token".into(),
        admins: Allowlist::parse(setup.admins).expect("allowlist"),
        forum_pool: lazy.clone(),
        warren_pool: lazy.clone(),
        identity: if setup.unreachable_identity {
            IdentityStore::Postgres {
                forum: lazy.clone(),
                warren: lazy.clone(),
                discourse: Some(lazy.clone()),
            }
        } else {
            IdentityStore::Memory(Box::new(memory))
        },
        discourse_pool: setup.discourse_wired.then(|| lazy.clone()),
        seen_pool: setup.discourse_wired.then_some(lazy),
        digest_generation: Default::default(),
        sessions: SessionStore::default(),
        legacy_approval: setup.legacy,
        nonces: setup
            .nonce_cap
            .map_or_else(NonceStore::default, NonceStore::with_max_entries),
        auth_v2: setup.auth_v2.unwrap_or_default(),
        attach: AttachStore::default(),
        gates: Default::default(),
        forum_api: setup.report.then(unreachable_forum),
        intake: None,
        report: setup.report.then(|| ReportState {
            topic_api: unreachable_forum(),
            category_id: 13,
            limiter: RateLimiter::new(3, 20, 3_600),
            decode_failures: RateLimiter::new(3, 20, 3_600),
            logs_limiter: RateLimiter::new(6, 30, 3_600),
            logins: Default::default(),
        }),
        notice: None,
    })
}

fn unreachable_forum() -> ForumApi {
    ForumApi::new(
        "http://127.0.0.1:1",
        "unused".into(),
        "system".into(),
        "staff".into(),
    )
}

fn signed_sso(payload: &str) -> (String, String) {
    let sso = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        payload.as_bytes(),
    );
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(CONNECT_SECRET).expect("key");
    mac.update(sso.as_bytes());
    (sso, hex::encode(mac.finalize().into_bytes()))
}

#[tokio::test]
async fn sso_entry_renders_the_approval_page() {
    let app = router(test_state());
    let (sso, sig) = signed_sso(
        "nonce=n1&return_sso_url=https%3A%2F%2Fforum.warrenbrowse.com%2Fsession%2Fsso_login",
    );

    let response = app
        .oneshot(
            Request::get(format!("/sso?sso={}&sig={sig}", urlencoding::encode(&sso)))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(html.contains("warren://forum-login?sid="));
    assert!(html.contains("connect.test"), "deep link carries our host");
}

#[tokio::test]
async fn the_approval_page_is_served_unframeable_uncached_and_under_its_own_csp() {
    // The page carries a session id and a link that opens the wallet. Framed
    // in a page of somebody else's making it becomes a clickjacking surface,
    // and cached it leaves that capability behind on a shared machine.
    let app = router(test_state());
    let (sso, sig) = signed_sso(
        "nonce=n1&return_sso_url=https%3A%2F%2Fforum.warrenbrowse.com%2Fsession%2Fsso_login",
    );

    let response = app
        .oneshot(
            Request::get(format!("/sso?sso={}&sig={sig}", urlencoding::encode(&sso)))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");

    assert_eq!(response.status(), StatusCode::OK);
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(header("x-frame-options"), "DENY");
    assert_eq!(header("x-content-type-options"), "nosniff");
    assert_eq!(header("referrer-policy"), "no-referrer");
    assert!(header("strict-transport-security").contains("max-age="));

    let csp = header("content-security-policy");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(
        !csp.contains("'unsafe-inline'"),
        "the inline style and script are admitted by nonce, never wholesale: {csp}"
    );

    // The nonce in the policy has to be the one the markup carries, or the
    // page renders blank in a compliant browser.
    let nonce = csp
        .split("script-src 'nonce-")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .expect("the policy names a script nonce")
        .to_owned();
    assert_eq!(nonce.len(), 32, "16 bytes of entropy, hex");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(
        html.contains(&format!(r#"<script nonce="{nonce}">"#)),
        "the script tag must carry the policy's nonce"
    );
    assert!(html.contains(&format!(r#"<style nonce="{nonce}">"#)));
}

#[tokio::test]
async fn sso_entry_rejects_a_forged_signature() {
    let app = router(test_state());
    let (sso, _) = signed_sso("nonce=n1&return_sso_url=https%3A%2F%2Fforum.warrenbrowse.com%2Fsso");

    let response = app
        .oneshot(
            Request::get(format!(
                "/sso?sso={}&sig={}",
                urlencoding::encode(&sso),
                "00".repeat(32)
            ))
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("infallible");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unknown_session_status_is_not_found() {
    let app = router(test_state());
    let response = app
        .oneshot(
            Request::get("/v1/session/deadbeef/status")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// The sid the approval page hands the app, read the way the app reads it.
fn sid_from_page(html: &str) -> String {
    html.split("forum-login?sid=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("the approval page carries the deep link")
        .to_owned()
}

fn signed_login_request(
    key: &ed25519_dalek::SigningKey,
    sid: &str,
    timestamp: u64,
    nonce: [u8; 16],
) -> Request<Body> {
    use warren_contract::auth::{
        HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_request,
    };
    let body = format!("{{\"sid\":\"{sid}\"}}");
    let s = sign_request(
        key,
        "POST",
        "/v1/forum/login",
        body.as_bytes(),
        timestamp,
        nonce,
    );
    Request::post("/v1/forum/login")
        .header(HEADER_PUBKEY, s.pubkey_ss58)
        .header(HEADER_SIGNATURE, s.signature_hex)
        .header(HEADER_TIMESTAMP, s.timestamp.to_string())
        .header(HEADER_NONCE, s.nonce_hex)
        .body(Body::from(body))
        .expect("request")
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after epoch")
        .as_secs()
}

#[tokio::test]
async fn a_clock_skewed_login_answers_a_machine_readable_401_and_cancels_the_session() {
    // A device whose wall clock is off by more than the accepted window signs
    // a request the server must refuse. Two things have to be true for the
    // failure to be diagnosable at all: the app gets a stable error token it
    // can turn into "fix your clock" (the 2026-08-18 failures all surfaced as
    // a generic "sign-in failed"), and the waiting browser page is told, or it
    // polls "pending" until the session dies with no explanation.
    let app = router(test_state());
    let page = open_sso(&app, "nclock", None).await;
    let sid = page.sid();

    let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let response = app
        .clone()
        .oneshot(signed_login_request(&key, &sid, unix_now() - 120, [2; 16]))
        .await
        .expect("infallible");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    // Byte-exact on purpose: three clients (Android/iOS FFI, desktop) match
    // this token as a substring of the body, so a re-serialization with a
    // space or a wrapper object would silently drop them all onto the generic
    // message with every parsed-value assertion still green.
    assert_eq!(
        &body[..],
        br#"{"error":"clock_skew"}"#,
        "the app matches these exact bytes to tell the user to fix the clock"
    );

    let status = app
        .oneshot(status_request(&sid, Some(&page.cookie())))
        .await
        .expect("infallible");
    let body = status.into_body().collect().await.expect("body").to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["status"], "cancelled");
    assert_eq!(
        json["reason"], "clock_skew",
        "the polling page explains the cause instead of waiting out the TTL"
    );
}

#[tokio::test]
async fn a_skewed_login_on_an_unparseable_body_still_answers_the_clock_token() {
    // The cancel is best effort: a body that names no session must not turn
    // the diagnosable 401 into a 500 or a different error.
    let app = router(test_state());
    let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    use warren_contract::auth::{
        HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_request,
    };
    let body = "not-json";
    let s = sign_request(
        &key,
        "POST",
        "/v1/forum/login",
        body.as_bytes(),
        unix_now() - 120,
        [3; 16],
    );
    let response = app
        .oneshot(
            Request::post("/v1/forum/login")
                .header(HEADER_PUBKEY, s.pubkey_ss58)
                .header(HEADER_SIGNATURE, s.signature_hex)
                .header(HEADER_TIMESTAMP, s.timestamp.to_string())
                .header(HEADER_NONCE, s.nonce_hex)
                .body(Body::from(body))
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(&bytes[..], br#"{"error":"clock_skew"}"#);
}

#[tokio::test]
async fn the_approval_page_explains_clock_skew_and_repolls_when_brought_back_to_front() {
    // Two mobile lessons from 2026-08-18, measured on a live login: the tap
    // that opens the app backgrounds the browser, whose timers freeze, so the
    // page must re-poll the moment it becomes visible again (it sat on
    // "Waiting for approval" for ~50 s after an approval had landed); and a
    // clock_skew cancellation needs its own wording, or the user reads a
    // generic cancel and retries forever.
    let app = router(test_state());
    let (sso, sig) = signed_sso(
        "nonce=npage&return_sso_url=https%3A%2F%2Fforum.warrenbrowse.com%2Fsession%2Fsso_login",
    );
    let response = app
        .oneshot(
            Request::get(format!("/sso?sso={}&sig={sig}", urlencoding::encode(&sso)))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(
        html.contains("data-clock="),
        "the page carries a clock-skew message for the poll to show"
    );
    assert!(
        html.contains("clock_skew"),
        "the poll maps the clock_skew reason onto that message"
    );
    assert!(
        html.contains("visibilitychange"),
        "the page re-polls immediately when it becomes visible again"
    );
}

#[tokio::test]
async fn login_with_garbage_headers_is_unauthorized() {
    let app = router(test_state());
    let response = app
        .oneshot(
            Request::post("/v1/forum/login")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_notification_panel_refuses_an_unsigned_request() {
    // The account read is derived from the signature. Without one there is
    // no account to derive, and answering anything would mean answering
    // about somebody.
    let app = router(test_state());
    let response = app
        .oneshot(
            Request::post("/v1/forum/notifications")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_activity_digest_is_never_served_unauthenticated() {
    // The document is anonymous, but it is still forum state: an open
    // endpoint would publish the whole forum's unread activity to anyone.
    let app = router(test_state());
    let response = app
        .oneshot(
            Request::get("/internal/forum/digest")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_activity_digest_reports_unavailable_when_discourse_is_not_wired() {
    // A deployment without the read-only Discourse role must answer plainly
    // rather than serve an all-zero document, which would read as "nobody has
    // any activity" and silently switch every badge off.
    let app = router(test_state());
    let response = app
        .oneshot(
            Request::get("/internal/forum/digest")
                .header("Authorization", "Bearer test-internal-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn internal_lookup_requires_bearer_token() {
    let app = router(test_state());
    let response = app
        .oneshot(
            Request::get("/internal/by-handle/whoever")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn the_forum_vector_carries_only_the_names_the_login_suite_replays() {
    // The control.json convention: a request or an outcome added to the
    // vector goes red here until a replay exists for it, so a stale pin can
    // never drop a golden vector silently. The report answers are guarded
    // by the report suite, the attach requests and answers by the attach
    // suite.
    let v = forum_vector::load();
    let mut requests: Vec<&str> = v.requests.iter().map(|r| r.name.as_str()).collect();
    requests.sort_unstable();
    assert_eq!(
        requests,
        [
            "attach_pre_topic",
            "attach_with_log",
            "login",
            "report_with_log",
            "report_without_log"
        ]
    );
    let mut login = v.responses.login.names();
    login.sort_unstable();
    assert_eq!(
        login,
        [
            "approved",
            "clock_skew",
            "session_unknown",
            "subscription_required"
        ]
    );
    let mut status = v.responses.session_status.names();
    status.sort_unstable();
    assert_eq!(
        status,
        [
            "approved",
            "cancelled_clock_skew",
            "cancelled_subscription_required",
            "pending",
            "unknown"
        ]
    );
}

#[test]
fn the_login_vector_is_what_the_contract_signs_and_what_the_verifier_accepts() {
    // Both ends of the wire against the same bytes: the contract's signer fed
    // the vector inputs must produce exactly the pinned headers, and this
    // verifier, with its clock at the vector timestamp, must accept them
    // over the pinned body and prove the vector key.
    let v = forum_vector::load();
    let req = forum_vector::request(&v, "login");
    assert_signed_by_the_contract(&v, req);
    let identity = verify_at_vector_clock(&v, req);

    let sid = req.sid.as_deref().expect("the login request names its sid");
    let body: serde_json::Value = serde_json::from_str(&req.body_utf8).expect("json body");
    assert_eq!(
        body["sid"], sid,
        "the body is the sid the deep link carried"
    );

    // The handle the provider answers with is the keyed derivation over the
    // proven key, under the provider secret the vector was produced with.
    let derived =
        warren_connect::handle::derive(v.provider.handle_secret_utf8.as_bytes(), &identity.pubkey);
    assert_eq!(derived.username, v.provider.handle);
    assert_eq!(derived.external_id, v.provider.external_id);
}

#[tokio::test]
async fn the_login_vector_bytes_through_the_router_land_on_the_frozen_clock_skew_answer() {
    // The vector timestamp is fixed, so at any real clock the pinned request
    // is outside the window: the router reads the pinned headers and body
    // and answers the token the clients match, byte for byte.
    let v = forum_vector::load();
    let req = forum_vector::request(&v, "login");
    let app = router(test_state());
    let answer = observe(app.oneshot(req.as_http()).await.expect("infallible")).await;
    assert_answer(
        &answer,
        &v.responses.login.get("clock_skew"),
        "login.clock_skew",
    );
}

#[tokio::test]
async fn the_login_vector_pins_the_provider_answer_per_outcome() {
    // The pinned answers, produced again by this router under the vector's
    // provider parameters, with the vector key signing inside the window.
    // v1 is the form that predates the completion code, so the provider runs
    // with legacy approvals allowed and the signer known as not staff; the
    // browser reads carry the cookie its approval page set.
    let v = forum_vector::load();
    let key = v.signer.signing_key();
    let secret = v.provider.handle_secret_utf8.as_bytes();
    let v1_provider = |paid: Option<&str>| {
        router(build_state(Setup {
            handle_secret: secret,
            paid_ss58: paid,
            legacy: LegacyApproval::Allow,
            forum_staff: Some(&[]),
            ..Setup::default()
        }))
    };
    let app = v1_provider(Some(&v.signer.pubkey_ss58));

    // Pending, then approved: the handle and the slot come back to the
    // wallet that signed, and the browser sees the approval.
    let page = open_sso(&app, "nvec-approve", None).await;
    let sid = page.sid();
    assert_answer(
        &send(&app, status_request(&sid, Some(&page.cookie()))).await,
        &v.responses.session_status.get("pending"),
        "session_status.pending",
    );
    let response = app
        .clone()
        .oneshot(signed_login_request(&key, &sid, unix_now(), [0x21; 16]))
        .await
        .expect("infallible");
    assert_answer(
        &observe(response).await,
        &v.responses.login.get("approved"),
        "login.approved",
    );
    assert_answer(
        &send(&app, status_request(&sid, Some(&page.cookie()))).await,
        &v.responses.session_status.get("approved"),
        "session_status.approved",
    );

    // Clock skew: refused with the token, and the browser is told why.
    let page = open_sso(&app, "nvec-clock", None).await;
    let sid = page.sid();
    let response = app
        .clone()
        .oneshot(signed_login_request(
            &key,
            &sid,
            unix_now() - 120,
            [0x22; 16],
        ))
        .await
        .expect("infallible");
    assert_answer(
        &observe(response).await,
        &v.responses.login.get("clock_skew"),
        "login.clock_skew",
    );
    assert_answer(
        &send(&app, status_request(&sid, Some(&page.cookie()))).await,
        &v.responses.session_status.get("cancelled_clock_skew"),
        "session_status.cancelled_clock_skew",
    );

    // The vector sid names no live session here.
    let unknown = forum_vector::request(&v, "login")
        .sid
        .as_deref()
        .expect("the login request names its sid");
    let response = app
        .clone()
        .oneshot(signed_login_request(&key, unknown, unix_now(), [0x23; 16]))
        .await
        .expect("infallible");
    assert_answer(
        &observe(response).await,
        &v.responses.login.get("session_unknown"),
        "login.session_unknown",
    );
    assert_answer(
        &send(&app, status_request(unknown, None)).await,
        &v.responses.session_status.get("unknown"),
        "session_status.unknown",
    );

    // Never paid: the paywall, and the browser is told why.
    let never = v1_provider(None);
    let page = open_sso(&never, "nvec-unpaid", None).await;
    let sid = page.sid();
    let response = never
        .clone()
        .oneshot(signed_login_request(&key, &sid, unix_now(), [0x24; 16]))
        .await
        .expect("infallible");
    assert_answer(
        &observe(response).await,
        &v.responses.login.get("subscription_required"),
        "login.subscription_required",
    );
    assert_answer(
        &send(&never, status_request(&sid, Some(&page.cookie()))).await,
        &v.responses
            .session_status
            .get("cancelled_subscription_required"),
        "session_status.cancelled_subscription_required",
    );
}

// ---------------------------------------------------------------------------
// Bound approval (forum login v2): the browser that started the login holds a
// cookie, the approving app receives a one-time code, and only both together
// complete the login.
// ---------------------------------------------------------------------------

const FORUM_RETURN: &str = "https://forum.warrenbrowse.com/session/sso_login";

/// What a browser gets back from `/sso`: the page, the sid it carries, and
/// the login cookie value the provider set, if any.
struct Opened {
    status: StatusCode,
    html: String,
    cookie: Option<String>,
}

impl Opened {
    fn sid(&self) -> String {
        sid_from_page(&self.html)
    }

    fn cookie(&self) -> String {
        self.cookie
            .clone()
            .expect("the approval page sets the login cookie")
    }
}

fn login_cookie_from(response: &axum::response::Response) -> Option<String> {
    response
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix(&format!("{LOGIN_COOKIE}=")))
        .and_then(|rest| rest.split(';').next())
        .map(str::to_owned)
}

/// A browser opening the approval page for the DiscourseConnect nonce
/// `nonce`, presenting `cookie` when it already holds one.
async fn open_sso(app: &axum::Router, nonce: &str, cookie: Option<&str>) -> Opened {
    let (sso, sig) = signed_sso(&format!(
        "nonce={nonce}&return_sso_url={}",
        urlencoding::encode(FORUM_RETURN)
    ));
    let mut request = Request::get(format!("/sso?sso={}&sig={sig}", urlencoding::encode(&sso)));
    if let Some(cookie) = cookie {
        request = request.header("Cookie", format!("{LOGIN_COOKIE}={cookie}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("infallible");
    let status = response.status();
    let cookie = login_cookie_from(&response);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    Opened {
        status,
        html: String::from_utf8(body.to_vec()).expect("utf8"),
        cookie,
    }
}

/// The approving app's signed login in the bound form: the body names the
/// login version explicitly, keys in ascending order, as the vector pins it.
fn signed_bound_login(
    key: &ed25519_dalek::SigningKey,
    sid: &str,
    nonce: [u8; 16],
) -> Request<Body> {
    use warren_contract::auth::{
        HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_request,
    };
    let body = format!("{{\"login_version\":2,\"sid\":\"{sid}\"}}");
    let s = sign_request(
        key,
        "POST",
        "/v1/forum/login",
        body.as_bytes(),
        unix_now(),
        nonce,
    );
    Request::post("/v1/forum/login")
        .header("Content-Type", "application/json")
        .header(HEADER_PUBKEY, s.pubkey_ss58)
        .header(HEADER_SIGNATURE, s.signature_hex)
        .header(HEADER_TIMESTAMP, s.timestamp.to_string())
        .header(HEADER_NONCE, s.nonce_hex)
        .body(Body::from(body))
        .expect("request")
}

async fn send(app: &axum::Router, request: Request<Body>) -> forum_vector::Answer {
    observe(app.clone().oneshot(request).await.expect("infallible")).await
}

fn with_cookie(
    builder: axum::http::request::Builder,
    cookie: Option<&str>,
) -> axum::http::request::Builder {
    match cookie {
        Some(cookie) => builder.header("Cookie", format!("{LOGIN_COOKIE}={cookie}")),
        None => builder,
    }
}

fn status_request(sid: &str, cookie: Option<&str>) -> Request<Body> {
    with_cookie(Request::get(format!("/v1/session/{sid}/status")), cookie)
        .body(Body::empty())
        .expect("request")
}

fn confirm_request(sid: &str, cookie: Option<&str>, code: &str) -> Request<Body> {
    with_cookie(Request::post(format!("/v1/session/{sid}/confirm")), cookie)
        .header("Content-Type", "application/json")
        .body(Body::from(format!("{{\"code\":\"{code}\"}}")))
        .expect("request")
}

fn complete_request(sid: &str, cookie: Option<&str>) -> Request<Body> {
    with_cookie(Request::get(format!("/v1/session/{sid}/complete")), cookie)
        .body(Body::empty())
        .expect("request")
}

/// Where a completion sent the browser, when it did.
async fn completion_target(app: &axum::Router, sid: &str, cookie: Option<&str>) -> (u16, String) {
    let response = app
        .clone()
        .oneshot(complete_request(sid, cookie))
        .await
        .expect("infallible");
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    (status, location)
}

/// The one-time code out of an approved bound login answer.
fn completion_code(answer: &forum_vector::Answer) -> String {
    let json: serde_json::Value = serde_json::from_str(&answer.body_utf8).expect("json answer");
    json["completion"]["code"]
        .as_str()
        .unwrap_or_else(|| {
            panic!(
                "the approval carries a completion code: {}",
                answer.body_utf8
            )
        })
        .to_owned()
}

/// A code that is not `code`, of the same shape.
fn other_code(code: &str) -> String {
    let n: u32 = code.parse().expect("six digits");
    format!("{:06}", (n + 1) % 1_000_000)
}

const PAID_KEY: [u8; 32] = [0x11; 32];

fn paid_signer() -> (ed25519_dalek::SigningKey, String) {
    let key = ed25519_dalek::SigningKey::from_bytes(&PAID_KEY);
    let ss58 = warren_contract::ss58::encode(&key.verifying_key().to_bytes());
    (key, ss58)
}

fn paid_state() -> Arc<AppState> {
    let (_, ss58) = paid_signer();
    state_with(b"a-test-handle-secret-32-bytes!!!", Some(&ss58))
}

#[tokio::test]
async fn a_relayed_same_device_approval_does_not_complete_the_attackers_browser() {
    // The attack: somebody opens their own forum sign-in, sends the victim
    // the app link from their approval page, and the victim approves it.
    // Their browser holds the cookie; the code went to the victim's app.
    let app = router(paid_state());
    let attacker = open_sso(&app, "n-relay-same", None).await;
    let (victim_key, _) = paid_signer();

    let approval = send(
        &app,
        signed_bound_login(&victim_key, &attacker.sid(), [0x41; 16]),
    )
    .await;
    assert_eq!(approval.status, 200, "the victim's app approves");

    let (status, location) =
        completion_target(&app, &attacker.sid(), attacker.cookie.as_deref()).await;
    assert_eq!(
        status, 409,
        "the attacker's browser must not complete without the code, got {status} to {location}"
    );
    let state = send(
        &app,
        status_request(&attacker.sid(), attacker.cookie.as_deref()),
    )
    .await;
    assert_eq!(state.body_utf8, r#"{"status":"awaiting_code"}"#);
}

#[tokio::test]
async fn a_browser_without_the_login_cookie_can_neither_read_confirm_nor_complete() {
    let app = router(paid_state());
    let browser = open_sso(&app, "n-cookieless", None).await;
    let (key, _) = paid_signer();
    let approval = send(&app, signed_bound_login(&key, &browser.sid(), [0x42; 16])).await;
    assert_eq!(approval.status, 200);
    let code = completion_code(&approval);

    // No cookie: the app's own view of the session, which says only that it
    // no longer waits for an approval.
    let state = send(&app, status_request(&browser.sid(), None)).await;
    assert_eq!(
        state.status, 404,
        "a cookie-less read learns nothing past the approval"
    );
    // Even the right code is refused without the browser's cookie.
    let confirm = send(&app, confirm_request(&browser.sid(), None, &code)).await;
    assert_eq!(confirm.status, 403);
    assert_eq!(confirm.body_utf8, r#"{"error":"browser_mismatch"}"#);
    let (status, _) = completion_target(&app, &browser.sid(), None).await;
    assert_eq!(status, 403, "no cookie, no completion");
}

#[tokio::test]
async fn a_legacy_approval_is_refused_by_default_and_the_page_says_update_the_app() {
    let app = router(paid_state());
    let browser = open_sso(&app, "n-legacy-default", None).await;
    let (key, _) = paid_signer();

    let answer = send(
        &app,
        signed_login_request(&key, &browser.sid(), unix_now(), [0x43; 16]),
    )
    .await;

    assert_eq!(answer.status, 400);
    assert_eq!(answer.body_utf8, r#"{"error":"app_update_required"}"#);
    let state = send(
        &app,
        status_request(&browser.sid(), browser.cookie.as_deref()),
    )
    .await;
    assert_eq!(
        state.body_utf8,
        r#"{"reason":"app_update_required","status":"cancelled"}"#
    );
}

#[tokio::test]
async fn a_replayed_sso_payload_from_another_browser_gets_no_session() {
    let app = router(paid_state());
    let first = open_sso(&app, "n-replayed", None).await;
    assert_eq!(first.status, StatusCode::OK);
    let sid = first.sid();

    for other in [None, Some("ab".repeat(32))] {
        let replay = open_sso(&app, "n-replayed", other.as_deref()).await;
        assert_eq!(
            replay.status,
            StatusCode::FORBIDDEN,
            "another browser is refused"
        );
        assert!(
            !replay.html.contains(&sid),
            "the replay must not be handed the pending session"
        );
        assert!(replay.cookie.is_none(), "and gets no binding to it");
    }
    let refreshed = open_sso(&app, "n-replayed", first.cookie.as_deref()).await;
    assert_eq!(
        refreshed.sid(),
        sid,
        "the browser that started it keeps its session"
    );
}

/// The payload fields a completion redirect hands Discourse.
fn asserted_fields(location: &str) -> std::collections::BTreeMap<String, String> {
    let query = location.split_once('?').expect("a query").1;
    let sso = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("sso="))
        .expect("an sso parameter");
    let sso = urlencoding::decode(sso).expect("urlencoded");
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, sso.as_bytes())
        .expect("base64");
    serde_urlencoded::from_bytes(&raw).expect("form fields")
}

fn paid_state_with(
    legacy: LegacyApproval,
    forum_staff: Option<&[(&str, bool)]>,
    admins: &str,
) -> Arc<AppState> {
    let (_, ss58) = paid_signer();
    build_state(Setup {
        paid_ss58: Some(&ss58),
        legacy,
        forum_staff,
        admins,
        ..Setup::default()
    })
}

/// The paid signer's forum handle under the suite's handle secret.
fn paid_handle() -> String {
    let (key, _) = paid_signer();
    warren_connect::handle::derive(HANDLE_SECRET, &key.verifying_key().to_bytes()).username
}

#[tokio::test]
async fn a_relayed_cross_device_approval_does_not_complete_the_attackers_browser() {
    // The QR variant of the relay: the victim's phone reads the attacker's
    // QR and approves on the cross-device id.
    let state = paid_state();
    let app = router(state.clone());
    let attacker = BrowserSecret::generate();
    let ids = state
        .sessions
        .create(
            "n-relay-qr".into(),
            FORUM_RETURN.into(),
            &attacker.key(),
            unix_now(),
        )
        .expect("create");
    let (victim_key, _) = paid_signer();

    let approval = send(
        &app,
        signed_bound_login(&victim_key, &ids.qr_sid, [0x44; 16]),
    )
    .await;
    assert_eq!(approval.status, 200);

    let (status, _) = completion_target(&app, &ids.sid, Some(attacker.as_str())).await;
    assert_eq!(status, 409, "no code, no login, on the QR path too");
}

#[tokio::test]
async fn wrong_codes_spend_the_budget_and_the_last_one_cancels_the_login() {
    let app = router(paid_state());
    let attacker = open_sso(&app, "n-budget", None).await;
    let (victim_key, _) = paid_signer();
    let approval = send(
        &app,
        signed_bound_login(&victim_key, &attacker.sid(), [0x45; 16]),
    )
    .await;
    let wrong = other_code(&completion_code(&approval));
    let cookie = attacker.cookie();

    for left in (1..5).rev() {
        let answer = send(
            &app,
            confirm_request(&attacker.sid(), Some(&cookie), &wrong),
        )
        .await;
        assert_eq!(answer.status, 422);
        assert_eq!(
            answer.body_utf8,
            format!(r#"{{"attempts_left":{left},"error":"code_invalid"}}"#)
        );
    }
    let last = send(
        &app,
        confirm_request(&attacker.sid(), Some(&cookie), &wrong),
    )
    .await;
    assert_eq!(last.status, 409);
    assert_eq!(
        last.body_utf8,
        r#"{"reason":"code_attempts_exhausted","status":"cancelled"}"#
    );
    let (status, _) = completion_target(&app, &attacker.sid(), Some(&cookie)).await;
    assert_eq!(status, 409, "a cancelled login stays cancelled");
}

#[tokio::test]
async fn a_legacy_approval_from_a_staff_wallet_is_refused_even_when_legacy_is_allowed() {
    let (key, ss58) = paid_signer();
    let handle = paid_handle();
    let cases: [(&str, Arc<AppState>); 3] = [
        (
            "allowlisted",
            paid_state_with(LegacyApproval::Allow, Some(&[]), &ss58),
        ),
        (
            "forum admin or moderator",
            paid_state_with(LegacyApproval::Allow, Some(&[(handle.as_str(), true)]), ""),
        ),
        (
            "staff status unreadable",
            paid_state_with(LegacyApproval::Allow, None, ""),
        ),
    ];
    for (case, state) in cases {
        let app = router(state);
        let browser = open_sso(&app, "n-legacy-staff", None).await;

        let answer = send(
            &app,
            signed_login_request(&key, &browser.sid(), unix_now(), [0x46; 16]),
        )
        .await;

        assert_eq!(answer.status, 400, "{case}");
        assert_eq!(
            answer.body_utf8, r#"{"error":"app_update_required"}"#,
            "{case}"
        );
        let state = send(
            &app,
            status_request(&browser.sid(), Some(&browser.cookie())),
        )
        .await;
        assert_eq!(
            state.body_utf8, r#"{"reason":"app_update_required","status":"cancelled"}"#,
            "{case}"
        );
    }
}

#[tokio::test]
async fn a_legacy_approval_from_a_member_is_accepted_under_the_flag_and_still_needs_the_cookie() {
    let app = router(paid_state_with(
        LegacyApproval::Allow,
        Some(&[(paid_handle().as_str(), false)]),
        "",
    ));
    let browser = open_sso(&app, "n-legacy-member", None).await;
    let (key, _) = paid_signer();

    let answer = send(
        &app,
        signed_login_request(&key, &browser.sid(), unix_now(), [0x47; 16]),
    )
    .await;

    assert_eq!(answer.status, 200);
    assert!(
        !answer.body_utf8.contains("completion"),
        "the legacy answer is the v1 answer: {}",
        answer.body_utf8
    );
    let (status, _) = completion_target(&app, &browser.sid(), None).await;
    assert_eq!(status, 403, "no cookie, no completion, whatever the form");
    let (status, location) = completion_target(&app, &browser.sid(), Some(&browser.cookie())).await;
    assert_eq!(status, 303);
    assert!(location.starts_with(FORUM_RETURN), "{location}");
}

#[tokio::test]
async fn a_same_device_login_completes_through_the_code_and_asserts_staff() {
    let (key, ss58) = paid_signer();
    let app = router(paid_state_with(LegacyApproval::Deny, None, &ss58));
    let browser = open_sso(&app, "n-happy-same", None).await;

    let approval = send(&app, signed_bound_login(&key, &browser.sid(), [0x48; 16])).await;
    assert_eq!(approval.status, 200);
    let json: serde_json::Value = serde_json::from_str(&approval.body_utf8).expect("json");
    let code = completion_code(&approval);
    assert_eq!(json["status"], "approved");
    assert_eq!(
        json["completion"]["handoff_url"],
        format!(
            "https://connect.test/handoff#sid={}&code={code}",
            browser.sid()
        ),
        "a same-device approval gets the handoff to its own browser"
    );
    let state = send(
        &app,
        status_request(&browser.sid(), Some(&browser.cookie())),
    )
    .await;
    assert_eq!(state.body_utf8, r#"{"status":"awaiting_code"}"#);

    let confirm = send(
        &app,
        confirm_request(&browser.sid(), Some(&browser.cookie()), &code),
    )
    .await;
    assert_eq!(confirm.status, 200);
    assert_eq!(confirm.body_utf8, r#"{"status":"approved"}"#);
    let (status, location) = completion_target(&app, &browser.sid(), Some(&browser.cookie())).await;

    assert_eq!(status, 303);
    assert!(location.starts_with(FORUM_RETURN), "{location}");
    let fields = asserted_fields(&location);
    assert_eq!(fields["nonce"], "n-happy-same");
    assert_eq!(
        fields.get("admin").map(String::as_str),
        Some("true"),
        "an allowlisted wallet approving on this device, confirmed in this browser, is staff"
    );
}

#[tokio::test]
async fn a_cross_device_login_completes_through_the_typed_code_and_never_asserts_staff() {
    let (key, ss58) = paid_signer();
    let state = paid_state_with(LegacyApproval::Deny, None, &ss58);
    let app = router(state.clone());
    let browser = BrowserSecret::generate();
    let ids = state
        .sessions
        .create(
            "n-happy-qr".into(),
            FORUM_RETURN.into(),
            &browser.key(),
            unix_now(),
        )
        .expect("create");

    let approval = send(&app, signed_bound_login(&key, &ids.qr_sid, [0x49; 16])).await;
    assert_eq!(approval.status, 200);
    let json: serde_json::Value = serde_json::from_str(&approval.body_utf8).expect("json");
    assert!(
        json["completion"].get("handoff_url").is_none(),
        "a phone has no business opening the desktop's session in its own browser: {json}"
    );
    let code = completion_code(&approval);

    let confirm = send(
        &app,
        confirm_request(&ids.sid, Some(browser.as_str()), &code),
    )
    .await;
    assert_eq!(confirm.status, 200);
    let (status, location) = completion_target(&app, &ids.sid, Some(browser.as_str())).await;

    assert_eq!(status, 303);
    assert!(
        !asserted_fields(&location).contains_key("admin"),
        "the QR path never mints staff"
    );
}

#[tokio::test]
async fn the_handoff_page_confirms_from_the_fragment_and_never_shows_the_code() {
    let app = router(test_state());
    let response = app
        .clone()
        .oneshot(
            Request::get("/handoff")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");

    assert_eq!(response.status(), StatusCode::OK);
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(header("cache-control"), "no-store");
    assert!(header("content-security-policy").contains("default-src 'none'"));
    let html = observe(response).await.body_utf8;
    assert!(
        html.contains("window.location.hash"),
        "the id and the code come from the fragment"
    );
    assert!(
        html.contains("history.replaceState"),
        "and leave the address bar at once"
    );
    assert!(
        html.contains("'/confirm'"),
        "the page posts the confirm itself"
    );
    assert!(
        html.contains("they were trying to sign in to the forum as you"),
        "a relay victim is told what happened"
    );
    assert!(
        !html.contains("textContent = code") && !html.contains("innerHTML"),
        "the code is never written into the page"
    );
}

#[tokio::test]
async fn the_approval_page_sets_the_host_only_login_cookie_and_keeps_it_across_logins() {
    let app = router(test_state());
    let (sso, sig) = signed_sso(&format!(
        "nonce=n-cookie&return_sso_url={}",
        urlencoding::encode(FORUM_RETURN)
    ));
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/sso?sso={}&sig={sig}", urlencoding::encode(&sso)))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("infallible");
    let set_cookie = response
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("a login cookie")
        .to_owned();
    let value = login_cookie_from(&response).expect("value");

    assert_eq!(value.len(), 64);
    assert!(
        value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(
        set_cookie,
        format!("{LOGIN_COOKIE}={value}; Max-Age=300; Path=/; Secure; HttpOnly; SameSite=Lax")
    );
    let second = open_sso(&app, "n-cookie-2", Some(&value)).await;
    assert_eq!(
        second.cookie.as_deref(),
        Some(value.as_str()),
        "a browser keeps its secret, so its tabs stay bound"
    );
}

#[tokio::test]
async fn a_second_tab_finding_the_login_completed_lands_on_the_forum() {
    let app = router(paid_state());
    let browser = open_sso(&app, "n-two-tabs", None).await;
    let (key, _) = paid_signer();
    let approval = send(&app, signed_bound_login(&key, &browser.sid(), [0x4a; 16])).await;
    let code = completion_code(&approval);
    send(
        &app,
        confirm_request(&browser.sid(), Some(&browser.cookie()), &code),
    )
    .await;

    let (first, _) = completion_target(&app, &browser.sid(), Some(&browser.cookie())).await;
    let (second, location) = completion_target(&app, &browser.sid(), Some(&browser.cookie())).await;

    assert_eq!(first, 303);
    assert_eq!(second, 303);
    assert_eq!(
        location, "https://forum.warrenbrowse.com/",
        "never a second assertion"
    );
    let state = send(
        &app,
        status_request(&browser.sid(), Some(&browser.cookie())),
    )
    .await;
    assert_eq!(state.body_utf8, r#"{"status":"completed"}"#);
}

#[tokio::test]
async fn a_second_approval_cannot_replace_the_first() {
    let app = router(paid_state());
    let browser = open_sso(&app, "n-second", None).await;
    let (key, _) = paid_signer();
    send(&app, signed_bound_login(&key, &browser.sid(), [0x4b; 16])).await;

    let again = send(&app, signed_bound_login(&key, &browser.sid(), [0x4c; 16])).await;

    assert_eq!(
        again.status, 404,
        "the login no longer waits for an approval"
    );
}

#[tokio::test]
async fn a_wallet_holding_three_approved_logins_is_told_to_wait_and_the_fourth_keeps_waiting() {
    // A full store never displaces a login past its approval, so one paying
    // wallet must not be able to hold more than a few.
    let state = paid_state();
    let app = router(state.clone());
    let (key, _) = paid_signer();
    for i in 0..3u8 {
        let page = open_sso(&app, &format!("n-held-{i}"), None).await;
        let approval = send(&app, signed_bound_login(&key, &page.sid(), [0x60 + i; 16])).await;
        assert_eq!(approval.status, 200, "{}", approval.body_utf8);
    }
    let fourth = open_sso(&app, "n-held-3", None).await;
    let reads = memory(&state).warren_db.queries();

    let refused = send(&app, signed_bound_login(&key, &fourth.sid(), [0x63; 16])).await;

    assert_eq!(refused.status, 429, "{}", refused.body_utf8);
    assert_eq!(
        memory(&state).warren_db.queries(),
        reads,
        "refused before its paywall read"
    );
    let status = send(&app, status_request(&fourth.sid(), Some(&fourth.cookie()))).await;
    assert_eq!(status.body_utf8, r#"{"status":"pending"}"#);
}

#[tokio::test]
async fn an_unknown_login_version_is_refused_rather_than_served_an_older_form() {
    use warren_contract::auth::{
        HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_request,
    };
    let app = router(paid_state());
    let browser = open_sso(&app, "n-v3", None).await;
    let (key, _) = paid_signer();
    let body = format!("{{\"login_version\":3,\"sid\":\"{}\"}}", browser.sid());
    let s = sign_request(
        &key,
        "POST",
        "/v1/forum/login",
        body.as_bytes(),
        unix_now(),
        [0x4d; 16],
    );
    let request = Request::post("/v1/forum/login")
        .header(HEADER_PUBKEY, s.pubkey_ss58)
        .header(HEADER_SIGNATURE, s.signature_hex)
        .header(HEADER_TIMESTAMP, s.timestamp.to_string())
        .header(HEADER_NONCE, s.nonce_hex)
        .body(Body::from(body))
        .expect("request");

    let answer = send(&app, request).await;

    assert_eq!(answer.status, 400);
    let state = send(
        &app,
        status_request(&browser.sid(), Some(&browser.cookie())),
    )
    .await;
    assert_eq!(
        state.body_utf8, r#"{"status":"pending"}"#,
        "nothing was spent"
    );
}

#[tokio::test]
async fn the_confirm_takes_json_only() {
    let app = router(paid_state());
    let browser = open_sso(&app, "n-json", None).await;
    let request = Request::post(format!("/v1/session/{}/confirm", browser.sid()))
        .header("Cookie", format!("{LOGIN_COOKIE}={}", browser.cookie()))
        .header("Content-Type", "text/plain")
        .body(Body::from(r#"{"code":"123456"}"#))
        .expect("request");

    assert_eq!(send(&app, request).await.status, 400);
}

#[tokio::test]
async fn the_app_view_of_the_status_says_pending_until_the_approval_and_nothing_after() {
    let app = router(paid_state());
    let browser = open_sso(&app, "n-app-view", None).await;
    let before = send(&app, status_request(&browser.sid(), None)).await;
    assert_eq!(before.status, 200);
    assert_eq!(before.body_utf8, r#"{"status":"pending"}"#);

    let (key, _) = paid_signer();
    send(&app, signed_bound_login(&key, &browser.sid(), [0x4e; 16])).await;

    let after = send(&app, status_request(&browser.sid(), None)).await;
    assert_eq!(after.status, 404);
    let stranger = send(&app, status_request(&browser.sid(), Some(&"ab".repeat(32)))).await;
    assert_eq!(
        stranger.status, 403,
        "a stranger's cookie reads nothing either"
    );
    assert_eq!(stranger.body_utf8, r#"{"error":"browser_mismatch"}"#);
}

#[tokio::test]
async fn a_browser_holding_its_own_login_cookie_cannot_touch_another_browsers_login() {
    // The attacker's shape exactly: a browser with a perfectly valid cookie
    // of its own, and a victim's session id learned from a shared screen.
    let app = router(paid_state());
    let victim = open_sso(&app, "n-victim", None).await;
    let stranger = open_sso(&app, "n-stranger", None).await;
    let (key, _) = paid_signer();
    let approval = send(&app, signed_bound_login(&key, &victim.sid(), [0x4f; 16])).await;
    let code = completion_code(&approval);
    let theirs = Some(stranger.cookie());

    let read = send(&app, status_request(&victim.sid(), theirs.as_deref())).await;
    assert_eq!(read.status, 403);
    let confirm = send(
        &app,
        confirm_request(&victim.sid(), theirs.as_deref(), &code),
    )
    .await;
    assert_eq!(confirm.status, 403, "even with the right code");
    let (status, _) = completion_target(&app, &victim.sid(), theirs.as_deref()).await;
    assert_eq!(status, 403);
    let own = send(&app, status_request(&victim.sid(), Some(&victim.cookie()))).await;
    assert_eq!(
        own.body_utf8, r#"{"status":"awaiting_code"}"#,
        "and the owner is untouched"
    );
}

// ---------------------------------------------------------------------------
// forum_login_v2: the bound approval's wire, replayed through this router.
// ---------------------------------------------------------------------------

#[test]
fn the_bound_login_vector_carries_only_the_names_this_suite_replays() {
    let v = forum_vector_v2::load();
    let requests: Vec<&str> = v.requests.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(requests, ["login_bound"]);
    let names = v.names();
    let expect = |group: &str, list: &[&str]| {
        let mut got = names[group].clone();
        got.sort_unstable();
        let mut want = list.to_vec();
        want.sort_unstable();
        assert_eq!(got, want, "responses.{group}");
    };
    assert_eq!(
        names.keys().copied().collect::<Vec<_>>(),
        [
            "cancel",
            "complete",
            "confirm",
            "login",
            "session_status",
            "session_status_app"
        ]
    );
    expect(
        "login",
        &[
            "approved_same_device",
            "approved_cross_device",
            "app_update_required",
            "login_version_unsupported",
            "clock_skew",
            "subscription_required",
            "session_unknown",
        ],
    );
    expect("session_status_app", &["pending", "gone"]);
    expect(
        "session_status",
        &[
            "pending",
            "awaiting_code",
            "approved",
            "completed",
            "cancelled_user_cancelled",
            "cancelled_clock_skew",
            "cancelled_subscription_required",
            "cancelled_app_update_required",
            "cancelled_code_attempts_exhausted",
            "browser_mismatch",
        ],
    );
    expect(
        "confirm",
        &[
            "confirmed",
            "code_invalid",
            "attempts_exhausted",
            "not_awaiting_code",
            "browser_mismatch",
            "not_json",
        ],
    );
    expect(
        "complete",
        &[
            "login",
            "already_completed",
            "not_ready",
            "browser_mismatch",
        ],
    );
    expect("cancel", &["cancelled"]);
    assert_eq!(
        v.states.status,
        [
            "pending",
            "awaiting_code",
            "approved",
            "completed",
            "cancelled"
        ]
    );
    assert_eq!(
        v.states.cancel_reasons,
        [
            "user_cancelled",
            "subscription_required",
            "clock_skew",
            "app_update_required",
            "code_attempts_exhausted"
        ]
    );
}

#[test]
fn the_bound_login_vector_is_what_the_contract_signs_and_what_the_verifier_accepts() {
    let v = forum_vector_v2::load();
    let req = v.request("login_bound");
    let identity = forum_vector_v2::assert_signed_and_verified(&v, req);

    assert_eq!(
        req.body_utf8,
        format!(r#"{{"login_version":2,"sid":"{}"}}"#, req.sid),
        "the version rides in the signed body, keys in ascending order"
    );
    let derived =
        warren_connect::handle::derive(v.provider.handle_secret_utf8.as_bytes(), &identity.pubkey);
    assert_eq!(derived.username, v.provider.handle);
    assert_eq!(derived.external_id, v.provider.external_id);
}

#[tokio::test]
async fn the_bound_login_vector_bytes_through_the_router_land_on_the_frozen_clock_skew_answer() {
    let v = forum_vector_v2::load();
    let app = router(test_state());
    let answer = send(&app, v.request("login_bound").as_http()).await;
    assert_answer(
        &answer,
        &v.answer("login", "clock_skew"),
        "login.clock_skew",
    );
}

/// The pinned answer with the values a live provider draws itself put back:
/// its sid, its code, its forum origin.
fn live(pinned: forum_vector::Answer, swaps: &[(&str, &str)]) -> forum_vector::Answer {
    let mut body = pinned.body_utf8;
    for (from, to) in swaps {
        body = body.replace(from, to);
    }
    forum_vector::Answer {
        body_utf8: body,
        ..pinned
    }
}

#[tokio::test]
async fn the_bound_login_vector_pins_the_provider_answer_per_outcome() {
    let v = forum_vector_v2::load();
    let key = v.signer.signing_key();
    let req = v.request("login_bound");
    let provider = |paid: Option<&str>| {
        build_state(Setup {
            handle_secret: v.provider.handle_secret_utf8.as_bytes(),
            paid_ss58: paid,
            forum_staff: Some(&[]),
            public_host: &v.signer.connect_host,
            ..Setup::default()
        })
    };
    let state = provider(Some(&v.signer.pubkey_ss58));
    let app = router(state.clone());
    let pinned = &v.provider;
    let forum = "https://forum.warrenbrowse.com";
    let bound = |sid: &str| format!(r#"{{"login_version":2,"sid":"{sid}"}}"#);
    let mut nonce = 0x60u8;
    let mut next_nonce = || {
        nonce += 1;
        [nonce; 16]
    };

    // The page sets the pinned cookie shape.
    let page = open_sso(&app, "nv2-same", None).await;
    let cookie = page.cookie();
    let sid = page.sid();
    assert_eq!(
        v.cookie
            .example_set_cookie
            .replace(&v.cookie.example_value, &cookie),
        format!(
            "{}={cookie}; Max-Age=300; Path=/; Secure; HttpOnly; SameSite=Lax",
            v.cookie.name
        )
    );
    let set_cookie = app
        .clone()
        .oneshot(
            Request::get(format!("/sso?{}", {
                let (sso, sig) = signed_sso(&format!(
                    "nonce=nv2-cookie&return_sso_url={}",
                    urlencoding::encode(FORUM_RETURN)
                ));
                format!("sso={}&sig={sig}", urlencoding::encode(&sso))
            }))
            .header("Cookie", format!("{}={cookie}", v.cookie.name))
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("infallible")
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned);
    assert_eq!(
        set_cookie.as_deref(),
        Some(
            v.cookie
                .example_set_cookie
                .replace(&v.cookie.example_value, &cookie)
                .as_str()
        ),
        "cookie.example_set_cookie"
    );

    // Before the approval: both readers see it waiting.
    assert_answer(
        &send(&app, status_request(&sid, None)).await,
        &v.answer("session_status_app", "pending"),
        "session_status_app.pending",
    );
    assert_answer(
        &send(&app, status_request(&sid, Some(&cookie))).await,
        &v.answer("session_status", "pending"),
        "session_status.pending",
    );
    assert_answer(
        &send(
            &app,
            confirm_request(&sid, Some(&cookie), &pinned.completion_code),
        )
        .await,
        &v.answer("confirm", "not_awaiting_code"),
        "confirm.not_awaiting_code",
    );

    // The same-device approval: the completion carries the handoff.
    let approval = send(
        &app,
        req.signed_body(&key, &bound(&sid), unix_now(), next_nonce()),
    )
    .await;
    let code = completion_code(&approval);
    assert_answer(
        &approval,
        &live(
            v.answer("login", "approved_same_device"),
            &[(&req.sid, &sid), (&pinned.completion_code, &code)],
        ),
        "login.approved_same_device",
    );
    assert_eq!(
        v.handoff.example,
        format!(
            "https://{}{}#sid={}&code={}",
            v.signer.connect_host, v.handoff.path, req.sid, pinned.completion_code
        ),
        "handoff.example follows the template"
    );
    assert_answer(
        &send(&app, status_request(&sid, None)).await,
        &v.answer("session_status_app", "gone"),
        "session_status_app.gone",
    );
    assert_answer(
        &send(&app, status_request(&sid, Some(&cookie))).await,
        &v.answer("session_status", "awaiting_code"),
        "session_status.awaiting_code",
    );
    assert_answer(
        &send(&app, complete_request(&sid, Some(&cookie))).await,
        &v.answer("complete", "not_ready"),
        "complete.not_ready",
    );
    let not_json = with_cookie(
        Request::post(format!("/v1/session/{sid}/confirm")),
        Some(&cookie),
    )
    .header("Content-Type", "text/plain")
    .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
    .expect("request");
    assert_answer(
        &send(&app, not_json).await,
        &v.answer("confirm", "not_json"),
        "confirm.not_json",
    );
    assert_answer(
        &send(
            &app,
            confirm_request(&sid, Some(&cookie), &other_code(&code)),
        )
        .await,
        &v.answer("confirm", "code_invalid"),
        "confirm.code_invalid",
    );
    let stranger = "cd".repeat(32);
    assert_answer(
        &send(&app, status_request(&sid, Some(&stranger))).await,
        &v.answer("session_status", "browser_mismatch"),
        "session_status.browser_mismatch",
    );
    assert_answer(
        &send(&app, confirm_request(&sid, Some(&stranger), &code)).await,
        &v.answer("confirm", "browser_mismatch"),
        "confirm.browser_mismatch",
    );
    assert_answer(
        &send(&app, complete_request(&sid, Some(&stranger))).await,
        &v.answer("complete", "browser_mismatch"),
        "complete.browser_mismatch",
    );
    assert_answer(
        &send(&app, confirm_request(&sid, Some(&cookie), &code)).await,
        &v.answer("confirm", "confirmed"),
        "confirm.confirmed",
    );
    assert_answer(
        &send(&app, status_request(&sid, Some(&cookie))).await,
        &v.answer("session_status", "approved"),
        "session_status.approved",
    );

    // Completion, then a second tab.
    let pinned_prefix = v.entry("complete", "login")["location_prefix"]
        .as_str()
        .expect("location_prefix")
        .replace(&pinned.forum_public_url, forum);
    let (status, location) = completion_target(&app, &sid, Some(&cookie)).await;
    assert_eq!(u64::from(status), v.entry("complete", "login")["status"]);
    assert!(
        location.starts_with(&pinned_prefix),
        "complete.login: {location}"
    );
    let (status, location) = completion_target(&app, &sid, Some(&cookie)).await;
    assert_eq!(
        u64::from(status),
        v.entry("complete", "already_completed")["status"]
    );
    assert_eq!(
        location,
        v.entry("complete", "already_completed")["location"]
            .as_str()
            .expect("location")
            .replace(&pinned.forum_public_url, forum),
        "complete.already_completed"
    );
    assert_answer(
        &send(&app, status_request(&sid, Some(&cookie))).await,
        &v.answer("session_status", "completed"),
        "session_status.completed",
    );

    // The cross-device approval: the code alone.
    let browser = BrowserSecret::generate();
    let ids = state
        .sessions
        .create(
            "nv2-qr".into(),
            FORUM_RETURN.into(),
            &browser.key(),
            unix_now(),
        )
        .expect("create");
    let approval = send(
        &app,
        req.signed_body(&key, &bound(&ids.qr_sid), unix_now(), next_nonce()),
    )
    .await;
    let qr_code = completion_code(&approval);
    assert_answer(
        &approval,
        &live(
            v.answer("login", "approved_cross_device"),
            &[(&pinned.completion_code, &qr_code)],
        ),
        "login.approved_cross_device",
    );

    // Five wrong codes.
    let wrong = other_code(&qr_code);
    for _ in 0..4 {
        send(
            &app,
            confirm_request(&ids.sid, Some(browser.as_str()), &wrong),
        )
        .await;
    }
    assert_answer(
        &send(
            &app,
            confirm_request(&ids.sid, Some(browser.as_str()), &wrong),
        )
        .await,
        &v.answer("confirm", "attempts_exhausted"),
        "confirm.attempts_exhausted",
    );
    assert_answer(
        &send(&app, status_request(&ids.sid, Some(browser.as_str()))).await,
        &v.answer("session_status", "cancelled_code_attempts_exhausted"),
        "session_status.cancelled_code_attempts_exhausted",
    );

    // The v1 form, refused, and the page told why.
    let page = open_sso(&app, "nv2-legacy", None).await;
    let legacy = format!(r#"{{"sid":"{}"}}"#, page.sid());
    assert_answer(
        &send(
            &app,
            req.signed_body(&key, &legacy, unix_now(), next_nonce()),
        )
        .await,
        &v.answer("login", "app_update_required"),
        "login.app_update_required",
    );
    assert_answer(
        &send(&app, status_request(&page.sid(), Some(&page.cookie()))).await,
        &v.answer("session_status", "cancelled_app_update_required"),
        "session_status.cancelled_app_update_required",
    );

    // A version this provider does not speak.
    let page = open_sso(&app, "nv2-v3", None).await;
    let v3 = format!(r#"{{"login_version":3,"sid":"{}"}}"#, page.sid());
    assert_answer(
        &send(&app, req.signed_body(&key, &v3, unix_now(), next_nonce())).await,
        &v.answer("login", "login_version_unsupported"),
        "login.login_version_unsupported",
    );

    // Clock skew.
    let page = open_sso(&app, "nv2-clock", None).await;
    assert_answer(
        &send(
            &app,
            req.signed_body(&key, &bound(&page.sid()), unix_now() - 120, next_nonce()),
        )
        .await,
        &v.answer("login", "clock_skew"),
        "login.clock_skew",
    );
    assert_answer(
        &send(&app, status_request(&page.sid(), Some(&page.cookie()))).await,
        &v.answer("session_status", "cancelled_clock_skew"),
        "session_status.cancelled_clock_skew",
    );

    // The app's decline.
    let page = open_sso(&app, "nv2-cancel", None).await;
    let cancel = Request::post(format!("/v1/session/{}/cancel", page.sid()))
        .body(Body::empty())
        .expect("request");
    assert_answer(
        &send(&app, cancel).await,
        &v.answer("cancel", "cancelled"),
        "cancel.cancelled",
    );
    assert_answer(
        &send(&app, status_request(&page.sid(), Some(&page.cookie()))).await,
        &v.answer("session_status", "cancelled_user_cancelled"),
        "session_status.cancelled_user_cancelled",
    );

    // An id naming nothing.
    assert_answer(
        &send(
            &app,
            req.signed_body(&key, &bound(&req.sid), unix_now(), next_nonce()),
        )
        .await,
        &v.answer("login", "session_unknown"),
        "login.session_unknown",
    );

    // Never paid.
    let unpaid = router(provider(None));
    let page = open_sso(&unpaid, "nv2-unpaid", None).await;
    assert_answer(
        &send(
            &unpaid,
            req.signed_body(&key, &bound(&page.sid()), unix_now(), next_nonce()),
        )
        .await,
        &v.answer("login", "subscription_required"),
        "login.subscription_required",
    );
    assert_answer(
        &send(&unpaid, status_request(&page.sid(), Some(&page.cookie()))).await,
        &v.answer("session_status", "cancelled_subscription_required"),
        "session_status.cancelled_subscription_required",
    );
    assert_eq!(pinned.notify_slot, 1);
    assert_ne!(pinned.qr_sid, req.sid, "the vector's two ids differ");
}

#[tokio::test]
async fn a_linked_wallet_whose_forum_account_is_not_under_its_handle_counts_as_staff() {
    // Discourse can hold the account under another name (renamed from the
    // admin UI, or suffixed at creation), and staff status is read by the
    // derived handle. A wallet that has signed in before and whose handle
    // names no account is one whose standing cannot be read: refused. A
    // wallet that never signed in has no account at all, and is let through.
    let (key, ss58) = paid_signer();
    let state = build_state(Setup {
        paid_ss58: Some(&ss58),
        legacy: LegacyApproval::Allow,
        forum_staff: Some(&[]),
        ..Setup::default()
    });
    let app = router(state.clone());
    let first = open_sso(&app, "n-first-sign-in", None).await;
    let answer = send(
        &app,
        signed_login_request(&key, &first.sid(), unix_now(), [0x50; 16]),
    )
    .await;
    assert_eq!(
        answer.status, 200,
        "a first sign-in has no account to be staff on"
    );

    let again = open_sso(&app, "n-renamed", None).await;
    let answer = send(
        &app,
        signed_login_request(&key, &again.sid(), unix_now(), [0x51; 16]),
    )
    .await;

    assert_eq!(answer.status, 400);
    assert_eq!(answer.body_utf8, r#"{"error":"app_update_required"}"#);
}

#[tokio::test]
async fn a_code_of_the_wrong_shape_is_refused_without_spending_an_attempt() {
    let app = router(paid_state());
    let browser = open_sso(&app, "n-shape", None).await;
    let (key, _) = paid_signer();
    let approval = send(&app, signed_bound_login(&key, &browser.sid(), [0x52; 16])).await;
    let wrong = other_code(&completion_code(&approval));

    for shape in ["12345", "1234567", "12a456", ""] {
        let answer = send(
            &app,
            confirm_request(&browser.sid(), Some(&browser.cookie()), shape),
        )
        .await;
        assert_eq!(answer.status, 400, "{shape:?}");
    }
    let answer = send(
        &app,
        confirm_request(&browser.sid(), Some(&browser.cookie()), &wrong),
    )
    .await;
    assert_eq!(
        answer.body_utf8, r#"{"attempts_left":4,"error":"code_invalid"}"#,
        "the malformed codes cost nothing"
    );
}

// ---------------------------------------------------------------------------
// Replay store: only a request a route admits spends a nonce. A wallet is
// free to mint, so a store every verified signature could write to would be a
// store anybody could fill, failing every signed route closed.
// ---------------------------------------------------------------------------

/// The in-memory identity behind a suite state.
fn memory(state: &AppState) -> &MemoryIdentity {
    match &state.identity {
        IdentityStore::Memory(memory) => memory,
        IdentityStore::Postgres { .. } => unreachable!("the suite never builds the Postgres form"),
    }
}

/// Records `key` as a wallet that paid for Warren.
fn mark_paid(state: &AppState, key: &ed25519_dalek::SigningKey) {
    memory(state).subscriptions.lock().expect("mutex").insert(
        warren_contract::ss58::encode(&key.verifying_key().to_bytes()),
        SubscriptionStatus {
            ever_paid: true,
            active: true,
            expires_at_unix: Some(4_102_444_800),
        },
    );
}

/// Records `key`'s forum link, the way its forum sign-in does.
fn mark_linked(state: &AppState, key: &ed25519_dalek::SigningKey) {
    let forum = warren_connect::handle::derive(HANDLE_SECRET, &key.verifying_key().to_bytes());
    memory(state)
        .links
        .lock()
        .expect("mutex")
        .insert(forum.external_id, (forum.username, None));
}

/// A wallet-signed POST of `body` to `path`, signed at `timestamp`.
fn signed_post(
    key: &ed25519_dalek::SigningKey,
    path: &str,
    body: &str,
    timestamp: u64,
    nonce: [u8; 16],
) -> Request<Body> {
    use warren_contract::auth::{
        HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_request,
    };
    let s = sign_request(key, "POST", path, body.as_bytes(), timestamp, nonce);
    Request::post(path)
        .header("Content-Type", "application/json")
        .header(HEADER_PUBKEY, s.pubkey_ss58)
        .header(HEADER_SIGNATURE, s.signature_hex)
        .header(HEADER_TIMESTAMP, s.timestamp.to_string())
        .header(HEADER_NONCE, s.nonce_hex)
        .body(Body::from(body.to_owned()))
        .expect("request")
}

fn bound_body(sid: &str) -> String {
    format!(r#"{{"login_version":2,"sid":"{sid}"}}"#)
}

/// A key nobody paid for, one per `seed`.
fn free_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

#[tokio::test]
async fn a_flood_of_logins_from_wallets_that_never_paid_spends_no_nonce() {
    let state = build_state(Setup {
        nonce_cap: Some(4),
        ..Setup::default()
    });
    let app = router(state.clone());

    let mut answers = Vec::new();
    for i in 0..8u8 {
        let page = open_sso(&app, &format!("n-flood-{i}"), None).await;
        let request = signed_post(
            &free_key(0x70 + i),
            "/v1/forum/login",
            &bound_body(&page.sid()),
            unix_now(),
            [i; 16],
        );
        answers.push(send(&app, request).await.status);
        let unknown = signed_post(
            &free_key(0x70 + i),
            "/v1/forum/login",
            &bound_body(&"ab".repeat(16)),
            unix_now(),
            [0x80 + i; 16],
        );
        answers.push(send(&app, unknown).await.status);
    }

    assert_eq!(
        answers,
        [403, 404].repeat(8),
        "every one is refused by the paywall or the session, never by a full store"
    );
    assert_eq!(state.nonces.held(), 0, "none of them holds a nonce");
    let (key, _) = paid_signer();
    mark_paid(&state, &key);
    let page = open_sso(&app, "n-flood-paid", None).await;
    let paid = send(&app, signed_bound_login(&key, &page.sid(), [0x90; 16])).await;
    assert_eq!(paid.status, 200, "and a paying wallet still signs in");
}

#[tokio::test]
async fn a_full_replay_store_refuses_a_paid_login() {
    // The cap still fails closed, now for the admitted population only.
    let state = build_state(Setup {
        nonce_cap: Some(2),
        ..Setup::default()
    });
    let app = router(state.clone());
    let (first, second, third) = (free_key(0x61), free_key(0x62), free_key(0x63));
    for key in [&first, &second, &third] {
        mark_paid(&state, key);
    }
    for (i, key) in [&first, &second].into_iter().enumerate() {
        let page = open_sso(&app, &format!("n-full-{i}"), None).await;
        let answer = send(&app, signed_bound_login(key, &page.sid(), [0x91; 16])).await;
        assert_eq!(answer.status, 200);
    }

    let page = open_sso(&app, "n-full-last", None).await;
    let answer = send(&app, signed_bound_login(&third, &page.sid(), [0x92; 16])).await;

    assert_eq!(answer.status, 401, "{}", answer.body_utf8);
    let status = send(&app, status_request(&page.sid(), Some(&page.cookie()))).await;
    assert_eq!(
        status.body_utf8, r#"{"status":"pending"}"#,
        "nothing was approved"
    );
}

#[tokio::test]
async fn a_replayed_login_is_refused_by_its_session_before_admission() {
    // The sid is in the signed body and a session takes one approval, so the
    // session state refuses the replay before it reaches the replay store.
    let app = router(paid_state());
    let page = open_sso(&app, "n-replay-login", None).await;
    let (key, _) = paid_signer();
    let now = unix_now();
    let first = send(
        &app,
        signed_post(
            &key,
            "/v1/forum/login",
            &bound_body(&page.sid()),
            now,
            [0x93; 16],
        ),
    )
    .await;
    assert_eq!(first.status, 200);

    let replay = send(
        &app,
        signed_post(
            &key,
            "/v1/forum/login",
            &bound_body(&page.sid()),
            now,
            [0x93; 16],
        ),
    )
    .await;

    assert_eq!(replay.status, 404, "{}", replay.body_utf8);
    let confirm = send(
        &app,
        confirm_request(&page.sid(), Some(&page.cookie()), &completion_code(&first)),
    )
    .await;
    assert_eq!(
        confirm.body_utf8, r#"{"status":"approved"}"#,
        "the first approval's code still completes the login"
    );
}

#[tokio::test]
async fn a_refused_login_spends_no_nonce_and_its_replay_changes_nothing() {
    // Three refusals end the session they name before any admission: the
    // paywall, the legacy form and a clock outside the window. The sid is in
    // the signed body and the first delivery already ended that session, so
    // a replay has nothing left to act on and needs no nonce to be refused.
    struct Refusal {
        case: &'static str,
        paid: bool,
        legacy: bool,
        skew_secs: u64,
        first: u16,
        replay: u16,
        reason: &'static str,
    }
    let refusals = [
        Refusal {
            case: "never paid",
            paid: false,
            legacy: false,
            skew_secs: 0,
            first: 403,
            replay: 404,
            reason: "subscription_required",
        },
        Refusal {
            case: "legacy form",
            paid: true,
            legacy: true,
            skew_secs: 0,
            first: 400,
            replay: 404,
            reason: "app_update_required",
        },
        Refusal {
            case: "clock skew",
            paid: true,
            legacy: false,
            skew_secs: 120,
            first: 401,
            replay: 401,
            reason: "clock_skew",
        },
    ];
    let (key, _) = paid_signer();
    for refusal in refusals {
        let case = refusal.case;
        let state = build_state(Setup::default());
        if refusal.paid {
            mark_paid(&state, &key);
        }
        let app = router(state.clone());
        let page = open_sso(&app, "n-refused", None).await;
        let body = if refusal.legacy {
            format!(r#"{{"sid":"{}"}}"#, page.sid())
        } else {
            bound_body(&page.sid())
        };
        let at = unix_now() - refusal.skew_secs;
        let request = || signed_post(&key, "/v1/forum/login", &body, at, [0x94; 16]);

        let first = send(&app, request()).await;
        let replay = send(&app, request()).await;

        assert_eq!(first.status, refusal.first, "{case}: {}", first.body_utf8);
        assert_eq!(
            replay.status, refusal.replay,
            "{case}: {}",
            replay.body_utf8
        );
        let status = send(&app, status_request(&page.sid(), Some(&page.cookie()))).await;
        assert_eq!(
            status.body_utf8,
            format!(r#"{{"reason":"{}","status":"cancelled"}}"#, refusal.reason),
            "{case}"
        );
        assert_eq!(state.nonces.held(), 0, "{case}");
    }
}

#[tokio::test]
async fn notification_calls_from_wallets_with_no_forum_link_spend_no_nonce() {
    let state = build_state(Setup {
        nonce_cap: Some(4),
        discourse_wired: true,
        ..Setup::default()
    });
    let app = router(state.clone());

    let mut answers = Vec::new();
    for i in 0..8u8 {
        for (path, nonce) in [
            ("/v1/forum/notifications", [i; 16]),
            ("/v1/forum/notifications/seen", [0x40 + i; 16]),
        ] {
            let request = signed_post(&free_key(0x70 + i), path, "{}", unix_now(), nonce);
            answers.push(send(&app, request).await.body_utf8);
        }
    }

    assert_eq!(
        answers,
        [r#"{"notifications":[]}"#, r#"{"seen":false}"#].repeat(8),
        "an unlinked wallet gets its empty answer, never a full store"
    );
    assert_eq!(state.nonces.held(), 0);
    let (key, _) = paid_signer();
    mark_paid(&state, &key);
    let page = open_sso(&app, "n-flood-notif", None).await;
    let paid = send(&app, signed_bound_login(&key, &page.sid(), [0x95; 16])).await;
    assert_eq!(paid.status, 200, "and a paying wallet still signs in");
}

#[tokio::test]
async fn a_replayed_notification_call_is_refused() {
    // The linked wallet's first call is admitted and reaches Discourse, which
    // this suite cannot answer (502). Its replay never gets that far.
    let state = build_state(Setup {
        discourse_wired: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);

    for (path, nonce) in [
        ("/v1/forum/notifications", [0x96; 16]),
        ("/v1/forum/notifications/seen", [0x97; 16]),
    ] {
        let now = unix_now();
        let first = send(&app, signed_post(&key, path, "{}", now, nonce)).await;
        let replay = send(&app, signed_post(&key, path, "{}", now, nonce)).await;

        assert_eq!(first.status, 502, "{path}: admitted, then Discourse failed");
        assert_eq!(replay.status, 401, "{path}: {}", replay.body_utf8);
        assert_eq!(replay.body_utf8, "nonce rejected", "{path}");
    }
}

// ---------------------------------------------------------------------------
// A gate read that fails answers nothing about the wallet. It is a retryable
// 502 that leaves the login waiting for its approval, never a "never paid"
// that cancels it: a lookup error is what a flood of free wallets can cause
// at will.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_warren_database_outage_answers_a_retryable_error_and_leaves_the_login_pending() {
    let state = paid_state();
    let app = router(state.clone());
    let (key, _) = paid_signer();
    let page = open_sso(&app, "n-warren-down", None).await;
    let flooder = open_sso(&app, "n-warren-down-free", None).await;
    memory(&state).warren_db.set_down(true);

    let free = send(
        &app,
        signed_bound_login(&free_key(0x71), &flooder.sid(), [0xa0; 16]),
    )
    .await;
    let paid = send(&app, signed_bound_login(&key, &page.sid(), [0xa1; 16])).await;

    for (who, answer, opened) in [("free", &free, &flooder), ("paid", &paid, &page)] {
        assert_eq!(answer.status, 502, "{who}: {}", answer.body_utf8);
        assert_eq!(answer.body_utf8, "forum backend error", "{who}");
        let status = send(&app, status_request(&opened.sid(), Some(&opened.cookie()))).await;
        assert_eq!(
            status.body_utf8, r#"{"status":"pending"}"#,
            "{who}: an unread standing ends no login"
        );
    }
    memory(&state).warren_db.set_down(false);
    let retry = send(&app, signed_bound_login(&key, &page.sid(), [0xa2; 16])).await;
    assert_eq!(retry.status, 200, "{}", retry.body_utf8);
}

#[tokio::test]
async fn an_allowlisted_wallet_waits_for_the_warren_database_like_any_other() {
    // Staff pass the paywall on the allowlist, which no minted wallet is on,
    // but a `/v1` signature is still held to its account's key set: with the
    // Warren database down nothing says whether the account went
    // hybrid-only, so the login is refused (fail closed) and left pending.
    let (key, ss58) = paid_signer();
    let state = build_state(Setup {
        admins: &ss58,
        ..Setup::default()
    });
    let app = router(state.clone());
    let page = open_sso(&app, "n-staff-down", None).await;
    memory(&state).warren_db.set_down(true);

    let answer = send(&app, signed_bound_login(&key, &page.sid(), [0xa9; 16])).await;

    assert_eq!(
        (answer.status, answer.body_utf8.as_str()),
        (502, "forum backend error")
    );
    let status = send(&app, status_request(&page.sid(), Some(&page.cookie()))).await;
    assert_eq!(status.body_utf8, r#"{"status":"pending"}"#);
    memory(&state).warren_db.set_down(false);
    let retry = send(&app, signed_bound_login(&key, &page.sid(), [0xaa; 16])).await;
    assert_eq!(retry.status, 200, "{}", retry.body_utf8);
}

#[tokio::test]
async fn a_forum_link_that_cannot_be_written_answers_a_retryable_error_and_leaves_the_login_pending()
 {
    let state = paid_state();
    let app = router(state.clone());
    let (key, _) = paid_signer();
    let page = open_sso(&app, "n-forum-down", None).await;
    memory(&state).forum_db.set_down(true);

    let during = send(&app, signed_bound_login(&key, &page.sid(), [0xa3; 16])).await;

    assert_eq!(during.status, 502, "{}", during.body_utf8);
    let status = send(&app, status_request(&page.sid(), Some(&page.cookie()))).await;
    assert_eq!(status.body_utf8, r#"{"status":"pending"}"#);
    memory(&state).forum_db.set_down(false);
    let retry = send(&app, signed_bound_login(&key, &page.sid(), [0xa4; 16])).await;
    assert_eq!(retry.status, 200, "{}", retry.body_utf8);
}

#[tokio::test]
async fn a_legacy_approval_whose_forum_link_cannot_be_read_answers_a_retryable_error() {
    // The staff read finds no account under the handle and falls back to the
    // forum link, which is unreadable: nothing is known about the wallet, so
    // the approval is neither refused as staff nor let through.
    let state = paid_state_with(LegacyApproval::Allow, Some(&[]), "");
    let app = router(state.clone());
    let (key, _) = paid_signer();
    let browser = open_sso(&app, "n-legacy-down", None).await;
    memory(&state).forum_db.set_down(true);

    let answer = send(
        &app,
        signed_login_request(&key, &browser.sid(), unix_now(), [0xa5; 16]),
    )
    .await;

    assert_eq!(answer.status, 502, "{}", answer.body_utf8);
    let status = send(
        &app,
        status_request(&browser.sid(), Some(&browser.cookie())),
    )
    .await;
    assert_eq!(status.body_utf8, r#"{"status":"pending"}"#);
}

#[tokio::test]
async fn a_legacy_approval_whose_staff_query_fails_answers_a_retryable_error() {
    // A deployment with no Discourse database refuses every legacy approval
    // for good (`a_legacy_approval_from_a_staff_wallet_is_refused_even_when_legacy_is_allowed`). A
    // wired one whose query fails this time knows nothing about the wallet.
    let state = build_state(Setup {
        legacy: LegacyApproval::Allow,
        unreachable_identity: true,
        ..Setup::default()
    });
    let app = router(state);
    let (key, _) = paid_signer();
    let browser = open_sso(&app, "n-legacy-query", None).await;

    let answer = send(
        &app,
        signed_login_request(&key, &browser.sid(), unix_now(), [0xa8; 16]),
    )
    .await;

    assert_eq!(answer.status, 502, "{}", answer.body_utf8);
    let status = send(
        &app,
        status_request(&browser.sid(), Some(&browser.cookie())),
    )
    .await;
    assert_eq!(status.body_utf8, r#"{"status":"pending"}"#);
}

#[tokio::test]
async fn the_notification_routes_answer_a_retryable_error_when_the_forum_links_cannot_be_read() {
    let state = build_state(Setup {
        discourse_wired: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    let (key, _) = paid_signer();
    memory(&state).forum_db.set_down(true);

    for (path, nonce) in [
        ("/v1/forum/notifications", [0xa6; 16]),
        ("/v1/forum/notifications/seen", [0xa7; 16]),
    ] {
        let answer = send(&app, signed_post(&key, path, "{}", unix_now(), nonce)).await;

        assert_eq!(answer.status, 502, "{path}: {}", answer.body_utf8);
    }
    assert_eq!(state.nonces.held(), 0);
}

// ---------------------------------------------------------------------------
// Gate reads are bounded: each kind runs in its own bulkhead and refuses at
// once past a short queue, and a recent "no" is answered from memory, so a
// flood of free wallets cannot hold the databases a paying user's sign-in
// needs.
// ---------------------------------------------------------------------------

fn report_body() -> String {
    serde_json::json!({
        "platform": "android",
        "area": "other",
        "frequency": "always",
        "what_happened": "The forum sign-in button in Firefox does nothing at all.",
        "steps": "Open the forum\nTap Log in\nTap the button",
    })
    .to_string()
}

/// Sends every request at once and returns the tasks answering them.
fn flood(
    app: &axum::Router,
    requests: Vec<Request<Body>>,
) -> Vec<tokio::task::JoinHandle<forum_vector::Answer>> {
    requests
        .into_iter()
        .map(|request| {
            let app = app.clone();
            tokio::spawn(async move { send(&app, request).await })
        })
        .collect()
}

/// Lets every task spawned so far run up to the point where it waits.
async fn settle() {
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}

async fn statuses(tasks: Vec<tokio::task::JoinHandle<forum_vector::Answer>>) -> Vec<u16> {
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.expect("task").status);
    }
    statuses
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_free_wallet_reports_holding_the_warren_pool_does_not_reach_a_paid_login() {
    let (key, ss58) = paid_signer();
    let state = build_state(Setup {
        paid_ss58: Some(&ss58),
        report: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    let page = open_sso(&app, "n-report-flood", None).await;
    // Sixty reads of two seconds on three connections keep a read that waits
    // behind them past the 30 s acquire timeout.
    memory(&state)
        .warren_db
        .set_query_time(std::time::Duration::from_secs(2));
    let reports = (0..60u8)
        .map(|i| {
            signed_post(
                &free_key(0x20 + i),
                "/v1/forum/report",
                &report_body(),
                unix_now(),
                [i; 16],
            )
        })
        .collect();
    let reports = flood(&app, reports);
    settle().await;

    let paid = send(&app, signed_bound_login(&key, &page.sid(), [0xb0; 16])).await;

    assert_eq!(paid.status, 200, "{}", paid.body_utf8);
    let answered = statuses(reports).await;
    assert!(
        answered.iter().all(|s| *s == 403 || *s == 502),
        "each free wallet is refused or turned away: {answered:?}"
    );
    assert!(
        memory(&state).warren_db.queries() < 20,
        "one report read at a time and a short queue reach the database, not sixty: {}",
        memory(&state).warren_db.queries()
    );
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_free_wallet_logins_reaches_the_warren_database_a_bounded_number_of_times() {
    let state = build_state(Setup::default());
    let app = router(state.clone());
    memory(&state)
        .warren_db
        .set_query_time(std::time::Duration::from_secs(1));
    let mut logins = Vec::new();
    for i in 0..40u8 {
        let page = open_sso(&app, &format!("n-login-flood-{i}"), None).await;
        logins.push(signed_bound_login(
            &free_key(0x20 + i),
            &page.sid(),
            [i; 16],
        ));
    }

    let answered = statuses(flood(&app, logins)).await;

    assert!(
        answered.iter().all(|s| *s == 403 || *s == 502),
        "{answered:?}"
    );
    assert!(
        answered.iter().filter(|s| **s == 502).count() > 20,
        "most are turned away at once: {answered:?}"
    );
    assert!(
        memory(&state).warren_db.queries() < 20,
        "{}",
        memory(&state).warren_db.queries()
    );
}

#[tokio::test(start_paused = true)]
async fn approvals_of_one_login_sent_together_read_the_subscriptions_once() {
    // One approval of a login is admitted at a time: the others sent with it
    // are turned away before they read anything.
    let state = build_state(Setup::default());
    let app = router(state.clone());
    memory(&state)
        .warren_db
        .set_query_time(std::time::Duration::from_secs(1));
    let page = open_sso(&app, "n-one-session", None).await;
    let approvals = (0..8u8)
        .map(|i| signed_bound_login(&free_key(0x20 + i), &page.sid(), [i; 16]))
        .collect();

    let answered = statuses(flood(&app, approvals)).await;

    assert_eq!(memory(&state).warren_db.queries(), 1, "{answered:?}");
    assert_eq!(
        answered.iter().filter(|s| **s == 403).count(),
        1,
        "{answered:?}"
    );
    assert!(
        answered.iter().all(|s| *s == 403 || *s == 502),
        "the others are told to retry: {answered:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn legacy_approvals_of_one_login_sent_together_read_the_staff_status_once() {
    let state = build_state(Setup {
        legacy: LegacyApproval::Allow,
        forum_staff: Some(&[]),
        ..Setup::default()
    });
    let app = router(state.clone());
    memory(&state)
        .forum_db
        .set_query_time(std::time::Duration::from_secs(1));
    let page = open_sso(&app, "n-one-legacy", None).await;
    let approvals = (0..8u8)
        .map(|i| signed_login_request(&free_key(0x20 + i), &page.sid(), unix_now(), [i; 16]))
        .collect();

    let answered = statuses(flood(&app, approvals)).await;

    assert_eq!(memory(&state).forum_db.queries(), 1, "{answered:?}");
    assert!(
        answered.iter().all(|s| *s == 403 || *s == 502),
        "{answered:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_approval_abandoned_halfway_gives_its_login_back() {
    let (key, ss58) = paid_signer();
    let state = build_state(Setup {
        paid_ss58: Some(&ss58),
        ..Setup::default()
    });
    let app = router(state.clone());
    let page = open_sso(&app, "n-abandoned", None).await;
    memory(&state)
        .warren_db
        .set_query_time(std::time::Duration::from_secs(10));
    let abandoned = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        send(&app, signed_bound_login(&key, &page.sid(), [0x70; 16])),
    )
    .await;
    assert!(abandoned.is_err(), "the app gave up while its read waited");
    memory(&state)
        .warren_db
        .set_query_time(std::time::Duration::ZERO);

    let retry = send(&app, signed_bound_login(&key, &page.sid(), [0x71; 16])).await;

    assert_eq!(retry.status, 200, "{}", retry.body_utf8);
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_notification_calls_from_unlinked_wallets_leaves_the_forum_pool_to_a_paid_login()
{
    let (key, ss58) = paid_signer();
    let state = build_state(Setup {
        paid_ss58: Some(&ss58),
        discourse_wired: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    let page = open_sso(&app, "n-notif-flood", None).await;
    memory(&state)
        .forum_db
        .set_query_time(std::time::Duration::from_secs(3));
    let calls = (0..60u8)
        .map(|i| {
            signed_post(
                &free_key(0x20 + i),
                "/v1/forum/notifications",
                "{}",
                unix_now(),
                [i; 16],
            )
        })
        .collect();
    let calls = flood(&app, calls);
    settle().await;

    let paid = send(&app, signed_bound_login(&key, &page.sid(), [0xb1; 16])).await;

    assert_eq!(paid.status, 200, "{}", paid.body_utf8);
    let answered = statuses(calls).await;
    assert!(
        answered.iter().all(|s| *s == 200 || *s == 502),
        "{answered:?}"
    );
}

#[tokio::test]
async fn a_never_paid_wallet_repeating_its_report_is_answered_from_memory() {
    let state = build_state(Setup {
        report: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    let key = free_key(0x30);

    let first = send(
        &app,
        signed_post(
            &key,
            "/v1/forum/report",
            &report_body(),
            unix_now(),
            [1; 16],
        ),
    )
    .await;
    let again = send(
        &app,
        signed_post(
            &key,
            "/v1/forum/report",
            &report_body(),
            unix_now(),
            [2; 16],
        ),
    )
    .await;

    assert_eq!((first.status, again.status), (403, 403));
    assert_eq!(
        memory(&state).warren_db.queries(),
        1,
        "the second refusal reads nothing"
    );
}

#[tokio::test]
async fn a_wallet_that_pays_after_a_refused_report_signs_in_at_once() {
    // The report remembers the "never paid"; the login, where a wallet that
    // just paid comes back, always reads.
    let state = build_state(Setup {
        report: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    let key = free_key(0x31);
    let refused = send(
        &app,
        signed_post(
            &key,
            "/v1/forum/report",
            &report_body(),
            unix_now(),
            [1; 16],
        ),
    )
    .await;
    assert_eq!(refused.status, 403);
    mark_paid(&state, &key);
    let page = open_sso(&app, "n-paid-later", None).await;

    let login = send(&app, signed_bound_login(&key, &page.sid(), [2; 16])).await;

    assert_eq!(login.status, 200, "{}", login.body_utf8);
}

#[tokio::test]
async fn an_unlinked_wallet_repeating_a_notification_call_is_answered_from_memory() {
    let state = build_state(Setup {
        discourse_wired: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    let key = free_key(0x32);

    for nonce in [[1; 16], [2; 16]] {
        let answer = send(
            &app,
            signed_post(&key, "/v1/forum/notifications", "{}", unix_now(), nonce),
        )
        .await;
        assert_eq!(answer.body_utf8, r#"{"notifications":[]}"#);
    }

    assert_eq!(memory(&state).forum_db.queries(), 1);
}

#[tokio::test]
async fn signing_in_forgets_that_the_wallet_had_no_forum_link() {
    let state = build_state(Setup {
        discourse_wired: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_paid(&state, &key);
    let before = send(
        &app,
        signed_post(&key, "/v1/forum/notifications", "{}", unix_now(), [1; 16]),
    )
    .await;
    assert_eq!(before.body_utf8, r#"{"notifications":[]}"#);
    let page = open_sso(&app, "n-first-link", None).await;
    let login = send(&app, signed_bound_login(&key, &page.sid(), [2; 16])).await;
    assert_eq!(login.status, 200, "{}", login.body_utf8);

    let after = send(
        &app,
        signed_post(&key, "/v1/forum/notifications", "{}", unix_now(), [3; 16]),
    )
    .await;

    assert_eq!(
        after.status, 502,
        "the link is read again and the call admitted, then Discourse, which this suite cannot \
         reach, fails: {}",
        after.body_utf8
    );
}

#[tokio::test(start_paused = true)]
async fn reports_one_never_paid_wallet_sends_together_read_its_standing_once() {
    let state = build_state(Setup {
        report: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    memory(&state)
        .warren_db
        .set_query_time(std::time::Duration::from_secs(1));
    let key = free_key(0x33);
    let reports = (0..8u8)
        .map(|i| {
            signed_post(
                &key,
                "/v1/forum/report",
                &report_body(),
                unix_now(),
                [i; 16],
            )
        })
        .collect();

    let answered = statuses(flood(&app, reports)).await;

    assert!(
        answered.iter().all(|s| *s == 403 || *s == 502),
        "{answered:?}"
    );
    assert_eq!(memory(&state).warren_db.queries(), 1);
}

#[tokio::test(start_paused = true)]
async fn notification_calls_one_unlinked_wallet_sends_together_read_its_link_once() {
    let state = build_state(Setup {
        discourse_wired: true,
        ..Setup::default()
    });
    let app = router(state.clone());
    memory(&state)
        .forum_db
        .set_query_time(std::time::Duration::from_secs(1));
    let key = free_key(0x34);
    let calls = (0..8u8)
        .map(|i| signed_post(&key, "/v1/forum/notifications", "{}", unix_now(), [i; 16]))
        .collect();

    let answered = statuses(flood(&app, calls)).await;

    assert!(
        answered.iter().all(|s| *s == 200 || *s == 502),
        "{answered:?}"
    );
    assert_eq!(memory(&state).forum_db.queries(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_legacy_approval_from_an_allowlisted_wallet_is_refused_at_once_even_while_the_login_gate_is_full()
 {
    let (key, ss58) = paid_signer();
    let state = build_state(Setup {
        legacy: LegacyApproval::Allow,
        admins: &ss58,
        ..Setup::default()
    });
    let app = router(state.clone());
    memory(&state)
        .warren_db
        .set_query_time(std::time::Duration::from_secs(10));
    let mut logins = Vec::new();
    for i in 0..10u8 {
        let page = open_sso(&app, &format!("n-full-login-{i}"), None).await;
        logins.push(signed_bound_login(
            &free_key(0x20 + i),
            &page.sid(),
            [i; 16],
        ));
    }
    let logins = flood(&app, logins);
    settle().await;
    let browser = open_sso(&app, "n-legacy-staff-full", None).await;

    let answer = send(
        &app,
        signed_login_request(&key, &browser.sid(), unix_now(), [0xaa; 16]),
    )
    .await;

    assert_eq!(answer.body_utf8, r#"{"error":"app_update_required"}"#);
    statuses(logins).await;
}

// ---------------------------------------------------------------------------
// GDPR unlink: a wallet removes its own forum link. The signature is the only
// proof of control, as for every other wallet-signed route, and the answer
// says nothing about any other wallet.
// ---------------------------------------------------------------------------

fn is_linked(state: &AppState, key: &ed25519_dalek::SigningKey) -> bool {
    let forum = warren_connect::handle::derive(HANDLE_SECRET, &key.verifying_key().to_bytes());
    memory(state)
        .links
        .lock()
        .expect("mutex")
        .contains_key(&forum.external_id)
}

#[tokio::test]
async fn a_linked_wallet_removes_its_own_forum_link() {
    let state = build_state(Setup::default());
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);

    let answer = send(
        &app,
        signed_post(&key, "/v1/forum/unlink", "{}", unix_now(), [0xb1; 16]),
    )
    .await;

    assert_eq!(answer.status, 200, "{}", answer.body_utf8);
    assert_eq!(answer.body_utf8, r#"{"unlinked":true}"#);
    assert!(
        !is_linked(&state, &key),
        "the link row is gone: the forum handle can no longer be matched to this wallet"
    );
}

#[tokio::test]
async fn unlinking_a_wallet_with_no_link_answers_false_and_spends_no_nonce() {
    let state = build_state(Setup {
        nonce_cap: Some(4),
        ..Setup::default()
    });
    let app = router(state.clone());

    let answer = send(
        &app,
        signed_post(
            &free_key(0xb2),
            "/v1/forum/unlink",
            "{}",
            unix_now(),
            [0xb2; 16],
        ),
    )
    .await;

    assert_eq!(answer.status, 200, "{}", answer.body_utf8);
    assert_eq!(answer.body_utf8, r#"{"unlinked":false}"#);
    assert_eq!(
        state.nonces.held(),
        0,
        "an unlinked wallet must not be able to fill the nonce store for free"
    );
}

#[tokio::test]
async fn unlink_refuses_an_unsigned_request() {
    let app = router(test_state());
    let response = app
        .oneshot(
            Request::post("/v1/forum/unlink")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_replayed_unlink_is_refused() {
    let state = build_state(Setup::default());
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);
    let now = unix_now();

    let first = send(
        &app,
        signed_post(&key, "/v1/forum/unlink", "{}", now, [0xb3; 16]),
    )
    .await;
    mark_linked(&state, &key);
    let replay = send(
        &app,
        signed_post(&key, "/v1/forum/unlink", "{}", now, [0xb3; 16]),
    )
    .await;

    assert_eq!(first.status, 200, "{}", first.body_utf8);
    assert_eq!(replay.status, 401, "{}", replay.body_utf8);
    assert!(
        is_linked(&state, &key),
        "a replay must not delete a link made since"
    );
}

// ---------------------------------------------------------------------------
// Authentication /v2: the login at this broker, its session on the forum
// routes, and the /v1 refusal of an account that registered a key set.
// ---------------------------------------------------------------------------

mod forum_vector_v3;

use warren_connect::auth_v2::{LoginRefusal, PendingLogin, SessionHeaders, V1Policy};
use warren_connect::error::AuthError;
use warren_connect::verify::Scheme;
use warren_contract::account_keys::{HolderKeys, KeyHolder};
use warren_contract::auth_v2::{
    AUDIENCE_API, AUDIENCE_FORUM, AuthV2Error, LoginFields, LoginRequest, SESSION_TTL_SECS,
    SessionCredential, SessionGrant, grant_session, login_message, sign_login,
};

const V3_SECRET: [u8; 32] = [0x5e; 32];

#[test]
fn the_v3_login_verifies_here_and_the_same_accounts_api_login_does_not() {
    let v = forum_vector_v3::load();
    assert_eq!(v.login.method, "POST");
    assert_eq!(v.login.path, "/v2/auth/login");
    let request: LoginRequest = serde_json::from_str(&v.login.request_json).expect("a login");
    assert_eq!(
        login_message(
            request.holder().expect("a kind"),
            &request.subject,
            request.device_id.as_ref(),
            &request.audience,
            request.timestamp,
            &request.nonce_hex,
            &request.client,
        )
        .expect("well formed"),
        v.login.message_utf8
    );
    let stored = forum_vector_v3::stored_key_set(&v);

    let login = PendingLogin::parse(v.login.request_json.as_bytes(), request.timestamp)
        .expect("a login at this broker's audience parses");
    assert_eq!(login.subject(), v.login.key_set.subject);
    login
        .verify(Some(&stored))
        .expect("the forum login verifies against the registered key set");

    let (api_body, verified_at, verdict) =
        forum_vector_v3::api_login("an_account_logs_in_with_its_composite_key");
    assert_eq!(
        (verified_at.as_str(), verdict.as_str()),
        (AUDIENCE_API, "valid")
    );
    let api: LoginRequest = serde_json::from_str(&api_body).expect("a login");
    assert_eq!(api.subject, v.login.key_set.subject, "the same account");
    assert_eq!(
        PendingLogin::parse(api_body.as_bytes(), api.timestamp).map(|_| ()),
        Err(LoginRefusal::Refused(AuthV2Error::WrongAudience)),
        "a login valid at warren-api is refused here"
    );
}

#[test]
fn the_v3_login_is_refused_for_an_unregistered_or_a_closed_account() {
    let v = forum_vector_v3::load();
    let request: LoginRequest = serde_json::from_str(&v.login.request_json).expect("a login");
    let login =
        PendingLogin::parse(v.login.request_json.as_bytes(), request.timestamp).expect("parses");
    assert_eq!(login.verify(None), Err(LoginRefusal::NotRegistered));
    let mut closed = forum_vector_v3::stored_key_set(&v);
    closed.closed = true;
    assert_eq!(
        login.verify(Some(&closed)),
        Err(LoginRefusal::AccountClosed)
    );
    let mut other_kind = forum_vector_v3::stored_key_set(&v);
    other_kind.kind = "node".into();
    assert_eq!(
        login.verify(Some(&other_kind)),
        Err(LoginRefusal::NotRegistered),
        "a node's key set under the address does not log an account in"
    );
    assert_eq!(
        PendingLogin::parse(v.login.request_json.as_bytes(), request.timestamp + 61).map(|_| ()),
        Err(LoginRefusal::Clock)
    );
}

#[test]
fn the_v3_session_is_granted_byte_for_byte_and_tags_every_forum_request() {
    let v = forum_vector_v3::load();
    let request: LoginRequest = serde_json::from_str(&v.login.request_json).expect("a login");
    let login =
        PendingLogin::parse(v.login.request_json.as_bytes(), request.timestamp).expect("parses");
    let auth = AuthV2::with_secret(forum_vector_v3::server_secret(&v), V1Policy::PerAccount);

    let grant = auth
        .grant(&login, forum_vector_v3::session_id(&v), request.timestamp)
        .expect("room");

    assert_eq!(
        serde_json::to_string(&grant).expect("serializes"),
        v.session.grant_json
    );
    assert_eq!(grant.session_key_hex, v.session.session_key_hex);
    for name in ["login_bound", "notifications"] {
        let r = forum_vector_v3::request(&v, name);
        let headers = SessionHeaders::parse(
            &r.headers["X-Warren-Session"],
            r.headers["X-Warren-Tag"].clone(),
            r.headers["X-Warren-Timestamp"]
                .parse()
                .expect("a timestamp"),
            r.headers["X-Warren-Nonce"].clone(),
        )
        .expect("headers");
        assert_eq!(
            (headers.timestamp, &headers.tag_hex),
            (r.timestamp, &r.tag_hex)
        );
        assert_eq!(r.headers["X-Warren-Nonce"], r.nonce_hex);
        let verified = auth
            .verify_request(
                &headers,
                &r.method,
                &r.path,
                r.body_utf8.as_bytes(),
                r.timestamp,
            )
            .unwrap_or_else(|err| panic!("{name}: the session tag verifies: {err}"));
        assert_eq!(verified.scheme, Scheme::Session);
        assert_eq!(
            verified.identity.pubkey_ss58, v.login.key_set.subject,
            "{name}: the session is the account's"
        );
        assert!(
            auth.verify_request(&headers, &r.method, &r.path, b"{}x", r.timestamp)
                .is_err(),
            "{name}: a body swap breaks the tag"
        );
    }
}

#[test]
fn a_v3_tag_from_another_audience_is_refused_and_not_as_an_expiry() {
    let v = forum_vector_v3::load();
    let foreign = &v.session_from_another_audience;
    assert_eq!(foreign.refusal, "bad_tag");
    let request: LoginRequest = serde_json::from_str(&v.login.request_json).expect("a login");
    let login =
        PendingLogin::parse(v.login.request_json.as_bytes(), request.timestamp).expect("parses");
    let auth = AuthV2::with_secret(forum_vector_v3::server_secret(&v), V1Policy::PerAccount);
    auth.grant(&login, forum_vector_v3::session_id(&v), request.timestamp)
        .expect("room");
    let r = forum_vector_v3::request(&v, &foreign.of_request);
    let headers = SessionHeaders::parse(
        &r.headers["X-Warren-Session"],
        foreign.tag_hex.clone(),
        r.timestamp,
        r.nonce_hex.clone(),
    )
    .expect("headers");

    let refused = auth
        .verify_request(
            &headers,
            &r.method,
            &r.path,
            r.body_utf8.as_bytes(),
            r.timestamp,
        )
        .map(|_| ());

    assert_eq!(refused, Err(AuthError::Signature));
}

#[tokio::test]
async fn the_v3_refusal_bodies_are_the_contracts() {
    let v = forum_vector_v3::load();
    for (name, error) in [
        ("update_required", AuthError::UpdateRequired),
        ("session_expired", AuthError::SessionExpired),
    ] {
        let expected = forum_vector_v3::response(&v, name);
        let answer = observe(axum::response::IntoResponse::into_response(error)).await;
        assert_eq!(answer.status, expected.status, "{name}");
        assert_eq!(answer.content_type, expected.content_type, "{name}");
        assert_eq!(answer.body_utf8, expected.body_utf8, "{name}");
    }
}

/// The paid signer's account, registered: a login key derived from a test
/// seed and the vector account's anchor key.
fn registered_account() -> (HolderKeys, String, StoredKeySet) {
    let v = forum_vector_v3::load();
    let (_, ss58) = paid_signer();
    let holder = HolderKeys::derive(
        KeyHolder::Account,
        &warrenguard_suite::signature::HolderSeed::from_bytes([0x22; 32]),
    )
    .expect("a login key");
    let anchor = forum_vector_v3::anchor_keys(&v.login.key_set)
        .into_iter()
        .find(|k| k.purpose == warrenguard_suite::signature::KeyPurpose::SuccessionOnly)
        .expect("an anchor")
        .key;
    let keys = holder.key_set(Some(&anchor)).expect("an account's shape");
    let stored = forum_vector_v3::stored(&ss58, 1, keys, false);
    (holder, ss58, stored)
}

fn login_body(holder: &HolderKeys, subject: &str, audience: &str, nonce: [u8; 16]) -> String {
    login_body_on(holder, subject, None, audience, nonce)
}

/// A login of `subject` from `device`, `None` for a holder that names none.
fn login_body_on(
    holder: &HolderKeys,
    subject: &str,
    device: Option<&warren_contract::dto::DeviceId>,
    audience: &str,
    nonce: [u8; 16],
) -> String {
    let login = sign_login(
        holder.login(),
        &LoginFields {
            kind: KeyHolder::Account,
            subject,
            device,
            audience,
            timestamp: unix_now(),
            nonce,
            client: "warren-app/1.2.0",
        },
        &[0x33; 32],
    )
    .expect("signs");
    serde_json::to_string(&login).expect("serializes")
}

fn login_request(body: String) -> Request<Body> {
    Request::post("/v2/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(body))
        .expect("request")
}

/// A request to `path` carrying `body` under `credential`.
fn session_post(
    credential: &SessionCredential,
    path: &str,
    body: &str,
    nonce: [u8; 16],
) -> Request<Body> {
    let headers = credential.sign_request("POST", path, body.as_bytes(), unix_now(), nonce);
    let mut request = Request::post(path).header("Content-Type", "application/json");
    for (name, value) in headers.headers() {
        request = request.header(name, value);
    }
    request.body(Body::from(body.to_owned())).expect("request")
}

fn registered_state(policy: V1Policy, stored: Option<StoredKeySet>) -> Arc<AppState> {
    let (_, ss58) = paid_signer();
    build_state(Setup {
        paid_ss58: Some(&ss58),
        key_sets: stored.map(|s| vec![(ss58.clone(), s)]).unwrap_or_default(),
        auth_v2: Some(AuthV2::with_secret(V3_SECRET, policy)),
        ..Setup::default()
    })
}

async fn log_in(app: &axum::Router, body: String) -> SessionCredential {
    let answer = send(app, login_request(body)).await;
    assert_eq!(answer.status, 200, "{}", answer.body_utf8);
    let grant: SessionGrant = serde_json::from_str(&answer.body_utf8).expect("a grant");
    assert_eq!(grant.audience, AUDIENCE_FORUM);
    assert!(grant.expires_at_unix_secs >= unix_now() + SESSION_TTL_SECS - 5);
    SessionCredential::from_grant(&grant, AUDIENCE_FORUM).expect("a credential")
}

#[tokio::test]
async fn a_registered_account_logs_in_and_its_session_approves_a_bound_forum_login() {
    let (holder, ss58, stored) = registered_account();
    let app = router(registered_state(V1Policy::PerAccount, Some(stored)));
    let session = log_in(&app, login_body(&holder, &ss58, AUDIENCE_FORUM, [0xc1; 16])).await;
    let browser = open_sso(&app, "n-v2-session", None).await;

    let approval = send(
        &app,
        session_post(
            &session,
            "/v1/forum/login",
            &bound_body(&browser.sid()),
            [0xc2; 16],
        ),
    )
    .await;

    assert_eq!(approval.status, 200, "{}", approval.body_utf8);
    let json: serde_json::Value = serde_json::from_str(&approval.body_utf8).expect("json");
    assert_eq!(json["status"], "approved");
    assert_eq!(
        json["handle"],
        paid_handle(),
        "the session is the same forum account the wallet signature was"
    );
    let code = completion_code(&approval);
    let confirm = send(
        &app,
        confirm_request(&browser.sid(), Some(&browser.cookie()), &code),
    )
    .await;
    assert_eq!(confirm.status, 200, "{}", confirm.body_utf8);
}

#[tokio::test]
async fn a_session_request_is_admitted_once() {
    let (holder, ss58, stored) = registered_account();
    let state = registered_state(V1Policy::PerAccount, Some(stored));
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);
    let session = log_in(&app, login_body(&holder, &ss58, AUDIENCE_FORUM, [0xc3; 16])).await;
    let request = || session_post(&session, "/v1/forum/unlink", "{}", [0xc4; 16]);

    let first = send(&app, request()).await;
    mark_linked(&state, &key);
    let replay = send(&app, request()).await;

    assert_eq!(first.status, 200, "{}", first.body_utf8);
    assert_eq!(first.body_utf8, r#"{"unlinked":true}"#);
    assert_eq!(replay.status, 401, "{}", replay.body_utf8);
}

#[tokio::test]
async fn a_session_past_its_expiry_or_unknown_is_answered_session_expired() {
    let (_, ss58, stored) = registered_account();
    let state = registered_state(V1Policy::PerAccount, Some(stored));
    let app = router(state.clone());
    let address = warren_contract::ss58::AccountAddress::decode(&ss58).expect("an address");
    let now = unix_now();
    let expired_at = now - 1;
    state
        .auth_v2
        .sessions
        .insert([0xe1; 16], &address, None, expired_at, now - 100)
        .expect("room");
    let expired = SessionCredential::from_grant(
        &grant_session(&V3_SECRET, AUDIENCE_FORUM, &[0xe1; 16], expired_at),
        AUDIENCE_FORUM,
    )
    .expect("a credential");
    let unknown = SessionCredential::from_grant(
        &grant_session(&V3_SECRET, AUDIENCE_FORUM, &[0xe2; 16], now + 600),
        AUDIENCE_FORUM,
    )
    .expect("a credential");

    for (name, credential) in [("expired", expired), ("unknown", unknown)] {
        let answer = send(
            &app,
            session_post(&credential, "/v1/forum/unlink", "{}", [0xe3; 16]),
        )
        .await;
        assert_eq!(answer.status, 401, "{name}");
        assert_eq!(answer.body_utf8, r#"{"error":"session_expired"}"#, "{name}");
    }
}

#[tokio::test]
async fn a_session_tagged_for_the_api_audience_is_refused_here() {
    let (holder, ss58, stored) = registered_account();
    let app = router(registered_state(V1Policy::PerAccount, Some(stored)));
    let session = log_in(&app, login_body(&holder, &ss58, AUDIENCE_FORUM, [0xc5; 16])).await;
    let ours = session.sign_request("POST", "/v1/forum/unlink", b"{}", unix_now(), [0xc6; 16]);
    let id: [u8; 16] = hex::decode(&ours.session_id_hex)
        .expect("hex")
        .try_into()
        .expect("16 bytes");
    let api = SessionCredential::from_grant(
        &grant_session(
            &V3_SECRET,
            AUDIENCE_API,
            &id,
            session.expires_at_unix_secs(),
        ),
        AUDIENCE_API,
    )
    .expect("a credential");

    let answer = send(
        &app,
        session_post(&api, "/v1/forum/unlink", "{}", [0xc7; 16]),
    )
    .await;

    assert_eq!(answer.status, 401);
    assert_ne!(
        answer.body_utf8, r#"{"error":"session_expired"}"#,
        "a foreign tag is not an expiry the client could cure by logging in"
    );
}

#[tokio::test]
async fn a_registered_account_is_refused_v1_and_its_browser_is_told_to_update() {
    let (_, _, stored) = registered_account();
    let app = router(registered_state(V1Policy::PerAccount, Some(stored)));
    let browser = open_sso(&app, "n-v1-registered", None).await;
    let (key, _) = paid_signer();

    let answer = send(&app, signed_bound_login(&key, &browser.sid(), [0xc8; 16])).await;

    assert_eq!(answer.status, 401);
    assert_eq!(answer.body_utf8, r#"{"error":"update_required"}"#);
    let state = send(
        &app,
        status_request(&browser.sid(), browser.cookie.as_deref()),
    )
    .await;
    assert_eq!(
        state.body_utf8,
        r#"{"reason":"app_update_required","status":"cancelled"}"#
    );
}

#[tokio::test]
async fn a_registered_account_is_refused_v1_on_every_signed_route() {
    let (_, _, stored) = registered_account();
    let state = registered_state(V1Policy::PerAccount, Some(stored));
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);

    let answer = send(
        &app,
        signed_post(&key, "/v1/forum/unlink", "{}", unix_now(), [0xc9; 16]),
    )
    .await;

    assert_eq!(answer.status, 401);
    assert_eq!(answer.body_utf8, r#"{"error":"update_required"}"#);
    assert!(is_linked(&state, &key), "nothing was acted on");
}

#[tokio::test]
async fn the_v1_policy_rolls_back_to_accept_all_and_forward_to_refuse_all() {
    let (_, _, stored) = registered_account();
    let (key, _) = paid_signer();
    let accept = registered_state(V1Policy::AcceptAll, Some(stored));
    let accept_app = router(accept.clone());
    let browser = open_sso(&accept_app, "n-v1-accept-all", None).await;
    let accepted = send(
        &accept_app,
        signed_bound_login(&key, &browser.sid(), [0xca; 16]),
    )
    .await;
    assert_eq!(
        accepted.status, 200,
        "the rollback accepts /v1 from a registered account: {}",
        accepted.body_utf8
    );

    let (_, _, mut moved) = registered_account();
    moved.closed = true;
    let moved_app = router(registered_state(V1Policy::AcceptAll, Some(moved)));
    let browser = open_sso(&moved_app, "n-v1-moved", None).await;
    let refused = send(
        &moved_app,
        signed_bound_login(&key, &browser.sid(), [0xcc; 16]),
    )
    .await;
    assert_eq!(
        (refused.status, refused.body_utf8.as_str()),
        (401, r#"{"error":"account_closed"}"#),
        "a moved account is refused even under the rollback"
    );

    let refuse = registered_state(V1Policy::RefuseAll, None);
    let refuse_app = router(refuse.clone());
    mark_linked(&refuse, &key);
    let refused = send(
        &refuse_app,
        signed_post(&key, "/v1/forum/unlink", "{}", unix_now(), [0xcb; 16]),
    )
    .await;
    assert_eq!(refused.status, 401);
    assert_eq!(
        refused.body_utf8, r#"{"error":"update_required"}"#,
        "refuse_all refuses /v1 from an account that never registered"
    );
}

#[tokio::test]
async fn a_login_is_refused_unregistered_closed_replayed_or_for_another_audience() {
    let (holder, ss58, stored) = registered_account();
    let unregistered = router(registered_state(V1Policy::PerAccount, None));
    let answer = send(
        &unregistered,
        login_request(login_body(&holder, &ss58, AUDIENCE_FORUM, [0xd1; 16])),
    )
    .await;
    assert_eq!(
        (answer.status, answer.body_utf8.as_str()),
        (401, r#"{"error":"not_registered"}"#)
    );

    let mut closed = stored.clone();
    closed.closed = true;
    let closed_app = router(registered_state(V1Policy::PerAccount, Some(closed)));
    let answer = send(
        &closed_app,
        login_request(login_body(&holder, &ss58, AUDIENCE_FORUM, [0xd2; 16])),
    )
    .await;
    assert_eq!(
        (answer.status, answer.body_utf8.as_str()),
        (401, r#"{"error":"account_closed"}"#)
    );
    let stranger = HolderKeys::derive(
        KeyHolder::Account,
        &warrenguard_suite::signature::HolderSeed::from_bytes([0x25; 32]),
    )
    .expect("a key");
    let probe = send(
        &closed_app,
        login_request(login_body(&stranger, &ss58, AUDIENCE_FORUM, [0xd6; 16])),
    )
    .await;
    assert_eq!(probe.status, 401);
    assert_ne!(
        probe.body_utf8, r#"{"error":"account_closed"}"#,
        "only the account's own key learns that it moved"
    );

    let app = router(registered_state(V1Policy::PerAccount, Some(stored)));
    let body = login_body(&holder, &ss58, AUDIENCE_FORUM, [0xd3; 16]);
    let first = send(&app, login_request(body.clone())).await;
    let replay = send(&app, login_request(body)).await;
    assert_eq!(first.status, 200, "{}", first.body_utf8);
    assert_eq!(replay.status, 401, "a login nonce is spent once");

    let api = send(
        &app,
        login_request(login_body(&holder, &ss58, AUDIENCE_API, [0xd4; 16])),
    )
    .await;
    assert_eq!(api.status, 401, "a login for warren-api is refused here");

    let forged = send(
        &app,
        login_request(login_body(
            &HolderKeys::derive(
                KeyHolder::Account,
                &warrenguard_suite::signature::HolderSeed::from_bytes([0x23; 32]),
            )
            .expect("another key"),
            &ss58,
            AUDIENCE_FORUM,
            [0xd5; 16],
        )),
    )
    .await;
    assert_eq!(
        forged.status, 401,
        "a login signed by a key the account did not register is refused"
    );
}

#[tokio::test]
async fn logins_naming_one_account_read_its_key_set_once_per_window() {
    let (holder, ss58, stored) = registered_account();
    let state = registered_state(V1Policy::PerAccount, Some(stored));
    let app = router(state.clone());
    let before = memory(&state).warren_db.queries();

    for nonce in [[0xf1; 16], [0xf2; 16], [0xf3; 16]] {
        log_in(&app, login_body(&holder, &ss58, AUDIENCE_FORUM, nonce)).await;
    }

    assert_eq!(memory(&state).warren_db.queries() - before, 1);
}

#[tokio::test]
async fn junk_logins_naming_an_account_never_lock_it_out() {
    let (holder, ss58, stored) = registered_account();
    let app = router(registered_state(V1Policy::PerAccount, Some(stored)));
    let stranger = HolderKeys::derive(
        KeyHolder::Account,
        &warrenguard_suite::signature::HolderSeed::from_bytes([0x24; 32]),
    )
    .expect("a key");
    for i in 0..40u8 {
        let junk = send(
            &app,
            login_request(login_body(&stranger, &ss58, AUDIENCE_FORUM, [i; 16])),
        )
        .await;
        assert_eq!(junk.status, 401, "junk login {i}");
    }

    log_in(&app, login_body(&holder, &ss58, AUDIENCE_FORUM, [0xf4; 16])).await;
}

#[tokio::test]
async fn a_stored_key_set_this_build_cannot_decode_is_a_server_failure() {
    let (holder, ss58, mut stored) = registered_account();
    stored.statement = vec![0xff; 8];
    let app = router(registered_state(V1Policy::PerAccount, Some(stored)));

    let answer = send(
        &app,
        login_request(login_body(&holder, &ss58, AUDIENCE_FORUM, [0xf5; 16])),
    )
    .await;

    assert_eq!(answer.status, 502, "{}", answer.body_utf8);
}

#[tokio::test]
async fn a_wallet_signature_is_refused_while_the_key_sets_cannot_be_read() {
    let (_, _, stored) = registered_account();
    let state = registered_state(V1Policy::PerAccount, Some(stored));
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);
    memory(&state).warren_db.set_down(true);

    let answer = send(
        &app,
        signed_post(&key, "/v1/forum/unlink", "{}", unix_now(), [0xf6; 16]),
    )
    .await;

    assert_eq!(
        (answer.status, answer.body_utf8.as_str()),
        (502, "forum backend error"),
        "a /v1 signature whose account cannot be checked for hybrid-only is not admitted"
    );
    assert_eq!(
        memory(&state)
            .links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1,
        "nothing was unlinked"
    );
}

#[tokio::test]
async fn a_session_of_an_account_that_moved_is_refused_at_its_next_use() {
    let (holder, ss58, stored) = registered_account();
    let state = registered_state(V1Policy::PerAccount, Some(stored));
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);
    let session = log_in(&app, login_body(&holder, &ss58, AUDIENCE_FORUM, [0xd1; 16])).await;
    memory(&state)
        .key_sets
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_mut(&ss58)
        .expect("the registered set")
        .closed = true;

    let answer = send(
        &app,
        session_post(&session, "/v1/forum/unlink", "{}", [0xd2; 16]),
    )
    .await;

    assert_eq!(
        (answer.status, answer.body_utf8.as_str()),
        (401, r#"{"error":"account_closed"}"#)
    );
}

#[tokio::test]
async fn a_session_of_a_revoked_device_is_refused_at_its_next_use() {
    let (holder, ss58, stored) = registered_account();
    let state = registered_state(V1Policy::PerAccount, Some(stored));
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);
    let device = warren_contract::dto::DeviceId::from_bytes([0xd3; 16]);
    let sibling = warren_contract::dto::DeviceId::from_bytes([0xd4; 16]);
    let revoked = log_in(
        &app,
        login_body_on(&holder, &ss58, Some(&device), AUDIENCE_FORUM, [0xd5; 16]),
    )
    .await;
    let kept = log_in(
        &app,
        login_body_on(&holder, &ss58, Some(&sibling), AUDIENCE_FORUM, [0xd6; 16]),
    )
    .await;
    memory(&state)
        .revoked_devices
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(device);

    let refused = send(
        &app,
        session_post(&revoked, "/v1/forum/unlink", "{}", [0xd7; 16]),
    )
    .await;
    let served = send(
        &app,
        session_post(&kept, "/v1/forum/unlink", "{}", [0xd8; 16]),
    )
    .await;

    assert_eq!(
        (refused.status, refused.body_utf8.as_str()),
        (401, r#"{"error":"session_expired"}"#)
    );
    assert_eq!(served.status, 200, "{}", served.body_utf8);
}

#[tokio::test]
async fn a_session_is_refused_while_the_warren_database_is_down() {
    let (holder, ss58, stored) = registered_account();
    let state = registered_state(V1Policy::PerAccount, Some(stored));
    let app = router(state.clone());
    let (key, _) = paid_signer();
    mark_linked(&state, &key);
    let session = log_in(&app, login_body(&holder, &ss58, AUDIENCE_FORUM, [0xd9; 16])).await;
    memory(&state).warren_db.set_down(true);

    let answer = send(
        &app,
        session_post(&session, "/v1/forum/unlink", "{}", [0xda; 16]),
    )
    .await;

    assert_eq!(
        (answer.status, answer.body_utf8.as_str()),
        (502, "forum backend error"),
        "a session whose account and device cannot be checked is not admitted"
    );
}
