//! HTTP surface. Handlers stay thin: all decision logic lives in the tested
//! core modules (`discourse`, `verify`, `sessions`, `handle`, `store`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use sqlx::PgPool;
use subtle::ConstantTimeEq as _;

use warren_contract::account_keys::KeyHolder;
use warren_contract::auth::{HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP};
use warren_contract::auth_v2::{HEADER_SESSION, HEADER_TAG};

use crate::attach::{self, AttachKind, AttachStatus, AttachStore};
use crate::auth_v2::{AuthV2, LoginRefusal, PendingLogin, SessionHeaders, V1Policy};
use crate::discourse::{self, SsoUser};
use crate::error::AuthError;
use crate::forum_api::{self, ForumApi};
use crate::gate::GateBusy;
use crate::nonces::NonceStore;
use crate::report_login::{PENDING_TTL_SECS, REPORT_LOGIN_COOKIE, ReportLogin, ReportLoginStore};
use crate::sessions::{
    Approach, BrowserKey, BrowserSecret, CancelReason, CompletionCode, ConfirmOutcome, Consumed,
    SESSION_TTL_SECS, SessionStatus, SessionStore,
};
use crate::store::StaffLookupError;
use crate::ticket::TicketKey;
use crate::verify::{Admitted, Scheme, SignedHeaders, VerifiedRequest, verify_signed_request};
use crate::{handle, pages, store};

/// Shared application state.
pub struct AppState {
    /// HMAC secret shared with Discourse (`discourse_connect_secret`).
    pub connect_secret: Vec<u8>,
    /// Keyed-derivation secret for pairwise handles.
    pub handle_secret: Vec<u8>,
    /// Public host of this service, embedded in deep links.
    pub public_host: String,
    /// Bearer token for the internal support-lookup endpoints. When empty,
    /// those endpoints are disabled.
    pub internal_token: String,
    /// Forum staff allowlist, from `WARREN_ADMIN_PUBKEYS`.
    pub admins: crate::admins::Allowlist,
    /// `forum_auth` database.
    pub forum_pool: PgPool,
    /// Warren API database, read-only role (subscription check).
    pub warren_pool: PgPool,
    /// The admission seam over the two pools above: subscription standing,
    /// link upsert and digest slot, shared by the login and the in-app
    /// report so the two can never apply different gates.
    pub identity: store::IdentityStore,
    /// Discourse's own database, read-only role. `None` disables the
    /// broadcast activity digest (503 on its endpoint); everything else
    /// keeps working.
    pub discourse_pool: Option<PgPool>,
    /// Discourse's own database again, through a role whose only privilege is
    /// `UPDATE (seen_notification_id) ON users`. Separate from the pool above
    /// so the count and the panel keep reading through a role that cannot
    /// write at all. `None` disables marking the list seen (503) and nothing
    /// else.
    pub seen_pool: Option<PgPool>,
    /// Content-derived generation of the published digest.
    pub digest_generation: crate::digest::GenerationStamp,
    /// Pending browser logins.
    pub sessions: SessionStore,
    /// Whether an approval in the form that predates the completion code is
    /// still accepted, from `WARREN_CONNECT_LEGACY_APPROVAL`.
    pub legacy_approval: LegacyApproval,
    /// Anti-replay registry.
    pub nonces: NonceStore,
    /// Authentication `/v2`: the session secret, the granted sessions and
    /// whether `/v1` is still accepted.
    pub auth_v2: AuthV2,
    /// Bounds on the reads the signed routes make before they decide.
    pub gates: crate::gate::Gates,
    /// Pending attach-logs sessions.
    pub attach: AttachStore,
    /// Discourse admin API client; `None` disables the attach-logs feature.
    pub forum_api: Option<ForumApi>,
    /// Guest help intake; `None` disables the intake endpoint (503).
    pub intake: Option<IntakeState>,
    /// In-app bug reports; `None` disables the report endpoint (503).
    pub report: Option<ReportState>,
    /// The DSA notice form; `None` answers 503 with the legal address.
    pub notice: Option<NoticeState>,
}

/// Whether `POST /v1/forum/login` still accepts the approval form that
/// predates the completion code (`WARREN_CONNECT_LEGACY_APPROVAL`).
///
/// That form carries no code, so the browser holding the cookie completes the
/// login on its own, which is exactly the relayed-approval shape the code
/// closes. `Allow` exists for the weeks the apps that predate the code are
/// still installed, and even then it never admits a staff wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LegacyApproval {
    /// Refuse every legacy approval.
    #[default]
    Deny,
    /// Accept a legacy approval from a wallet that is not staff.
    Allow,
}

impl LegacyApproval {
    /// Reads the setting. Unset or empty is [`Self::Deny`].
    ///
    /// # Errors
    /// [`LegacyApprovalError`] for anything but `allow` or `deny`, so a typo
    /// fails the start instead of silently picking one of the two.
    pub fn parse(raw: Option<&str>) -> Result<Self, LegacyApprovalError> {
        match raw.map(str::trim) {
            None | Some("" | "deny") => Ok(Self::Deny),
            Some("allow") => Ok(Self::Allow),
            Some(_) => Err(LegacyApprovalError),
        }
    }
}

/// `WARREN_CONNECT_LEGACY_APPROVAL` holds something other than `allow` or
/// `deny`.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("WARREN_CONNECT_LEGACY_APPROVAL must be `allow` or `deny`")]
pub struct LegacyApprovalError;

/// The cookie that binds a login to the browser that opened it. The
/// `__Host-` prefix makes a browser refuse it unless it is `Secure`,
/// host-only and `Path=/`, so no sibling subdomain can plant or overwrite it.
pub const LOGIN_COOKIE: &str = "__Host-warren_login";

/// The cookie that binds a topic attach session to the browser that opened
/// its page, under the same `__Host-` guarantee as [`LOGIN_COOKIE`].
pub const ATTACH_COOKIE: &str = "__Host-warren_attach";

/// What a request presented under one of the binding cookies.
enum PresentedCookie {
    /// No such cookie: the app, or a browser that never opened such a page.
    Absent,
    /// A cookie of the shape this service mints.
    Secret(BrowserSecret),
    /// A cookie of that name and any other shape, which binds nothing.
    Malformed,
}

fn presented_cookie(headers: &HeaderMap, cookie: &str) -> PresentedCookie {
    let mut named = false;
    for value in headers.get_all(axum::http::header::COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for pair in value.split(';') {
            let Some((name, raw)) = pair.trim().split_once('=') else {
                continue;
            };
            if name == cookie {
                if let Some(secret) = BrowserSecret::parse(raw) {
                    return PresentedCookie::Secret(secret);
                }
                named = true;
            }
        }
    }
    if named {
        PresentedCookie::Malformed
    } else {
        PresentedCookie::Absent
    }
}

/// The browser a browser-side login call comes from. Anything short of a
/// well-formed login cookie is refused the way a stranger's cookie is.
fn browser_key(headers: &HeaderMap) -> Result<BrowserKey, AuthError> {
    match presented_cookie(headers, LOGIN_COOKIE) {
        PresentedCookie::Secret(secret) => Ok(secret.key()),
        PresentedCookie::Absent | PresentedCookie::Malformed => Err(AuthError::BrowserMismatch),
    }
}

/// The secret a browser already holds under `cookie`, or a fresh one. A
/// browser keeps one secret across the pages it opens, so a refresh and a
/// second tab stay bound to the session they already have.
fn held_or_fresh_secret(headers: &HeaderMap, cookie: &str) -> BrowserSecret {
    match presented_cookie(headers, cookie) {
        PresentedCookie::Secret(secret) => secret,
        PresentedCookie::Absent | PresentedCookie::Malformed => BrowserSecret::generate(),
    }
}

/// `Set-Cookie` for a binding cookie. `Lax` keeps it on the top-level
/// navigation from the forum and off every cross-site subrequest; `HttpOnly`
/// keeps it away from any script, the page's own included. It lives as long
/// as the session it binds.
fn binding_cookie_header(
    cookie: &str,
    secret: &BrowserSecret,
    max_age_secs: u64,
) -> axum::http::HeaderValue {
    format!(
        "{cookie}={}; Max-Age={max_age_secs}; Path=/; Secure; HttpOnly; SameSite=Lax",
        secret.as_str()
    )
    .parse()
    .expect("the cookie is ASCII by construction")
}

/// `Set-Cookie` that removes a binding cookie, with the attributes it was set
/// with, which a browser needs to match it.
fn cleared_cookie_header(cookie: &str) -> axum::http::HeaderValue {
    format!("{cookie}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax")
        .parse()
        .expect("the cookie is ASCII by construction")
}

/// Everything the in-app report endpoint needs; absent = feature disabled.
pub struct ReportState {
    /// Discourse client on an all-users key scoped to topic writes, acting as
    /// the reporter per request (`ForumApi::as_user`), so the topic is owned
    /// by the wallet's own account. The log delivery keeps using the system
    /// client in [`AppState::forum_api`].
    pub topic_api: ForumApi,
    /// Category the reports are created in (the forum's bug-reports category).
    pub category_id: u64,
    /// Per-wallet + global sliding-window limiter, keyed by the keyed forum
    /// id: a signed route must never see a client IP, so the wallet is the
    /// only per-identity budget it can have.
    pub limiter: crate::intake::RateLimiter<String>,
    /// Budget of failed log decodes, same key. A payload that does not
    /// decode creates no topic and hands its topic slot back; this is what
    /// bounds the gunzip work such a wallet can still buy.
    pub decode_failures: crate::intake::RateLimiter<String>,
    /// Per-wallet + global budget of `POST /v1/forum/report/logs`, same key,
    /// separate from [`Self::limiter`] so sending logs to a report never
    /// spends the budget of opening one.
    pub logs_limiter: crate::intake::RateLimiter<String>,
    /// The one-shot browser sign-ins the reports hand out.
    pub logins: ReportLoginStore,
}

/// Everything the guest intake endpoint needs; absent = feature disabled.
pub struct IntakeState {
    /// Discourse client acting as the low-privilege intake bot user.
    pub api: ForumApi,
    /// Category the guest topics are created in.
    pub category_id: u64,
    /// Per-IP + global sliding-window limiter (front line; the bot user's own
    /// Discourse rate limits are the second, server-side circuit breaker).
    pub limiter: crate::intake::RateLimiter,
    /// Budget of the follow-up route, deliberately separate from the one
    /// above: a spam wave of new reports must not lock a reporter out of the
    /// conversation they already started, and a follow-up is a legitimately
    /// repeated action where opening a report is not.
    pub reply_limiter: crate::intake::RateLimiter,
    /// Issues and verifies the follow-up codes.
    pub ticket: TicketKey,
}

/// Everything the DSA notice form needs; absent = the form answers 503.
pub struct NoticeState {
    /// Discourse client whose staff group is the notice inbox.
    pub api: ForumApi,
    /// Per-IP + global sliding-window limiter, the intake's.
    pub limiter: crate::intake::RateLimiter,
}

fn now_unix() -> u64 {
    // Truncation is fine until year 292 billion.
    chrono::Utc::now().timestamp().max(0) as u64
}

use crate::store::error_kind as sqlx_error_kind;

/// Forum access policy. A login is allowed when the wallet has paid for Warren
/// at least once (the anti-sybil paywall: a free wallet is unlimited and there
/// is no email/IP to throttle) OR the wallet is staff. Admins are operators,
/// not necessarily paying customers, so the paywall must never lock them out of
/// their own forum.
fn login_allowed(ever_paid: bool, is_admin: bool) -> bool {
    ever_paid || is_admin
}

/// Whether this login may assert staff to Discourse: an allowlisted wallet,
/// approving in the bound form, on the same-device id. The bound form means
/// the browser completing it had to present the code this approval returned,
/// so the claim reaches only the browser the wallet approved.
///
/// The allowlist is a bootstrap floor, and Discourse keeps a grant it already
/// holds because an ordinary login omits the field entirely. So withholding
/// the claim on a cross-device approval costs an operator nothing: signing in
/// from their phone still logs them in, still passes the paywall, and still
/// finds them admin on the forum. What it removes is the ability to MINT staff
/// through a link somebody else relayed to them.
fn staff_claim(is_admin: bool, approach: Approach, form: LoginForm) -> bool {
    is_admin && approach == Approach::SameDevice && form == LoginForm::Bound
}

/// Content-Security-Policy of the server-rendered pages.
///
/// `default-src 'none'` is affordable because the pages are self-contained by
/// design: no web font, no CDN, the QR is an inline SVG element. What is left
/// is exactly the style block, the poll script and the poll itself, so the
/// style and the script are admitted by a per-response nonce rather than by
/// `'unsafe-inline'`. `frame-ancestors 'none'` is the load-bearing one: it
/// stops the approval page being wrapped in a page of somebody else's making.
fn content_security_policy(nonce: &str) -> String {
    format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; \
         connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; \
         frame-ancestors 'none'"
    )
}

/// Content-Security-Policy of the notice form pages: no script at all, and
/// the one form may post to this origin only. The other pages keep
/// `form-action 'none'` because none of them carries a form.
fn notice_security_policy(nonce: &str) -> String {
    format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; base-uri 'none'; \
         form-action 'self'; frame-ancestors 'none'"
    )
}

/// A per-response CSP nonce: 16 bytes of OS entropy, hex.
fn csp_nonce() -> String {
    use rand::RngCore as _;
    let mut raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

/// Renders an HTML page and serves it with its own CSP.
///
/// `cacheable` is false for anything carrying a session id: the approval and
/// attach pages put theirs in the markup, and a stored copy would leave that
/// capability in the browser cache after the login is over.
fn html_page(render: impl FnOnce(&str) -> String, cacheable: bool) -> Response {
    html_page_with(render, cacheable, content_security_policy)
}

/// [`html_page`] under another policy.
fn html_page_with(
    render: impl FnOnce(&str) -> String,
    cacheable: bool,
    policy: fn(&str) -> String,
) -> Response {
    let nonce = csp_nonce();
    let body = render(&nonce);
    let mut response = Html(body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        policy(&nonce)
            .parse()
            .expect("the policy is ASCII by construction"),
    );
    if !cacheable {
        headers.insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
    }
    response
}

/// Headers every response carries, HTML or JSON.
///
/// `X-Frame-Options` duplicates the CSP `frame-ancestors` for browsers that
/// predate it. HSTS is emitted here rather than only at the edge so it
/// survives an edge config that drifts; a browser ignores it over plain HTTP,
/// so a local run is unaffected.
async fn base_security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("strict-transport-security", "max-age=31536000"),
    ] {
        headers.insert(name, axum::http::HeaderValue::from_static(value));
    }
    response
}

/// The only browser origin allowed to call the attach session API (the forum
/// theme's composer integration).
const ATTACH_CORS_ORIGIN: &str = crate::FORUM_PUBLIC_URL;

/// CORS for the attach session endpoints, scoped to the forum origin only.
/// Handles the OPTIONS preflight itself. A predicate (not `exact`) so a
/// foreign origin receives NO allow-origin header at all.
fn attach_cors() -> tower_http::cors::CorsLayer {
    tower_http::cors::CorsLayer::new()
        .allow_origin(tower_http::cors::AllowOrigin::predicate(|origin, _| {
            origin.as_bytes() == ATTACH_CORS_ORIGIN.as_bytes()
        }))
        .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
        .allow_headers([axum::http::header::CONTENT_TYPE])
}

/// The only browser origins allowed to call the guest intake endpoint. Today
/// exactly one of them has a form: `warren.ro/aide`. The checkout only links
/// to that page, so its grant covers a form that does not exist yet; keep it
/// only as long as that is the plan. `beta.warren.ro` is deliberately absent:
/// the beta build redirects `/aide` to its landing and points explorers at
/// the main site's form, so granting it would be a dead entry. Adding `/aide`
/// to the website's `BETA_ALLOWED` means adding the beta origin here in the
/// same change, or the form there is CORS-dead on arrival.
const INTAKE_CORS_ORIGINS: [&str; 2] = ["https://warren.ro", "https://checkout.warrenbrowse.com"];

/// CORS for the intake endpoint: exactly the two form origins, POST only.
/// A predicate (not a list) so a foreign origin receives NO allow-origin
/// header at all; the matching origin is echoed back by tower-http.
fn intake_cors() -> tower_http::cors::CorsLayer {
    tower_http::cors::CorsLayer::new()
        .allow_origin(tower_http::cors::AllowOrigin::predicate(|origin, _| {
            INTAKE_CORS_ORIGINS
                .iter()
                .any(|o| origin.as_bytes() == o.as_bytes())
        }))
        .allow_methods([axum::http::Method::POST])
        .allow_headers([axum::http::header::CONTENT_TYPE])
}

/// Builds the router.
pub fn router(state: Arc<AppState>) -> axum::Router {
    // The attach session API is called by fetch() from the forum theme, so
    // exactly these routes carry the forum-origin CORS layer.
    let attach_api = axum::Router::new()
        .route("/v1/attach/new", post(attach_new))
        .route("/v1/attach/{sid}/meta", get(attach_meta))
        .route("/v1/attach/{sid}/bind", post(attach_bind))
        .route("/v1/attach/{sid}/status", get(attach_status))
        .route("/v1/attach/{sid}/cancel", post(attach_cancel))
        .layer(attach_cors());
    // The intake endpoints are called by fetch() from the public help forms.
    // No DefaultBodyLimit layer on purpose: the body cap is applied inside
    // the handlers, AFTER the rate limiter, so a flood cannot make this
    // service buffer megabytes per request for free (see `guest_body`).
    let intake_api = axum::Router::new()
        .route("/v1/help/intake", post(help_intake))
        .route("/v1/help/reply", post(help_reply))
        .layer(intake_cors());
    axum::Router::new()
        .route("/sso", get(sso_entry))
        .route(
            "/v1/forum/login",
            // The body is `{"sid":"<32 hex>"}` and it is now parsed BEFORE the
            // signature verifies (the clock-skew cancel), so the cap is stated
            // rather than inherited (repo rule: every route with a body).
            post(forum_login).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v2/auth/login",
            // The body is a login whose composite signature set runs to a few
            // kilobytes of hex: well under 16 KiB, stated per the repo rule.
            post(auth_login).layer(axum::extract::DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/v1/session/{sid}/status", get(session_status))
        .route("/v1/session/{sid}/cancel", post(session_cancel))
        .route(
            "/v1/session/{sid}/confirm",
            // The body is `{"code":"<6 digits>"}`.
            post(session_confirm).layer(axum::extract::DefaultBodyLimit::max(256)),
        )
        .route("/v1/session/{sid}/complete", get(session_complete))
        .route("/handoff", get(handoff))
        .route("/report-login", get(report_login_page))
        .route(
            "/v1/report-login",
            // The body is `{"token":"<43 chars>"}`.
            post(report_login_redeem).layer(axum::extract::DefaultBodyLimit::max(256)),
        )
        .route("/attach", get(attach_entry))
        .route(
            "/v1/forum/attach-logs",
            // Explicit, because axum's DEFAULT is 2 MiB and that silently was
            // the real ceiling on report size: the documented base64 cap sat
            // just under it by luck, and raising the cap alone would have
            // changed nothing. Must stay above MAX_LOG_GZ_B64_CHARS.
            post(forum_attach_logs).layer(axum::extract::DefaultBodyLimit::max(20 * 1024 * 1024)),
        )
        .route(
            "/v1/forum/report",
            // Same figure and same reason as attach-logs: the report carries
            // the same base64 gzip field, and the layer has to sit above
            // MAX_LOG_GZ_B64_CHARS or it, not the constant, is the ceiling.
            post(forum_report).layer(axum::extract::DefaultBodyLimit::max(20 * 1024 * 1024)),
        )
        .route(
            "/v1/forum/report/logs",
            // Same figure and same reason again: the same base64 gzip field.
            post(forum_report_logs).layer(axum::extract::DefaultBodyLimit::max(20 * 1024 * 1024)),
        )
        .route(
            "/v1/forum/notifications",
            // Explicit, per the repo rule: the signed body is an empty JSON
            // object and nothing here ever grows, so the cap is tight rather
            // than inherited from axum's silent 2 MiB default.
            post(forum_notifications).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/forum/notifications/seen",
            post(forum_notifications_seen).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/forum/unlink",
            // The signed body is an empty JSON object.
            post(forum_unlink).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .merge(attach_api)
        .merge(intake_api)
        .route("/transparency", get(transparency))
        // The POST takes a raw `Request` and caps the body itself, after the
        // limiter, like the intake (`notice::MAX_NOTICE_BODY`).
        .route("/notice", get(notice_form).post(notice_submit))
        .route("/internal/by-pubkey/{ss58}", get(lookup_by_pubkey))
        .route("/internal/by-handle/{username}", get(lookup_by_handle))
        .route("/internal/forum/digest", get(forum_digest))
        .route("/healthz", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(base_security_headers))
        .with_state(state)
}

#[derive(Deserialize)]
struct SsoParams {
    sso: String,
    sig: String,
}

async fn sso_entry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<SsoParams>,
) -> Result<Response, AuthError> {
    let incoming = discourse::verify_incoming(
        &params.sso,
        &params.sig,
        &state.connect_secret,
        crate::FORUM_PUBLIC_URL,
    )?;
    if let Some(completed) = complete_report_login(&state, &headers, &incoming) {
        return Ok(completed);
    }
    let lang = crate::i18n::Lang::from_accept_language(accept_language(&headers));
    let secret = held_or_fresh_secret(&headers, LOGIN_COOKIE);
    let ids = match state.sessions.create(
        incoming.nonce,
        incoming.return_sso_url,
        &secret.key(),
        now_unix(),
    ) {
        Ok(ids) => ids,
        Err(AuthError::BrowserMismatch) => {
            let mut page = html_page(|nonce| pages::started_elsewhere_page(lang, nonce), false);
            *page.status_mut() = StatusCode::FORBIDDEN;
            return Ok(page);
        }
        Err(err) => return Err(err),
    };
    let mut page = html_page(
        |nonce| pages::approval_page(lang, &ids, &state.public_host, nonce),
        false,
    );
    page.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        binding_cookie_header(LOGIN_COOKIE, &secret, SESSION_TTL_SECS),
    );
    Ok(page)
}

/// The DiscourseConnect answer for a browser that carries a live report
/// sign-in, completed at once the way [`session_complete`] completes an
/// approved login, with the cookie cleared. `None` sends the browser down the
/// ordinary approval page: no cookie, a stranger's, or a spent one.
fn complete_report_login(
    state: &AppState,
    headers: &HeaderMap,
    incoming: &discourse::IncomingSso,
) -> Option<Response> {
    let report = state.report.as_ref()?;
    let PresentedCookie::Secret(secret) = presented_cookie(headers, REPORT_LOGIN_COOKIE) else {
        return None;
    };
    let login = report.logins.take_pending(&secret.key(), now_unix())?;
    let locale = login
        .locale
        .or_else(|| crate::i18n::preferred_locale_subtag(accept_language(headers)));
    let (sso, sig) = discourse::build_outgoing(
        &incoming.nonce,
        &login.user,
        locale.as_deref(),
        &state.connect_secret,
    );
    let url = format!(
        "{}?sso={}&sig={}",
        incoming.return_sso_url,
        urlencoding::encode(&sso),
        sig
    );
    let mut response = Redirect::to(&url).into_response();
    response.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        cleared_cookie_header(REPORT_LOGIN_COOKIE),
    );
    tracing::info!("report sign-in completed");
    Some(response)
}

/// Extracts the raw `User-Agent` header value, if present and valid UTF-8.
fn user_agent(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
}

/// Extracts the `Sec-CH-UA-Platform` client hint, if present and valid UTF-8.
/// It is consumed by the reader placement on the stack and reaches no log,
/// error or metric label, like the User-Agent next to it.
fn ua_platform(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("sec-ch-ua-platform")
        .and_then(|v| v.to_str().ok())
}

/// Extracts the raw `Accept-Language` header value, if present and valid UTF-8.
fn accept_language(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
}

#[derive(Deserialize)]
struct LoginBody {
    sid: String,
    /// `2` for a bound approval, absent in the form that predates the
    /// completion code. Part of the signed body, so a relay cannot strip it.
    #[serde(default)]
    login_version: Option<u32>,
}

/// The two approval forms `POST /v1/forum/login` knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginForm {
    /// `login_version: 2`: the answer carries a completion code the browser
    /// must present.
    Bound,
    /// No `login_version`: the apps that predate the completion code.
    Legacy,
}

impl LoginForm {
    /// # Errors
    /// [`AuthError::Payload`] for a version this service does not speak: a
    /// newer client is never silently served an older form.
    fn of(version: Option<u32>) -> Result<Self, AuthError> {
        match version {
            None => Ok(Self::Legacy),
            Some(2) => Ok(Self::Bound),
            Some(_) => Err(AuthError::Payload),
        }
    }

    fn token(self) -> &'static str {
        match self {
            Self::Bound => "bound",
            Self::Legacy => "legacy",
        }
    }
}

/// Why a legacy approval was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyRefusal {
    /// The deployment accepts no legacy approval.
    Disabled,
    /// The wallet is staff, or its staff status could not be read.
    Staff,
}

impl LegacyRefusal {
    fn token(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Staff => "staff",
        }
    }
}

/// The gate a legacy approval passes before anything is written for it.
///
/// # Errors
/// [`LegacyGate::Refused`] for a deployment or a wallet the legacy form is
/// closed to, [`LegacyGate::Unread`] when the wallet's staff status could not
/// be read this time.
async fn legacy_admission(
    state: &AppState,
    identity: &crate::verify::VerifiedIdentity,
) -> Result<(), LegacyGate> {
    if state.legacy_approval == LegacyApproval::Deny {
        return Err(LegacyGate::Refused(LegacyRefusal::Disabled));
    }
    // Read before the gate: the allowlist is memory, and a full gate must not
    // turn a final refusal into a retryable one.
    if state.admins.is_admin(&identity.pubkey_ss58) {
        return Err(LegacyGate::Refused(LegacyRefusal::Staff));
    }
    match state.gates.login.run(is_forum_staff(state, identity)).await {
        Ok(Ok(false)) => Ok(()),
        Ok(Ok(true)) => Err(LegacyGate::Refused(LegacyRefusal::Staff)),
        Ok(Err(err)) => {
            tracing::warn!(
                kind = sqlx_error_kind(&err),
                "forum staff status unreadable"
            );
            Err(LegacyGate::Unread)
        }
        Err(GateBusy) => Err(LegacyGate::Unread),
    }
}

/// What stops a legacy approval.
enum LegacyGate {
    /// For good: the session is cancelled and the page asks for an update.
    Refused(LegacyRefusal),
    /// The staff status could not be read. Nothing is known about the
    /// wallet, so the approval is answered with a retryable error and the
    /// session keeps waiting.
    Unread,
}

/// Staff for the legacy gate beyond the allowlist, which the caller reads
/// first: admin or moderator of the wallet's forum account. Discourse keeps
/// the grant of an account that is already staff whatever the login asserts,
/// so the allowlist alone would miss every operator promoted from the admin
/// UI.
///
/// A deployment with no Discourse database counts as staff: nobody's
/// standing can be read there, and a retry would not change that.
///
/// # Errors
/// The staff query's or the forum link read's error: nothing is known about
/// the wallet this time, and the caller answers a retryable error.
async fn is_forum_staff(
    state: &AppState,
    identity: &crate::verify::VerifiedIdentity,
) -> Result<bool, sqlx::Error> {
    let forum = handle::derive(&state.handle_secret, &identity.pubkey);
    match state.identity.forum_staff(&forum.username).await {
        Ok(Some(staff)) => Ok(staff),
        // No account under the derived handle. A wallet that never signed in
        // has none; one that did has an account under another name (renamed,
        // or suffixed at creation), whose standing this read cannot see.
        Ok(None) => state.identity.is_linked(&forum.external_id).await,
        Err(StaffLookupError::NotWired) => {
            tracing::warn!("no Discourse database for the staff status: treated as staff");
            Ok(true)
        }
        Err(StaffLookupError::Query(err)) => Err(err),
    }
}

/// Where the approving app sends its own browser after a same-device
/// approval. The session id and the code ride in the fragment, which no
/// browser sends to a server, so neither reaches an access log.
fn handoff_url(host: &str, sid: &str, code: &CompletionCode) -> String {
    format!("https://{host}/handoff#sid={sid}&code={}", code.as_str())
}

async fn forum_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let now = now_unix();
    let request = match authenticate(&state, &headers, "POST", "/v1/forum/login", &body, now) {
        Ok(request) => request,
        Err(err) => {
            if matches!(err, AuthError::Clock) {
                // Best effort: without this the browser polls "pending" until
                // the TTL and the user never learns their clock is the cause.
                // The signature is NOT verified at this point, and that is
                // acceptable for the same reason `session_cancel` below takes
                // no signature at all: the sid is a 128-bit capability held by
                // the browser and the app, and the only power here is picking
                // which of two benign messages that browser shows.
                if let Ok(login) = serde_json::from_slice::<LoginBody>(&body) {
                    state
                        .sessions
                        .cancel(&login.sid, CancelReason::ClockSkew, now);
                }
                // The drift is a duration, not an identifier: logging it is
                // what turns a 100%-failure day into a one-grep diagnosis
                // (2026-08-18 left no application-side trace at all).
                tracing::info!(
                    drift_secs = header_drift(&headers, now),
                    "forum login refused: client clock outside window"
                );
            } else {
                // Debug, not info: this route is public and unauthenticated,
                // so an info line per garbage request is a log amplifier.
                tracing::debug!(error = %err, "forum login auth refused");
            }
            return Err(err);
        }
    };
    let identity = &request.identity;

    let login: LoginBody = serde_json::from_slice(&body).map_err(|_| AuthError::Session)?;
    let form = LoginForm::of(login.login_version)?;

    // Only a login still waiting for its approval can take one, so refuse
    // here rather than after the lookup and the link upsert: a corrected
    // retry after a clock-skew cancel is the common shape, and so is a
    // wallet already holding its approved logins. The claim holds the login
    // until this handler returns or is dropped, so the reads below run once
    // however many approvals of it arrive together. The QR is read from a
    // second device, so no staff claim rides on it.
    let wallet = handle::derive(&state.handle_secret, &identity.pubkey);
    let (claim, approach) = state
        .sessions
        .claim_approval(&login.sid, &wallet.external_id, now)?;
    let primary_sid = claim.sid();
    if form == LoginForm::Legacy {
        match legacy_admission(&state, identity).await {
            Ok(()) => {}
            Err(LegacyGate::Refused(refusal)) => {
                // The browser page tells the user to update the app; the app
                // itself predates this answer and shows a generic failure.
                state
                    .sessions
                    .cancel(primary_sid, CancelReason::AppUpdateRequired, now);
                tracing::info!(
                    refusal = refusal.token(),
                    "forum login refused: legacy approval"
                );
                return Err(AuthError::AppUpdateRequired);
            }
            Err(LegacyGate::Unread) => return Err(AuthError::Forum),
        }
    }

    // The legacy refusal above and the paywall below end the session the
    // signed body names without taking a nonce: once ended, that session no
    // longer awaits an approval, so a replay stops at the check above, and
    // whoever holds the sid can end it anyway through the unsigned cancel.
    let door = Door::Login {
        session: primary_sid,
    };
    let admitted = match admit_forum_identity(&state, &request, door).await {
        Ok(admitted) => admitted,
        Err(AdmitError::NeverPaid) => {
            // Tell the browser so its approval page stops polling and explains why.
            state
                .sessions
                .cancel(&login.sid, CancelReason::SubscriptionRequired, now);
            return Err(AuthError::SubscriptionRequired);
        }
        Err(AdmitError::Nonce) => {
            tracing::info!("forum login refused: nonce not admitted");
            return Err(AuthError::Nonce);
        }
        Err(AdmitError::V1Refused(refusal)) => {
            // The approval page stops polling and tells the user to update
            // the app: for a registered account the updated app's session is
            // the only way this login completes, and a moved account signs in
            // under its new address from an updated app.
            state
                .sessions
                .cancel(primary_sid, CancelReason::AppUpdateRequired, now);
            tracing::info!(refusal = %refusal, "forum login refused: wallet signature");
            return Err(refusal);
        }
        Err(AdmitError::SessionEnded) => return Err(AuthError::Session),
        // Retryable, and the session keeps waiting for its approval: the
        // apps show a transient failure and sign again.
        Err(AdmitError::Unavailable) => return Err(AuthError::Forum),
    };

    // Kept before the payload moves `username` into the session: the approving
    // client gets its own handle back (see `login_approved_body`).
    let handle_for_client = admitted.forum.username.clone();
    let user = SsoUser {
        external_id: admitted.forum.external_id,
        username: admitted.forum.username,
        email: admitted.forum.email,
        member: admitted.status.ever_paid,
        subscriber: admitted.status.active,
        admin: staff_claim(admitted.admin, approach, form),
    };
    let body = match form {
        LoginForm::Bound => {
            let code = claim.approve_bound(&admitted.admission, user, now)?;
            let handoff = (approach == Approach::SameDevice)
                .then(|| handoff_url(&state.public_host, primary_sid, &code));
            bound_approved_body(
                &handle_for_client,
                admitted.notify_slot,
                &code,
                handoff.as_deref(),
            )
        }
        LoginForm::Legacy => {
            claim.approve_legacy(&admitted.admission, user, now)?;
            login_approved_body(&handle_for_client, admitted.notify_slot)
        }
    };

    tracing::info!(
        form = form.token(),
        cross_device = approach == Approach::CrossDevice,
        "forum login approved"
    );
    Ok((StatusCode::OK, Json(body)).into_response())
}

/// A wallet that passed the forum gate, with everything the two admitting
/// routes need afterwards.
struct AdmittedIdentity {
    /// The admission itself, which the writes past it ask for.
    admission: Admitted,
    /// The derived pairwise forum identity.
    forum: handle::ForumHandle,
    /// Subscription standing, which decides the Discourse groups.
    status: store::SubscriptionStatus,
    /// On the bootstrap staff allowlist.
    admin: bool,
    /// The digest slot, absent when the allocator had no room.
    notify_slot: Option<i32>,
}

/// Why an admission was refused. The callers map it: the login cancels the
/// browser session with a reason, the report answers the app directly.
enum AdmitError {
    /// Never paid and not staff: the anti-sybil paywall.
    NeverPaid,
    /// Past the paywall, the nonce was not admitted: a replay, or the replay
    /// store refused it.
    Nonce,
    /// Past the paywall, a `/v1` signature from an account that may no
    /// longer use one: [`AuthError::UpdateRequired`] or
    /// [`AuthError::AccountClosed`].
    V1Refused(AuthError),
    /// A database the admission reads or writes failed, or its gate is
    /// saturated. It says nothing about the wallet, so it ends no session and
    /// a retry can succeed.
    Unavailable,
    /// The login's session stopped waiting for an approval while this one
    /// waited for the gate.
    SessionEnded,
}

/// The route a paywall read comes through, which decides its bulkhead and
/// whether a recent "never paid" is answered from memory.
#[derive(Clone, Copy)]
enum Door<'a> {
    /// The browser login approving `session`.
    Login {
        /// Either id of the session the signed body names.
        session: &'a str,
    },
    /// The in-app report, which any signature can reach.
    Report,
}

/// The wallet's subscription standing, read through the bulkhead of `door`.
async fn paywall_standing(
    state: &AppState,
    identity: &crate::verify::VerifiedIdentity,
    door: Door<'_>,
) -> Result<store::SubscriptionStatus, AdmitError> {
    let read = async || {
        state
            .identity
            .subscription_status(&identity.pubkey_ss58)
            .await
            .map_err(|e| {
                // Log the sqlx error KIND only, never `%e` (a Postgres error
                // detail on the identity columns could echo a pubkey).
                tracing::error!(kind = ?sqlx_error_kind(&e), "subscription lookup failed");
                AdmitError::Unavailable
            })
    };
    match door {
        Door::Login { session } => state
            .gates
            .login
            .run(async {
                // A login that ended while this approval waited for the gate
                // reads nothing.
                if !state.sessions.awaits_approval(session, now_unix()) {
                    return Err(AdmitError::SessionEnded);
                }
                read().await
            })
            .await
            .map_err(|GateBusy| AdmitError::Unavailable)?,
        Door::Report => {
            let now = now_unix();
            if state.gates.never_paid.holds(&identity.pubkey, now) {
                return Ok(store::SubscriptionStatus::default());
            }
            let started = state.gates.never_paid.start_read();
            let status = state
                .gates
                .open
                .run(async {
                    // A repeat that waited behind the read answering it
                    // reads nothing.
                    if state.gates.never_paid.holds(&identity.pubkey, now_unix()) {
                        return Ok(None);
                    }
                    read().await.map(Some)
                })
                .await
                .map_err(|GateBusy| AdmitError::Unavailable)??;
            let Some(status) = status else {
                return Ok(store::SubscriptionStatus::default());
            };
            if !status.ever_paid {
                state
                    .gates
                    .never_paid
                    .record(identity.pubkey, started, now_unix());
            }
            Ok(status)
        }
    }
}

/// Whether the signer has a forum link, read in the open bulkhead, a recent
/// "no" answered from memory.
///
/// # Errors
/// [`AuthError::Forum`] when the link cannot be read or the gate is
/// saturated: retryable, and nothing about the wallet is known.
async fn forum_link(
    state: &AppState,
    identity: &crate::verify::VerifiedIdentity,
    forum: &handle::ForumHandle,
) -> Result<bool, AuthError> {
    if state.gates.unlinked.holds(&identity.pubkey, now_unix()) {
        return Ok(false);
    }
    let started = state.gates.unlinked.start_read();
    let read = async {
        // A repeat that waited behind the read answering it reads nothing.
        if state.gates.unlinked.holds(&identity.pubkey, now_unix()) {
            return Ok(None);
        }
        state.identity.is_linked(&forum.external_id).await.map(Some)
    };
    match state.gates.open.run(read).await {
        Ok(Ok(None)) => Ok(false),
        Ok(Ok(Some(linked))) => {
            if !linked {
                state
                    .gates
                    .unlinked
                    .record(identity.pubkey, started, now_unix());
            }
            Ok(linked)
        }
        Ok(Err(err)) => {
            tracing::error!(kind = sqlx_error_kind(&err), "forum link lookup failed");
            Err(AuthError::Forum)
        }
        Err(GateBusy) => Err(AuthError::Forum),
    }
}

/// The one admission path of a wallet-signed forum identity, shared by the
/// login and the in-app report: the ever-paid gate, the nonce, the link upsert
/// and the digest slot. Two routes with two copies of this block would be two
/// gates that can drift apart.
async fn admit_forum_identity(
    state: &AppState,
    request: &VerifiedRequest,
    door: Door<'_>,
) -> Result<AdmittedIdentity, AdmitError> {
    let identity = &request.identity;
    // Staff is an allowlist, independent of payment: admins are operators and
    // must not be locked out of their own forum by the paywall.
    let admin = state.admins.is_admin(&identity.pubkey_ss58);

    // Access control: a forum account requires having paid for Warren at least
    // once (a wallet is free to mint, so with no email/no IP, payment is the
    // only sybil cost) unless the wallet is staff. A lookup that fails admits
    // nothing and refuses nothing: read as "never paid", a flood that loads
    // the database would turn every paying user's sign-in into a
    // subscription refusal.
    let status = if admin {
        // No minted wallet is on the allowlist, so staff reads need no
        // bulkhead, and staff pass without their standing, which only
        // decides their groups: an outage is when operators need the forum.
        state
            .identity
            .subscription_status(&identity.pubkey_ss58)
            .await
            .unwrap_or_else(|e| {
                tracing::error!(
                    kind = ?sqlx_error_kind(&e),
                    "subscription lookup failed: staff admitted on the allowlist"
                );
                store::SubscriptionStatus::default()
            })
    } else {
        paywall_standing(state, identity, door).await?
    };
    if !login_allowed(status.ever_paid, admin) {
        tracing::info!("forum admission refused: never paid");
        return Err(AdmitError::NeverPaid);
    }
    let gate = match door {
        Door::Login { .. } => &state.gates.login,
        Door::Report => &state.gates.open,
    };
    let admission = admit_signed(state, request, gate)
        .await
        .map_err(|err| match err {
            refusal @ (AuthError::UpdateRequired | AuthError::AccountClosed) => {
                AdmitError::V1Refused(refusal)
            }
            AuthError::Forum => AdmitError::Unavailable,
            _ => AdmitError::Nonce,
        })?;

    let forum = handle::derive(&state.handle_secret, &identity.pubkey);
    state
        .identity
        .upsert_link(&admission, &forum.external_id, &forum.username)
        .await
        .map_err(|e| {
            // Never `%e` here: a unique-constraint violation puts the offending
            // pubkey/handle in the Postgres error detail. Log the kind only.
            tracing::error!(kind = ?sqlx_error_kind(&e), "link upsert failed");
            AdmitError::Unavailable
        })?;
    // Called only once the link is written: a link read that started before
    // it is then kept from recording the stale "no".
    state.gates.unlinked.forget(&identity.pubkey);

    // Best effort: an admission that cannot get a digest slot is still an
    // admission. The device simply shows no forum badge until the next one.
    let notify_slot = match state
        .identity
        .assign_notify_slot(&admission, &forum.external_id)
        .await
    {
        Ok(slot) => slot,
        Err(e) => {
            tracing::error!(kind = ?sqlx_error_kind(&e), "notify slot assignment failed");
            None
        }
    };

    Ok(AdmittedIdentity {
        admission,
        forum,
        status,
        admin,
        notify_slot,
    })
}

/// The identity fields an admitting route hands back to the wallet: the
/// handle (keyed derivation, so this is the only place a client learns it)
/// and the digest slot, omitted rather than null when none was drawn.
fn identity_fields(
    handle: &str,
    notify_slot: Option<i32>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut fields = serde_json::Map::new();
    fields.insert(
        "handle".into(),
        serde_json::Value::String(handle.to_owned()),
    );
    if let Some(slot) = notify_slot {
        fields.insert("notify_slot".into(), serde_json::Value::from(slot));
    }
    fields
}

/// Body of an approved login. Carries the handle back to the wallet that just
/// signed: the derivation is keyed by `FORUM_HANDLE_SECRET`, so a client cannot
/// compute its own forum name and this is the only place it learns it. Nothing
/// is stored to make this possible, the value is already in hand.
///
/// The digest slot rides along for the same reason: it is drawn server side
/// and the device has no other way to learn which position of the broadcast
/// document is its own. It is absent when the allocator had no room, which
/// costs the device its badge until the next login and nothing else.
fn login_approved_body(handle: &str, notify_slot: Option<i32>) -> serde_json::Value {
    let mut body = identity_fields(handle, notify_slot);
    body.insert("status".into(), "approved".into());
    serde_json::Value::Object(body)
}

/// Body of a bound approval: the legacy body plus the `completion` object,
/// which carries the code only this answer ever holds, and the handoff URL
/// when the approval came from the same device as the browser.
fn bound_approved_body(
    handle: &str,
    notify_slot: Option<i32>,
    code: &CompletionCode,
    handoff_url: Option<&str>,
) -> serde_json::Value {
    let mut completion = serde_json::Map::new();
    completion.insert("code".into(), code.as_str().into());
    if let Some(url) = handoff_url {
        completion.insert("handoff_url".into(), url.into());
    }
    let mut body = identity_fields(handle, notify_slot);
    body.insert("completion".into(), serde_json::Value::Object(completion));
    body.insert("status".into(), "approved".into());
    serde_json::Value::Object(body)
}

/// The caller's own forum notifications, for the app's activity panel.
///
/// Wallet-signed like the login, and the account read is derived from that
/// signature rather than named in the request, so this endpoint cannot be
/// pointed at anyone else. It is called when the user opens the panel, never
/// on a timer: the badge itself comes from the broadcast digest, which asks
/// the server nothing about anybody.
///
/// A wallet with no forum link gets an empty list without Discourse being
/// touched at all.
async fn forum_notifications(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let now = now_unix();
    let request = authenticate(
        &state,
        &headers,
        "POST",
        "/v1/forum/notifications",
        &body,
        now,
    )?;
    let identity = &request.identity;
    let discourse_pool = state
        .discourse_pool
        .as_ref()
        .ok_or(AuthError::FeatureDisabled)?;

    let forum = handle::derive(&state.handle_secret, &identity.pubkey);
    if !forum_link(&state, identity, &forum).await? {
        return Ok(Json(serde_json::json!({ "notifications": [] })).into_response());
    }
    let admission = admit_signed(&state, &request, &state.gates.open).await?;

    let rows = store::notifications_for_username(
        discourse_pool,
        &admission,
        &forum.username,
        crate::digest::MAX_UNREAD_AGE_DAYS,
        crate::notifications::MAX_NOTIFICATIONS,
    )
    .await
    .map_err(|e| {
        tracing::error!(kind = ?sqlx_error_kind(&e), "notifications: query failed");
        AuthError::Forum
    })?;

    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "kind": crate::notifications::kind_for(r.notification_type),
                "unread": r.unread,
                "created_at": r.created_unix,
                "title": r.title,
                "actor": r.actor,
                "excerpt": crate::notifications::excerpt(r.raw.as_deref()),
                "path": crate::notifications::path_for(
                    r.notification_type,
                    r.topic_id,
                    r.post_number,
                    &forum.username,
                    r.group_name.as_deref(),
                ),
            })
        })
        .collect();

    // The count is operator-useful and carries no identity; the handle, the
    // titles and the bodies never reach a log line.
    tracing::info!(count = items.len(), "forum notifications served");
    Ok(Json(serde_json::json!({ "notifications": items })).into_response())
}

/// Marks the caller's own notification list as seen, which is exactly what
/// the forum does when a reader opens their own bell.
///
/// The only write this service makes into Discourse, and the narrowest one
/// available: a single integer column that can only move forward, on a row
/// selected by a username derived from the signature. It carries no content,
/// so nothing can be lost, edited or published through it. The database
/// grant is `UPDATE (seen_notification_id) ON users` and nothing more, so
/// that bound holds even if this handler is wrong.
///
/// Uses its own connection, `seen_pool`, rather than the SELECT-only pool the
/// count and the panel read through: leaving those two unable to write is
/// worth a second pool. Unset disables this endpoint and nothing else.
async fn forum_notifications_seen(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let now = now_unix();
    let request = authenticate(
        &state,
        &headers,
        "POST",
        "/v1/forum/notifications/seen",
        &body,
        now,
    )?;
    let identity = &request.identity;
    let seen_pool = state.seen_pool.as_ref().ok_or(AuthError::FeatureDisabled)?;

    let forum = handle::derive(&state.handle_secret, &identity.pubkey);
    if !forum_link(&state, identity, &forum).await? {
        // A wallet that never logged in to the forum has no list to mark, and
        // Discourse is not touched at all.
        return Ok(Json(serde_json::json!({ "seen": false })).into_response());
    }
    let admission = admit_signed(&state, &request, &state.gates.open).await?;

    store::mark_seen_for_username(seen_pool, &admission, &forum.username)
        .await
        .map_err(|e| {
            tracing::error!(kind = ?sqlx_error_kind(&e), "seen: update failed");
            AuthError::Forum
        })?;

    // No handle and no bookmark value: both identify the account.
    tracing::info!("forum notification list marked seen");
    Ok(Json(serde_json::json!({ "seen": true })).into_response())
}

/// GDPR unlink, requested by the wallet itself: removes the link between the
/// wallet and its forum pseudonym. The signature is the only proof of control,
/// as for every wallet-signed route; the pseudonym and its posts stay on the
/// forum, unattributable from here on.
///
/// A wallet with no link answers `false` without spending a nonce, the same
/// guard the notification routes use against a flood of free wallets.
async fn forum_unlink(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let now = now_unix();
    let request = authenticate(&state, &headers, "POST", "/v1/forum/unlink", &body, now)?;
    let identity = &request.identity;

    let forum = handle::derive(&state.handle_secret, &identity.pubkey);
    if !forum_link(&state, identity, &forum).await? {
        return Ok(Json(serde_json::json!({ "unlinked": false })).into_response());
    }
    let admission = admit_signed(&state, &request, &state.gates.open).await?;

    let removed = state
        .identity
        .delete_link(&admission, &forum.external_id)
        .await
        .map_err(|e| {
            tracing::error!(kind = sqlx_error_kind(&e), "unlink: delete failed");
            AuthError::Forum
        })?;

    // No handle and no wallet: the event itself is all an operator needs.
    tracing::info!(removed, "forum link removed at the wallet's request");
    Ok(Json(serde_json::json!({ "unlinked": removed })).into_response())
}

/// The broadcast forum-activity digest, in its unsigned internal form:
/// one unread count per slot, plus the generation warren-core signs it under.
///
/// Internal-only. warren-core is the single caller: it packs, signs with the
/// online server key and serves the result to clients. Splitting it that way
/// keeps the signing key on the API host and keeps this service out of the
/// client's trust path.
async fn forum_digest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !internal_authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let discourse_pool = state
        .discourse_pool
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;

    let links = store::link_count(&state.forum_pool).await.map_err(|e| {
        tracing::error!(kind = ?sqlx_error_kind(&e), "digest: link count failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let slots = store::slots_by_username(&state.forum_pool)
        .await
        .map_err(|e| {
            tracing::error!(kind = ?sqlx_error_kind(&e), "digest: slot map failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let unread = store::unread_by_username(discourse_pool, crate::digest::MAX_UNREAD_AGE_DAYS)
        .await
        .map_err(|e| {
            tracing::error!(kind = ?sqlx_error_kind(&e), "digest: unread query failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let published = crate::digest::published_slots(usize::try_from(links).unwrap_or(0));
    let counts = crate::digest::assemble(published, &crate::digest::join_unread(&slots, &unread));
    let generation = state.digest_generation.stamp(&counts, now_unix());

    Ok(Json(
        serde_json::json!({ "generation": generation, "counts": counts }),
    ))
}

/// App-initiated cancel (the user declined the consent popup). No signature
/// and no cookie: the app has neither, and a cancel only ever ends a login
/// that still waits for its approval (see `SessionStore::cancel`), so holding
/// an id buys nothing past that point. Answers the same for any id.
async fn session_cancel(
    State(state): State<Arc<AppState>>,
    Path(sid): Path<String>,
) -> Json<serde_json::Value> {
    state
        .sessions
        .cancel(&sid, CancelReason::UserCancelled, now_unix());
    Json(serde_json::json!({"status": "cancelled"}))
}

/// The state document of a login, as the browser-side endpoints answer it.
fn status_body(status: &SessionStatus) -> serde_json::Value {
    match status {
        SessionStatus::Pending => serde_json::json!({ "status": "pending" }),
        SessionStatus::AwaitingCode => serde_json::json!({ "status": "awaiting_code" }),
        SessionStatus::Approved => serde_json::json!({ "status": "approved" }),
        SessionStatus::Completed => serde_json::json!({ "status": "completed" }),
        SessionStatus::Cancelled { reason } => {
            serde_json::json!({ "status": "cancelled", "reason": reason.token() })
        }
    }
}

/// Two readers, told apart by the login cookie. The browser that opened the
/// login presents it and gets the full state. The app reads this before it
/// signs (the `Date` header corrects its clock) and presents no cookie: it
/// gets `pending` while the login waits for an approval and 404 otherwise,
/// which is no more than a signed approval would tell it.
async fn session_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let now = now_unix();
    match presented_cookie(&headers, LOGIN_COOKIE) {
        PresentedCookie::Absent => {
            if state.sessions.awaits_approval(&sid, now) {
                Ok(Json(status_body(&SessionStatus::Pending)))
            } else {
                Err(AuthError::Session)
            }
        }
        PresentedCookie::Secret(secret) => Ok(Json(status_body(&state.sessions.status(
            &sid,
            &secret.key(),
            now,
        )?))),
        PresentedCookie::Malformed => Err(AuthError::BrowserMismatch),
    }
}

#[derive(Deserialize)]
struct ConfirmBody {
    code: String,
}

/// The browser presents the code its user read in the app, or the handoff
/// page presents the one the app handed it.
async fn session_confirm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    // Same boundary as the guest intake: JSON is not a CORS simple type, so
    // no other origin can post this without a preflight nobody grants.
    if !is_json(&headers) {
        return Err(AuthError::Payload);
    }
    let browser = browser_key(&headers)?;
    let confirm: ConfirmBody = serde_json::from_slice(&body).map_err(|_| AuthError::Payload)?;
    let typed: String = confirm
        .code
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if !CompletionCode::well_formed(&typed) {
        return Err(AuthError::Payload);
    }
    Ok(
        match state.sessions.confirm(&sid, &browser, &typed, now_unix())? {
            ConfirmOutcome::Confirmed => {
                Json(status_body(&SessionStatus::Approved)).into_response()
            }
            ConfirmOutcome::Wrong { attempts_left } => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "attempts_left": attempts_left,
                    "error": "code_invalid",
                })),
            )
                .into_response(),
            ConfirmOutcome::Exhausted => {
                // The one trace a brute force against a relayed approval leaves.
                tracing::info!("forum login cancelled: completion code attempts exhausted");
                (
                    StatusCode::CONFLICT,
                    Json(status_body(&SessionStatus::Cancelled {
                        reason: CancelReason::CodeAttemptsExhausted,
                    })),
                )
                    .into_response()
            }
            ConfirmOutcome::NotAwaitingCode(status) => {
                (StatusCode::CONFLICT, Json(status_body(&status))).into_response()
            }
        },
    )
}

async fn session_complete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> Result<Response, AuthError> {
    let browser = browser_key(&headers)?;
    let done = match state.sessions.consume(&sid, &browser, now_unix())? {
        Consumed::Login(done) => done,
        // Another tab of this browser completed first, and the forum session
        // it opened is this tab's too.
        Consumed::AlreadyCompleted => {
            return Ok(Redirect::to(&format!("{}/", crate::FORUM_PUBLIC_URL)).into_response());
        }
        Consumed::NotReady(status) => {
            return Ok((StatusCode::CONFLICT, Json(status_body(&status))).into_response());
        }
    };
    // This endpoint is hit by the user's browser, so its Accept-Language is
    // the user's real preference: forwarded so Discourse creates the account
    // in that interface language (first login only, never overrides later
    // user choice).
    let locale = crate::i18n::preferred_locale_subtag(accept_language(&headers));
    let (sso, sig) = discourse::build_outgoing(
        &done.nonce,
        &done.user,
        locale.as_deref(),
        &state.connect_secret,
    );
    let url = format!(
        "{}?sso={}&sig={}",
        done.return_sso_url,
        urlencoding::encode(&sso),
        sig
    );
    Ok(Redirect::to(&url).into_response())
}

/// The page the approving app opens in its own default browser after a
/// same-device approval. It carries no session in its markup: the id and the
/// code arrive in the URL fragment, which only the page's script reads.
async fn handoff(headers: HeaderMap) -> Response {
    let lang = crate::i18n::Lang::from_accept_language(accept_language(&headers));
    html_page(|nonce| pages::handoff_page(lang, nonce), false)
}

/// The page a report's `login_url` opens. Like the handoff page it carries
/// nothing in its markup: the ticket arrives in the fragment, which no
/// browser sends to a server, and only the page's script reads it.
///
/// It signs in by itself only on a navigation no web page started
/// (`Sec-Fetch-Site: none`: the desktop app's `shell.openExternal`, or the
/// address bar). Any page can navigate a browser to a link, and the link
/// signs whoever opens it in as the reporter: an attacker's page carrying
/// the link of his own report would sign its visitor into his account with
/// no click. Every other navigation, and a browser that sends no such
/// header, gets a button and a line saying what it does.
async fn report_login_page(headers: HeaderMap) -> Response {
    let lang = crate::i18n::Lang::from_accept_language(accept_language(&headers));
    let mode = if sec_fetch_site(&headers) == Some("none") {
        pages::ReportLoginMode::Auto
    } else {
        pages::ReportLoginMode::Confirm
    };
    html_page(|nonce| pages::report_login_page(lang, mode, nonce), false)
}

fn sec_fetch_site(headers: &HeaderMap) -> Option<&str> {
    headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
}

/// The report-login page's own redeem: a same-origin fetch of a JSON body.
/// A form on another site can POST `text/plain` with no preflight, so both
/// are required, and a browser that does not say where the request comes
/// from is refused with them: its page falls back to the signed-out link.
fn is_same_origin_json(headers: &HeaderMap) -> bool {
    let json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
    json && sec_fetch_site(headers) == Some("same-origin")
}

/// Where a report's sign-in starts: the ticket in the fragment of a page on
/// this host, so it never reaches an access log or a `Referer`.
fn report_login_url(
    host: &str,
    ticket: &crate::report_login::LoginTicket,
    topic_id: u64,
) -> String {
    format!(
        "https://{host}/report-login#t={}&topic={topic_id}",
        ticket.as_str()
    )
}

/// Where the redeemed browser goes next: the forum's own DiscourseConnect
/// entry, which keeps `return_path` server-side under its nonce and sends the
/// browser there once `/session/sso_login` has signed it in.
fn report_login_next(topic_id: u64) -> String {
    format!(
        "{}/session/sso?return_path=%2Ft%2F{topic_id}",
        crate::FORUM_PUBLIC_URL
    )
}

#[derive(Deserialize)]
struct RedeemBody {
    token: String,
    /// Absent from a page served before the page could ask by name, whose
    /// one redeem always came with the reader's go.
    #[serde(default = "confirmed_intent")]
    intent: crate::report_login::Intent,
}

fn confirmed_intent() -> crate::report_login::Intent {
    crate::report_login::Intent::Confirmed
}

/// Trades a report's login ticket for the binding cookie the forum round
/// trip presents at `/sso`, or, when the page must ask first (see
/// [`crate::report_login::Intent`]), answers the account the ticket signs in
/// as and leaves it live. A malformed body, an unknown ticket, an expired one
/// and a spent one all answer `expired`.
///
/// Anything but the page's own same-origin JSON fetch answers `cross_site`
/// and spends neither the ticket nor the redeem budget.
async fn report_login_redeem(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let report = state.report.as_ref().ok_or(AuthError::FeatureDisabled)?;
    if !is_same_origin_json(&headers) {
        tracing::debug!("report sign-in refused: not a same-origin JSON fetch");
        return Err(AuthError::CrossSite);
    }
    let now = now_unix();
    report.logins.redeems.admit((), now)?;
    let redeemed = serde_json::from_slice::<RedeemBody>(&body)
        .map_or(crate::report_login::Redeem::Expired, |body| {
            report.logins.redeem(&body.token, body.intent, now)
        });
    let login = match redeemed {
        crate::report_login::Redeem::SignedIn(login) => login,
        crate::report_login::Redeem::Confirm { handle, topic_id } => {
            let mut response = Json(serde_json::json!({
                "confirm": { "handle": handle, "topic_id": topic_id }
            }))
            .into_response();
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            return Ok(response);
        }
        crate::report_login::Redeem::Expired => {
            // Debug: the route is public, an info line per guess amplifies.
            tracing::debug!("report sign-in refused: ticket unknown, expired or used");
            return Err(AuthError::LoginTicketExpired);
        }
    };
    let next = report_login_next(login.topic_id);
    let secret = report.logins.park(login, now);
    let mut response = Json(serde_json::json!({ "next": next })).into_response();
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::SET_COOKIE,
        binding_cookie_header(REPORT_LOGIN_COOKIE, &secret, PENDING_TTL_SECS),
    );
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

/// Requires the Discourse admin API to be configured; every attach-logs
/// surface is disabled as a unit when the key is absent.
fn forum_api_enabled(state: &AppState) -> Result<&ForumApi, AuthError> {
    state.forum_api.as_ref().ok_or(AuthError::FeatureDisabled)
}

#[derive(Deserialize)]
struct AttachParams {
    topic: Option<u64>,
    sid: Option<String>,
    /// Set by the desktop attach page itself when it finds it is being read
    /// on an iPad in desktop mode (`reader=ios`).
    reader: Option<String>,
}

async fn attach_entry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<AttachParams>,
) -> Result<Response, AuthError> {
    forum_api_enabled(&state)?;
    let lang = crate::i18n::Lang::from_accept_language(accept_language(&headers));
    let reader = pages::AttachReader::from_request(
        user_agent(&headers),
        ua_platform(&headers),
        params.reader.as_deref(),
    );
    match (params.topic, params.sid) {
        // Topic mode: mints a session bound to an existing topic and to this
        // browser, or hands back the one this same browser already opened.
        (Some(topic), _) if topic >= 1 => {
            let secret = held_or_fresh_secret(&headers, ATTACH_COOKIE);
            let sid = state.attach.create(topic, &secret.key(), now_unix())?;
            let mut page = html_page(
                |nonce| pages::attach_page(lang, &sid, topic, &state.public_host, reader, nonce),
                false,
            );
            page.headers_mut().insert(
                axum::http::header::SET_COOKIE,
                binding_cookie_header(ATTACH_COOKIE, &secret, attach::ATTACH_TTL_SECS),
            );
            Ok(page)
        }
        // Pre-topic mode: reuses the session minted by /v1/attach/new.
        (None, Some(sid)) => {
            state.attach.pre_exists(&sid, now_unix())?;
            Ok(html_page(
                |nonce| pages::attach_page_pre(lang, &sid, &state.public_host, reader, nonce),
                false,
            ))
        }
        _ => Err(AuthError::Payload),
    }
}

async fn attach_new(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AuthError> {
    forum_api_enabled(&state)?;
    let sid = state.attach.create_pre(now_unix())?;
    Ok(Json(serde_json::json!({"sid": sid})))
}

#[derive(Deserialize)]
struct AttachLogsBody {
    sid: String,
    topic_id: u64,
    log_gz_b64: String,
}

async fn forum_attach_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let api = forum_api_enabled(&state)?;
    let now = now_unix();
    let request = authenticate(
        &state,
        &headers,
        "POST",
        "/v1/forum/attach-logs",
        &body,
        now,
    )?;
    let identity = &request.identity;

    // Every refusal below reaches the reporter as a generic failure, so each
    // branch names itself here: without this, four attach attempts against a
    // live service left zero server-side trace and the incident was
    // reconstructed from Discourse's request log alone.
    let req: AttachLogsBody = serde_json::from_slice(&body).map_err(|_| {
        tracing::info!("attach-logs refused: body is not valid JSON");
        AuthError::Payload
    })?;
    if req.log_gz_b64.len() > attach::MAX_LOG_GZ_B64_CHARS {
        tracing::info!(
            b64_chars = req.log_gz_b64.len(),
            "attach-logs refused: base64 field over the size cap"
        );
        return Err(AuthError::PayloadTooLarge);
    }
    let kind = state.attach.begin(&req.sid, req.topic_id, now)?;
    let forum = handle::derive(&state.handle_secret, &identity.pubkey);

    // Pre-topic session: no topic exists yet, so the report is parked in the
    // session (with the signer's handle for the author check at bind time).
    if kind == AttachKind::PreTopic {
        admit_linked_signer(&state, identity, &forum).await?;
        let admission = admit_signed(&state, &request, &state.gates.open)
            .await
            .inspect_err(|err| {
                tracing::info!(error = %err, "attach-logs refused: not admitted");
            })?;
        let (log_text, meta) = decode_report(&req.log_gz_b64, None)?;
        state
            .attach
            .store_received(&admission, &req.sid, &forum.username, log_text, meta, now)
            .inspect_err(|err| {
                tracing::info!(
                    error = %err,
                    "attach-logs refused: the pre-topic report was not parked"
                );
            })?;
        tracing::info!("pre-topic report received");
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({"status": "received"})),
        )
            .into_response());
    }

    admit_linked_signer(&state, identity, &forum).await?;
    let topic = authored_topic(&state, api, &forum, req.topic_id, "attach-logs", || {
        state
            .attach
            .charge_topic_fetch(&req.sid, now)
            .inspect_err(|_| {
                tracing::info!(
                    topic_id = req.topic_id,
                    "attach-logs refused: the session has no topic fetch left"
                );
            })
    })
    .await?;
    let admission = admit_signed(&state, &request, &state.gates.open)
        .await
        .inspect_err(|err| {
            tracing::info!(
                topic_id = req.topic_id,
                error = %err,
                "attach-logs refused: not admitted"
            );
        })?;

    let (log_text, meta) = decode_report(&req.log_gz_b64, Some(req.topic_id))?;

    // Discourse writes; the session is marked done only after all of them, so
    // a mid-flight failure leaves it retryable. A retry re-runs every write:
    // acceptable because a partial Discourse failure is rare and a manual
    // re-attach that duplicates a staff PM is preferable to losing the logs.
    // Flagged only past the author check, and cleared if the writes fail: the
    // page shows progress exactly while there is progress to show.
    state
        .attach
        .start_delivery(&admission, &req.sid, now_unix())
        .inspect_err(|_| {
            tracing::info!(
                topic_id = req.topic_id,
                "attach-logs refused: the session ended or is already being delivered"
            );
        })?;
    if let Err(err) = deliver_to_staff(api, req.topic_id, &topic, log_text, meta, now).await {
        state.attach.clear_processing(&req.sid);
        return Err(err);
    }

    state.attach.complete(&req.sid, now_unix())?;
    // No wallet next to the topic on a success line, for the same reason as
    // the in-app report: the topic is public and the log is retained.
    tracing::info!(topic_id = req.topic_id, "forum logs attached");
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({"status": "attached"})),
    )
        .into_response())
}

/// The checks an upload to an existing topic passes before anything is
/// written, shared by attach-logs and the in-app logs route, past the
/// caller's [`admit_linked_signer`]: the author-miss budget, the topic fetch
/// through its gate, and the author check. `charge_fetch` runs once the gate
/// lets the fetch go, for a caller that meters fetches of its own.
///
/// Only the topic author may add logs to it: the wallet proves itself via the
/// signature, the topic proves its author via Discourse, and the
/// deterministic handle bridges the two. The author has a forum account, so a
/// forum link: a wallet without one is refused before the fetch.
async fn authored_topic(
    state: &AppState,
    api: &ForumApi,
    forum: &handle::ForumHandle,
    topic_id: u64,
    route: &'static str,
    charge_fetch: impl FnOnce() -> Result<(), AuthError>,
) -> Result<forum_api::TopicInfo, AuthError> {
    // Charged before the fetch and given back unless the author check fails.
    let signer = forum.external_id.as_str();
    state
        .gates
        .author_misses
        .admit(signer.to_owned(), now_unix())
        .inspect_err(|_| {
            tracing::info!(
                topic_id,
                "{route} refused: the signer failed too many author checks"
            );
        })?;
    let fetch = async {
        // Charged once the gate lets the fetch run, so a saturated gate
        // spends none of the caller's fetches.
        charge_fetch()?;
        Ok::<_, AuthError>(api.topic(topic_id).await?)
    };
    let topic = match state.gates.topic.run(fetch).await {
        Ok(Ok(topic)) => topic,
        Ok(Err(err)) => {
            state.gates.author_misses.release(signer);
            return Err(err);
        }
        Err(GateBusy) => {
            state.gates.author_misses.release(signer);
            return Err(AuthError::Forum);
        }
    };
    if !topic.author_username.eq_ignore_ascii_case(&forum.username) {
        // The topic alone: it is public, so a wallet next to it, even
        // redacted, is the link the pairwise handle exists to break.
        tracing::info!(topic_id, "{route} refused: signer is not the topic author");
        return Err(AuthError::NotAuthor);
    }
    state.gates.author_misses.release(signer);
    Ok(topic)
}

/// The first gate of an upload: the signer must have a forum link.
///
/// A pre-topic upload parks a report in one of [`attach::MAX_LOG_SESSIONS`]
/// slots until its bind, and a wallet costs nothing to mint, so a signature
/// alone would let anybody fill the store and evict the reports of users
/// still writing their topic. A topic upload fetches the topic from Discourse
/// for its author check, on a session anybody can open for any topic. The
/// composer that mints a pre-topic session is open only to a signed-in forum
/// user, a topic's author has signed in, and signing in records the link.
/// The one reporter without it is one whose forum session outlived
/// [`crate::FORUM_LINK_RETENTION_DAYS`] since their last sign-in, and signing
/// in again restores it. Checked before the gunzip and the fetch.
async fn admit_linked_signer(
    state: &AppState,
    identity: &crate::verify::VerifiedIdentity,
    forum: &handle::ForumHandle,
) -> Result<(), AuthError> {
    if forum_link(state, identity, forum).await? {
        return Ok(());
    }
    // The wallet alone, never next to the topic an upload named.
    tracing::info!("attach-logs refused: upload from a wallet with no forum link");
    Err(AuthError::NotAuthor)
}

/// The Discourse writes shared by the topic-mode upload and the pre-topic
/// bind: upload the log, PM the staff group, whisper on the topic, and post a
/// public note with the safe facts. `meta` is the already-parsed
/// (version, os); the caller parses it once so bind does not re-parse the
/// whole report.
async fn deliver_to_staff(
    api: &ForumApi,
    topic_id: u64,
    topic: &forum_api::TopicInfo,
    log_text: String,
    meta: attach::ReportMeta,
    now: u64,
) -> Result<(), AuthError> {
    let upload = upload_report(api, log_text, now, Some(topic_id)).await?;
    notify_staff(api, topic_id, topic, &upload, meta).await
}

/// A report uploaded to Discourse, not yet linked from anywhere.
struct UploadedReport {
    filename: String,
    upload: forum_api::UploadedFile,
}

/// Uploads the decompressed report as a `.log` attachment. Separate from the
/// writes that link it because the in-app report uploads BEFORE it creates
/// the topic: a topic must never be published having silently lost the logs
/// the reporter was told would come with it.
async fn upload_report(
    api: &ForumApi,
    log_text: String,
    now: u64,
    topic_id: Option<u64>,
) -> Result<UploadedReport, AuthError> {
    // The topic id is in the name when it exists: staff sort attachments by
    // it. The in-app report uploads first, so its file carries the time only.
    let filename = match topic_id {
        Some(id) => format!("warren-report-topic{id}-{now}.log"),
        None => format!("warren-report-{now}.log"),
    };
    let upload = api
        .upload_file(&filename, "text/plain", log_text.into_bytes())
        .await?;
    Ok(UploadedReport { filename, upload })
}

/// The writes that put an uploaded report in front of the staff: PM to the
/// staff group, whisper on the topic, public note with the safe facts, then
/// the best-effort receipt and tag.
async fn notify_staff(
    api: &ForumApi,
    topic_id: u64,
    topic: &forum_api::TopicInfo,
    uploaded: &UploadedReport,
    meta: attach::ReportMeta,
) -> Result<(), AuthError> {
    let filename = &uploaded.filename;
    let upload = &uploaded.upload;
    let pm_topic_id = api
        .create_staff_pm(
            &forum_api::pm_title(topic_id, &topic.title),
            &forum_api::pm_raw(
                topic_id,
                &topic.title,
                &topic.author_username,
                filename,
                &upload.short_url,
            ),
        )
        .await?;
    // Best effort: the logs are delivered once the PM exists. A missing timer
    // leaves this report for the operator's retention pass, it loses nothing.
    let delete_at = chrono::Utc::now() + chrono::Duration::days(attach::LOG_RETENTION_DAYS);
    if let Err(err) = api.schedule_deletion(pm_topic_id, delete_at).await {
        tracing::warn!(
            error = %err,
            topic_id,
            "logs delivered but the staff PM deletion timer could not be set"
        );
    }
    api.post_whisper(topic_id, &forum_api::whisper_raw(pm_topic_id))
        .await?;
    // Publish only the safe-to-publish facts (app version, OS) so the public
    // thread carries the context the form would have asked for, while the
    // note itself states that the full logs stay staff-only.
    let (version, os) = meta;
    if let Some(note) = forum_api::public_note_raw(version.as_deref(), os.as_deref()) {
        api.post_reply(topic_id, &note).await?;
    }
    // Receipt to the reporter. The public topic shows no trace of the logs and
    // the whisper is staff-only, so without this the author has no way to know
    // their upload landed. Best effort like the tag: a failed receipt must not
    // fail a delivered report.
    if let Err(err) = api
        .create_author_pm(
            &topic.author_username,
            &forum_api::author_pm_title(topic_id),
            &forum_api::author_pm_raw(topic_id, &topic.title),
        )
        .await
    {
        tracing::warn!(
            error = %err,
            topic_id,
            "logs delivered but the author receipt could not be sent"
        );
    }

    // Best effort, and deliberately last: the logs are already with the staff,
    // so a tagging failure must not turn a delivered report into an error the
    // reporter would retry. It only costs the theme its quiet-button signal.
    if let Err(err) = api.tag_logs_attached(topic_id, &topic.tags).await {
        tracing::warn!(
            error = %err,
            topic_id,
            "logs delivered but the topic could not be tagged"
        );
    }
    Ok(())
}

/// Decodes and inflates a signed report field, naming the refusal in the log
/// (every one reaches the reporter as a generic failure otherwise). `topic_id`
/// is `None` for a report that has no topic yet.
fn decode_report(
    log_gz_b64: &str,
    topic_id: Option<u64>,
) -> Result<(String, attach::ReportMeta), AuthError> {
    let gz = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, log_gz_b64)
        .map_err(|_| {
            log_decode_refusal(topic_id, None, "log_gz_b64 is not valid base64");
            AuthError::Payload
        })?;
    let log_text = attach::gunzip_capped(&gz).inspect_err(|_| {
        log_decode_refusal(
            topic_id,
            Some(gz.len()),
            "payload does not gunzip to UTF-8 under the cap",
        );
    })?;
    let meta = attach::parse_report_metadata(&log_text);
    Ok((log_text, meta))
}

/// [`decode_report`] under the wallet's decode-failure budget. The attempt is
/// charged to that budget up front and refunded on success, so only failures
/// accumulate and the gunzip work a wallet can buy stays bounded; a failure
/// refunds the topic slot the caller charged, because nothing was created.
/// Without the refund three broken payloads closed the endpoint for an hour,
/// log-free reports included, and this endpoint is the only channel of the
/// user who cannot complete the browser sign-in.
fn decode_budgeted(
    report_state: &ReportState,
    wallet: &str,
    log_gz_b64: &str,
    now: u64,
) -> Result<(String, attach::ReportMeta), AuthError> {
    if let Err(err) = report_state.decode_failures.admit(wallet.to_owned(), now) {
        report_state.limiter.release(wallet);
        return Err(err);
    }
    match decode_report(log_gz_b64, None) {
        Ok(decoded) => {
            report_state.decode_failures.release(wallet);
            Ok(decoded)
        }
        Err(err) => {
            report_state.limiter.release(wallet);
            Err(err)
        }
    }
}

/// Names a decode refusal by the topic when there is one. No log line carries
/// the wallet, not even redacted: next to a topic it would be the
/// wallet-to-forum link the pairwise handle exists to break, and alone it is
/// still a stable per-user key.
fn log_decode_refusal(topic_id: Option<u64>, gz_bytes: Option<usize>, reason: &str) {
    match topic_id {
        Some(topic_id) => tracing::info!(topic_id, gz_bytes, reason, "report refused"),
        None => tracing::info!(gz_bytes, reason, "report refused"),
    }
}

/// Wallet-signed in-app bug report: a topic in the bug-reports category owned
/// by the reporter's own forum account (created through `sync_sso` when it
/// does not exist yet), plus the redacted logs delivered to the staff exactly
/// as attach-logs delivers them. For the user who cannot complete the browser
/// sign-in, and therefore cannot file the report from the forum.
///
/// Order before the first Discourse call: validate, gate, budget, decode.
/// The JSON shape and the field caps are checked first because they are
/// cheap; the subscription gate and the per-wallet budget come next because a
/// wallet is free to mint; the gunzip comes last because it is the expensive
/// step (up to 32 MiB per request) and only an admitted member in budget may
/// make the server do it.
///
/// Order of the Discourse writes: account sync, upload, topic, then the staff
/// notifications. Nothing public exists until the parts that can fail cheaply
/// have succeeded; past the topic a failure is answered as `partial` rather
/// than as an error the client would retry into a duplicate topic.
async fn forum_report(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let report_state = state.report.as_ref().ok_or(AuthError::FeatureDisabled)?;
    let api = forum_api_enabled(&state)?;
    let now = now_unix();
    let request = authenticate(&state, &headers, "POST", "/v1/forum/report", &body, now)
        .inspect_err(|err| {
            if matches!(err, AuthError::Clock) {
                tracing::info!(
                    drift_secs = header_drift(&headers, now),
                    "report refused: client clock outside window"
                );
            } else {
                tracing::debug!(error = %err, "report auth refused");
            }
        })?;

    let req: crate::report::ReportRequest = serde_json::from_slice(&body).map_err(|_| {
        tracing::info!("report refused: body is not valid JSON");
        AuthError::InvalidReport
    })?;
    crate::report::validate(&req)?;

    let admitted = admit_forum_identity(&state, &request, Door::Report)
        .await
        .map_err(|err| match err {
            AdmitError::NeverPaid => AuthError::SubscriptionRequired,
            AdmitError::Nonce => {
                tracing::info!("report refused: nonce not admitted");
                AuthError::Nonce
            }
            AdmitError::V1Refused(refusal) => {
                tracing::info!(refusal = %refusal, "report refused: wallet signature");
                refusal
            }
            AdmitError::Unavailable | AdmitError::SessionEnded => AuthError::Forum,
        })?;
    // Charged after the signature and the gate: a forged or never-paid
    // request must not burn a member's budget. After the nonce too: the
    // budget refuses only for a while, and a request it refused must not be
    // filed by whoever replays it once the window has moved on.
    let wallet = admitted.forum.external_id.as_str();
    report_state.limiter.admit(wallet.to_owned(), now)?;

    // Inflated only past the gate and the budget: the gunzip is the costly
    // step and a never-paid wallet must not be able to buy it for the price
    // of a signature. Still before any write, so a broken payload costs no
    // Discourse call.
    let decoded = match req.log_gz_b64.as_deref() {
        Some(b64) => Some(decode_budgeted(report_state, wallet, b64, now)?),
        None => None,
    };

    // The account the topic will belong to. Never staff on this path: no
    // browser is involved, so nothing proves the same-device approval that
    // `staff_claim` requires, and a report must not be able to mint staff.
    let user = SsoUser {
        external_id: admitted.forum.external_id.clone(),
        username: admitted.forum.username.clone(),
        email: admitted.forum.email.clone(),
        member: admitted.status.ever_paid,
        subscriber: admitted.status.active,
        admin: false,
    };
    let (sso, sig) =
        discourse::build_sync_payload(&user, req.locale.as_deref(), &state.connect_secret);
    let synced = api.sync_sso(&sso, &sig).await?;
    if !synced
        .username
        .eq_ignore_ascii_case(&admitted.forum.username)
    {
        // A suffixed or renamed account would fail every later author check
        // (attach-logs, bind) for this wallet: refuse rather than publish
        // under a name the derivation does not produce.
        tracing::error!(
            "report refused: forum settled on a username other than the derived handle"
        );
        return Err(AuthError::Forum);
    }

    let uploaded = match decoded {
        Some((log_text, meta)) => Some((upload_report(api, log_text, now, None).await?, meta)),
        None => None,
    };

    let reference = crate::intake::short_id();
    let title = crate::report::topic_title(&req, &reference);
    let raw = crate::report::topic_raw(&req);
    let platform = req.platform.tag();
    let created = report_state
        .topic_api
        .as_user(&admitted.forum.username)
        .create_topic(&title, &raw, report_state.category_id, &[platform])
        .await;
    let (topic_id, sent_again) = match created {
        Ok(topic_id) => (topic_id, false),
        // The same report sent again, typically after the app's deadline ran
        // out on a send the forum did file: Discourse refuses the identical
        // first post for a few minutes. Answering the topic that exists keeps
        // the retry from failing now and from filing a duplicate later.
        Err(err @ forum_api::ForumApiError::Status { status: 422, .. }) => {
            match api
                .recent_topic_with_first_post(
                    &admitted.forum.username,
                    report_state.category_id,
                    &raw,
                    i64::try_from(now).unwrap_or(i64::MAX),
                )
                .await
            {
                Ok(Some(topic_id)) => (topic_id, true),
                Ok(None) => return Err(err.into()),
                Err(lookup) => {
                    tracing::warn!(error = %lookup, "report duplicate lookup failed");
                    return Err(err.into());
                }
            }
        }
        // Discourse spaces two topics of one account (`rate_limit_create_topic`,
        // 15 s on this forum). Nothing was filed, so the reporter is told to
        // try again, and the report is not charged to the wallet's budget.
        Err(forum_api::ForumApiError::Status { status: 429, .. }) => {
            tracing::info!("report refused: the forum paces this account's topics");
            report_state.limiter.release(wallet);
            return Err(AuthError::RateLimited);
        }
        Err(err) => return Err(err.into()),
    };

    // From here the topic exists: a staff-side failure is reported, never
    // answered as an error (the client would file the same topic twice).
    let logs = match uploaded {
        None => "none",
        Some((upload, meta)) => {
            let fresh = forum_api::TopicInfo {
                title: title.clone(),
                author_username: admitted.forum.username.clone(),
                tags: vec![platform.to_owned()],
                locked: false,
            };
            // A topic filed earlier carries its own title and whatever tags
            // the staff added since, which the tag update must keep.
            let topic = if sent_again {
                api.topic(topic_id).await.unwrap_or(fresh)
            } else {
                fresh
            };
            // The client-declared facts fill in for a report whose header
            // carried none, so the public note is never empty for lack of
            // metadata the app knew.
            let (version, os) = meta;
            let meta = (
                version.or_else(|| req.app_version.clone()),
                os.or_else(|| req.os_version.clone()),
            );
            match notify_staff(api, topic_id, &topic, &upload, meta).await {
                Ok(()) => "attached",
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        topic_id,
                        "report topic created but the staff delivery did not complete"
                    );
                    "partial"
                }
            }
        }
    };

    let login_url = issue_report_login(
        &state,
        report_state,
        &request.identity,
        user,
        req.locale.clone(),
        topic_id,
    )
    .await;

    // No wallet on this line: the topic is public and the log is retained, so
    // a pubkey next to it, even redacted, is the wallet-to-forum link the
    // pairwise handle exists to break.
    tracing::info!(
        topic_id,
        platform,
        area = req.area.map_or("none", crate::report::Area::short),
        logs,
        sign_in = login_url.is_some(),
        sent_again,
        "in-app report topic created"
    );
    let mut body = identity_fields(&admitted.forum.username, admitted.notify_slot);
    body.insert("status".into(), "created".into());
    body.insert("topic_id".into(), topic_id.into());
    body.insert(
        "topic_url".into(),
        format!("{}/t/{topic_id}", crate::forum_api::FORUM_PUBLIC_URL).into(),
    );
    body.insert("logs".into(), logs.into());
    if let Some(login_url) = login_url {
        body.insert("login_url".into(), login_url.into());
    }
    Ok((StatusCode::CREATED, Json(serde_json::Value::Object(body))).into_response())
}

/// A one-shot browser sign-in for the reporter that lands on `topic_id`, or
/// `None` for a staff account and for one whose standing cannot be read now.
///
/// Discourse keeps an admin or moderator grant whatever the payload asserts,
/// so a ticket for a staff account would mint a staff session for whoever
/// holds the bearer link; staff sign in through the approval page. Nothing
/// here fails the report: the topic already exists.
async fn issue_report_login(
    state: &AppState,
    report_state: &ReportState,
    identity: &crate::verify::VerifiedIdentity,
    user: SsoUser,
    locale: Option<String>,
    topic_id: u64,
) -> Option<String> {
    if state.admins.is_admin(&identity.pubkey_ss58) {
        return None;
    }
    match state.gates.open.run(is_forum_staff(state, identity)).await {
        Ok(Ok(false)) => {}
        Ok(Ok(true)) | Err(GateBusy) => return None,
        Ok(Err(err)) => {
            tracing::warn!(
                kind = sqlx_error_kind(&err),
                "forum staff status unreadable: report issued without a sign-in"
            );
            return None;
        }
    }
    let ticket = report_state.logins.issue(
        ReportLogin {
            user,
            locale,
            topic_id,
        },
        now_unix(),
    );
    Some(report_login_url(&state.public_host, &ticket, topic_id))
}

#[derive(Deserialize)]
struct ReportLogsBody {
    topic_id: u64,
    log_gz_b64: String,
}

/// Wallet-signed new logs for a topic the signer authored, from the app, with
/// no browser and no attach session: the forum link, the nonce, the wallet's
/// logs budget, the topic-mode checks of attach-logs, a closed-topic refusal,
/// the decode, and the same staff delivery.
///
/// No session meters these fetches, so the nonce and the budget come before
/// the topic fetch: otherwise a member looping fresh nonces at his own topic,
/// or at one that does not exist, orders a Discourse read per request and
/// holds the topic gate that attach-logs and bind share.
async fn forum_report_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let report_state = state.report.as_ref().ok_or(AuthError::FeatureDisabled)?;
    let api = forum_api_enabled(&state)?;
    let now = now_unix();
    let request = authenticate(
        &state,
        &headers,
        "POST",
        "/v1/forum/report/logs",
        &body,
        now,
    )
    .inspect_err(|err| {
        if matches!(err, AuthError::Clock) {
            tracing::info!(
                drift_secs = header_drift(&headers, now),
                "report logs refused: client clock outside window"
            );
        } else {
            tracing::debug!(error = %err, "report logs auth refused");
        }
    })?;
    let identity = &request.identity;
    let req: ReportLogsBody = serde_json::from_slice(&body).map_err(|_| {
        tracing::info!("report logs refused: body is not valid JSON");
        AuthError::InvalidReport
    })?;
    if req.log_gz_b64.len() > attach::MAX_LOG_GZ_B64_CHARS {
        tracing::info!(
            b64_chars = req.log_gz_b64.len(),
            "report logs refused: base64 field over the size cap"
        );
        return Err(AuthError::PayloadTooLarge);
    }
    let forum = handle::derive(&state.handle_secret, &identity.pubkey);
    // Before the nonce: a wallet that costs nothing to mint never reaches the
    // nonce store.
    admit_linked_signer(&state, identity, &forum).await?;
    let _admission = admit_signed(&state, &request, &state.gates.open)
        .await
        .inspect_err(|err| {
            tracing::info!(
                topic_id = req.topic_id,
                error = %err,
                "report logs refused: not admitted"
            );
        })?;
    let signer = forum.external_id.as_str();
    // Charged once the gate lets the fetch go, so a saturated gate spends
    // none of it. Kept on a failed fetch: it is the one bound on the reads at
    // a topic that does not exist, since the author-miss slot is given back
    // then. Given back on a refused author check, which the author-miss
    // budget bounds. Never refunded past the author check, so it also bounds
    // the gunzips a wallet can order.
    let topic = authored_topic(&state, api, &forum, req.topic_id, "report logs", || {
        report_state
            .logs_limiter
            .admit(signer.to_owned(), now)
            .inspect_err(|_| {
                tracing::info!(
                    topic_id = req.topic_id,
                    "report logs refused: the wallet is over its logs budget"
                );
            })
    })
    .await
    .inspect_err(|err| {
        if matches!(err, AuthError::NotAuthor) {
            report_state.logs_limiter.release(signer);
        }
    })?;
    // Discourse would take the system account's posts on a closed topic, but
    // staff closed it: new logs there would reopen a conversation they ended.
    if topic.locked {
        tracing::info!(
            topic_id = req.topic_id,
            "report logs refused: the topic is closed"
        );
        return Err(AuthError::TopicClosed);
    }
    let (log_text, meta) = decode_report(&req.log_gz_b64, Some(req.topic_id))?;
    deliver_to_staff(api, req.topic_id, &topic, log_text, meta, now).await?;
    tracing::info!(topic_id = req.topic_id, "report logs attached");
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({"status": "attached"})),
    )
        .into_response())
}

#[derive(Deserialize)]
struct BindBody {
    topic_id: u64,
}

/// Binds a received pre-topic session to the topic the forum theme just
/// created: author check, then the three Discourse writes, then done.
async fn attach_bind(
    State(state): State<Arc<AppState>>,
    Path(sid): Path<String>,
    body: Result<Json<BindBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, AuthError> {
    let api = forum_api_enabled(&state)?;
    let Json(bind) = body.map_err(|_| AuthError::Payload)?;
    if bind.topic_id == 0 {
        return Err(AuthError::Payload);
    }
    let now = now_unix();
    let data = state.attach.claim_bind(&sid, now)?;

    // The same bulkhead as the uploads' fetch: a bind that Discourse failed
    // is handed back for a retry, so nothing else bounds how often a held sid
    // can make this read.
    let topic = match state.gates.topic.run(api.topic(bind.topic_id)).await {
        Ok(Ok(topic)) => topic,
        Ok(Err(err)) => {
            state.attach.release_bind(&sid);
            return Err(err.into());
        }
        Err(GateBusy) => {
            state.attach.release_bind(&sid);
            return Err(AuthError::Forum);
        }
    };
    if !topic.author_username.eq_ignore_ascii_case(&data.username) {
        // One guess per session. The bind is unauthenticated (the sid is the
        // capability, and a relayed attach link hands it out), and a success
        // says the report's signer wrote this topic: a session that stayed
        // bindable would let its holder walk the forum until it named the
        // signer's account. The forum theme binds the topic its own user just
        // created, so a refusal never has a second, better answer.
        state.attach.cancel(&sid, "not_author", now);
        tracing::info!(
            topic_id = bind.topic_id,
            "bind refused: not the topic author"
        );
        return Err(AuthError::NotAuthor);
    }

    // On failure the session stays Received (log still parked), retryable.
    let meta = (data.version, data.os);
    if let Err(err) = deliver_to_staff(api, bind.topic_id, &topic, data.log_text, meta, now).await {
        state.attach.release_bind(&sid);
        return Err(err);
    }

    state.attach.complete(&sid, now_unix())?;
    tracing::info!(
        topic_id = bind.topic_id,
        "pre-topic logs bound and attached"
    );
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({"status": "attached"})),
    )
        .into_response())
}

/// Report metadata for the composer prefill. Exposes only the parsed version
/// and os strings, never the handle or the log content.
async fn attach_meta(
    State(state): State<Arc<AppState>>,
    Path(sid): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    forum_api_enabled(&state)?;
    // The topic is what a phone that typed the sid by hand cannot know, so
    // the meta names it (null for a pre-topic session).
    let topic_id = state.attach.topic_of(&sid, now_unix())?;
    Ok(Json(match state.attach.meta(&sid, now_unix())? {
        None => serde_json::json!({"status": "pending", "topic_id": topic_id}),
        Some((version, os)) => {
            serde_json::json!({"status": "received", "version": version, "os": os, "topic_id": topic_id})
        }
    }))
}

async fn attach_status(
    State(state): State<Arc<AppState>>,
    Path(sid): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    forum_api_enabled(&state)?;
    let status = state.attach.status(&sid, now_unix())?;
    Ok(Json(match status {
        AttachStatus::Pending => serde_json::json!({ "status": "pending" }),
        AttachStatus::Processing => serde_json::json!({ "status": "processing" }),
        AttachStatus::Received => serde_json::json!({ "status": "received" }),
        AttachStatus::Done => serde_json::json!({ "status": "done" }),
        AttachStatus::Cancelled { reason } => {
            serde_json::json!({ "status": "cancelled", "reason": reason })
        }
    }))
}

/// The app's decline. No signature and no cookie, for the same reason as
/// [`session_cancel`]: the app has neither, and a decline only ends a session
/// that still waits for the app's upload (see `AttachStore::decline`).
/// Answers the same for any id.
async fn attach_cancel(
    State(state): State<Arc<AppState>>,
    Path(sid): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    forum_api_enabled(&state)?;
    state.attach.decline(&sid, now_unix());
    Ok(Json(serde_json::json!({"status": "cancelled"})))
}

/// Client IP for the intake rate limiter: rightmost `X-Forwarded-For` entry
/// (the service sits behind the shared Caddy, which appends it). When the header is
/// missing or unparseable (direct hit on the container port), `None` puts the
/// request in one shared fail-closed bucket rather than bypassing the limit.
/// The IP goes to the in-memory limiter window ONLY: never logged, never
/// persisted, never forwarded to Discourse (no-log doctrine).
fn intake_client_ip(headers: &HeaderMap) -> Option<std::net::IpAddr> {
    // Rightmost entry: proxies APPEND the peer they saw, so the last value
    // is the one our own Caddy wrote (the real client), while the leftmost
    // is attacker-controlled. Trusting the left end would let one host
    // rotate fake IPs and dodge the per-IP budget entirely.
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse().ok())
}

/// Whether the request declares the JSON media type. Beyond hygiene this is a
/// CSRF boundary: application/json is NOT a CORS "simple request" content
/// type, so a cross-origin browser call must preflight, and the preflight is
/// only granted to the allowlisted origins. Without it any web page could
/// fire text/plain POSTs from its visitors' browsers (side effects land even
/// though the response stays unreadable).
fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
}

/// Largest intake body accepted. Sized for the form's ceiling: two files of
/// [`crate::intake::MAX_ATTACHMENT_BYTES`], which base64 inflates by a third,
/// plus the message and JSON overhead.
const MAX_INTAKE_BODY: usize = 12 * 1024 * 1024;

/// Admits, caps and buffers the body of a public guest request.
///
/// Shared by the two guest endpoints so a rule can never hold on one and not
/// the other: JSON media type (the CSRF boundary), declared length refused
/// before a byte is read, rate limit charged BEFORE buffering, then the read
/// itself bounded again for a body that hid its length.
async fn guest_body(
    request: axum::extract::Request,
    limiter: &crate::intake::RateLimiter,
) -> Result<axum::body::Bytes, AuthError> {
    if !is_json(request.headers()) {
        return Err(AuthError::InvalidIntake);
    }
    let client_ip = intake_client_ip(request.headers());
    capped_body(request, limiter, client_ip, MAX_INTAKE_BODY).await
}

/// The body of a public request, under `cap`, charged to `client_ip`'s
/// budget: the declared length is refused before a byte is read, the
/// limiter runs before buffering, then the read itself is bounded again.
async fn capped_body(
    request: axum::extract::Request,
    limiter: &crate::intake::RateLimiter,
    client_ip: Option<std::net::IpAddr>,
    cap: usize,
) -> Result<axum::body::Bytes, AuthError> {
    let declared_len = request
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared_len.is_some_and(|len| len > cap) {
        return Err(AuthError::PayloadTooLarge);
    }

    // Rate-limit before buffering, not just before parsing: attachments took
    // the intake cap from 32 KiB to megabytes, and admitting the body first
    // would let one unlimited sender make this service allocate that much
    // per request. Past the limit nothing is read at all.
    limiter.admit(client_ip, now_unix())?;

    // A body that outgrows the cap without declaring it (chunked) dies here
    // instead. The pre-check above makes the size the only realistic cause.
    axum::body::to_bytes(request.into_body(), cap)
        .await
        .map_err(|_| AuthError::PayloadTooLarge)
}

/// Uploads the decoded attachments and returns them as topic links.
///
/// Upload first, link second: a failed upload aborts the whole request so the
/// guest retries, instead of publishing a post that silently lost the
/// screenshots they were told would be published.
async fn upload_attachments(
    api: &ForumApi,
    attachments: Vec<crate::intake::DecodedAttachment>,
) -> Result<Vec<crate::intake::LinkedAttachment>, AuthError> {
    let mut linked = Vec::with_capacity(attachments.len());
    for att in attachments {
        let upload = api
            .upload_file(&att.filename, att.kind.mime, att.bytes)
            .await?;
        linked.push(crate::intake::LinkedAttachment {
            filename: att.filename,
            short_url: upload.short_url,
            is_image: att.kind.is_image,
        });
    }
    Ok(linked)
}

/// Public, unauthenticated guest help intake: opens a PUBLIC Discourse topic
/// on the guest's behalf (they cannot pass the ever-paid SSO gate) and
/// returns its URL so the guest can follow the staff answer without an
/// account, plus the follow-up code that lets them answer it. Design record:
/// warren-core `docs/58-SUPPORT-STAFF-GUIDE.md` 9.1.
async fn help_intake(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
) -> Result<Response, AuthError> {
    let intake = state.intake.as_ref().ok_or(AuthError::FeatureDisabled)?;
    let body = guest_body(request, &intake.limiter).await?;

    // Malformed JSON and an unknown `kind` get the same 422 as a limit
    // violation: one uniform rejection for everything the form never sends.
    let req: crate::intake::IntakeRequest =
        serde_json::from_slice(&body).map_err(|_| AuthError::InvalidIntake)?;
    crate::intake::validate(&req)?;
    let attachments = crate::intake::decode_attachments(&req.attachments)?;
    let linked = upload_attachments(&intake.api, attachments).await?;

    let reference = crate::intake::short_id();
    let date = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let title = crate::intake::topic_title(req.kind, &date, &reference);
    let raw = crate::intake::topic_raw(req.kind, &req.message, req.platform.as_deref(), &linked);
    let topic_id = intake
        .api
        .create_topic(&title, &raw, intake.category_id, &[])
        .await?;

    // The reference is random and guest-chosen content stays out of the log.
    // The code is NOT logged: it is the credential that lets its holder post
    // as this reporter, and it exists in exactly one place, their screen.
    tracing::info!(
        kind = req.kind.token(),
        reference = %reference,
        attachments = linked.len(),
        "guest intake topic created"
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "topic_url": format!("{}/t/{topic_id}", crate::forum_api::FORUM_PUBLIC_URL),
            "reference": reference,
            "code": intake.ticket.issue(topic_id)?,
        })),
    )
        .into_response())
}

/// Public, unauthenticated guest follow-up: posts into the topic the code was
/// issued for, as the same intake bot that opened it. This is the only way a
/// guest can answer staff, since they have no forum account and the ever-paid
/// SSO gate is what they failed in the first place.
async fn help_reply(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
) -> Result<Response, AuthError> {
    let intake = state.intake.as_ref().ok_or(AuthError::FeatureDisabled)?;
    let body = guest_body(request, &intake.reply_limiter).await?;

    let req: crate::intake::ReplyRequest =
        serde_json::from_slice(&body).map_err(|_| AuthError::InvalidIntake)?;
    crate::intake::validate_reply(&req)?;
    // Before decoding attachments: a wrong code must cost nothing beyond the
    // rate-limit slot it already paid.
    let topic_id = intake.ticket.verify(&req.code)?;
    let attachments = crate::intake::decode_attachments(&req.attachments)?;

    // The code is unforgeable, so this check is defence in depth: it makes a
    // bug in code issuance unable to turn into a post in a topic the intake
    // bot does not own (a staff PM, another member's report).
    let topic = intake.api.topic(topic_id).await.map_err(dead_topic)?;
    if !topic
        .author_username
        .eq_ignore_ascii_case(intake.api.api_username())
    {
        return Err(AuthError::InvalidTicket);
    }
    // A closed or archived topic refuses a post from the low-privilege intake
    // bot, so without this the guest would meet a 502 and retry it forever.
    // Answering with the code error instead is both the truthful outcome (the
    // code no longer opens anything) and the one the help form already
    // renders, and it hands staff the only revocation lever these codes have:
    // closing the conversation ends it.
    if topic.locked {
        return Err(AuthError::InvalidTicket);
    }

    let linked = upload_attachments(&intake.api, attachments).await?;
    let raw = crate::intake::reply_raw(&req.message, &linked);
    let post_number = intake.api.post_reply(topic_id, &raw).await?;

    // Straight to their own post when Discourse says where it landed, to the
    // topic otherwise: the guest is never left without a link.
    let base = crate::forum_api::FORUM_PUBLIC_URL;
    let topic_url = match post_number {
        Some(n) => format!("{base}/t/{topic_id}/{n}"),
        None => format!("{base}/t/{topic_id}"),
    };
    tracing::info!(attachments = linked.len(), "guest follow-up posted");
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "topic_url": topic_url })),
    )
        .into_response())
}

/// A topic a valid code points at but Discourse will not serve (deleted,
/// moved out of reach) is a dead code, not a backend failure: the guest is
/// told their code is unknown rather than to retry a 502 forever.
fn dead_topic(err: forum_api::ForumApiError) -> AuthError {
    match err {
        forum_api::ForumApiError::Status {
            status: 403 | 404 | 410,
            ..
        } => AuthError::InvalidTicket,
        other => other.into(),
    }
}

/// A notice page under the form policy. `cacheable` is false for anything
/// carrying what a notifier typed.
fn notice_html(
    status: StatusCode,
    render: impl FnOnce(&str) -> String,
    cacheable: bool,
) -> Response {
    let mut page = html_page_with(render, cacheable, notice_security_policy);
    *page.status_mut() = status;
    page
}

fn notice_refusal(lang: crate::i18n::Lang, refusal: pages::NoticeRefusal) -> Response {
    let status = match refusal {
        pages::NoticeRefusal::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        pages::NoticeRefusal::Busy => StatusCode::TOO_MANY_REQUESTS,
        pages::NoticeRefusal::CrossSite => StatusCode::FORBIDDEN,
        pages::NoticeRefusal::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    };
    notice_html(
        status,
        |nonce| pages::notice_refusal_page(lang, refusal, nonce),
        false,
    )
}

/// `GET /notice`: the DSA art. 16 form. Nothing in it is per request but the
/// nonce, so it may be cached with its policy.
async fn notice_form(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let lang = crate::i18n::Lang::from_accept_language(accept_language(&headers));
    if state.notice.is_none() {
        return notice_refusal(lang, pages::NoticeRefusal::Unavailable);
    }
    notice_html(
        StatusCode::OK,
        |nonce| {
            pages::notice_page(
                lang,
                &crate::notice::NoticeForm::default(),
                pages::NoticeBanner::None,
                nonce,
            )
        },
        true,
    )
}

/// `POST /notice`: one notice, one PM to the notice inbox, a receipt.
///
/// The form posts without a script, so no JSON media type can stand as the
/// CSRF boundary the intake uses: `Sec-Fetch-Site` does. A browser that
/// sends it and says the POST came from another site is refused; one that
/// sends none is a browser too old to say, or no browser at all, and neither
/// lets a page file a notice through somebody else. The body cap is applied
/// here, after the limiter, as the intake does (repo rule: every route with
/// a body states its own limit).
async fn notice_submit(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
) -> Response {
    let headers = request.headers();
    let lang = crate::i18n::Lang::from_accept_language(accept_language(headers));
    let Some(notice) = state.notice.as_ref() else {
        return notice_refusal(lang, pages::NoticeRefusal::Unavailable);
    };
    if sec_fetch_site(headers).is_some_and(|site| site != "same-origin") {
        return notice_refusal(lang, pages::NoticeRefusal::CrossSite);
    }
    let client_ip = intake_client_ip(headers);
    let body = match capped_body(
        request,
        &notice.limiter,
        client_ip,
        crate::notice::MAX_NOTICE_BODY,
    )
    .await
    {
        Ok(body) => body,
        Err(AuthError::RateLimited) => return notice_refusal(lang, pages::NoticeRefusal::Busy),
        Err(_) => return notice_refusal(lang, pages::NoticeRefusal::TooLarge),
    };

    let form = crate::notice::NoticeForm::parse(&body);
    let valid = match crate::notice::validate(&form) {
        Ok(valid) => valid,
        Err(problems) => {
            // Fixing a field is the same notice, so it gives its slot back:
            // only a notice that reaches the inbox counts.
            notice.limiter.release(&client_ip);
            return notice_html(
                StatusCode::UNPROCESSABLE_ENTITY,
                |nonce| {
                    pages::notice_page(lang, &form, pages::NoticeBanner::Problems(&problems), nonce)
                },
                false,
            );
        }
    };

    let reference = crate::notice::reference();
    let received = chrono::Utc::now();
    let delivered = notice
        .api
        .create_staff_pm(
            &crate::notice::pm_title(&reference),
            &crate::notice::pm_raw(&valid, &reference, received),
        )
        .await;
    let pm_topic = match delivered {
        Ok(pm_topic) => pm_topic,
        Err(err) => {
            // The Display is the operation and the status, never a body.
            tracing::error!(error = %err, "dsa notice not delivered");
            return notice_html(
                StatusCode::BAD_GATEWAY,
                |nonce| pages::notice_page(lang, &form, pages::NoticeBanner::Undelivered, nonce),
                false,
            );
        }
    };
    let delete_at = received + chrono::Duration::days(crate::notice::NOTICE_RETENTION_DAYS);
    if let Err(err) = notice.api.schedule_deletion(pm_topic, delete_at).await {
        // The notice reached the inbox: a missing timer leaves a manual
        // deletion to do, and must not turn a delivered notice into an error.
        tracing::warn!(error = %err, "dsa notice delivered without its deletion timer");
    }
    // The reference is random; nothing the notifier typed is logged.
    tracing::info!(reference = %reference, "dsa notice delivered to the notice inbox");
    notice_html(
        StatusCode::OK,
        |nonce| pages::notice_receipt_page(lang, &reference, valid.email.as_deref(), nonce),
        false,
    )
}

async fn transparency(headers: HeaderMap) -> Response {
    let lang = crate::i18n::Lang::from_accept_language(accept_language(&headers));
    // No session id in the markup, so this one may be cached.
    html_page(|nonce| pages::transparency_page(lang, nonce), true)
}

/// Constant-time-ish bearer check for the internal support endpoints. Empty
/// configured token = feature disabled (always rejects).
fn internal_authorized(state: &AppState, headers: &HeaderMap) -> bool {
    if state.internal_token.is_empty() {
        return false;
    }
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| {
            // Length-independent equality via HMAC would be overkill here; the
            // token is a 32-byte random secret on a private network.
            bool::from(t.as_bytes().ct_eq(state.internal_token.as_bytes()))
        })
}

async fn lookup_by_pubkey(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ss58): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !internal_authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let pubkey = warren_contract::ss58::decode(&ss58).map_err(|_| StatusCode::BAD_REQUEST)?;
    // Handle is deterministic: recompute it even for a wallet that never
    // logged in, so support can answer "what is this customer's handle".
    let derived = handle::derive(&state.handle_secret, &pubkey);
    // external_id (the keyed hash of the pubkey) is the join key now; no
    // cleartext pubkey is stored, so we look up by the re-derived external_id.
    let registered = store::username_for_external_id(&state.forum_pool, &derived.external_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    // Subscription standing for support diagnostics (admins are backend admins
    // anyway). Payment amounts stay out of reach by design (payment_ledger has
    // no identity columns), so this exposes only ever-paid / active / expiry.
    let sub = store::subscription_status(&state.warren_pool, &ss58)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({
        "pubkey_ss58": ss58,
        "handle": derived.username,
        "registered": registered.is_some(),
        "ever_paid": sub.ever_paid,
        "active": sub.active,
        "expires_at_unix": sub.expires_at_unix,
    })))
}

async fn lookup_by_handle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !internal_authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    // The reverse handle -> pubkey lookup is gone by design: warren-connect no
    // longer stores a cleartext wallet, only the keyed external_id. Support can
    // confirm the handle exists but cannot resolve it back to a wallet.
    let exists = store::username_exists(&state.forum_pool, &username)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({
        "username": username,
        "registered": exists,
        "pubkey_ss58": serde_json::Value::Null,
    })))
}

/// Verifies a request to a signed route under either scheme: the session
/// headers of authentication `/v2` when it carries `X-Warren-Session`, the
/// `/v1` wallet signature otherwise. Reads nothing and spends nothing: the
/// route gates the request, then admits it through [`admit_signed`].
///
/// # Errors
/// The [`AuthError`] of the scheme's first failed check.
fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    now_unix: u64,
) -> Result<VerifiedRequest, AuthError> {
    if let Some(session) = headers.get(HEADER_SESSION) {
        let session = extract_session_headers(session, headers)?;
        return state
            .auth_v2
            .verify_request(&session, method, path, body, now_unix);
    }
    verify_signed_request(
        &extract_signed_headers(headers)?,
        method,
        path,
        body,
        now_unix,
    )
}

/// How far the request's timestamp header is from `now_unix`, for the clock
/// skew lines: a duration, never an identifier.
fn header_drift(headers: &HeaderMap, now_unix: u64) -> u64 {
    headers
        .get(HEADER_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(0, |timestamp| now_unix.abs_diff(timestamp))
}

/// Admits a verified request past the route's gate: a `/v1` signature is
/// first held to [`V1Policy`] and to its account's key set, a session to
/// its account's standing and its device's, then the nonce is spent.
///
/// The reads sit here, past the gate, rather than in [`authenticate`]: a
/// wallet that costs nothing to mint is stopped by the gate (never paid, no
/// forum link) and orders no read. They run in `gate`, the bulkhead of the
/// route's other reads. A moved account is refused whatever the rule, the
/// rollback included: its address now belongs to nobody.
///
/// Both fail closed. A `/v1` signature whose key set cannot be read is
/// refused, since nothing then says whether its account went hybrid-only;
/// an account found unregistered is answered from memory for a short while,
/// which is a recorded answer and no guess. A session whose account or
/// device cannot be read is refused too. What that costs is the signed
/// routes, staff included, while the Warren database is unreachable.
///
/// # Errors
/// [`AuthError::UpdateRequired`] for a `/v1` signature the rule refuses,
/// [`AuthError::AccountClosed`] for a moved account,
/// [`AuthError::SessionExpired`] for a session of a revoked device or of an
/// account with no key set, [`AuthError::Forum`] when a read fails or its
/// gate is full, [`AuthError::Nonce`] as [`VerifiedRequest::admit`].
async fn admit_signed(
    state: &AppState,
    request: &VerifiedRequest,
    gate: &crate::gate::GateLimiter,
) -> Result<Admitted, AuthError> {
    match request.scheme {
        Scheme::V1 => {
            let policy = state.auth_v2.v1_policy;
            if policy == V1Policy::RefuseAll {
                return Err(AuthError::UpdateRequired);
            }
            if let Some(stored) = v1_key_set(state, &request.identity, gate).await? {
                if stored.closed {
                    return Err(AuthError::AccountClosed);
                }
                if stored.hybrid_only && policy == V1Policy::PerAccount {
                    return Err(AuthError::UpdateRequired);
                }
            }
        }
        Scheme::Session => session_standing(state, request, gate).await?,
    }
    request.admit(&state.nonces, now_unix())
}

/// The key set of the account behind a `/v1` signature: `None` for an
/// account that registered none.
///
/// # Errors
/// [`AuthError::Forum`] when the read fails or finds its gate full.
async fn v1_key_set(
    state: &AppState,
    identity: &crate::verify::VerifiedIdentity,
    gate: &crate::gate::GateLimiter,
) -> Result<Option<crate::auth_v2::StoredKeySet>, AuthError> {
    if state.gates.unregistered.holds(&identity.pubkey, now_unix()) {
        return Ok(None);
    }
    let started = state.gates.unregistered.start_read();
    match gate
        .run(state.identity.key_set(&identity.pubkey_ss58))
        .await
    {
        Ok(Ok(Some(stored))) if stored.kind == KeyHolder::Account.text_id() => Ok(Some(stored)),
        Ok(Ok(_)) => {
            state
                .gates
                .unregistered
                .record(identity.pubkey, started, now_unix());
            Ok(None)
        }
        Ok(Err(err)) => {
            tracing::warn!(
                kind = sqlx_error_kind(&err),
                "key set lookup failed: wallet signature refused"
            );
            Err(AuthError::Forum)
        }
        Err(GateBusy) => Err(AuthError::Forum),
    }
}

/// Holds a session to what warren-api records now: its account still has
/// an open key set, and the device its login named is not revoked. Read
/// uncached on every use, so a move or a revocation ends the session at its
/// next request.
///
/// # Errors
/// [`AuthError::AccountClosed`] for a moved account,
/// [`AuthError::SessionExpired`] for an account with no key set or a
/// revoked device (the client logs in again, and that login answers the
/// account's state), [`AuthError::Forum`] when a read fails or its gate is
/// full.
async fn session_standing(
    state: &AppState,
    request: &VerifiedRequest,
    gate: &crate::gate::GateLimiter,
) -> Result<(), AuthError> {
    let stored = match gate
        .run(state.identity.key_set(&request.identity.pubkey_ss58))
        .await
    {
        Ok(Ok(stored)) => stored,
        Ok(Err(err)) => {
            tracing::warn!(
                kind = sqlx_error_kind(&err),
                "key set lookup failed: session refused"
            );
            return Err(AuthError::Forum);
        }
        Err(GateBusy) => return Err(AuthError::Forum),
    };
    match stored {
        Some(stored) if stored.kind == KeyHolder::Account.text_id() => {
            if stored.closed {
                return Err(AuthError::AccountClosed);
            }
        }
        _ => return Err(AuthError::SessionExpired),
    }
    let Some(device) = request.session_device() else {
        return Ok(());
    };
    match gate.run(state.identity.device_revoked(device)).await {
        Ok(Ok(false)) => Ok(()),
        Ok(Ok(true)) => {
            tracing::info!("session refused: its device was revoked");
            Err(AuthError::SessionExpired)
        }
        Ok(Err(err)) => {
            tracing::warn!(
                kind = sqlx_error_kind(&err),
                "device lookup failed: session refused"
            );
            Err(AuthError::Forum)
        }
        Err(GateBusy) => Err(AuthError::Forum),
    }
}

/// `POST /v2/auth/login`: an account's login signed by its registered key
/// set, answered with a session at this broker's audience.
///
/// Unauthenticated, so everything that needs no database comes first (the
/// body, the holder kind, the audience, the clock). The one read then runs
/// in the open bulkhead, and its answer serves the account's next logins
/// from memory for [`crate::auth_v2::KEY_SET_CACHE_SECS`]: a flood naming
/// one account costs one read per window, and no budget per account exists
/// for a stranger to spend in the account's place. The nonce is spent only
/// by a login that verified.
async fn auth_login(
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> Result<Response, AuthError> {
    let now = now_unix();
    let login = PendingLogin::parse(&body, now).map_err(|refusal| {
        if refusal == LoginRefusal::Clock {
            tracing::info!("auth login refused: client clock outside window");
        } else {
            tracing::debug!(?refusal, "auth login refused before any read");
        }
        AuthError::from(refusal)
    })?;
    let subject = login.subject();
    let account = *login.address().id();
    let stored = match state.auth_v2.key_sets.get(&account, now) {
        Some(stored) => stored,
        None => match state.gates.open.run(state.identity.key_set(&subject)).await {
            Ok(Ok(stored)) => {
                state.auth_v2.key_sets.put(account, stored.clone(), now);
                stored
            }
            Ok(Err(err)) => {
                tracing::error!(kind = sqlx_error_kind(&err), "key set lookup failed");
                return Err(AuthError::Forum);
            }
            Err(GateBusy) => return Err(AuthError::Forum),
        },
    };
    login.verify(stored.as_ref()).map_err(|refusal| {
        match refusal {
            LoginRefusal::Unreadable => {
                tracing::error!("auth login refused: the stored key set does not decode");
            }
            LoginRefusal::Refused(reason) => {
                tracing::debug!(reason = %reason, "auth login refused");
            }
            _ => tracing::info!(?refusal, "auth login refused"),
        }
        AuthError::from(refusal)
    })?;
    if !state
        .nonces
        .check_and_store(&subject, login.nonce_hex(), login.timestamp(), now_unix())
    {
        tracing::info!("auth login refused: nonce not admitted");
        return Err(AuthError::Nonce);
    }

    let mut id = [0u8; crate::auth_v2::SESSION_ID_LEN];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id);
    let grant = state.auth_v2.grant(&login, id, now)?;
    tracing::info!("auth login granted a session");
    Ok((StatusCode::OK, Json(grant)).into_response())
}

/// The session headers of an authentication `/v2` request.
fn extract_session_headers(
    session: &axum::http::HeaderValue,
    headers: &HeaderMap,
) -> Result<SessionHeaders, AuthError> {
    let text = |name: &str| -> Result<String, AuthError> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or(AuthError::Header)
    };
    let timestamp: u64 = text(HEADER_TIMESTAMP)?
        .parse()
        .map_err(|_| AuthError::Header)?;
    SessionHeaders::parse(
        session.to_str().map_err(|_| AuthError::Header)?,
        text(HEADER_TAG)?,
        timestamp,
        text(HEADER_NONCE)?,
    )
}

fn extract_signed_headers(headers: &HeaderMap) -> Result<SignedHeaders, AuthError> {
    let text = |name: &str| -> Result<String, AuthError> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or(AuthError::Header)
    };
    let timestamp: u64 = text(HEADER_TIMESTAMP)?
        .parse()
        .map_err(|_| AuthError::Header)?;
    Ok(SignedHeaders {
        pubkey_ss58: text(HEADER_PUBKEY)?,
        signature_hex: text(HEADER_SIGNATURE)?,
        timestamp,
        nonce_hex: text(HEADER_NONCE)?,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ATTACH_COOKIE, AuthError, HeaderMap, LOGIN_COOKIE, LegacyApproval, LegacyApprovalError,
        LoginForm, PresentedCookie, SsoUser, bound_approved_body, browser_key, handoff_url,
        login_allowed, login_approved_body, presented_cookie, staff_claim,
    };

    #[test]
    fn approved_login_echoes_the_handle_and_slot_and_nothing_else() {
        // The app can derive neither of these itself (the HMAC key is
        // server-side, the slot is drawn here), so this response is the only
        // channel that tells a wallet its own forum name and its own position
        // in the broadcast digest. Both key names are a contract with the
        // desktop and mobile clients.
        let body = login_approved_body("lusab-babad-dovok", Some(42));
        assert_eq!(body["status"], "approved");
        assert_eq!(body["handle"], "lusab-babad-dovok");
        assert_eq!(body["notify_slot"], 42);
        let object = body.as_object().expect("the body is a JSON object");
        assert_eq!(
            object.len(),
            3,
            "no fourth field may creep in: the response goes to a client that only proved key control"
        );
    }

    #[test]
    fn an_approved_login_with_no_slot_omits_the_field_rather_than_nulling_it() {
        let body = login_approved_body("lusab-babad-dovok", None);

        assert_eq!(body["status"], "approved");
        assert!(
            body.as_object()
                .expect("object")
                .get("notify_slot")
                .is_none(),
            "an absent slot must read as absent, so a client cannot mistake it for slot 0"
        );
    }

    #[test]
    fn paying_wallet_is_allowed() {
        assert!(login_allowed(true, false));
    }

    #[test]
    fn never_paid_non_admin_is_refused() {
        assert!(!login_allowed(false, false));
    }

    #[test]
    fn admin_that_never_paid_is_still_allowed() {
        // An operator must never be locked out of their own forum by the
        // anti-sybil paywall, even with no subscription row.
        assert!(login_allowed(false, true));
    }

    #[test]
    fn staff_is_asserted_only_on_a_bound_same_device_approval() {
        use crate::sessions::Approach;

        assert!(staff_claim(true, Approach::SameDevice, LoginForm::Bound));
        assert!(
            !staff_claim(true, Approach::CrossDevice, LoginForm::Bound),
            "a QR is read from another device, which is the exact shape of a relayed approval: \
             no grant may ride on it"
        );
        assert!(
            !staff_claim(true, Approach::SameDevice, LoginForm::Legacy),
            "a legacy approval completes without the code, so it never carries a grant"
        );
        assert!(!staff_claim(false, Approach::SameDevice, LoginForm::Bound));
        assert!(!staff_claim(false, Approach::CrossDevice, LoginForm::Bound));
    }

    #[test]
    fn a_cross_device_login_still_signs_in() {
        use crate::sessions::Approach;

        // An operator signing in from their phone is still let through the
        // paywall and still logs in. Only the staff CLAIM is withheld, and
        // Discourse keeps the grant it holds.
        assert!(
            login_allowed(false, true),
            "the gate reads the allowlist, not the approach"
        );
        let body = login_approved_body("lusab-babad-dovok", Some(1));
        assert_eq!(body["status"], "approved");
        assert!(!staff_claim(true, Approach::CrossDevice, LoginForm::Bound));
    }

    #[test]
    fn the_legacy_setting_is_allow_or_deny_and_nothing_else() {
        assert_eq!(LegacyApproval::parse(None), Ok(LegacyApproval::Deny));
        assert_eq!(LegacyApproval::parse(Some("")), Ok(LegacyApproval::Deny));
        assert_eq!(
            LegacyApproval::parse(Some("deny")),
            Ok(LegacyApproval::Deny)
        );
        assert_eq!(
            LegacyApproval::parse(Some(" allow ")),
            Ok(LegacyApproval::Allow)
        );
        for typo in ["Allow", "yes", "true", "allowed"] {
            assert_eq!(
                LegacyApproval::parse(Some(typo)),
                Err(LegacyApprovalError),
                "{typo} must fail the start, not pick a side"
            );
        }
    }

    #[test]
    fn the_login_form_is_named_by_its_version_and_an_unknown_one_is_refused() {
        assert_eq!(LoginForm::of(None), Ok(LoginForm::Legacy));
        assert_eq!(LoginForm::of(Some(2)), Ok(LoginForm::Bound));
        assert_eq!(LoginForm::of(Some(1)), Err(AuthError::Payload));
        assert_eq!(LoginForm::of(Some(3)), Err(AuthError::Payload));
    }

    #[test]
    fn a_bound_approval_answers_the_legacy_fields_plus_the_completion() {
        let store = crate::sessions::SessionStore::default();
        let browser = crate::sessions::BrowserSecret::generate().key();
        let ids = store
            .create("n".into(), "r".into(), &browser, 0)
            .expect("create");
        let (claim, _) = store.claim_approval(&ids.sid, "e", 1).expect("claim");
        let code = claim
            .approve_bound(
                &crate::verify::Admitted::for_tests(),
                SsoUser {
                    external_id: "e".into(),
                    username: "u".into(),
                    email: "e@x".into(),
                    member: true,
                    subscriber: true,
                    admin: false,
                },
                1,
            )
            .expect("approve");
        let url = handoff_url("connect.example.test", &ids.sid, &code);

        let body = bound_approved_body("lusab-babad-dovok", Some(3), &code, Some(&url));

        assert_eq!(
            body.to_string(),
            format!(
                r#"{{"completion":{{"code":"{c}","handoff_url":"https://connect.example.test/handoff#sid={sid}&code={c}"}},"handle":"lusab-babad-dovok","notify_slot":3,"status":"approved"}}"#,
                c = code.as_str(),
                sid = ids.sid
            ),
            "keys in ascending order, the id and the code in the fragment only"
        );
        let without = bound_approved_body("lusab-babad-dovok", None, &code, None);
        assert_eq!(
            without["completion"].as_object().map(|c| c.len()),
            Some(1),
            "a cross-device completion is the code alone"
        );
    }

    fn cookie_headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(
                axum::http::header::COOKIE,
                value.parse().expect("header value"),
            );
        }
        headers
    }

    #[test]
    fn the_login_cookie_is_found_among_others_and_a_bad_one_is_told_from_none() {
        let secret = "0123456789abcdef".repeat(4);
        let headers = cookie_headers(&[
            "_forum_session=x",
            &format!("theme=dark; {LOGIN_COOKIE}={secret}"),
        ]);
        let found = presented_cookie(&headers, LOGIN_COOKIE);
        assert!(matches!(found, PresentedCookie::Secret(s) if s.as_str() == secret));
        assert!(
            matches!(
                presented_cookie(&headers, ATTACH_COOKIE),
                PresentedCookie::Absent
            ),
            "a login secret binds no attach session"
        );
        assert!(matches!(
            presented_cookie(&cookie_headers(&["theme=dark"]), LOGIN_COOKIE),
            PresentedCookie::Absent
        ));
        assert!(matches!(
            presented_cookie(
                &cookie_headers(&[&format!("{LOGIN_COOKIE}=forged")]),
                LOGIN_COOKIE
            ),
            PresentedCookie::Malformed
        ));
        assert_eq!(
            browser_key(&cookie_headers(&[&format!("{LOGIN_COOKIE}=forged")])).map(|_| ()),
            Err(AuthError::BrowserMismatch),
            "a cookie that binds nothing is refused like a stranger's"
        );
    }
}
