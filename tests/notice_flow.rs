//! The DSA art. 16 notice form through the real axum router, with Discourse
//! stubbed by a local axum server that records the private messages and the
//! deletion timers it is sent.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::IntoResponse as _;
use axum::routing::post;
use http_body_util::BodyExt as _;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;

use warren_connect::attach::AttachStore;
use warren_connect::forum_api::ForumApi;
use warren_connect::intake::RateLimiter;
use warren_connect::nonces::NonceStore;
use warren_connect::notice::MAX_NOTICE_BODY;
use warren_connect::routes::{AppState, NoticeState, router};
use warren_connect::sessions::SessionStore;
use warren_connect::store::IdentityStore;

/// The group the notices are addressed to in these tests, distinct from the
/// `staff` default so a test can tell the notice inbox from the log inbox.
const NOTICE_GROUP: &str = "legal-test";

const CONTENT_URL: &str = "https://forum.warrenbrowse.com/t/123/4";
const EXPLANATION: &str = "This post publishes the home address and phone number of a named person.\nIt also names her employer.";
const NAME: &str = "Ana Popescu";
const EMAIL: &str = "ana.popescu@example.org";
const CLIENT_IP: &str = "203.0.113.9";
const USER_AGENT: &str = "NoticeTestAgent/1.0";

#[derive(Debug)]
struct StubCall {
    op: &'static str,
    api_username: String,
    body: serde_json::Value,
}

#[derive(Default)]
struct StubState {
    calls: Mutex<Vec<StubCall>>,
    /// Makes every post creation answer 500, as a forum that is down would.
    posts_fail: bool,
}

async fn stub_posts(
    State(s): State<Arc<StubState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> axum::response::Response {
    s.calls.lock().expect("stub mutex").push(StubCall {
        op: "post",
        api_username: headers
            .get("Api-Username")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        body,
    });
    if s.posts_fail {
        return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
    }
    Json(serde_json::json!({ "id": 100, "topic_id": 5150, "post_number": 1 })).into_response()
}

async fn stub_timer(
    State(s): State<Arc<StubState>>,
    Path(topic_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Json<serde_json::Value> {
    s.calls.lock().expect("stub mutex").push(StubCall {
        op: "timer",
        api_username: String::new(),
        body: serde_json::json!({ "topic_id": topic_id, "timer": body }),
    });
    Json(serde_json::json!({ "success": "OK" }))
}

async fn spawn_stub(state: StubState) -> (String, Arc<StubState>) {
    let state = Arc::new(state);
    let app = axum::Router::new()
        .route("/posts.json", post(stub_posts))
        .route("/t/{topic_id}/timer.json", post(stub_timer))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let addr = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("stub serves");
    });
    (format!("http://{addr}"), state)
}

fn test_state(notice: Option<NoticeState>) -> Arc<AppState> {
    let lazy = PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool never dials at build time");
    Arc::new(AppState {
        connect_secret: b"a-test-connect-secret-32-bytes!!".to_vec(),
        handle_secret: b"a-test-handle-secret-32-bytes!!!".to_vec(),
        public_host: "connect.test".into(),
        internal_token: String::new(),
        admins: Default::default(),
        forum_pool: lazy.clone(),
        warren_pool: lazy,
        identity: IdentityStore::Memory(Box::default()),
        discourse_pool: None,
        seen_pool: None,
        digest_generation: Default::default(),
        sessions: SessionStore::default(),
        legacy_approval: Default::default(),
        nonces: NonceStore::default(),
        auth_v2: Default::default(),
        attach: AttachStore::default(),
        gates: Default::default(),
        forum_api: None,
        intake: None,
        report: None,
        notice,
    })
}

fn notice_state(url: &str, limiter: RateLimiter) -> NoticeState {
    NoticeState {
        api: ForumApi::new(url, "k".into(), "system".into(), NOTICE_GROUP.into()),
        limiter,
    }
}

async fn configured() -> (Arc<AppState>, Arc<StubState>) {
    configured_with(StubState::default(), RateLimiter::new(5, 30, 3_600)).await
}

async fn configured_with(stub: StubState, limiter: RateLimiter) -> (Arc<AppState>, Arc<StubState>) {
    let (url, stub) = spawn_stub(stub).await;
    (test_state(Some(notice_state(&url, limiter))), stub)
}

fn valid_fields() -> Vec<(&'static str, &'static str)> {
    vec![
        ("content_url", CONTENT_URL),
        ("explanation", EXPLANATION),
        ("name", NAME),
        ("email", EMAIL),
        ("good_faith", "yes"),
    ]
}

fn without(field: &str) -> Vec<(&'static str, &'static str)> {
    valid_fields()
        .into_iter()
        .filter(|(k, _)| *k != field)
        .collect()
}

fn encode(fields: &[(&str, &str)]) -> String {
    serde_urlencoded::to_string(fields).expect("form encodes")
}

/// The POST a browser sends from the form page: urlencoded, same-origin.
fn submit(body: String) -> Request<Body> {
    Request::post("/notice")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .header("x-forwarded-for", CLIENT_IP)
        .header("user-agent", USER_AGENT)
        .body(Body::from(body))
        .expect("request")
}

fn form_page(lang: Option<&str>) -> Request<Body> {
    let mut builder = Request::get("/notice");
    if let Some(lang) = lang {
        builder = builder.header("accept-language", lang);
    }
    builder.body(Body::empty()).expect("request")
}

async fn send(state: &Arc<AppState>, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = router(state.clone())
        .oneshot(request)
        .await
        .expect("infallible");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (
        status,
        headers,
        String::from_utf8(bytes.to_vec()).expect("utf-8 page"),
    )
}

fn pms(stub: &StubState) -> Vec<serde_json::Value> {
    stub.calls
        .lock()
        .expect("stub mutex")
        .iter()
        .filter(|c| c.op == "post")
        .map(|c| c.body.clone())
        .collect()
}

fn raw_of(pm: &serde_json::Value) -> String {
    pm["raw"].as_str().expect("raw").to_owned()
}

/// The reference the PM title carries, which the notifier must see too.
fn reference_of(pm: &serde_json::Value) -> String {
    let title = pm["title"].as_str().expect("title");
    let reference = title
        .split_whitespace()
        .find(|w| w.starts_with("DSA-"))
        .expect("the title carries the reference");
    reference.to_owned()
}

#[tokio::test]
async fn the_form_asks_for_every_art_16_element_and_loads_nothing_from_elsewhere() {
    let (state, _stub) = configured().await;
    let (status, headers, page) = send(&state, form_page(None)).await;

    assert_eq!(status, StatusCode::OK);
    for field in [
        r#"name="content_url""#,
        r#"name="explanation""#,
        r#"name="name""#,
        r#"name="email""#,
        r#"name="csam""#,
        r#"name="good_faith""#,
    ] {
        assert!(page.contains(field), "the form carries {field}");
    }
    assert!(page.contains(r#"method="post""#) && page.contains(r#"action="/notice""#));
    assert!(
        page.contains("I am convinced in good faith that the information in this notice is accurate and complete"),
        "the good-faith statement is the art. 16(2)(d) wording"
    );
    assert!(
        page.contains("2011/93/EU"),
        "the CSAM exception names its directive"
    );
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("csp");
    assert!(
        csp.contains("default-src 'none'"),
        "nothing loads from anywhere: {csp}"
    );
    assert!(
        csp.contains("form-action 'self'"),
        "the form may post to this origin only: {csp}"
    );
    assert!(
        headers.get("set-cookie").is_none(),
        "the form sets no cookie"
    );
    assert!(!page.contains("<script"), "the form works without a script");
    for remote in ["src=\"http", "href=\"http://", "@import", "url("] {
        assert!(
            !page.contains(remote),
            "nothing is fetched from elsewhere: {remote}"
        );
    }
}

#[tokio::test]
async fn the_form_speaks_english_french_and_romanian() {
    let (state, _stub) = configured().await;
    for (accept, lang, heading) in [
        ("en-GB,en;q=0.9", "en", "Report illegal content"),
        ("fr-FR,fr;q=0.9", "fr", "Signaler un contenu illicite"),
        (
            "ro-RO,ro;q=0.9",
            "ro",
            "Semnaleaz\u{103} un con\u{21b}inut ilegal",
        ),
    ] {
        let (status, _, page) = send(&state, form_page(Some(accept))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            page.contains(&format!(r#"<html lang="{lang}">"#)),
            "{lang} page"
        );
        assert!(page.contains(heading), "{lang} heading");
    }
}

#[tokio::test]
async fn a_valid_notice_posts_one_staff_pm_carrying_the_fields_the_date_and_a_reference() {
    let (state, stub) = configured().await;
    let (status, headers, page) = send(&state, submit(encode(&valid_fields()))).await;

    assert_eq!(status, StatusCode::OK, "{page}");
    let pms = pms(&stub);
    assert_eq!(pms.len(), 1, "exactly one private message per notice");
    let pm = &pms[0];
    assert_eq!(pm["archetype"], "private_message");
    assert_eq!(
        pm["target_recipients"], NOTICE_GROUP,
        "the notice reaches the notice inbox"
    );
    let calls = stub.calls.lock().expect("stub mutex");
    assert_eq!(calls[0].api_username, "system");
    drop(calls);

    let raw = raw_of(pm);
    let reference = reference_of(pm);
    assert!(
        reference.len() == 12,
        "DSA- and 8 hex characters: {reference}"
    );
    assert!(raw.contains(&reference), "the body repeats the reference");
    assert!(raw.contains(CONTENT_URL));
    assert!(raw.contains("home address and phone number"));
    assert!(
        raw.contains("names her employer"),
        "every line of the explanation"
    );
    assert!(raw.contains(NAME));
    assert!(raw.contains(EMAIL));
    assert!(raw.contains("Good-faith statement:** confirmed"));
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    assert!(
        raw.contains(&today) && raw.contains("UTC"),
        "the UTC date of receipt"
    );
    assert!(
        raw.contains("legal@warrenbrowse.com"),
        "the gérant answers from the legal address"
    );
    assert!(
        !raw.contains(CLIENT_IP) && !raw.contains(USER_AGENT),
        "nothing from the transport reaches the forum"
    );

    assert!(
        page.contains(&reference),
        "the notifier leaves with the reference"
    );
    assert!(
        page.contains(EMAIL),
        "the receipt names where the decision goes"
    );
    assert!(page.contains("legal@warrenbrowse.com"));
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "a receipt carrying an email is never cached"
    );
}

#[tokio::test]
async fn the_notice_is_set_to_delete_itself_twelve_months_after_receipt() {
    let (state, stub) = configured().await;
    let (status, _, _) = send(&state, submit(encode(&valid_fields()))).await;
    assert_eq!(status, StatusCode::OK);

    let calls = stub.calls.lock().expect("stub mutex");
    let timer = calls
        .iter()
        .find(|c| c.op == "timer")
        .expect("a deletion timer on the notice PM");
    assert_eq!(
        timer.body["topic_id"], "5150",
        "the timer targets the notice PM"
    );
    assert_eq!(timer.body["timer"]["status_type"], "delete");
    let at =
        chrono::DateTime::parse_from_rfc3339(timer.body["timer"]["time"].as_str().expect("time"))
            .expect("rfc3339");
    let expected = chrono::Utc::now() + chrono::Duration::days(365);
    assert!(
        (at.with_timezone(&chrono::Utc) - expected)
            .num_seconds()
            .abs()
            < 60,
        "kept 12 months, as the kit states: {at}"
    );
}

#[tokio::test]
async fn each_missing_required_field_is_refused_and_posts_nothing() {
    let (state, stub) = configured().await;
    for field in ["content_url", "explanation", "name", "email", "good_faith"] {
        let (status, _, page) = send(&state, submit(encode(&without(field)))).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "a notice without {field} is refused"
        );
        assert!(
            page.contains(r#"name="content_url""#),
            "the form comes back to be fixed"
        );
    }
    assert!(pms(&stub).is_empty(), "no refused notice reaches the forum");
}

#[tokio::test]
async fn a_notice_about_child_sexual_abuse_material_needs_no_name_and_no_email() {
    let (state, stub) = configured().await;
    let fields = [
        ("content_url", CONTENT_URL),
        ("explanation", EXPLANATION),
        ("csam", "yes"),
        ("good_faith", "yes"),
    ];
    let (status, _, page) = send(&state, submit(encode(&fields))).await;

    assert_eq!(status, StatusCode::OK, "{page}");
    let pms = pms(&stub);
    assert_eq!(pms.len(), 1);
    let raw = raw_of(&pms[0]);
    assert!(raw.contains("Directive 2011/93/EU):** yes"));
    assert!(raw.contains("Notifier name:** not given"));
    assert!(raw.contains("Notifier email:** not given"));
    assert!(
        page.contains("no email address"),
        "the notifier is told no decision can reach them"
    );
}

#[tokio::test]
async fn a_malformed_link_or_email_is_refused() {
    let (state, stub) = configured().await;
    for (field, value) in [
        ("content_url", "javascript:alert(1)"),
        ("content_url", "forum.warrenbrowse.com/t/123"),
        ("content_url", "https://forum.warrenbrowse.com/t/1?q=`x`"),
        ("email", "ana.popescu.example.org"),
        ("email", "ana@localhost"),
        ("email", "ana `x`@example.org"),
    ] {
        let mut fields = without(field);
        fields.push((field, value));
        let (status, _, _) = send(&state, submit(encode(&fields))).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field} = {value}"
        );
    }
    assert!(pms(&stub).is_empty());
}

#[tokio::test]
async fn a_refused_notice_comes_back_with_what_was_typed_and_never_as_markup() {
    let (state, _stub) = configured().await;
    let hostile = "It says <script>alert(1)</script> & \"worse\"";
    let fields = [
        ("content_url", CONTENT_URL),
        ("explanation", hostile),
        ("name", NAME),
        ("email", EMAIL),
    ];
    let (status, _, page) = send(&state, submit(encode(&fields))).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        page.contains("good-faith statement"),
        "the page says what is missing"
    );
    assert!(page.contains(NAME) && page.contains(EMAIL) && page.contains(CONTENT_URL));
    assert!(
        page.contains("It says &lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;worse&quot;"),
        "the typed text comes back escaped"
    );
    assert!(!page.contains("<script>alert(1)"));
}

#[tokio::test]
async fn markdown_and_mentions_in_the_notice_stay_inert_in_the_pm() {
    let (state, stub) = configured().await;
    let fields = [
        ("content_url", CONTENT_URL),
        (
            "explanation",
            "Ping @admin and see ![pixel](https://tracker.example/p.png) [here](https://evil.example)",
        ),
        ("name", "@moderators"),
        ("email", EMAIL),
        ("good_faith", "yes"),
    ];
    let (status, _, _) = send(&state, submit(encode(&fields))).await;
    assert_eq!(status, StatusCode::OK);

    let raw = raw_of(&pms(&stub)[0]);
    assert!(
        !raw.contains("@admin") && !raw.contains("@moderators"),
        "no live mention: {raw}"
    );
    assert!(
        !raw.contains("![pixel]("),
        "no image the staff client would fetch: {raw}"
    );
    assert!(!raw.contains("[here]("), "no live link: {raw}");
}

#[tokio::test]
async fn an_oversize_notice_is_refused_before_anything_is_posted() {
    let (state, stub) = configured().await;
    let padding = "a".repeat(MAX_NOTICE_BODY);
    let mut fields = without("explanation");
    fields.push(("explanation", &padding));
    let body = encode(&fields);
    assert!(body.len() > MAX_NOTICE_BODY);

    let declared = {
        let mut request = submit(body.clone());
        request.headers_mut().insert(
            "content-length",
            body.len().to_string().parse().expect("header"),
        );
        request
    };
    let (status, _, _) = send(&state, declared).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "refused on its declared length"
    );

    let (status, _, _) = send(&state, submit(body)).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "refused while reading when undeclared"
    );
    assert!(pms(&stub).is_empty());
}

#[tokio::test]
async fn a_notice_posted_from_another_site_is_refused() {
    let (state, stub) = configured().await;
    let mut request = submit(encode(&valid_fields()));
    request
        .headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().expect("header"));
    let (status, _, _) = send(&state, request).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        pms(&stub).is_empty(),
        "a visitor's browser cannot be made to file a notice"
    );
}

#[tokio::test]
async fn a_refused_notice_spends_no_budget_and_a_flood_meets_429() {
    let (state, stub) = configured_with(StubState::default(), RateLimiter::new(1, 30, 3_600)).await;

    let (status, _, _) = send(&state, submit(encode(&without("good_faith")))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _) = send(&state, submit(encode(&valid_fields()))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "fixing the form costs no second slot"
    );
    let (status, _, page) = send(&state, submit(encode(&valid_fields()))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        page.contains("legal@warrenbrowse.com"),
        "the refusal names the other channel"
    );
    assert_eq!(pms(&stub).len(), 1);
}

#[tokio::test]
async fn a_forum_failure_answers_502_keeps_the_text_and_names_the_legal_address() {
    let (state, _stub) = configured_with(
        StubState {
            posts_fail: true,
            ..Default::default()
        },
        RateLimiter::new(5, 30, 3_600),
    )
    .await;
    let (status, _, page) = send(&state, submit(encode(&valid_fields()))).await;

    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(page.contains("legal@warrenbrowse.com"));
    assert!(
        page.contains("home address and phone number"),
        "nothing typed is lost"
    );
}

#[tokio::test]
async fn the_form_answers_503_and_names_the_legal_address_when_not_configured() {
    let state = test_state(None);
    let (status, _, page) = send(&state, submit(encode(&valid_fields()))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(page.contains("legal@warrenbrowse.com"));
}
