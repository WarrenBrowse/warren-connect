//! What the service logs while it handles DSA notices, captured at run time.
//!
//! `log_privacy.rs` scans the source for known leaking shapes; this runs the
//! real router through a delivered notice, a forum failure and a refused
//! notice, and reads every line the subscriber wrote. It is alone in its
//! binary on purpose: tracing caches each call site's interest process-wide,
//! so a test on another thread hitting the same line first can leave a
//! thread-scoped capture empty.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse as _;
use axum::routing::post;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;

use warren_connect::forum_api::ForumApi;
use warren_connect::intake::RateLimiter;
use warren_connect::routes::{AppState, NoticeState, router};
use warren_connect::store::IdentityStore;

const CLIENT_IP: &str = "203.0.113.9";
const USER_AGENT: &str = "NoticeTestAgent/1.0";

/// A `MakeWriter` that keeps everything the subscriber writes.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("capture mutex").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = CapturedWriter;
    fn make_writer(&'a self) -> Self::Writer {
        CapturedWriter(self.0.clone())
    }
}

/// A forum that files every PM, or refuses every one with a 500.
async fn spawn_forum(up: bool) -> String {
    let app = axum::Router::new()
        .route(
            "/posts.json",
            post(move || async move {
                if up {
                    Json(serde_json::json!({ "id": 1, "topic_id": 5150 })).into_response()
                } else {
                    (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response()
                }
            }),
        )
        .route(
            "/t/{topic_id}/timer.json",
            post(|| async { Json(serde_json::json!({ "success": "OK" })) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let addr = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("stub serves");
    });
    format!("http://{addr}")
}

fn state(url: &str) -> Arc<AppState> {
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
        sessions: Default::default(),
        legacy_approval: Default::default(),
        nonces: Default::default(),
        auth_v2: Default::default(),
        attach: Default::default(),
        gates: Default::default(),
        forum_api: None,
        intake: None,
        report: None,
        notice: Some(NoticeState {
            api: ForumApi::new(url, "k".into(), "system".into(), "legal-test".into()),
            limiter: RateLimiter::new(5, 30, 3_600),
        }),
    })
}

fn submit(fields: &[(&str, &str)]) -> Request<Body> {
    Request::post("/notice")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .header("x-forwarded-for", CLIENT_IP)
        .header("user-agent", USER_AGENT)
        .body(Body::from(
            serde_urlencoded::to_string(fields).expect("form encodes"),
        ))
        .expect("request")
}

#[tokio::test]
async fn nothing_from_a_notice_reaches_a_log_line() {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(captured.clone())
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "info,warren_connect=trace",
        ))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fields = [
        ("content_url", "https://forum.warrenbrowse.com/t/123/4"),
        (
            "explanation",
            "It publishes the home address of a named person.",
        ),
        ("name", "Ana Popescu"),
        ("email", "ana.popescu@example.org"),
        ("good_faith", "yes"),
    ];
    let up = state(&spawn_forum(true).await);
    let down = state(&spawn_forum(false).await);
    for (state, request, expected) in [
        (&up, submit(&fields), StatusCode::OK),
        (&down, submit(&fields), StatusCode::BAD_GATEWAY),
        (&up, submit(&fields[..4]), StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let response = router(state.clone())
            .oneshot(request)
            .await
            .expect("infallible");
        assert_eq!(response.status(), expected);
    }

    let logs =
        String::from_utf8(captured.0.lock().expect("capture mutex").clone()).expect("utf-8 logs");
    assert!(
        logs.contains("dsa notice delivered") && logs.contains("dsa notice not delivered"),
        "the capture sees the service's own lines: {logs}"
    );
    for leaked in [
        "t/123/4",
        "home address",
        "Popescu",
        "ana.popescu",
        "example.org",
        CLIENT_IP,
        USER_AGENT,
    ] {
        assert!(
            !logs.contains(leaked),
            "a log line carries {leaked}: {logs}"
        );
    }
}
