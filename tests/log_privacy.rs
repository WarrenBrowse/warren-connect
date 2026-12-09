//! Privacy invariants on what warren-connect may log.
//!
//! Mirror of the `log_privacy.rs` guards carried by every other Warren
//! service (warren-api, warren-exit, warren-client): no `tracing::*` call
//! site may interpolate a full wallet pubkey, a client IP, a request nonce
//! or signature, the pairwise forum identifiers, or any of the shared
//! secrets this broker holds (the DiscourseConnect secret, the forum handle
//! HMAC key, the Discourse API key).
//!
//! This broker is the one Warren service that sees a wallet pubkey and a
//! forum identity in the same process, so a single unredacted log line here
//! would rebuild exactly the link the pairwise handle exists to break. No log
//! line names the wallet at all, not even through `warren_contract::redact`.
//!
//! The check runs at source level with a walkdir over `src/` so a newly
//! added module cannot slip past it.

/// Substrings forbidden in code (post `code_only` filter).
///
/// Every entry matches the tracing-specific interpolation syntax
/// (`name = %value` for Display, `name = ?value` for Debug, or the bare
/// `, name,` field shorthand). Matching that syntax rather than the bare
/// identifier is what keeps SQL literals (`WHERE username = $1`) and route
/// templates out of the scan.
const FORBIDDEN_LITERAL_SUBSTRINGS: &[&str] = &[
    // Full wallet pubkey, in either encoding: the full value is a stable
    // correlation key across every request of the same user. The redacted
    // prefix is refused too (`no_log_line_carries_a_wallet_even_redacted`).
    "= %identity.pubkey",
    "= ?identity.pubkey",
    "= %pubkey_ss58",
    "= ?pubkey_ss58",
    "= %pubkey_hex",
    "= ?pubkey_hex",
    ", pubkey_ss58,",
    // Pairwise forum identity. Non-invertible, but still a stable per-user
    // identifier: logging it correlates a user's forum activity across lines.
    "external_id = %",
    "external_id = ?",
    "username = %",
    "username = ?",
    // Synthetic Discourse email. Derived from the handle, so logging it
    // leaks the handle.
    "email = %",
    "email = ?",
    // Client IP: never identify a user by source address. Caddy already
    // pins the forwarded header to a null value; the service must not
    // recover one from its own socket either.
    "{remote_addr}",
    "{client_addr}",
    "{peer_addr}",
    "remote_address()",
    "ConnectInfo",
    // Request authenticator material: a logged nonce or signature turns a
    // read-only log into a replay kit.
    "nonce = %",
    "nonce = ?",
    ", nonce,",
    "signature = %",
    "signature = ?",
    "signature_hex = %",
    "signature_hex = ?",
    // Shared secrets held by this broker.
    "connect_secret = %",
    "connect_secret = ?",
    ", connect_secret,",
    "handle_secret = %",
    "handle_secret = ?",
    ", handle_secret,",
    "api_key = %",
    "api_key = ?",
    ", api_key,",
    // The signed DiscourseConnect payload carries the nonce and the return
    // URL: logging it defeats the nonce guard.
    "sso = %",
    "sso = ?",
    "payload = %",
    "payload = ?",
    // A bare `e` binding at a tracing call site is an unmapped error, in
    // practice an `sqlx::Error` whose Debug carries the Postgres error DETAIL,
    // which echoes the offending row values (a handle, a keyed external_id).
    // Every sqlx call site goes through `store::error_kind` instead, which
    // yields a coarse `&'static str`. The closing character is part of the
    // pattern so a properly named error (`error = %err`) is not caught.
    "= ?e,",
    "= ?e)",
    "= %e,",
    "= %e)",
];

fn read_module(path: &str) -> String {
    std::fs::read_to_string(format!("src/{path}"))
        .unwrap_or_else(|e| panic!("read src/{path}: {e}"))
}

/// Lines starting with `//` (incl. `///` and `//!`) are exempt: doc comments
/// legitimately name these fields while describing why they are never logged.
fn code_only(body: &str) -> String {
    body.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_no_forbidden_in(file: &str) {
    let body = code_only(&read_module(file));
    for substr in FORBIDDEN_LITERAL_SUBSTRINGS {
        assert!(
            !body.contains(substr),
            "source file `src/{file}` contains forbidden log-leakage substring {substr:?}. \
             warren-connect must never log a full wallet pubkey, a pairwise forum \
             identifier, a client IP, a nonce or signature, or a shared secret. \
             Leave the identifier out of the log line."
        );
    }
}

fn collect_rs_files(dir: &std::path::Path, prefix: &str, acc: &mut Vec<String>) {
    let entries = std::fs::read_dir(dir).expect("read_dir src/");
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if path.is_dir() {
            collect_rs_files(&path, &rel, acc);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            acc.push(rel);
        }
    }
}

#[test]
fn every_warren_connect_module_passes_log_privacy_scan() {
    let mut files = Vec::new();
    collect_rs_files(std::path::Path::new("src"), "", &mut files);
    assert!(
        !files.is_empty(),
        "walkdir must find at least one .rs file in src/"
    );
    for file in files {
        assert_no_forbidden_in(&file);
    }
}

/// The scan is only worth its runtime if it actually rejects a leak, so pin
/// that: a synthetic line in the shape the service would really write must
/// trip every identifier class the guard claims to cover.
#[test]
fn the_scan_rejects_a_leaking_log_line() {
    let leaks = [
        r#"tracing::info!(pubkey = %identity.pubkey_ss58, "forum login approved");"#,
        r#"tracing::info!(external_id = %forum.external_id, "link upserted");"#,
        r#"tracing::warn!(nonce = %nonce, "replayed nonce");"#,
        r#"tracing::error!(handle_secret = ?state.handle_secret, "hmac failed");"#,
    ];
    for leak in leaks {
        let body = code_only(leak);
        assert!(
            FORBIDDEN_LITERAL_SUBSTRINGS
                .iter()
                .any(|s| body.contains(s)),
            "the guard must reject this leaking line: {leak}"
        );
    }
}

/// Every `tracing::<level>!(...)` call site in a source body, as the text
/// between the macro's parentheses. String literals are skipped when
/// balancing the parentheses, so a message like `"(API 35)"` cannot cut a
/// block short.
fn tracing_call_sites(body: &str) -> Vec<String> {
    let mut sites = Vec::new();
    for level in ["error", "warn", "info", "debug", "trace"] {
        let opener = format!("tracing::{level}!(");
        let mut from = 0;
        while let Some(at) = body[from..].find(&opener) {
            let start = from + at + opener.len();
            let mut depth = 1usize;
            let mut in_string = false;
            let mut escaped = false;
            let mut end = None;
            for (offset, ch) in body[start..].char_indices() {
                if in_string {
                    match ch {
                        '\\' if !escaped => escaped = true,
                        '"' if !escaped => in_string = false,
                        _ => escaped = false,
                    }
                    continue;
                }
                match ch {
                    '"' => in_string = true,
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(start + offset);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let end = end.expect("unbalanced tracing call site");
            sites.push(body[start..end].to_owned());
            from = end;
        }
    }
    sites
}

/// A line that names both the wallet and a topic is the wallet-to-forum link
/// the pairwise handle exists to break, and `docker logs` is retained. Even
/// redacted, an 8-character prefix over a user base of tens of wallets is
/// identifying. Refusals are no exception: on the attach-logs path the
/// topic is public and the author check has already tied the signer to it,
/// so a refusal naming both is the same link. A line carries the topic or
/// the wallet, never both: a topic-mode line keeps the topic (the author is
/// recoverable from the topic itself), a pre-topic line keeps the wallet.
fn wallet_to_topic_links(body: &str) -> Vec<String> {
    tracing_call_sites(&code_only(body))
        .into_iter()
        .filter(|site| site.contains("pubkey") && names_a_topic(site))
        .collect()
}

/// Any spelling of the topic a call site could carry: the id, the public
/// URL, or a `topic` binding.
fn names_a_topic(site: &str) -> bool {
    site.contains("topic_id") || site.contains("topic_url") || site.contains("topic =")
}

/// `tracing_call_sites` finds fully qualified `tracing::<level>!(` sites and
/// nothing else, so the guard is only as good as that spelling being the
/// only one in `src/`: a `use tracing::info;` plus a bare `info!(...)` would
/// be invisible to it. Pin the assumption: no `use tracing` import, and every
/// `<level>!(` occurrence is preceded by `tracing::`.
#[test]
fn every_tracing_call_site_is_fully_qualified() {
    let mut files = Vec::new();
    collect_rs_files(std::path::Path::new("src"), "", &mut files);
    for file in files {
        let body = code_only(&read_module(&file));
        assert!(
            !body.contains("use tracing"),
            "src/{file} imports from tracing; the log guards only see `tracing::<level>!(` sites"
        );
        for level in ["error", "warn", "info", "debug", "trace"] {
            let bare = body.matches(&format!("{level}!(")).count();
            let qualified = body.matches(&format!("tracing::{level}!(")).count();
            assert_eq!(
                bare, qualified,
                "src/{file} has a `{level}!(` call the log guards cannot see; write `tracing::{level}!(`"
            );
        }
    }
}

#[test]
fn no_line_links_a_wallet_to_a_topic() {
    let mut files = Vec::new();
    collect_rs_files(std::path::Path::new("src"), "", &mut files);
    for file in files {
        let links = wallet_to_topic_links(&read_module(&file));
        assert!(
            links.is_empty(),
            "src/{file} logs a wallet next to a topic: {links:?}. \
             Drop the pubkey field; the topic id alone is what the operator needs."
        );
    }
}

#[test]
fn the_link_scan_rejects_any_line_carrying_both_and_keeps_a_one_sided_one() {
    let success = r#"
        tracing::info!(
            pubkey = %redact(&identity.pubkey_ss58),
            topic_id,
            "in-app report topic created (API 35)"
        );
    "#;
    assert_eq!(wallet_to_topic_links(success).len(), 1);
    let refusal_with_both = r#"
        tracing::info!(
            pubkey = %redact(&identity.pubkey_ss58),
            topic_id = req.topic_id,
            "attach-logs refused: signer is not the topic author"
        );
    "#;
    assert_eq!(wallet_to_topic_links(refusal_with_both).len(), 1);
    let topic_only_refusal = r#"
        tracing::info!(
            topic_id = req.topic_id,
            "attach-logs refused: signer is not the topic author"
        );
    "#;
    assert!(wallet_to_topic_links(topic_only_refusal).is_empty());
    let no_topic =
        r#"tracing::info!(pubkey = %redact(&identity.pubkey_ss58), "forum login approved");"#;
    assert!(wallet_to_topic_links(no_topic).is_empty());
    let by_url =
        r#"tracing::info!(pubkey = %redact(&identity.pubkey_ss58), topic_url = %url, "created");"#;
    assert_eq!(wallet_to_topic_links(by_url).len(), 1);
    let by_binding =
        r#"tracing::info!(pubkey = %redact(&identity.pubkey_ss58), topic = id, "created");"#;
    assert_eq!(wallet_to_topic_links(by_binding).len(), 1);
}

#[test]
fn the_qualification_check_sees_a_bare_call_site() {
    let bare = code_only(
        r#"
        use tracing::info;
        info!(topic_id, "created");
        "#,
    );
    assert!(bare.contains("use tracing"));
    assert_ne!(
        bare.matches("info!(").count(),
        bare.matches("tracing::info!(").count()
    );
}

/// Identifiers a login capability travels under. A session id is relayable
/// by design, and one in a retained log line is a login anybody reading the
/// log can take over while it lives; the completion code and the login
/// cookie are the two proofs that complete it.
const CAPABILITY_IDENTIFIERS: &[&str] = &[
    "sid",
    "qr_sid",
    "primary_sid",
    "code",
    "typed",
    "cookie",
    "secret",
    "browser",
    "completion",
    "handoff",
    // Authentication /v2: the grant carries the session key, and the tag
    // and the session id are the request authenticator.
    "grant",
    "session_key_hex",
    "tag_hex",
    "session_id",
    "session_id_hex",
];

/// The identifiers of a call site, string literals skipped, so the message
/// text ("code attempts exhausted") is free to name what the fields may not.
fn identifiers_outside_strings(site: &str) -> Vec<String> {
    let mut outside = String::new();
    let mut in_string = false;
    let mut escaped = false;
    for ch in site.chars() {
        if in_string {
            match ch {
                '\\' if !escaped => escaped = true,
                '"' if !escaped => in_string = false,
                _ => escaped = false,
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            outside.push(' ');
        } else {
            outside.push(ch);
        }
    }
    outside
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

fn capabilities_in(body: &str) -> Vec<String> {
    tracing_call_sites(&code_only(body))
        .into_iter()
        .filter(|site| {
            identifiers_outside_strings(site).iter().any(|ident| {
                CAPABILITY_IDENTIFIERS.contains(&ident.as_str()) || ident.ends_with("_sid")
            })
        })
        .collect()
}

#[test]
fn no_log_line_carries_a_session_id_a_completion_code_or_the_login_cookie() {
    let mut files = Vec::new();
    collect_rs_files(std::path::Path::new("src"), "", &mut files);
    for file in files {
        let leaks = capabilities_in(&read_module(&file));
        assert!(
            leaks.is_empty(),
            "src/{file} logs a login capability: {leaks:?}"
        );
    }
}

#[test]
fn the_capability_scan_rejects_each_carrier_and_keeps_a_message_that_names_one() {
    for leak in [
        r#"tracing::info!(sid = %sid, "forum login approved");"#,
        r#"tracing::info!(session = %ids.qr_sid, "created");"#,
        r#"tracing::debug!(?code, "code rejected");"#,
        r#"tracing::warn!(value = cookie.as_str(), "bad cookie");"#,
        r#"tracing::info!(url = %handoff_url(&host, &primary_sid, &code), "handoff");"#,
        r#"tracing::info!(login = %login.sid, "approved");"#,
        r#"tracing::debug!(?grant, "auth login granted");"#,
        r#"tracing::debug!(tag = %headers.tag_hex, "bad tag");"#,
    ] {
        assert_eq!(capabilities_in(leak).len(), 1, "must reject: {leak}");
    }
    let clean = r#"tracing::info!("forum login cancelled: completion code attempts exhausted");"#;
    assert!(capabilities_in(clean).is_empty());
}

/// A log line carries no wallet at all, not even the redacted prefix. Eight
/// characters of an SS58 address are a stable per-user key across lines, and
/// the forum logs sit next to the forum identity: published retention for
/// these logs promises no wallet in them.
#[test]
fn no_log_line_carries_a_wallet_even_redacted() {
    let mut files = Vec::new();
    collect_rs_files(std::path::Path::new("src"), "", &mut files);
    for file in files {
        let body = code_only(&read_module(&file));
        for site in tracing_call_sites(&body) {
            assert!(
                !site.contains("redact("),
                "src/{file} logs a redacted wallet: {site}"
            );
        }
    }
}
