//! The DSA art. 16 notice-and-action form for the support forum.
//!
//! Anyone, member or not, can tell Warren about content on the forum they
//! consider illegal. The notice becomes one private message to the notice
//! inbox (a Discourse group), carrying the art. 16(2) elements, the UTC date
//! of receipt and a random reference, and nothing else about the notifier:
//! no IP, no user agent, no language. There is no mail infrastructure here,
//! so the PM also tells the gérant what to send from the legal address
//! (acknowledgement, art. 16(4); decision, art. 16(5)).
//!
//! Kit and procedure: `docs/FORUM-DSA-HOSTING-KIT.md` section 3.

use rand::RngCore as _;
use serde::Deserialize;

use crate::forum_api::escape_md_inline;
use crate::intake::{defang_mentions, quote_block};

/// Largest notice body accepted. Above the longest notice the form can send
/// (every field at its cap, every character four UTF-8 bytes, every byte
/// percent-encoded), so the cap only ever refuses what the form never sends.
pub const MAX_NOTICE_BODY: usize = 128 * 1024;
/// Longest content link accepted.
pub const MAX_URL_CHARS: usize = 2_000;
/// Shortest explanation accepted.
pub const MIN_EXPLANATION_CHARS: usize = 10;
/// Longest explanation accepted.
pub const MAX_EXPLANATION_CHARS: usize = 5_000;
/// Longest notifier name accepted.
pub const MAX_NAME_CHARS: usize = 200;
/// Longest email address accepted (RFC 5321 path limit).
pub const MAX_EMAIL_CHARS: usize = 254;
/// How long a notice stays in the inbox before Discourse deletes it: the
/// 12 months the kit and the forum terms state.
pub const NOTICE_RETENTION_DAYS: i64 = 365;

/// The address the gérant answers notifiers from.
pub const LEGAL_ADDRESS: &str = "legal@warrenbrowse.com";

/// The form as the browser posts it. Every field defaults to empty, so a
/// missing field is a validation problem the page can name, never a parse
/// error that loses what the notifier typed.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct NoticeForm {
    /// Link to the content (art. 16(2)(b)).
    pub content_url: String,
    /// Why the notifier considers the content illegal (art. 16(2)(a)).
    pub explanation: String,
    /// Notifier name (art. 16(2)(c)).
    pub name: String,
    /// Notifier email (art. 16(2)(c)).
    pub email: String,
    /// Ticked when the notice concerns an offence under Directive
    /// 2011/93/EU, which waives the name and the email (art. 16(2)(c)).
    pub csam: Option<String>,
    /// The good-faith statement (art. 16(2)(d)).
    pub good_faith: Option<String>,
}

impl NoticeForm {
    /// Parses an urlencoded body. A body that does not parse reads as an
    /// empty form, which validation then refuses field by field.
    #[must_use]
    pub fn parse(body: &[u8]) -> Self {
        serde_urlencoded::from_bytes(body).unwrap_or_default()
    }

    /// Whether the CSAM box is ticked.
    #[must_use]
    pub fn csam(&self) -> bool {
        ticked(self.csam.as_deref())
    }

    /// Whether the good-faith statement is ticked.
    #[must_use]
    pub fn good_faith(&self) -> bool {
        ticked(self.good_faith.as_deref())
    }
}

fn ticked(value: Option<&str>) -> bool {
    value.is_some_and(|v| !v.trim().is_empty())
}

/// A field the notifier has to fix, in form order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// The link is missing, too long, or not an `http(s)` link.
    Url,
    /// The explanation is missing, too short or too long.
    Explanation,
    /// The name is missing outside the CSAM exception, or too long.
    Name,
    /// The email is missing outside the CSAM exception, or not an address.
    Email,
    /// The good-faith statement is not ticked.
    GoodFaith,
}

/// A notice that passed validation, every field trimmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Link to the content, as typed.
    pub content_url: String,
    /// The explanation.
    pub explanation: String,
    /// The name, absent only under the CSAM exception.
    pub name: Option<String>,
    /// The email, absent only under the CSAM exception.
    pub email: Option<String>,
    /// Whether the notifier declared CSAM.
    pub csam: bool,
}

/// Checks the art. 16(2) elements.
///
/// # Errors
/// Every [`Problem`] found, in form order, so the page names them all at
/// once rather than one per round trip.
pub fn validate(form: &NoticeForm) -> Result<Notice, Vec<Problem>> {
    let mut problems = Vec::new();
    let csam = form.csam();

    let content_url = form.content_url.trim();
    if !valid_url(content_url) {
        problems.push(Problem::Url);
    }
    let explanation = form.explanation.trim();
    if !(MIN_EXPLANATION_CHARS..=MAX_EXPLANATION_CHARS).contains(&explanation.chars().count()) {
        problems.push(Problem::Explanation);
    }
    let name = optional(&form.name);
    if name.is_none_or(|n| n.chars().count() > MAX_NAME_CHARS) && !(csam && name.is_none()) {
        problems.push(Problem::Name);
    }
    let email = optional(&form.email);
    if email.is_none_or(|e| !valid_email(e)) && !(csam && email.is_none()) {
        problems.push(Problem::Email);
    }
    if !form.good_faith() {
        problems.push(Problem::GoodFaith);
    }

    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(Notice {
        content_url: content_url.to_owned(),
        explanation: explanation.to_owned(),
        name: name.map(str::to_owned),
        email: email.map(str::to_owned),
        csam,
    })
}

fn optional(value: &str) -> Option<&str> {
    Some(value.trim()).filter(|v| !v.is_empty())
}

/// An `http(s)` link with a host. The link lands in a code span of the PM,
/// so a backtick, which would close the span, is refused with whitespace and
/// control characters.
fn valid_url(url: &str) -> bool {
    if url.is_empty()
        || url.chars().count() > MAX_URL_CHARS
        || url
            .chars()
            .any(|c| c == '`' || c.is_whitespace() || c.is_control())
    {
        return false;
    }
    reqwest::Url::parse(url).is_ok_and(|parsed| {
        matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()
    })
}

/// A plausible address the gérant can write to: one local part, a dotted
/// domain, nothing that could break the code span it is shown in.
fn valid_email(email: &str) -> bool {
    if email.chars().count() > MAX_EMAIL_CHARS
        || email.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '`' | '<' | '>' | ',' | ';')
        })
    {
        return false;
    }
    let Some((local, domain)) = email.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
        && !domain.contains("..")
        && !domain.contains('@')
}

/// A fresh reference, `DSA-` and 8 uppercase hex characters from the OS RNG.
/// It names the notice in the PM, on the receipt and in every email about
/// it, and says nothing about the notifier.
#[must_use]
pub fn reference() -> String {
    let mut raw = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    format!("DSA-{}", hex::encode_upper(raw))
}

/// Title of the notice PM. Carries no notifier text, so nothing typed into
/// the form can reach a subject line.
#[must_use]
pub fn pm_title(reference: &str) -> String {
    format!("DSA notice {reference}")
}

/// One line of notifier text, inert in markdown: no link, no image, no
/// mention.
fn inline(value: &str) -> String {
    defang_mentions(&escape_md_inline(value))
}

/// Body of the notice PM: the notice, then what the gérant sends and when,
/// with the two emails ready to copy. `received` is the UTC instant of
/// receipt.
///
/// The link and the email go in code spans: no onebox fetches the link from
/// the forum server, nothing is linkified, and both copy cleanly
/// ([`validate`] refuses a backtick in either).
#[must_use]
pub fn pm_raw(notice: &Notice, reference: &str, received: chrono::DateTime<chrono::Utc>) -> String {
    let date = received.format("%Y-%m-%d").to_string();
    let at = received.format("%Y-%m-%d %H:%M").to_string();
    let url = &notice.content_url;
    let name = notice
        .name
        .as_deref()
        .map_or("not given".to_owned(), inline);
    let email_field = notice
        .email
        .as_deref()
        .map_or("not given".to_owned(), |e| format!("`{e}`"));
    let csam = if notice.csam { "yes" } else { "no" };

    let steps = match notice.email.as_deref() {
        Some(email) => format!(
            "1. Send the acknowledgement below to `{email}` now (art. 16(4)).\n\
             2. Review the content and decide, then record the decision here as a reply, with its date.\n\
             3. Send the decision below to `{email}` (art. 16(5)). If content is removed or hidden, \
             or an account suspended, also send its author the statement of reasons \
             (art. 17, DSA hosting kit section 4)."
        ),
        None => "1. No email was given: no acknowledgement and no decision can be sent.\n\
                 2. Review the content and decide, then record the decision here as a reply, with its date. \
                 If content is removed or hidden, or an account suspended, send its author the statement \
                 of reasons (art. 17, DSA hosting kit section 4)."
            .to_owned(),
    };

    format!(
        "**DSA notice {reference}** (art. 16), received {at} UTC through the notice form.\n\n\
         **Content URL:** `{url}`\n\n\
         **Why the notifier considers it illegal:**\n\n\
         {explanation}\n\n\
         **Notifier name:** {name}\n\
         **Notifier email:** {email_field}\n\
         **Child sexual abuse material declared (Directive 2011/93/EU):** {csam}\n\
         **Good-faith statement:** confirmed\n\n\
         ---\n\n\
         **For the gérant, from {LEGAL_ADDRESS}:**\n\n\
         {steps}\n\n\
         This message is deleted {NOTICE_RETENTION_DAYS} days after receipt.\n\n\
         Acknowledgement:\n\n\
         > Subject: Your notice {reference}\n\
         >\n\
         > We received your notice of {date} about `{url}`. We will review it and send our decision to this address.\n\
         >\n\
         > warrenBrowse SRL, {LEGAL_ADDRESS}\n\n\
         Decision:\n\n\
         > Subject: Decision on your notice {reference}\n\
         >\n\
         > We reviewed your notice of {date} about `{url}`. Our decision: [no action / content removed / \
         content hidden / account suspended], because [reason]. The decision was taken by a person; \
         no automated means were used.\n\
         >\n\
         > You can contest this decision by writing to contact@warrenbrowse.com, and you can bring it \
         before the competent Romanian courts.\n\
         >\n\
         > warrenBrowse SRL, {LEGAL_ADDRESS}",
        explanation = quote_block(&notice.explanation),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(url: &str, explanation: &str, name: &str, email: &str) -> NoticeForm {
        NoticeForm {
            content_url: url.into(),
            explanation: explanation.into(),
            name: name.into(),
            email: email.into(),
            csam: None,
            good_faith: Some("yes".into()),
        }
    }

    fn valid() -> NoticeForm {
        form(
            "https://forum.warrenbrowse.com/t/1/2",
            "It doxxes a person.",
            "Ana",
            "ana@example.org",
        )
    }

    #[test]
    fn a_complete_notice_validates_trimmed() {
        let mut f = valid();
        f.name = "  Ana  ".into();
        let notice = validate(&f).expect("valid");
        assert_eq!(notice.name.as_deref(), Some("Ana"));
        assert_eq!(notice.email.as_deref(), Some("ana@example.org"));
        assert!(!notice.csam);
    }

    #[test]
    fn every_problem_is_reported_at_once_in_form_order() {
        let empty = NoticeForm::default();
        assert_eq!(
            validate(&empty).expect_err("empty"),
            vec![
                Problem::Url,
                Problem::Explanation,
                Problem::Name,
                Problem::Email,
                Problem::GoodFaith
            ]
        );
    }

    #[test]
    fn the_csam_box_waives_name_and_email_but_not_a_malformed_email() {
        let mut f = form(
            "https://forum.warrenbrowse.com/t/1",
            "Abuse material.",
            "",
            "",
        );
        f.csam = Some("yes".into());
        let notice = validate(&f).expect("csam waives identity");
        assert_eq!((notice.name, notice.email), (None, None));
        f.email = "not-an-address".into();
        assert_eq!(validate(&f).expect_err("bad email"), vec![Problem::Email]);
    }

    #[test]
    fn the_caps_hold_on_every_free_text_field() {
        let mut f = valid();
        f.explanation = "x".repeat(MAX_EXPLANATION_CHARS + 1);
        f.name = "n".repeat(MAX_NAME_CHARS + 1);
        f.content_url = format!("https://e.org/{}", "p".repeat(MAX_URL_CHARS));
        f.email = format!("{}@example.org", "l".repeat(MAX_EMAIL_CHARS));
        assert_eq!(
            validate(&f).expect_err("over caps"),
            vec![
                Problem::Url,
                Problem::Explanation,
                Problem::Name,
                Problem::Email
            ]
        );
        f = valid();
        f.explanation = "too short".into();
        assert_eq!(validate(&f).expect_err("short"), vec![Problem::Explanation]);
    }

    #[test]
    fn only_an_http_link_with_a_host_passes() {
        for ok in [
            "https://forum.warrenbrowse.com/t/a/1/2",
            "http://example.org/x?y=1#z",
        ] {
            assert!(valid_url(ok), "{ok}");
        }
        for bad in [
            "javascript:alert(1)",
            "data:text/html,x",
            "ftp://example.org/x",
            "forum.warrenbrowse.com/t/1",
            "https://",
            "https://e.org/a b",
            "https://e.org/`x`",
        ] {
            assert!(!valid_url(bad), "{bad}");
        }
    }

    #[test]
    fn only_a_plausible_address_passes() {
        assert!(valid_email("first.last+tag@sub.example.co.uk"));
        for bad in [
            "plain",
            "@example.org",
            "a@localhost",
            "a@.example.org",
            "a@example.org.",
            "a@exa..mple.org",
            "a b@example.org",
            "a`b@example.org",
            "<a@example.org>",
            "a@example.org,b@example.org",
        ] {
            assert!(!valid_email(bad), "{bad}");
        }
    }

    #[test]
    fn an_unparseable_body_reads_as_an_empty_form() {
        let f = NoticeForm::parse(b"%zz=%%&\xff");
        assert!(f.content_url.is_empty() && f.good_faith.is_none());
        let f = NoticeForm::parse(b"content_url=https%3A%2F%2Fe.org&csam=yes&unknown=1");
        assert_eq!(f.content_url, "https://e.org");
        assert!(f.csam());
    }

    #[test]
    fn the_reference_is_dsa_and_eight_hex_and_fresh_each_time() {
        let a = reference();
        assert_eq!(a.len(), 12);
        assert!(a.starts_with("DSA-"));
        assert!(
            a[4..]
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
        );
        assert_ne!(a, reference());
    }

    #[test]
    fn the_pm_carries_the_notice_and_the_gerant_steps_and_no_typed_text_in_the_title() {
        let notice = validate(&valid()).expect("valid");
        let at = chrono::DateTime::parse_from_rfc3339("2026-12-15T09:30:00Z")
            .expect("date")
            .with_timezone(&chrono::Utc);
        let raw = pm_raw(&notice, "DSA-0A1B2C3D", at);
        assert!(raw.contains("received 2026-12-15 09:30 UTC"));
        assert!(raw.contains("**Content URL:** `https://forum.warrenbrowse.com/t/1/2`"));
        assert!(raw.contains("> It doxxes a person\\."));
        assert!(raw.contains("**Notifier email:** `ana@example.org`"));
        assert!(
            raw.contains("Send the acknowledgement below to `ana@example.org` now (art. 16(4))")
        );
        assert!(raw.contains("Subject: Decision on your notice DSA-0A1B2C3D"));
        assert!(raw.contains("deleted 365 days after receipt"));
        assert_eq!(pm_title("DSA-0A1B2C3D"), "DSA notice DSA-0A1B2C3D");
    }
}
