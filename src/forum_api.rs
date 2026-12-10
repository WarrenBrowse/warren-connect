//! Discourse admin API client for the attach-logs flow.
//!
//! Three writes per attach: upload the decompressed log, open a private
//! message to the staff group with the file attached, then leave a staff-only
//! whisper on the public topic pointing at that PM. The public topic never
//! carries the log itself.
//!
//! No-log discipline: errors expose a coarse operation name and an HTTP
//! status only, never a response body (Discourse echoes post content and
//! usernames in error bodies).

use serde::Deserialize;

use crate::error::AuthError;

/// Public base of the forum, used in the PM/whisper cross-links (the API
/// itself is reached over the internal docker alias this client is built with).
pub(crate) use crate::FORUM_PUBLIC_URL;

/// A Discourse API failure, redacted by construction.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ForumApiError {
    /// The HTTP request itself failed (network, timeout).
    #[error("discourse request failed: {op}")]
    Request {
        /// Coarse operation name.
        op: &'static str,
        /// Transport-level cause (carries no response body).
        #[source]
        source: reqwest::Error,
    },
    /// Discourse answered with a non-success status.
    #[error("discourse returned status {status} for {op}")]
    Status {
        /// Coarse operation name.
        op: &'static str,
        /// HTTP status code.
        status: u16,
    },
    /// The response body did not have the expected shape.
    #[error("discourse response malformed for {op}")]
    Malformed {
        /// Coarse operation name.
        op: &'static str,
    },
}

impl From<ForumApiError> for AuthError {
    fn from(err: ForumApiError) -> Self {
        // The coarse Display (op + status only) is safe to log; the caller
        // gets an opaque 502.
        tracing::error!(error = %err, "discourse api call failed");
        // A body the forum refuses as too large is refused again on every
        // retry: the app answers 413 with "send without logs", and would
        // answer a 502 with "try again later", losing the report.
        if matches!(err, ForumApiError::Status { status: 413, .. }) {
            return AuthError::PayloadTooLarge;
        }
        AuthError::Forum
    }
}

/// Tag put on a topic once its logs were delivered. It is the only durable,
/// publicly readable signal that the attach flow succeeded: the staff PM is
/// private and the whisper is invisible to the reporter, so without this the
/// theme cannot tell an author who still has to send logs from one who
/// already did. Also gives staff a way to filter reports that carry logs.
pub const LOGS_ATTACHED_TAG: &str = "logs-attached";

/// A forum topic's identity-relevant fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicInfo {
    /// Topic title, echoed in the staff PM.
    pub title: String,
    /// Username of the topic author (first poster).
    pub author_username: String,
    /// Current tags, needed because Discourse's topic update REPLACES the
    /// whole tag list rather than appending to it.
    pub tags: Vec<String>,
    /// Closed or archived. Both mean Discourse refuses a post from a
    /// non-staff author, so a guest follow-up aimed at one could only ever
    /// come back as a backend error the sender would retry forever.
    pub locked: bool,
}

/// The account `sync_sso` created or refreshed. Only the two fields the
/// caller checks are read: the serializer behind that endpoint is the full
/// admin user detail, whose shape is Discourse's to change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SyncedUser {
    /// Discourse user id.
    pub id: u64,
    /// The username Discourse settled on.
    pub username: String,
}

/// A completed upload (an attach-flow log, or a guest intake screenshot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadedFile {
    /// Discourse `upload://` short url, used in the markdown attachment link.
    pub short_url: String,
}

/// Discourse admin API client (system user).
#[derive(Debug, Clone)]
pub struct ForumApi {
    base_url: String,
    api_key: String,
    api_username: String,
    staff_group: String,
    client: reqwest::Client,
}

/// Longest a report-derived fact (version, os) may be once published. The
/// parser already clamps at the same length, so this is the second of two.
use crate::attach::MAX_FACT_CHARS as MAX_FACT_LEN;

/// Neutralizes Discourse markdown in an untrusted string that will be
/// interpolated into a post authored by the system/staff account: strips
/// control characters (no forged extra lines) and backslash-escapes every
/// ASCII punctuation char, so links, images, code spans and `@`-mentions
/// render as literal text instead of firing. Non-ASCII text is preserved.
#[must_use]
pub(crate) fn escape_md_inline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        // `is_control` only covers C0/C1. The bidirectional overrides are
        // category Cf and survive it, and they reorder the glyphs AROUND
        // themselves: dropped into a staff PM or a public note they let an
        // untrusted string render as something it does not say.
        if ch.is_control() || is_bidi_control(ch) {
            out.push(' ');
        } else {
            if ch.is_ascii_punctuation() {
                out.push('\\');
            }
            out.push(ch);
        }
    }
    out
}

/// Unicode bidirectional formatting characters: the marks, the embeddings and
/// overrides, and the isolates. None of them has a legitimate place in a topic
/// title, a filename or a report field, and every one of them can make the
/// rendered order differ from the stored order. One definition for the whole
/// crate: two lists would drift apart and leave one surface reorderable.
pub(crate) fn is_bidi_control(ch: char) -> bool {
    matches!(ch, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// `escape_md_inline` plus a length clamp, for the attacker-controlled report
/// facts (version, os). Clamps on the raw value before escaping so the cap is
/// on visible characters, not on the escapes.
#[must_use]
fn safe_fact(input: &str) -> String {
    let clamped: String = input.chars().take(MAX_FACT_LEN).collect();
    escape_md_inline(&clamped)
}

/// Longest slice of a topic title echoed in a PM subject. Discourse caps a
/// title and refuses a longer one, and the echoed title is whatever the forum
/// holds (already at that cap on its own), so the echo is clamped rather than
/// the prefixed subject risking the refusal that would strand the logs.
const PM_TITLE_EXCERPT_CHARS: usize = 180;

/// One line of user text for a Discourse title: whitespace collapsed, control
/// and bidi characters dropped, clamped. A title is plain text to Discourse
/// (no markdown, no mention parsing), so it is NOT backslash-escaped: the
/// escapes reached the staff inbox as literal backslashes (PM 176).
#[must_use]
fn title_plain(input: &str) -> String {
    let collapsed: String = input
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_control(*c))
        .take(PM_TITLE_EXCERPT_CHARS)
        .collect();
    collapsed.trim().to_owned()
}

/// Title of the staff PM carrying the uploaded log.
#[must_use]
pub fn pm_title(topic_id: u64, topic_title: &str) -> String {
    format!(
        "Journaux Warren pour le sujet #{topic_id} : {}",
        title_plain(topic_title)
    )
}

/// Body of the staff PM: author, topic, attachment link, public-topic link.
#[must_use]
pub fn pm_raw(
    topic_id: u64,
    topic_title: &str,
    author_username: &str,
    filename: &str,
    short_url: &str,
) -> String {
    // author_username is our server-derived handle (safe), so the mention is
    // intentional; topic_title is user-chosen and must be defanged.
    let title = escape_md_inline(topic_title);
    format!(
        "L'utilisateur @{author_username} a transmis les journaux de son application Warren \
         (rapport de probl\u{e8}me expurg\u{e9}) pour le sujet #{topic_id} \
         \u{ab}\u{a0}{title}\u{a0}\u{bb}.\n\n\
         [{filename}|attachment]({short_url})\n\n\
         Sujet public : {FORUM_PUBLIC_URL}/t/{topic_id}"
    )
}

/// Title of the receipt PM sent to the reporter.
#[must_use]
pub fn author_pm_title(topic_id: u64) -> String {
    format!("Vos journaux sont bien arriv\u{e9}s (sujet #{topic_id})")
}

/// Body of the receipt PM: what was received, who can read it, and how to
/// send a newer one. Says plainly that the logs are NOT public, because the
/// public topic shows no trace of them and a reporter cannot tell otherwise.
#[must_use]
pub fn author_pm_raw(topic_id: u64, topic_title: &str) -> String {
    let title = escape_md_inline(topic_title);
    format!(
        "Merci, les journaux de votre application Warren ont bien \u{e9}t\u{e9} re\u{e7}us pour le sujet \
         \u{ab}\u{a0}{title}\u{a0}\u{bb}.\n\n\
         Ils sont visibles uniquement par l'\u{e9}quipe support et n'apparaissent pas \
         dans votre sujet.\n\n\
         Si vous reproduisez le probl\u{e8}me plus tard, vous pouvez envoyer une version plus \
         r\u{e9}cente depuis le bouton en bas du sujet, autant de fois que n\u{e9}cessaire.\n\n\
         Votre sujet : {FORUM_PUBLIC_URL}/t/{topic_id}"
    )
}

/// Body of the staff-only whisper on the public topic, linking to the PM.
#[must_use]
pub fn whisper_raw(pm_topic_id: u64) -> String {
    format!(
        "L'auteur du sujet a transmis ses journaux depuis l'application Warren. \
         Message priv\u{e9} au staff : {FORUM_PUBLIC_URL}/t/{pm_topic_id}"
    )
}

/// Body of the PUBLIC note posted on the topic when the report carried
/// parseable metadata: only values that are safe to publish (app version,
/// OS), plus the staff-only visibility statement. `None` when the report
/// exposed neither, so nothing public gets posted.
#[must_use]
pub fn public_note_raw(version: Option<&str>, os: Option<&str>) -> Option<String> {
    let mut facts = Vec::new();
    if let Some(v) = version {
        facts.push(format!("version de l'app : {}", safe_fact(v)));
    }
    if let Some(o) = os {
        facts.push(format!("syst\u{e8}me : {}", safe_fact(o)));
    }
    if facts.is_empty() {
        return None;
    }
    Some(format!(
        "Donn\u{e9}es techniques jointes automatiquement depuis l'application Warren ({}). \
         Les journaux complets ne sont visibles que par l'\u{e9}quipe support.",
        facts.join(", ")
    ))
}

/// Coarse operation name of the topic fetch, in errors and traces.
const TOPIC_OP: &str = "topic_fetch";
const OWN_TOPICS_OP: &str = "own_topics";
const FIRST_POST_OP: &str = "first_post";

/// How long after its first send a report sent again can match the topic
/// that send created. Discourse refuses the identical post for
/// `unique_posts_mins` (5 on this forum); the margin covers that setting
/// being raised, and stays short enough that an old topic with the same
/// words is never taken for this one.
pub const DUPLICATE_WINDOW_SECS: i64 = 15 * 60;

/// How many of the reporter's newest topics the duplicate lookup reads.
const DUPLICATE_LOOKUP_TOPICS: usize = 5;

/// Every field is read leniently: the list is Discourse's to reshape, and a
/// topic missing a field is just not a candidate.
#[derive(Deserialize)]
struct OwnTopicsJson {
    topic_list: OwnTopicList,
}

#[derive(Deserialize)]
struct OwnTopicList {
    #[serde(default)]
    topics: Vec<OwnTopicJson>,
}

#[derive(Deserialize)]
struct OwnTopicJson {
    id: u64,
    #[serde(default)]
    category_id: Option<u64>,
    #[serde(default)]
    created_at: Option<String>,
}

#[derive(Deserialize)]
struct FirstPostJson {
    #[serde(default)]
    raw: Option<String>,
}

#[derive(Deserialize)]
struct CreatedBy {
    username: String,
}

#[derive(Deserialize)]
struct Details {
    created_by: Option<CreatedBy>,
}

#[derive(Deserialize)]
struct TopicPostJson {
    username: Option<String>,
}

#[derive(Deserialize)]
struct PostStream {
    posts: Vec<TopicPostJson>,
}

/// One tag as Discourse serializes it. Up to 2026.7 it was the bare name;
/// `TopicTagsMixin` now emits `{id, name, slug}`. Both are accepted: a strict
/// shape refuses the WHOLE topic body, so the day the forum changed its mind
/// every attach on a tagged topic died as a malformed response, with no way to
/// tell that from a broken topic.
#[derive(Deserialize)]
#[serde(untagged)]
enum TagJson {
    Name(String),
    Object { name: String, slug: Option<String> },
}

impl TagJson {
    /// The tag's stable key. The object's `name` is localized for the
    /// requesting user (content localization), its `slug` is not, and the
    /// result is replayed verbatim by [`ForumApi::tag_logs_attached`].
    fn into_name(self) -> String {
        match self {
            TagJson::Name(name) => name,
            TagJson::Object { name, slug } => slug.filter(|s| !s.is_empty()).unwrap_or(name),
        }
    }
}

#[derive(Deserialize)]
struct TopicJson {
    title: String,
    details: Option<Details>,
    post_stream: Option<PostStream>,
    #[serde(default)]
    tags: Vec<TagJson>,
    #[serde(default)]
    closed: bool,
    #[serde(default)]
    archived: bool,
}

/// Maps a fetched topic to the fields the attach flow needs.
fn topic_info(body: TopicJson) -> Result<TopicInfo, ForumApiError> {
    // `details.created_by` is the canonical author; the first post of the
    // stream is the fallback for API shapes that omit `details`.
    let author = body
        .details
        .and_then(|d| d.created_by)
        .map(|c| c.username)
        .or_else(|| {
            body.post_stream
                .and_then(|p| p.posts.into_iter().next())
                .and_then(|p| p.username)
        })
        .ok_or(ForumApiError::Malformed { op: TOPIC_OP })?;
    Ok(TopicInfo {
        title: body.title,
        author_username: author,
        tags: body.tags.into_iter().map(TagJson::into_name).collect(),
        locked: body.closed || body.archived,
    })
}

impl ForumApi {
    /// Builds a client for a Discourse instance.
    #[must_use]
    pub fn new(base_url: &str, api_key: String, api_username: String, staff_group: String) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            api_key,
            api_username,
            staff_group,
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()
                .expect("reqwest client builds from static config"),
        }
    }

    /// The Discourse user this client acts as. The guest follow-up flow
    /// checks a topic against it: only a topic this bot opened is one a guest
    /// code may post into.
    #[must_use]
    pub fn api_username(&self) -> &str {
        &self.api_username
    }

    /// The same key and connection pool, acting as another user. Only
    /// meaningful with an all-users key: Discourse refuses a foreign
    /// `Api-Username` on a user-scoped key. The in-app report uses it so the
    /// topic is owned by the reporter's own account.
    #[must_use]
    pub fn as_user(&self, username: &str) -> ForumApi {
        ForumApi {
            api_username: username.to_owned(),
            ..self.clone()
        }
    }

    /// Creates or refreshes an account through DiscourseConnect's admin
    /// endpoint (`POST /admin/users/sync_sso`), the same code path a browser
    /// login takes minus the nonce. Returns what Discourse settled on, which
    /// the caller compares with the derived handle: a suffixed username would
    /// break every later author check.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure, non-success status, or a body
    /// without `id` and `username`.
    pub async fn sync_sso(
        &self,
        sso_b64: &str,
        sig_hex: &str,
    ) -> Result<SyncedUser, ForumApiError> {
        const OP: &str = "sync_sso";
        let body: SyncedUser = self
            .send(
                OP,
                self.request(reqwest::Method::POST, "/admin/users/sync_sso")
                    .form(&[("sso", sso_b64), ("sig", sig_hex)]),
            )
            .await?;
        Ok(body)
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}{}", self.base_url, path))
            .header("Api-Key", &self.api_key)
            .header("Api-Username", &self.api_username)
    }

    /// Fetches a topic's title and author username.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure, non-success status, or a body
    /// without a resolvable author.
    pub async fn topic(&self, topic_id: u64) -> Result<TopicInfo, ForumApiError> {
        let body: TopicJson = self
            .send(
                TOPIC_OP,
                self.request(reqwest::Method::GET, &format!("/t/{topic_id}.json")),
            )
            .await?;
        topic_info(body)
    }

    /// Adds [`LOGS_ATTACHED_TAG`] to a topic, preserving the tags it already
    /// carries. No-op when the tag is already there, so re-attaching a second
    /// log version does not rewrite the topic.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure or non-success status. Callers
    /// treat this as non-fatal: the logs are already delivered by then, and a
    /// missing tag costs a louder button, not a lost report.
    pub async fn tag_logs_attached(
        &self,
        topic_id: u64,
        existing_tags: &[String],
    ) -> Result<(), ForumApiError> {
        const OP: &str = "tag_topic";
        if existing_tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case(LOGS_ATTACHED_TAG))
        {
            return Ok(());
        }
        let mut tags: Vec<&str> = existing_tags.iter().map(String::as_str).collect();
        tags.push(LOGS_ATTACHED_TAG);
        let _: serde::de::IgnoredAny = self
            .send(
                OP,
                self.request(reqwest::Method::PUT, &format!("/t/-/{topic_id}.json"))
                    .json(&serde_json::json!({ "tags": tags })),
            )
            .await?;
        Ok(())
    }

    /// Uploads arbitrary bytes as a composer attachment. `mime` must be a
    /// type the caller has already validated: Discourse enforces its own
    /// `authorized_extensions` and size settings on top, and a rejection
    /// surfaces here as a non-success status.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure, non-success status, or a body
    /// without a `short_url`.
    pub async fn upload_file(
        &self,
        filename: &str,
        mime: &str,
        bytes: Vec<u8>,
    ) -> Result<UploadedFile, ForumApiError> {
        const OP: &str = "upload";
        #[derive(Deserialize)]
        struct UploadJson {
            short_url: String,
        }

        let part = reqwest::multipart::Part::bytes(bytes)
            .file_name(filename.to_owned())
            .mime_str(mime)
            .map_err(|_| ForumApiError::Malformed { op: OP })?;
        let form = reqwest::multipart::Form::new()
            .text("type", "composer")
            .text("synchronous", "true")
            .part("files[]", part);
        let body: UploadJson = self
            .send(
                OP,
                self.request(reqwest::Method::POST, "/uploads.json")
                    .multipart(form),
            )
            .await?;
        Ok(UploadedFile {
            short_url: body.short_url,
        })
    }

    /// Creates the staff private message; returns the PM's topic id.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure, non-success status, or a body
    /// without a `topic_id`.
    pub async fn create_staff_pm(&self, title: &str, raw: &str) -> Result<u64, ForumApiError> {
        self.create_pm("staff_pm", &self.staff_group.clone(), title, raw)
            .await
    }

    /// Creates the receipt private message to the reporter. Discourse has no
    /// post visible to one member of a public topic, so the only way to tell
    /// an author their logs arrived, without telling everyone, is a PM.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure, non-success status, or a body
    /// without a `topic_id`.
    pub async fn create_author_pm(
        &self,
        username: &str,
        title: &str,
        raw: &str,
    ) -> Result<u64, ForumApiError> {
        self.create_pm("author_pm", username, title, raw).await
    }

    async fn create_pm(
        &self,
        op: &'static str,
        recipients: &str,
        title: &str,
        raw: &str,
    ) -> Result<u64, ForumApiError> {
        #[derive(Deserialize)]
        struct PostJson {
            topic_id: u64,
        }

        let body: PostJson = self
            .send(
                op,
                self.request(reqwest::Method::POST, "/posts.json")
                    .json(&serde_json::json!({
                        "title": title,
                        "raw": raw,
                        "archetype": "private_message",
                        "target_recipients": recipients,
                    })),
            )
            .await?;
        Ok(body.topic_id)
    }

    /// Sets a Discourse timer that deletes `topic_id` at `at`
    /// (`POST /t/{id}/timer.json`, `status_type: delete`). Used on the staff
    /// PM carrying a report, so the log leaves the forum after its retention.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure or non-success status. Callers
    /// treat it as non-fatal: the report is already delivered.
    pub async fn schedule_deletion(
        &self,
        topic_id: u64,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), ForumApiError> {
        const OP: &str = "pm_timer";
        let _: serde::de::IgnoredAny = self
            .send(
                OP,
                self.request(reqwest::Method::POST, &format!("/t/{topic_id}/timer.json"))
                    .json(&serde_json::json!({
                        "time": at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                        "status_type": "delete",
                        "based_on_last_post": false,
                    })),
            )
            .await?;
        Ok(())
    }

    /// Posts the staff-only whisper on the public topic.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure or non-success status.
    pub async fn post_whisper(&self, topic_id: u64, raw: &str) -> Result<(), ForumApiError> {
        const OP: &str = "whisper";
        let _: serde::de::IgnoredAny = self
            .send(
                OP,
                self.request(reqwest::Method::POST, "/posts.json")
                    .json(&serde_json::json!({
                        "topic_id": topic_id,
                        "raw": raw,
                        "whisper": "true",
                    })),
            )
            .await?;
        Ok(())
    }

    /// Posts a plain public reply on a topic (the safe-to-publish technical
    /// facts note, and a guest follow-up).
    ///
    /// Returns the post number when Discourse reports one, which is what makes
    /// a reply linkable. Optional rather than required: a caller that only
    /// wants the post published must not lose it because the response shape
    /// drifted, and the one caller that wants the anchor can do without it.
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure or a non-success status.
    pub async fn post_reply(&self, topic_id: u64, raw: &str) -> Result<Option<u64>, ForumApiError> {
        const OP: &str = "reply";
        #[derive(Deserialize)]
        struct PostJson {
            #[serde(default)]
            post_number: Option<u64>,
        }

        let body: PostJson = self
            .send(
                OP,
                self.request(reqwest::Method::POST, "/posts.json")
                    .json(&serde_json::json!({
                        "topic_id": topic_id,
                        "raw": raw,
                    })),
            )
            .await?;
        Ok(body.post_number)
    }

    /// Creates a public topic in `category_id` carrying `tags`; returns the
    /// topic id. The guest intake passes no tags and acts as its
    /// low-privilege bot; the in-app report tags the platform and acts as the
    /// reporter (`as_user`).
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure, non-success status, or a body
    /// without a `topic_id`.
    pub async fn create_topic(
        &self,
        title: &str,
        raw: &str,
        category_id: u64,
        tags: &[&str],
    ) -> Result<u64, ForumApiError> {
        const OP: &str = "topic_create";
        #[derive(Deserialize)]
        struct PostJson {
            topic_id: u64,
        }

        let mut post = serde_json::json!({
            "title": title,
            "raw": raw,
            "category": category_id,
        });
        if !tags.is_empty() {
            post["tags"] = serde_json::json!(tags);
        }
        let body: PostJson = self
            .send(
                OP,
                self.request(reqwest::Method::POST, "/posts.json")
                    .json(&post),
            )
            .await?;
        Ok(body.topic_id)
    }

    /// The topic `username` opened in `category_id` within the last
    /// [`DUPLICATE_WINDOW_SECS`] before `now_unix` whose first post is `raw`,
    /// among their newest [`DUPLICATE_LOOKUP_TOPICS`].
    ///
    /// Discourse refuses a first post identical to one the same account made
    /// minutes before (`unique_posts_mins`) with a 422 whose reason is written
    /// in the user's locale, so the refusal itself cannot be read: this is
    /// how a report sent twice finds the topic its first send created. Reads
    /// need a key allowed to read topics and posts (the system key; the report
    /// key is scoped to `topics:write`).
    ///
    /// # Errors
    /// [`ForumApiError`] on transport failure, non-success status, or a
    /// malformed body.
    pub async fn recent_topic_with_first_post(
        &self,
        username: &str,
        category_id: u64,
        raw: &str,
        now_unix: i64,
    ) -> Result<Option<u64>, ForumApiError> {
        let list: OwnTopicsJson = self
            .send(
                OWN_TOPICS_OP,
                self.request(
                    reqwest::Method::GET,
                    &format!("/topics/created-by/{}.json", urlencoding::encode(username)),
                ),
            )
            .await?;
        let candidates = list
            .topic_list
            .topics
            .into_iter()
            .take(DUPLICATE_LOOKUP_TOPICS)
            .filter(|t| t.category_id == Some(category_id))
            .filter(|t| {
                t.created_at
                    .as_deref()
                    .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
                    .is_some_and(|at| (now_unix - at.timestamp()) <= DUPLICATE_WINDOW_SECS)
            });
        for topic in candidates {
            let post: FirstPostJson = self
                .send(
                    FIRST_POST_OP,
                    self.request(
                        reqwest::Method::GET,
                        &format!("/posts/by_number/{}/1.json", topic.id),
                    ),
                )
                .await?;
            if post.raw.as_deref().map(str::trim) == Some(raw.trim()) {
                return Ok(Some(topic.id));
            }
        }
        Ok(None)
    }

    async fn send<T: serde::de::DeserializeOwned>(
        &self,
        op: &'static str,
        req: reqwest::RequestBuilder,
    ) -> Result<T, ForumApiError> {
        let resp = req
            .send()
            .await
            .map_err(|source| ForumApiError::Request { op, source })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ForumApiError::Status {
                op,
                status: status.as_u16(),
            });
        }
        resp.json::<T>()
            .await
            .map_err(|_| ForumApiError::Malformed { op })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_topic(json: &str) -> Result<TopicInfo, ForumApiError> {
        topic_info(
            serde_json::from_str(json).map_err(|_| ForumApiError::Malformed { op: TOPIC_OP })?,
        )
    }

    #[test]
    fn reads_a_tag_serialized_as_an_object() {
        // Discourse 2026.7.1 serializes a topic's tags as {id, name, slug}
        // objects (`TopicTagsMixin`); older releases sent the bare names. The
        // strict shape refused the whole body, so from the upgrade on, every
        // attach on a TAGGED topic failed, which is every bug report the form
        // files with a device tag.
        let info = parse_topic(
            r#"{"title":"Mise a jour bloquee",
                "tags":[{"id":1,"name":"macos","slug":"macos"}],
                "closed":false,"archived":false,
                "details":{"created_by":{"id":9,"username":"tovad-vimuh-fibuv"}}}"#,
        )
        .expect("a tagged topic parses");
        assert_eq!(info.tags, vec!["macos".to_owned()]);
        assert_eq!(info.author_username, "tovad-vimuh-fibuv");
    }

    #[test]
    fn reads_a_tag_serialized_as_a_bare_name() {
        let info = parse_topic(
            r#"{"title":"Connexion impossible","tags":["windows"],
                "details":{"created_by":{"username":"lusab-babad-dovok"}}}"#,
        )
        .expect("the pre-2026.7 shape still parses");
        assert_eq!(info.tags, vec!["windows".to_owned()]);
    }

    #[test]
    fn preserved_tag_names_are_what_the_topic_update_replays() {
        // Discourse REPLACES the tag list on update, so the names read here
        // are re-sent verbatim: an object leaking into that write would drop
        // the topic's existing tags.
        let info = parse_topic(
            r#"{"title":"t","tags":[{"id":11,"name":"logs-attached","slug":"logs-attached"},
                {"id":3,"name":"windows","slug":"windows"}],
                "details":{"created_by":{"username":"a"}}}"#,
        )
        .expect("parses");
        assert_eq!(
            info.tags,
            vec!["logs-attached".to_owned(), "windows".to_owned()]
        );
    }

    #[test]
    fn a_localized_tag_name_reads_as_its_slug() {
        // The forum localizes tag names for the requesting user's locale
        // (content localization, live since 2026.7): a French reader gets
        // "journaux-joints" for logs-attached. Replaying that name on update
        // would create a new tag and lose the real one, so the slug decides.
        let info = parse_topic(
            r#"{"title":"t","tags":[{"id":11,"name":"journaux-joints","slug":"logs-attached"},
                {"id":3,"name":"fenêtres","slug":"windows"}],
                "details":{"created_by":{"username":"a"}}}"#,
        )
        .expect("parses");
        assert_eq!(
            info.tags,
            vec!["logs-attached".to_owned(), "windows".to_owned()]
        );
    }

    #[test]
    fn falls_back_to_the_first_poster_when_details_are_absent() {
        let info = parse_topic(
            r#"{"title":"t","post_stream":{"posts":[{"username":"first"},{"username":"second"}]}}"#,
        )
        .expect("parses");
        assert_eq!(info.author_username, "first");
        assert!(info.tags.is_empty());
    }

    #[test]
    fn a_topic_with_no_resolvable_author_is_malformed() {
        let err = parse_topic(r#"{"title":"t","post_stream":{"posts":[]}}"#)
            .expect_err("no author is malformed");
        assert!(matches!(err, ForumApiError::Malformed { op } if op == TOPIC_OP));
    }

    #[test]
    fn pm_title_names_the_topic() {
        let t = pm_title(42, "Connexion impossible");
        assert!(t.contains("42"));
        assert!(t.contains("Connexion impossible"));
    }

    #[test]
    fn pm_title_echoes_the_topic_title_as_plain_text() {
        // A Discourse title is rendered verbatim: the escapes reached the
        // staff inbox as literal backslashes (PM 176 read
        // "\\[macOS\\] Connection\\: ..."). A control or bidi character
        // still goes, since it can make the subject read as something else.
        let t = pm_title(
            175,
            "[macOS] Connection: cannot connect\u{202E} after update #a1b2c3",
        );
        assert!(
            t.contains("[macOS] Connection: cannot connect after update #a1b2c3"),
            "{t}"
        );
        assert!(!t.contains('\\'), "no escape survives into a subject: {t}");
        assert!(!t.contains('\u{202E}'));
    }

    #[test]
    fn pm_title_clamps_an_oversized_topic_title() {
        // Discourse refuses a title past its own cap, so a long forum-side
        // title must not push the prefixed subject over it and fail the PM
        // that carries the logs.
        let t = pm_title(175, &"a".repeat(255));
        assert!(t.chars().count() < 255, "{}", t.chars().count());
    }

    #[test]
    fn pm_raw_links_attachment_author_and_public_topic() {
        let raw = pm_raw(
            42,
            "Connexion impossible",
            "lusab-babad-dovok",
            "warren-report-topic42-1700000000.log",
            "upload://abc.log",
        );
        assert!(raw.contains("@lusab-babad-dovok"));
        assert!(raw.contains("Connexion impossible"));
        assert!(
            raw.contains("[warren-report-topic42-1700000000.log|attachment](upload://abc.log)"),
            "markdown attachment link is the Discourse-frozen shape"
        );
        assert!(raw.contains("https://forum.warrenbrowse.com/t/42"));
    }

    #[test]
    fn whisper_raw_links_the_pm() {
        let raw = whisper_raw(987);
        assert!(raw.contains("https://forum.warrenbrowse.com/t/987"));
    }

    #[test]
    fn public_note_neutralizes_markdown_from_report_metadata() {
        // version and os come from the client-signed report body, so a forged
        // report must not inject a link, image, mention or code span into the
        // system-authored public reply.
        let raw = public_note_raw(Some("[pay](https://evil)"), Some("@admin `x`"))
            .expect("some fact present");
        assert!(
            !raw.contains("[pay](https://evil)"),
            "no live markdown link"
        );
        assert!(!raw.contains("](http"), "no link syntax survives");
        assert!(
            raw.contains("\\@admin"),
            "the mention is backslash-defanged"
        );
        assert!(raw.contains("evil"), "the text is preserved, only defanged");
    }

    #[test]
    fn public_note_clamps_an_oversized_field() {
        let huge = "a".repeat(500);
        let raw = public_note_raw(Some(&huge), None).expect("some fact");
        assert!(raw.len() < 300, "an attacker cannot flood the public topic");
    }

    #[test]
    fn public_note_strips_control_characters() {
        // A newline could forge an extra "staff-only" style line in the note.
        let raw = public_note_raw(Some("1.0\n\nFAKE LINE"), None).expect("some fact");
        assert!(!raw.contains('\n'), "no injected newline from metadata");
    }

    #[test]
    fn a_bidi_override_cannot_reorder_what_a_staff_post_shows() {
        // U+202E is category Cf, so `is_control` never saw it: a topic title
        // could carry one and make the staff PM render its text backwards
        // from what is stored, which is a lie told with our own account.
        let raw = pm_raw(
            42,
            "safe\u{202E}gnp.exe",
            "lusab-babad-dovok",
            "f.log",
            "upload://a.log",
        );
        assert!(
            !raw.contains('\u{202E}'),
            "no bidi override may survive into a post we author"
        );
        assert!(raw.contains("safe"), "the text itself is preserved");

        for control in ['\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{2069}'] {
            assert!(
                !escape_md_inline(&format!("a{control}b")).contains(control),
                "{control:?} must not survive"
            );
        }
    }

    #[test]
    fn pm_raw_defangs_a_hostile_topic_title() {
        let raw = pm_raw(
            42,
            "@everyone [x](https://evil)",
            "lusab-babad-dovok",
            "f.log",
            "upload://a.log",
        );
        assert!(
            raw.contains("@lusab-babad-dovok"),
            "the real author mention stays"
        );
        assert!(
            raw.contains("\\@everyone"),
            "a title mention is backslash-defanged"
        );
        assert!(!raw.contains("](https://evil)"), "a title link is defanged");
    }
}
