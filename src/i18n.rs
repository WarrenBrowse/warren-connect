//! Minimal server-side i18n for the public pages. Mirrors the warren-website
//! language set (English, French, Romanian) and picks the language from the
//! browser's `Accept-Language` header, English by default.

/// A supported page language.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    /// English (default).
    En,
    /// French.
    Fr,
    /// Romanian.
    Ro,
}

impl Lang {
    /// Picks the best supported language from an `Accept-Language` header value
    /// (standard `en-US,fr;q=0.8` grammar), honoring q-weights. Unknown or
    /// missing headers fall back to English.
    #[must_use]
    pub(crate) fn from_accept_language(header: Option<&str>) -> Self {
        let Some(header) = header else {
            return Lang::En;
        };
        let mut best: Option<(f32, Lang)> = None;
        for part in header.split(',') {
            let mut it = part.split(';');
            let tag = it.next().unwrap_or("").trim().to_ascii_lowercase();
            // Primary subtag only ("fr-CA" -> "fr").
            let primary = tag.split('-').next().unwrap_or("");
            let lang = match primary {
                "fr" => Lang::Fr,
                "ro" => Lang::Ro,
                "en" => Lang::En,
                _ => continue,
            };
            // Parse the optional q-weight; default 1.0 per RFC 9110.
            let q = it
                .find_map(|p| p.trim().strip_prefix("q=").map(str::to_owned))
                .and_then(|v| v.parse::<f32>().ok())
                .unwrap_or(1.0);
            if best.is_none_or(|(bq, _)| q > bq) {
                best = Some((q, lang));
            }
        }
        best.map_or(Lang::En, |(_, l)| l)
    }

    /// The BCP-47 code for the `<html lang>` attribute.
    #[must_use]
    pub(crate) fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Fr => "fr",
            Lang::Ro => "ro",
        }
    }
}

/// Best primary language subtag from an `Accept-Language` header, q-weighted,
/// with NO allowlist: unlike [`Lang::from_accept_language`] (our page copy),
/// this feeds the DiscourseConnect `locale` field, and Discourse supports far
/// more interface locales than we do; it validates and silently drops unknown
/// values on its side, so passing e.g. `de` through is both safe and better
/// for the user than clamping to English.
#[must_use]
pub(crate) fn preferred_locale_subtag(header: Option<&str>) -> Option<String> {
    let header = header?;
    let mut best: Option<(f32, String)> = None;
    for part in header.split(',') {
        let mut it = part.split(';');
        let tag = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let primary = tag.split('-').next().unwrap_or("");
        // RFC 5646 primary subtags are 2-3 ASCII letters; anything else
        // (wildcards, junk) is skipped.
        if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_lowercase()) {
            continue;
        }
        let q = it
            .find_map(|p| p.trim().strip_prefix("q=").map(str::to_owned))
            .and_then(|v| v.parse::<f32>().ok())
            .unwrap_or(1.0);
        if best.as_ref().is_none_or(|(bq, _)| q > *bq) {
            best = Some((q, primary.to_owned()));
        }
    }
    best.map(|(_, l)| l)
}

impl Lang {
    /// The full string table for this language.
    #[must_use]
    pub(crate) fn strings(self) -> Strings {
        match self {
            Lang::En => EN,
            Lang::Fr => FR,
            Lang::Ro => RO,
        }
    }
}

/// Every user-facing string of the public pages, one instance per language.
/// Values may contain trusted inline HTML (they are compile-time constants).
pub(crate) struct Strings {
    pub(crate) tagline: &'static str,
    // Approval page.
    pub(crate) a_tab: &'static str,
    pub(crate) a_label: &'static str,
    pub(crate) a_heading: &'static str,
    pub(crate) a_body: &'static str,
    pub(crate) a_button: &'static str,
    pub(crate) a_scan: &'static str,
    pub(crate) a_session: &'static str,
    pub(crate) a_expires: &'static str,
    pub(crate) a_waiting: &'static str,
    pub(crate) a_expired: &'static str,
    pub(crate) a_subscription: &'static str,
    pub(crate) a_cancelled: &'static str,
    pub(crate) a_clock: &'static str,
    /// Shown when the deep-link tap did not take the browser to the app
    /// (measured by the page never losing visibility): the one moment the
    /// user needs to be told what to do instead of watching a spinner.
    pub(crate) a_noapp_heading: &'static str,
    pub(crate) a_noapp_browser: &'static str,
    pub(crate) a_noapp_code: &'static str,
    pub(crate) a_noapp_install: &'static str,
    pub(crate) a_copy: &'static str,
    pub(crate) a_copied: &'static str,
    /// The confirm step: the app approved, and this browser proves it is the
    /// one the app approved by typing the code the app shows. `a_code_wrong`
    /// carries `{n}`, replaced by the attempts left.
    pub(crate) a_awaiting: &'static str,
    pub(crate) a_code_heading: &'static str,
    pub(crate) a_code_body: &'static str,
    pub(crate) a_code_label: &'static str,
    pub(crate) a_code_button: &'static str,
    pub(crate) a_code_wrong: &'static str,
    pub(crate) a_code_shape: &'static str,
    pub(crate) a_code_retry: &'static str,
    pub(crate) a_update: &'static str,
    pub(crate) a_exhausted: &'static str,
    pub(crate) a_mismatch: &'static str,
    /// Shown at once by a browser that reports cookies disabled: without the
    /// login cookie it can never finish, and waiting would end on a message
    /// that blames an expiry or somebody else.
    pub(crate) a_cookies: &'static str,
    /// `/sso` opened by a browser other than the one that owns the login.
    pub(crate) e_heading: &'static str,
    pub(crate) e_body: &'static str,
    /// The handoff page the app opens in its own browser after a same-device
    /// approval. The mismatch copy is the relay victim's warning.
    pub(crate) h_heading: &'static str,
    pub(crate) h_working: &'static str,
    pub(crate) h_mismatch_heading: &'static str,
    pub(crate) h_mismatch_body: &'static str,
    pub(crate) h_failed: &'static str,
    pub(crate) h_cookies: &'static str,
    /// The page a report's sign-in link opens. The expired copy comes with a
    /// signed-out link to the topic.
    pub(crate) r_tab: &'static str,
    pub(crate) r_heading: &'static str,
    pub(crate) r_working: &'static str,
    /// Shown with the button when a web page, not the app, opened the link.
    pub(crate) r_confirm: &'static str,
    /// Asks before signing in, by the account's name: `{handle}` and
    /// `{topic}` are filled in by the page's script, as text.
    pub(crate) r_confirm_as: &'static str,
    pub(crate) r_continue: &'static str,
    pub(crate) r_expired_heading: &'static str,
    pub(crate) r_expired: &'static str,
    pub(crate) r_open_topic: &'static str,
    // Attach-logs page.
    pub(crate) l_tab: &'static str,
    pub(crate) l_heading: &'static str,
    pub(crate) l_body: &'static str,
    pub(crate) l_expires: &'static str,
    pub(crate) l_expires_pre: &'static str,
    pub(crate) l_waiting: &'static str,
    /// Shown from the moment the app approved until the forum writes finish.
    pub(crate) l_processing: &'static str,
    pub(crate) l_done: &'static str,
    pub(crate) l_received: &'static str,
    pub(crate) l_expired: &'static str,
    pub(crate) l_cancelled: &'static str,
    /// The fallback block a phone reader sees under the button from the
    /// start: neither mobile app took the attach-logs link before the
    /// builds of 2026-09-08, so a tap on an older app goes nowhere (Android)
    /// or opens an app that does nothing (iOS). Android has an in-app report
    /// to fall back on; iOS has no report screen, so its copy asks for a
    /// reply on the topic.
    pub(crate) l_noapp_heading: &'static str,
    pub(crate) l_android_body: &'static str,
    pub(crate) l_android_body_pre: &'static str,
    pub(crate) l_ios_body: &'static str,
    pub(crate) l_ios_body_pre: &'static str,
    pub(crate) l_back: &'static str,
    // Transparency page.
    pub(crate) t_tab: &'static str,
    pub(crate) t_heading: &'static str,
    pub(crate) t_intro: &'static str,
    pub(crate) t_see_h: &'static str,
    pub(crate) t_col_party: &'static str,
    pub(crate) t_col_sees: &'static str,
    pub(crate) t_row1_party: &'static str,
    pub(crate) t_row1_sees: &'static str,
    pub(crate) t_row2_party: &'static str,
    pub(crate) t_row2_sees: &'static str,
    pub(crate) t_row3_party: &'static str,
    pub(crate) t_row3_sees: &'static str,
    pub(crate) t_stored: &'static str,
    pub(crate) t_ip_h: &'static str,
    pub(crate) t_ip_p: &'static str,
    pub(crate) t_ip_note: &'static str,
    pub(crate) t_cannot_h: &'static str,
    pub(crate) t_cannot_1: &'static str,
    pub(crate) t_cannot_2: &'static str,
    pub(crate) t_cannot_3: &'static str,
    /// The DSA art. 16 notice form. `n_done_email` carries `{email}`,
    /// replaced by the escaped address the notifier gave.
    pub(crate) n_tab: &'static str,
    pub(crate) n_heading: &'static str,
    pub(crate) n_intro: &'static str,
    pub(crate) n_url_label: &'static str,
    pub(crate) n_url_hint: &'static str,
    pub(crate) n_expl_label: &'static str,
    pub(crate) n_expl_hint: &'static str,
    pub(crate) n_identity_legend: &'static str,
    pub(crate) n_identity_hint: &'static str,
    pub(crate) n_name_label: &'static str,
    pub(crate) n_email_label: &'static str,
    pub(crate) n_csam_label: &'static str,
    pub(crate) n_good_faith_label: &'static str,
    pub(crate) n_submit: &'static str,
    pub(crate) n_after: &'static str,
    pub(crate) n_privacy: &'static str,
    pub(crate) n_err_heading: &'static str,
    pub(crate) n_err_url: &'static str,
    pub(crate) n_err_expl: &'static str,
    pub(crate) n_err_name: &'static str,
    pub(crate) n_err_email: &'static str,
    pub(crate) n_err_good_faith: &'static str,
    pub(crate) n_undelivered: &'static str,
    pub(crate) n_done_heading: &'static str,
    pub(crate) n_done_ref: &'static str,
    pub(crate) n_done_keep: &'static str,
    pub(crate) n_done_email: &'static str,
    pub(crate) n_done_no_email: &'static str,
    pub(crate) n_refused_heading: &'static str,
    pub(crate) n_too_large: &'static str,
    pub(crate) n_busy: &'static str,
    pub(crate) n_cross_site: &'static str,
    pub(crate) n_unavailable: &'static str,
    pub(crate) n_back_hint: &'static str,
    pub(crate) n_back: &'static str,
}

const EN: Strings = Strings {
    tagline: "The burrow where we help each other.",
    a_tab: "Warren forum sign-in",
    a_label: "Community forum",
    a_heading: "Sign in with your Warren app",
    a_body: "Approve this sign-in from the device where the Warren app holds your key. No email, no password: your app signs a one-time challenge.",
    a_button: "Open the Warren app",
    a_scan: "On another device? Scan this code:",
    a_session: "Session",
    a_expires: "expires in 5 minutes",
    a_waiting: "Waiting for approval\u{2026}",
    a_expired: "Session expired. Close this page and try again.",
    a_subscription: "Forum access requires a Warren subscription. This wallet has never subscribed.",
    a_cancelled: "Sign-in cancelled from the Warren app. You can close this page.",
    a_clock: "The clock of the device running the Warren app is off by more than a minute, so its signature was refused. Enable automatic date and time on that device, then try again.",
    a_noapp_heading: "The app did not open?",
    a_noapp_browser: "If your browser asks whether to open the link in the Warren app, choose Open. Firefox asks every time unless you tick \u{201c}Always open links in apps\u{201d}.",
    a_noapp_code: "Or open the Warren app yourself and type this sign-in code: Settings, Community forum, Enter sign-in code. This page keeps waiting for the approval.",
    a_noapp_install: "No Warren app on this device yet? Install or update it (1.1.21 or later), then tap the button again.",
    a_copy: "Copy code",
    a_copied: "Copied",
    a_awaiting: "Your Warren app approved this sign-in.",
    a_code_heading: "Enter the code from your Warren app",
    a_code_body: "Type the 6-digit code your Warren app shows to finish signing in on this browser. Never give this code to anyone, including someone who says they are from Warren.",
    a_code_label: "6-digit code",
    a_code_button: "Finish signing in",
    a_code_wrong: "Wrong code. Attempts left: {n}",
    a_code_shape: "The code is 6 digits.",
    a_code_retry: "The code could not be sent. Check your connection and try again.",
    a_update: "Your Warren app is too old to approve this sign-in. Update it, then sign in again from the forum.",
    a_exhausted: "Too many wrong codes: this sign-in was cancelled. If you did not start it yourself, someone may have tried to sign in as you. To sign in, start again from the forum.",
    a_mismatch: "This page is no longer tied to its sign-in: it expired, or this browser blocks cookies. Close this page and sign in again from the forum.",
    a_cookies: "This browser blocks cookies, so it cannot finish a forum sign-in. Allow cookies for this site, then sign in again from the forum.",
    e_heading: "This sign-in was started in another browser",
    e_body: "The sign-in link you opened already belongs to another browser, so it cannot continue here. Go back to the forum and select Log In again.",
    h_heading: "Finishing your sign-in",
    h_working: "Finishing the sign-in in this browser\u{2026}",
    h_mismatch_heading: "This browser did not start this sign-in",
    h_mismatch_body: "The sign-in your Warren app just approved was started in another browser, or it has expired. If you started it yourself in another browser, go back to it and type the code your Warren app shows. If someone sent you a link or a code to approve, they were trying to sign in to the forum as you: do not send them anything.",
    h_failed: "This sign-in could not be finished here. Go back to the sign-in page and try again.",
    h_cookies: "This browser blocks cookies, so it cannot finish the sign-in here. Go back to the sign-in page and type the code your Warren app shows.",
    r_tab: "Warren forum sign-in",
    r_heading: "Opening your report",
    r_working: "Signing you in to the forum\u{2026}",
    r_confirm: "You opened a sign-in link for a bug report. Continue only if you filed it from the Warren app on this device.",
    r_confirm_as: "This link signs you in to the forum as {handle}, on report #{topic}. Continue only if your Warren app just showed you this name, under \u{201c}Posted as\u{201d}. Otherwise close this page: it would sign you in to someone else\u{2019}s account.",
    r_continue: "Continue to your report",
    r_expired_heading: "This sign-in link has expired",
    r_expired: "You can still read your report on the forum. Select Log In there to reply.",
    r_open_topic: "Open your report",
    l_tab: "Warren, attach your logs",
    l_heading: "Send your logs to the Warren staff",
    l_body: "Your Warren app will prepare a redacted problem report from its recent logs. You can review it in the app before approving. The report goes privately to the Warren staff and is linked to your forum topic; it never appears publicly.",
    l_expires: "expires in 30 minutes",
    l_expires_pre: "expires in 30 minutes",
    l_waiting: "Waiting for the report from your Warren app\u{2026}",
    l_processing: "Sending your logs to the staff\u{2026}",
    l_done: "Logs delivered to the staff. Taking you back to your topic\u{2026}",
    l_received: "Report received. Return to the forum tab: your report form is waiting for you there.",
    l_expired: "Session expired. Close this page and click the button on your topic again.",
    l_cancelled: "Sending cancelled from the Warren app. You can close this page.",
    l_noapp_heading: "The app did not open, or did nothing?",
    l_android_body: "Your Warren app predates this link: update it from beta.warren.ro and tap the button again. Or send your logs from the app now: Settings, Report a problem, with the logs included, and paste this link into the description so the staff can match the two:",
    l_android_body_pre: "Your Warren app predates this link: update it from beta.warren.ro and tap the button again. Or file your report from the app now: Settings, Report a problem, with the logs included. It posts the topic and delivers your logs in one step, so discard the draft in the forum tab.",
    l_ios_body: "The Warren app for iOS cannot take this link yet, and it has no report screen. Reply on your topic with what you observe and your app version; the staff will ask for what they need.",
    l_ios_body_pre: "The Warren app for iOS cannot take this link yet, and it has no report screen. Post your report in the forum tab without logs, with your app version; the staff will ask for what they need.",
    l_back: "Back to the topic",
    t_tab: "Warren forum: transparency",
    t_heading: "How forum sign-in protects you",
    t_intro: "The Warren forum has <strong>no emails, no passwords, and never sees your IP address</strong>. You sign in by proving control of your Warren wallet key: the app signs a one-time challenge with Ed25519. Nothing to remember, nothing to leak.",
    t_see_h: "What each party can see",
    t_col_party: "Party",
    t_col_sees: "Sees",
    t_row1_party: "The forum (Discourse)",
    t_row1_sees: "your opaque handle (e.g. <code>lusab-babad-dovok</code>), a synthetic non-routable <code>.invalid</code> email, the constant address <code>0.0.0.0</code> instead of your IP, and your posts",
    t_row2_party: "Anyone reading the forum",
    t_row2_sees: "your handle and posts. The handle is derived with a keyed HMAC: it cannot be reversed or correlated with a Warren account address",
    t_row3_party: "Warren (this sign-in service)",
    t_row3_sees: "your wallet public key at login time, for as long as it takes to verify your signature. What is kept afterwards is a keyed hash (HMAC) of that address, next to your handle. Support can find your handle from an address you give them; the reverse is impossible",
    t_stored: "Stored at rest: one row per account, holding that keyed hash, your handle, and the dates of your first and last sign-in. Your wallet address is not in it. A row with no sign-in for two years is deleted automatically.",
    t_ip_h: "IP masking, verbatim edge configuration",
    t_ip_p: "The reverse proxy in front of the forum pins the forwarded address headers to a constant before any request reaches Discourse:",
    t_ip_note: "Discourse therefore stores <code>0.0.0.0</code> as every user's IP, including at account creation (verified end to end). Access logs are disabled on the forum vhost.",
    t_cannot_h: "What we deliberately cannot do",
    t_cannot_1: "Recover your account without your recovery phrase (non-custodial: no email reset).",
    t_cannot_2: "See your forum reading habits per IP (there is no per-user IP).",
    t_cannot_3: "Turn your handle back into your wallet address. No copy of your address is kept: the linkage row holds only a keyed hash, which cannot be reversed.",
    n_tab: "Warren forum: report illegal content",
    n_heading: "Report illegal content",
    n_intro: "Tell Warren about content on forum.warrenbrowse.com that you consider illegal. No account is needed. Forum members can also use the Flag button under a post.",
    n_url_label: "Link to the content",
    n_url_hint: "The exact address of the post, for example https://forum.warrenbrowse.com/t/123/4",
    n_expl_label: "Why is this content illegal?",
    n_expl_hint: "Say what the content shows or says and why you consider it illegal. Name the law or the offence when you can.",
    n_identity_legend: "Your name and email",
    n_identity_hint: "Required, unless the notice concerns child sexual abuse material. Warren uses your email only to answer this notice.",
    n_name_label: "Name",
    n_email_label: "Email",
    n_csam_label: "This notice concerns child sexual abuse material (offences under Directive 2011/93/EU). Name and email are then optional.",
    n_good_faith_label: "I am convinced in good faith that the information in this notice is accurate and complete.",
    n_submit: "Send the notice",
    n_after: "The next page gives you a reference. Warren confirms receipt and sends you its decision by email, from legal@warrenbrowse.com.",
    n_privacy: "This page sets no cookie and loads nothing from another site. Notices are kept 12 months, then deleted.",
    n_err_heading: "The notice was not sent. Check these fields:",
    n_err_url: "Give the full link to the content, starting with https://.",
    n_err_expl: "Explain why the content is illegal, in 10 to 5000 characters.",
    n_err_name: "Give your name. It may stay empty only for a notice about child sexual abuse material.",
    n_err_email: "Give a valid email address. It may stay empty only for a notice about child sexual abuse material.",
    n_err_good_faith: "Tick the good-faith statement to send the notice.",
    n_undelivered: "The notice could not be delivered and nothing was recorded. Send it again in a few minutes, or by email to legal@warrenbrowse.com.",
    n_done_heading: "Notice received",
    n_done_ref: "Your reference",
    n_done_keep: "Quote it in any message about this notice.",
    n_done_email: "Warren will confirm receipt and send its decision to {email}, from legal@warrenbrowse.com.",
    n_done_no_email: "You gave no email address, so Warren cannot send you its decision. To learn the outcome, write to legal@warrenbrowse.com with your reference.",
    n_refused_heading: "The notice was not sent",
    n_too_large: "The notice is too long. Shorten the explanation and send it again.",
    n_busy: "Too many notices were sent in the last hour. Send it again later, or by email to legal@warrenbrowse.com.",
    n_cross_site: "This notice came from another website. Send it from the Warren form.",
    n_unavailable: "The form is unavailable right now. Send your notice by email to legal@warrenbrowse.com.",
    n_back_hint: "Your browser's Back button returns to the form with what you typed.",
    n_back: "Open the form",
};

const FR: Strings = Strings {
    tagline: "Le terrier o\u{f9} l'on s'entraide.",
    a_tab: "Connexion au forum Warren",
    a_label: "Forum communautaire",
    a_heading: "Connectez-vous avec votre application Warren",
    a_body: "Approuvez cette connexion depuis l'appareil o\u{f9} l'application Warren d\u{e9}tient votre cl\u{e9}. Aucun e-mail, aucun mot de passe : votre application signe un d\u{e9}fi \u{e0} usage unique.",
    a_button: "Ouvrir l'application Warren",
    a_scan: "Sur un autre appareil ? Scannez ce code :",
    a_session: "Session",
    a_expires: "expire dans 5 minutes",
    a_waiting: "En attente d'approbation\u{2026}",
    a_expired: "Session expir\u{e9}e. Fermez cette page et r\u{e9}essayez.",
    a_subscription: "L'acc\u{e8}s au forum n\u{e9}cessite un abonnement Warren. Ce portefeuille n'a jamais souscrit.",
    a_cancelled: "Connexion annul\u{e9}e depuis l'application Warren. Vous pouvez fermer cette page.",
    a_clock: "L'horloge de l'appareil qui ex\u{e9}cute l'application Warren est d\u{e9}cal\u{e9}e de plus d'une minute, sa signature a donc \u{e9}t\u{e9} refus\u{e9}e. Activez la date et l'heure automatiques sur cet appareil, puis r\u{e9}essayez.",
    a_noapp_heading: "L'application ne s'est pas ouverte ?",
    a_noapp_browser: "Si votre navigateur demande s'il doit ouvrir le lien dans l'application Warren, choisissez Ouvrir. Firefox le demande \u{e0} chaque fois tant que \u{ab} Toujours ouvrir les liens dans les applications \u{bb} n'est pas coch\u{e9}.",
    a_noapp_code: "Ou ouvrez vous-m\u{ea}me l'application Warren et saisissez ce code de connexion : R\u{e9}glages, Forum communautaire, Saisir un code de connexion. Cette page continue d'attendre l'approbation.",
    a_noapp_install: "Pas encore d'application Warren sur cet appareil ? Installez-la ou mettez-la \u{e0} jour (1.1.21 ou plus r\u{e9}cente), puis appuyez de nouveau sur le bouton.",
    a_copy: "Copier le code",
    a_copied: "Copi\u{e9}",
    a_awaiting: "Votre application Warren a approuv\u{e9} cette connexion.",
    a_code_heading: "Saisissez le code de votre application Warren",
    a_code_body: "Saisissez le code \u{e0} 6 chiffres affich\u{e9} par votre application Warren pour terminer la connexion dans ce navigateur. Ne donnez jamais ce code \u{e0} personne, m\u{ea}me \u{e0} quelqu'un qui pr\u{e9}tend travailler pour Warren.",
    a_code_label: "Code \u{e0} 6 chiffres",
    a_code_button: "Terminer la connexion",
    a_code_wrong: "Code incorrect. Essais restants : {n}",
    a_code_shape: "Le code comporte 6 chiffres.",
    a_code_retry: "Le code n'a pas pu \u{ea}tre envoy\u{e9}. V\u{e9}rifiez votre connexion et r\u{e9}essayez.",
    a_update: "Votre application Warren est trop ancienne pour approuver cette connexion. Mettez-la \u{e0} jour, puis reconnectez-vous depuis le forum.",
    a_exhausted: "Trop de codes incorrects : cette connexion a \u{e9}t\u{e9} annul\u{e9}e. Si vous ne l'avez pas lanc\u{e9}e vous-m\u{ea}me, quelqu'un a peut-\u{ea}tre tent\u{e9} de se connecter \u{e0} votre place. Pour vous connecter, recommencez depuis le forum.",
    a_mismatch: "Cette page ne correspond plus \u{e0} aucune connexion en cours : elle a expir\u{e9}, ou ce navigateur bloque les cookies. Fermez cette page et reconnectez-vous depuis le forum.",
    a_cookies: "Ce navigateur bloque les cookies et ne peut donc pas terminer une connexion au forum. Autorisez les cookies pour ce site, puis reconnectez-vous depuis le forum.",
    e_heading: "Cette connexion a \u{e9}t\u{e9} lanc\u{e9}e depuis un autre navigateur",
    e_body: "Le lien de connexion que vous avez ouvert est d\u{e9}j\u{e0} utilis\u{e9} par un autre navigateur : la connexion ne peut pas se poursuivre ici. Revenez au forum et cliquez \u{e0} nouveau sur Se connecter.",
    h_heading: "Finalisation de votre connexion",
    h_working: "Finalisation de la connexion dans ce navigateur\u{2026}",
    h_mismatch_heading: "Cette connexion n'a pas \u{e9}t\u{e9} lanc\u{e9}e depuis ce navigateur",
    h_mismatch_body: "La connexion que votre application Warren vient d'approuver a \u{e9}t\u{e9} lanc\u{e9}e depuis un autre navigateur, ou elle a expir\u{e9}. Si vous l'avez lanc\u{e9}e vous-m\u{ea}me depuis un autre navigateur, revenez-y et saisissez le code affich\u{e9} par votre application Warren. Si quelqu'un vous a envoy\u{e9} un lien ou un code \u{e0} approuver, cette personne essayait de se connecter au forum \u{e0} votre place : ne lui envoyez rien.",
    h_failed: "Cette connexion n'a pas pu \u{ea}tre finalis\u{e9}e ici. Revenez \u{e0} la page de connexion et r\u{e9}essayez.",
    h_cookies: "Ce navigateur bloque les cookies et ne peut donc pas terminer la connexion ici. Revenez \u{e0} la page de connexion et saisissez le code affich\u{e9} par votre application Warren.",
    r_tab: "Connexion au forum Warren",
    r_heading: "Ouverture de votre signalement",
    r_working: "Connexion au forum en cours\u{2026}",
    r_confirm: "Vous avez ouvert un lien de connexion pour un signalement de bug. Continuez seulement si vous l'avez envoy\u{e9} depuis l'application Warren sur cet appareil.",
    r_confirm_as: "Ce lien vous connecte au forum en tant que {handle}, sur le signalement n\u{b0}{topic}. Continuez seulement si votre application Warren vient de vous afficher ce nom, apr\u{e8}s \u{ab}\u{a0}Publi\u{e9} en tant que\u{a0}\u{bb}. Sinon, fermez cette page\u{a0}: elle vous connecterait au compte de quelqu\u{2019}un d\u{2019}autre.",
    r_continue: "Continuer vers votre signalement",
    r_expired_heading: "Ce lien de connexion a expir\u{e9}",
    r_expired: "Vous pouvez toujours lire votre signalement sur le forum. S\u{e9}lectionnez Se connecter pour y r\u{e9}pondre.",
    r_open_topic: "Ouvrir votre signalement",
    l_tab: "Warren, joindre vos journaux",
    l_heading: "Envoyer vos journaux au staff Warren",
    l_body: "Votre application Warren va pr\u{e9}parer un rapport de probl\u{e8}me expurg\u{e9} \u{e0} partir de ses journaux r\u{e9}cents. Vous pourrez le v\u{e9}rifier dans l'application avant d'approuver. Le rapport est envoy\u{e9} en priv\u{e9} au staff Warren et reli\u{e9} \u{e0} votre sujet ; il n'appara\u{ee}t jamais publiquement.",
    l_expires: "expire dans 30 minutes",
    l_expires_pre: "expire dans 30 minutes",
    l_waiting: "En attente du rapport de votre application Warren\u{2026}",
    l_processing: "Envoi de vos journaux au staff\u{2026}",
    l_done: "Journaux transmis au staff. Retour \u{e0} votre sujet\u{2026}",
    l_received: "Rapport re\u{e7}u. Revenez \u{e0} l'onglet du forum : votre formulaire vous y attend.",
    l_expired: "Session expir\u{e9}e. Fermez cette page et cliquez \u{e0} nouveau sur le bouton de votre sujet.",
    l_cancelled: "Envoi annul\u{e9} depuis l'application Warren. Vous pouvez fermer cette page.",
    l_noapp_heading: "L'application ne s'est pas ouverte, ou n'a rien fait ?",
    l_android_body: "Votre application Warren est ant\u{e9}rieure \u{e0} ce lien : mettez-la \u{e0} jour depuis beta.warren.ro et touchez \u{e0} nouveau le bouton. Ou envoyez vos journaux depuis l'application d\u{e8}s maintenant : Param\u{e8}tres, Signaler un probl\u{e8}me, journaux inclus, et collez ce lien dans la description pour que le staff fasse le rapprochement :",
    l_android_body_pre: "Votre application Warren est ant\u{e9}rieure \u{e0} ce lien : mettez-la \u{e0} jour depuis beta.warren.ro et touchez \u{e0} nouveau le bouton. Ou d\u{e9}posez votre rapport depuis l'application d\u{e8}s maintenant : Param\u{e8}tres, Signaler un probl\u{e8}me, journaux inclus. Elle publie le sujet et transmet vos journaux en une seule \u{e9}tape, donc abandonnez le brouillon de l'onglet du forum.",
    l_ios_body: "L'application Warren pour iOS ne peut pas encore prendre ce lien et n'a pas d'\u{e9}cran de signalement. R\u{e9}pondez sur votre sujet avec ce que vous observez et votre version de l'application ; le staff vous demandera ce dont il a besoin.",
    l_ios_body_pre: "L'application Warren pour iOS ne peut pas encore prendre ce lien et n'a pas d'\u{e9}cran de signalement. Publiez votre rapport dans l'onglet du forum sans journaux, avec votre version de l'application ; le staff vous demandera ce dont il a besoin.",
    l_back: "Retour au sujet",
    t_tab: "Forum Warren : transparence",
    t_heading: "Comment la connexion au forum vous prot\u{e8}ge",
    t_intro: "Le forum Warren n'a <strong>aucun e-mail, aucun mot de passe, et ne voit jamais votre adresse IP</strong>. Vous vous connectez en prouvant que vous contr\u{f4}lez la cl\u{e9} de votre portefeuille Warren : l'application signe un d\u{e9}fi \u{e0} usage unique avec Ed25519. Rien \u{e0} retenir, rien \u{e0} fuiter.",
    t_see_h: "Ce que chaque partie peut voir",
    t_col_party: "Partie",
    t_col_sees: "Voit",
    t_row1_party: "Le forum (Discourse)",
    t_row1_sees: "votre pseudonyme opaque (ex. <code>lusab-babad-dovok</code>), un e-mail synth\u{e9}tique non routable en <code>.invalid</code>, l'adresse constante <code>0.0.0.0</code> \u{e0} la place de votre IP, et vos messages",
    t_row2_party: "Toute personne lisant le forum",
    t_row2_sees: "votre pseudonyme et vos messages. Le pseudonyme est d\u{e9}riv\u{e9} par un HMAC \u{e0} cl\u{e9} : il ne peut \u{ea}tre invers\u{e9} ni corr\u{e9}l\u{e9} avec une adresse de compte Warren",
    t_row3_party: "Warren (ce service de connexion)",
    t_row3_sees: "la cl\u{e9} publique de votre portefeuille au moment de la connexion, le temps de v\u{e9}rifier votre signature. Ce qui est conserv\u{e9} ensuite est une empreinte \u{e0} cl\u{e9} (HMAC) de cette adresse, \u{e0} c\u{f4}t\u{e9} de votre pseudonyme. Le support peut retrouver votre pseudonyme \u{e0} partir d'une adresse que vous lui donnez ; l'inverse est impossible",
    t_stored: "Conserv\u{e9} au repos : une ligne par compte, contenant cette empreinte \u{e0} cl\u{e9}, votre pseudonyme, et les dates de votre premi\u{e8}re et de votre derni\u{e8}re connexion. Votre adresse de portefeuille n'y figure pas. Une ligne sans connexion pendant deux ans est supprim\u{e9}e automatiquement.",
    t_ip_h: "Masquage d'IP, configuration exacte du proxy",
    t_ip_p: "Le reverse proxy devant le forum fixe les en-t\u{ea}tes d'adresse transmis \u{e0} une constante avant qu'aucune requ\u{ea}te n'atteigne Discourse :",
    t_ip_note: "Discourse enregistre donc <code>0.0.0.0</code> comme IP de chaque utilisateur, y compris \u{e0} la cr\u{e9}ation du compte (v\u{e9}rifi\u{e9} de bout en bout). Les journaux d'acc\u{e8}s sont d\u{e9}sactiv\u{e9}s sur le vhost du forum.",
    t_cannot_h: "Ce que nous ne pouvons d\u{e9}lib\u{e9}r\u{e9}ment pas faire",
    t_cannot_1: "R\u{e9}cup\u{e9}rer votre compte sans votre phrase de r\u{e9}cup\u{e9}ration (non-custodial : pas de r\u{e9}initialisation par e-mail).",
    t_cannot_2: "Voir vos habitudes de lecture du forum par IP (il n'y a pas d'IP par utilisateur).",
    t_cannot_3: "Retransformer votre pseudonyme en adresse de portefeuille. Aucune copie de votre adresse n'est conserv\u{e9}e : la ligne de liaison ne contient qu'une empreinte \u{e0} cl\u{e9}, qui ne s'inverse pas.",
    n_tab: "Forum Warren : signaler un contenu illicite",
    n_heading: "Signaler un contenu illicite",
    n_intro: "Signalez \u{e0} Warren un contenu de forum.warrenbrowse.com que vous estimez illicite. Aucun compte n'est n\u{e9}cessaire. Les membres du forum peuvent aussi utiliser le bouton Signaler sous un message.",
    n_url_label: "Lien vers le contenu",
    n_url_hint: "L'adresse exacte du message, par exemple https://forum.warrenbrowse.com/t/123/4",
    n_expl_label: "Pourquoi ce contenu est-il illicite ?",
    n_expl_hint: "D\u{e9}crivez ce que le contenu montre ou dit, et pourquoi vous l'estimez illicite. Citez la loi ou l'infraction si vous le pouvez.",
    n_identity_legend: "Votre nom et votre e-mail",
    n_identity_hint: "Obligatoires, sauf pour un signalement de p\u{e9}dopornographie. Warren n'utilise votre e-mail que pour r\u{e9}pondre \u{e0} ce signalement.",
    n_name_label: "Nom",
    n_email_label: "E-mail",
    n_csam_label: "Ce signalement concerne de la p\u{e9}dopornographie ou des abus sexuels sur enfants (infractions de la directive 2011/93/UE). Le nom et l'e-mail deviennent alors facultatifs.",
    n_good_faith_label: "Je pense, de bonne foi, que les informations et all\u{e9}gations de ce signalement sont exactes et compl\u{e8}tes.",
    n_submit: "Envoyer le signalement",
    n_after: "La page suivante vous donne une r\u{e9}f\u{e9}rence. Warren accuse r\u{e9}ception et vous envoie sa d\u{e9}cision par e-mail, depuis legal@warrenbrowse.com.",
    n_privacy: "Cette page ne pose aucun cookie et ne charge rien depuis un autre site. Les signalements sont conserv\u{e9}s 12 mois, puis supprim\u{e9}s.",
    n_err_heading: "Le signalement n'a pas \u{e9}t\u{e9} envoy\u{e9}. V\u{e9}rifiez ces champs :",
    n_err_url: "Donnez le lien complet vers le contenu, qui commence par https://.",
    n_err_expl: "Expliquez pourquoi le contenu est illicite, en 10 \u{e0} 5000 caract\u{e8}res.",
    n_err_name: "Donnez votre nom. Il ne peut rester vide que pour un signalement de p\u{e9}dopornographie.",
    n_err_email: "Donnez une adresse e-mail valide. Elle ne peut rester vide que pour un signalement de p\u{e9}dopornographie.",
    n_err_good_faith: "Cochez la d\u{e9}claration de bonne foi pour envoyer le signalement.",
    n_undelivered: "Le signalement n'a pas pu \u{ea}tre transmis et rien n'a \u{e9}t\u{e9} enregistr\u{e9}. Renvoyez-le dans quelques minutes, ou par e-mail \u{e0} legal@warrenbrowse.com.",
    n_done_heading: "Signalement re\u{e7}u",
    n_done_ref: "Votre r\u{e9}f\u{e9}rence",
    n_done_keep: "Citez-la dans tout message au sujet de ce signalement.",
    n_done_email: "Warren accusera r\u{e9}ception et enverra sa d\u{e9}cision \u{e0} {email}, depuis legal@warrenbrowse.com.",
    n_done_no_email: "Vous n'avez pas donn\u{e9} d'adresse e-mail : Warren ne peut donc pas vous envoyer sa d\u{e9}cision. Pour en conna\u{ee}tre l'issue, \u{e9}crivez \u{e0} legal@warrenbrowse.com en citant votre r\u{e9}f\u{e9}rence.",
    n_refused_heading: "Le signalement n'a pas \u{e9}t\u{e9} envoy\u{e9}",
    n_too_large: "Le signalement est trop long. Raccourcissez l'explication et renvoyez-le.",
    n_busy: "Trop de signalements ont \u{e9}t\u{e9} envoy\u{e9}s dans l'heure. Renvoyez-le plus tard, ou par e-mail \u{e0} legal@warrenbrowse.com.",
    n_cross_site: "Ce signalement venait d'un autre site. Envoyez-le depuis le formulaire Warren.",
    n_unavailable: "Le formulaire est indisponible pour le moment. Envoyez votre signalement par e-mail \u{e0} legal@warrenbrowse.com.",
    n_back_hint: "Le bouton Retour de votre navigateur ram\u{e8}ne au formulaire avec ce que vous aviez saisi.",
    n_back: "Ouvrir le formulaire",
};

const RO: Strings = Strings {
    tagline: "Vizuina unde ne ajut\u{103}m unii pe al\u{21b}ii.",
    a_tab: "Autentificare pe forumul Warren",
    a_label: "Forumul comunit\u{103}\u{21b}ii",
    a_heading: "Autentific\u{103}-te cu aplica\u{21b}ia Warren",
    a_body: "Aprob\u{103} aceast\u{103} autentificare de pe dispozitivul pe care aplica\u{21b}ia Warren \u{21b}i-\u{103} de\u{21b}ine cheia. F\u{103}r\u{103} e-mail, f\u{103}r\u{103} parol\u{103}: aplica\u{21b}ia semneaz\u{103} o provocare unic\u{103}.",
    a_button: "Deschide aplica\u{21b}ia Warren",
    a_scan: "Pe alt dispozitiv? Scaneaz\u{103} acest cod:",
    a_session: "Sesiune",
    a_expires: "expir\u{103} \u{ee}n 5 minute",
    a_waiting: "Se a\u{219}teapt\u{103} aprobarea\u{2026}",
    a_expired: "Sesiune expirat\u{103}. \u{ce}nchide aceast\u{103} pagin\u{103} \u{219}i \u{ee}ncearc\u{103} din nou.",
    a_subscription: "Accesul la forum necesit\u{103} un abonament Warren. Acest portofel nu a avut niciodat\u{103} un abonament.",
    a_cancelled: "Autentificare anulat\u{103} din aplica\u{21b}ia Warren. Po\u{21b}i \u{ee}nchide aceast\u{103} pagin\u{103}.",
    a_clock: "Ceasul dispozitivului care ruleaz\u{103} aplica\u{21b}ia Warren este decalat cu mai mult de un minut, a\u{219}a c\u{103} semn\u{103}tura a fost refuzat\u{103}. Activeaz\u{103} data \u{219}i ora automate pe acel dispozitiv, apoi \u{ee}ncearc\u{103} din nou.",
    a_noapp_heading: "Aplica\u{21b}ia nu s-a deschis?",
    a_noapp_browser: "Dac\u{103} browserul \u{ee}ntreab\u{103} dac\u{103} s\u{103} deschid\u{103} linkul \u{ee}n aplica\u{21b}ia Warren, alege Deschide. Firefox \u{ee}ntreab\u{103} de fiecare dat\u{103} p\u{e2}n\u{103} bifezi \u{201e}Deschide \u{ee}ntotdeauna linkurile \u{ee}n aplica\u{21b}ii\u{201d}.",
    a_noapp_code: "Sau deschide singur aplica\u{21b}ia Warren \u{219}i introdu acest cod de autentificare: Set\u{103}ri, Forumul comunit\u{103}\u{21b}ii, Introdu un cod de autentificare. Aceast\u{103} pagin\u{103} a\u{219}teapt\u{103} \u{ee}n continuare aprobarea.",
    a_noapp_install: "Nu ai \u{ee}nc\u{103} aplica\u{21b}ia Warren pe acest dispozitiv? Instaleaz-o sau actualizeaz-o (1.1.21 sau mai nou\u{103}), apoi apas\u{103} din nou butonul.",
    a_copy: "Copiaz\u{103} codul",
    a_copied: "Copiat",
    a_awaiting: "Aplica\u{21b}ia Warren a aprobat aceast\u{103} autentificare.",
    a_code_heading: "Introdu codul din aplica\u{21b}ia Warren",
    a_code_body: "Introdu codul de 6 cifre afi\u{219}at de aplica\u{21b}ia Warren pentru a finaliza autentificarea \u{ee}n acest browser. Nu da niciodat\u{103} acest cod nim\u{103}nui, nici m\u{103}car cuiva care spune c\u{103} este de la Warren.",
    a_code_label: "Cod de 6 cifre",
    a_code_button: "Finalizeaz\u{103} autentificarea",
    a_code_wrong: "Cod gre\u{219}it. \u{ce}ncerc\u{103}ri r\u{103}mase: {n}",
    a_code_shape: "Codul are 6 cifre.",
    a_code_retry: "Codul nu a putut fi trimis. Verific\u{103}-\u{21b}i conexiunea \u{219}i \u{ee}ncearc\u{103} din nou.",
    a_update: "Aplica\u{21b}ia ta Warren este prea veche pentru a aproba aceast\u{103} autentificare. Actualizeaz-o, apoi autentific\u{103}-te din nou de pe forum.",
    a_exhausted: "Prea multe coduri gre\u{219}ite: aceast\u{103} autentificare a fost anulat\u{103}. Dac\u{103} nu ai pornit-o tu, este posibil ca cineva s\u{103} fi \u{ee}ncercat s\u{103} se autentifice \u{ee}n numele t\u{103}u. Ca s\u{103} te autentifici, \u{ee}ncepe din nou de pe forum.",
    a_mismatch: "Aceast\u{103} pagin\u{103} nu mai este legat\u{103} de autentificarea ei: a expirat sau acest browser blocheaz\u{103} cookie-urile. \u{ce}nchide pagina \u{219}i autentific\u{103}-te din nou de pe forum.",
    a_cookies: "Acest browser blocheaz\u{103} cookie-urile, a\u{219}a c\u{103} nu poate finaliza o autentificare pe forum. Permite cookie-urile pentru acest site, apoi autentific\u{103}-te din nou de pe forum.",
    e_heading: "Aceast\u{103} autentificare a fost pornit\u{103} \u{ee}n alt browser",
    e_body: "Linkul de autentificare pe care l-ai deschis apar\u{21b}ine deja altui browser, a\u{219}a c\u{103} nu poate continua aici. Revino pe forum \u{219}i apas\u{103} din nou pe Autentificare.",
    h_heading: "Se finalizeaz\u{103} autentificarea",
    h_working: "Se finalizeaz\u{103} autentificarea \u{ee}n acest browser\u{2026}",
    h_mismatch_heading: "Acest browser nu a pornit aceast\u{103} autentificare",
    h_mismatch_body: "Autentificarea pe care aplica\u{21b}ia Warren tocmai a aprobat-o a fost pornit\u{103} \u{ee}n alt browser sau a expirat. Dac\u{103} ai pornit-o chiar tu \u{ee}n alt browser, revino acolo \u{219}i introdu codul afi\u{219}at de aplica\u{21b}ia Warren. Dac\u{103} cineva \u{21b}i-a trimis un link sau un cod de aprobat, acea persoan\u{103} \u{ee}ncerca s\u{103} se autentifice pe forum d\u{e2}ndu-se drept tine: nu-i trimite nimic.",
    h_failed: "Aceast\u{103} autentificare nu a putut fi finalizat\u{103} aici. Revino la pagina de autentificare \u{219}i \u{ee}ncearc\u{103} din nou.",
    h_cookies: "Acest browser blocheaz\u{103} cookie-urile, a\u{219}a c\u{103} nu poate finaliza autentificarea aici. Revino la pagina de autentificare \u{219}i introdu codul afi\u{219}at de aplica\u{21b}ia Warren.",
    r_tab: "Autentificare pe forumul Warren",
    r_heading: "Se deschide raportul t\u{103}u",
    r_working: "Te autentific\u{103}m pe forum\u{2026}",
    r_confirm: "Ai deschis un link de autentificare pentru un raport de eroare. Continu\u{103} doar dac\u{103} l-ai trimis din aplica\u{21b}ia Warren de pe acest dispozitiv.",
    r_confirm_as: "Acest link te autentific\u{103} pe forum ca {handle}, pe raportul #{topic}. Continu\u{103} doar dac\u{103} aplica\u{21b}ia Warren tocmai \u{21b}i-a ar\u{103}tat acest nume, dup\u{103} \u{201e}Publicat ca\u{201d}. Altfel, \u{ee}nchide aceast\u{103} pagin\u{103}: te-ar autentifica \u{ee}n contul altcuiva.",
    r_continue: "Continu\u{103} spre raportul t\u{103}u",
    r_expired_heading: "Acest link de autentificare a expirat",
    r_expired: "Po\u{21b}i citi \u{ee}n continuare raportul pe forum. Apas\u{103} Autentificare acolo pentru a r\u{103}spunde.",
    r_open_topic: "Deschide raportul",
    l_tab: "Warren, ata\u{219}eaz\u{103}-\u{21b}i jurnalele",
    l_heading: "Trimite jurnalele c\u{103}tre echipa Warren",
    l_body: "Aplica\u{21b}ia Warren va preg\u{103}ti un raport de problem\u{103} anonimizat din jurnalele sale recente. \u{ce}l po\u{21b}i verifica \u{ee}n aplica\u{21b}ie \u{ee}nainte de a aproba. Raportul este trimis privat echipei Warren \u{219}i legat de subiectul t\u{103}u; nu apare niciodat\u{103} public.",
    l_expires: "expir\u{103} \u{ee}n 30 de minute",
    l_expires_pre: "expir\u{103} \u{ee}n 30 de minute",
    l_waiting: "Se a\u{219}teapt\u{103} raportul din aplica\u{21b}ia Warren\u{2026}",
    l_processing: "Trimitem jurnalele dumneavoastr\u{103} c\u{103}tre echip\u{103}\u{2026}",
    l_done: "Jurnale transmise echipei. Te ducem \u{ee}napoi la subiectul t\u{103}u\u{2026}",
    l_received: "Raport primit. Revino la fila forumului: formularul t\u{103}u te a\u{219}teapt\u{103} acolo.",
    l_expired: "Sesiune expirat\u{103}. \u{ce}nchide aceast\u{103} pagin\u{103} \u{219}i apas\u{103} din nou butonul de pe subiect.",
    l_cancelled: "Trimitere anulat\u{103} din aplica\u{21b}ia Warren. Po\u{21b}i \u{ee}nchide aceast\u{103} pagin\u{103}.",
    l_noapp_heading: "Aplica\u{21b}ia nu s-a deschis, sau nu a f\u{103}cut nimic?",
    l_android_body: "Aplica\u{21b}ia ta Warren este mai veche dec\u{e2}t acest link: actualizeaz-o de pe beta.warren.ro \u{219}i apas\u{103} din nou butonul. Sau trimite jurnalele din aplica\u{21b}ie chiar acum: Set\u{103}ri, Raporta\u{21b}i o problem\u{103}, cu jurnalele incluse, \u{219}i lipe\u{219}te acest link \u{ee}n descriere, ca echipa s\u{103} poat\u{103} face leg\u{103}tura:",
    l_android_body_pre: "Aplica\u{21b}ia ta Warren este mai veche dec\u{e2}t acest link: actualizeaz-o de pe beta.warren.ro \u{219}i apas\u{103} din nou butonul. Sau depune raportul din aplica\u{21b}ie chiar acum: Set\u{103}ri, Raporta\u{21b}i o problem\u{103}, cu jurnalele incluse. Public\u{103} subiectul \u{219}i transmite jurnalele \u{ee}ntr-un singur pas, a\u{219}a c\u{103} renun\u{21b}\u{103} la ciorna din fila forumului.",
    l_ios_body: "Aplica\u{21b}ia Warren pentru iOS nu poate prelua \u{ee}nc\u{103} acest link \u{219}i nu are un ecran de raportare. R\u{103}spunde pe subiectul t\u{103}u cu ce observi \u{219}i cu versiunea aplica\u{21b}iei; echipa \u{ee}\u{21b}i va cere ce \u{ee}i trebuie.",
    l_ios_body_pre: "Aplica\u{21b}ia Warren pentru iOS nu poate prelua \u{ee}nc\u{103} acest link \u{219}i nu are un ecran de raportare. Public\u{103} raportul \u{ee}n fila forumului f\u{103}r\u{103} jurnale, cu versiunea aplica\u{21b}iei; echipa \u{ee}\u{21b}i va cere ce \u{ee}i trebuie.",
    l_back: "\u{ce}napoi la subiect",
    t_tab: "Forumul Warren: transparen\u{21b}\u{103}",
    t_heading: "Cum te protejeaz\u{103} autentificarea pe forum",
    t_intro: "Forumul Warren nu are <strong>niciun e-mail, nicio parol\u{103} \u{219}i nu \u{21b}i-\u{103} vede niciodat\u{103} adresa IP</strong>. Te autentifici dovedind c\u{103} de\u{21b}ii cheia portofelului t\u{103}u Warren: aplica\u{21b}ia semneaz\u{103} o provocare unic\u{103} cu Ed25519. Nimic de re\u{21b}inut, nimic de scurs.",
    t_see_h: "Ce poate vedea fiecare parte",
    t_col_party: "Parte",
    t_col_sees: "Vede",
    t_row1_party: "Forumul (Discourse)",
    t_row1_sees: "pseudonimul t\u{103}u opac (ex. <code>lusab-babad-dovok</code>), un e-mail sintetic nerutabil <code>.invalid</code>, adresa constant\u{103} <code>0.0.0.0</code> \u{ee}n locul IP-ului t\u{103}u, \u{219}i mesajele tale",
    t_row2_party: "Oricine cite\u{219}te forumul",
    t_row2_sees: "pseudonimul \u{219}i mesajele tale. Pseudonimul este derivat printr-un HMAC cu cheie: nu poate fi inversat sau corelat cu o adres\u{103} de cont Warren",
    t_row3_party: "Warren (acest serviciu de autentificare)",
    t_row3_sees: "cheia public\u{103} a portofelului t\u{103}u \u{ee}n momentul autentific\u{103}rii, c\u{e2}t dureaz\u{103} verificarea semn\u{103}turii. Ceea ce se p\u{103}streaz\u{103} apoi este o amprent\u{103} cu cheie (HMAC) a acelei adrese, al\u{103}turi de pseudonimul t\u{103}u. Echipa de suport poate g\u{103}si pseudonimul pornind de la o adres\u{103} pe care i-o dai tu; invers este imposibil",
    t_stored: "Stocat pe termen lung: un r\u{e2}nd per cont, care con\u{21b}ine acea amprent\u{103} cu cheie, pseudonimul t\u{103}u \u{219}i datele primei \u{219}i ultimei autentific\u{103}ri. Adresa portofelului t\u{103}u nu se afl\u{103} acolo. Un r\u{e2}nd f\u{103}r\u{103} autentificare timp de doi ani este \u{219}ters automat.",
    t_ip_h: "Mascarea IP, configura\u{21b}ia exact\u{103} a proxy-ului",
    t_ip_p: "Reverse proxy-ul din fa\u{21b}a forumului fixeaz\u{103} anteturile de adres\u{103} transmise la o constant\u{103} \u{ee}nainte ca vreo cerere s\u{103} ajung\u{103} la Discourse:",
    t_ip_note: "Prin urmare, Discourse stocheaz\u{103} <code>0.0.0.0</code> ca IP al fiec\u{103}rui utilizator, inclusiv la crearea contului (verificat de la cap la cap). Jurnalele de acces sunt dezactivate pe vhost-ul forumului.",
    t_cannot_h: "Ce nu putem face \u{ee}n mod deliberat",
    t_cannot_1: "S\u{103} \u{21b}i recuper\u{103}m contul f\u{103}r\u{103} fraza ta de recuperare (non-custodial: nicio resetare prin e-mail).",
    t_cannot_2: "S\u{103} vedem obiceiurile tale de citire pe forum pe IP (nu exist\u{103} IP per utilizator).",
    t_cannot_3: "S\u{103} transform\u{103}m pseudonimul \u{ee}napoi \u{ee}n adresa portofelului. Nicio copie a adresei tale nu este p\u{103}strat\u{103}: r\u{e2}ndul de leg\u{103}tur\u{103} con\u{21b}ine doar o amprent\u{103} cu cheie, care nu poate fi inversat\u{103}.",
    n_tab: "Forumul Warren: semnaleaz\u{103} un con\u{21b}inut ilegal",
    n_heading: "Semnaleaz\u{103} un con\u{21b}inut ilegal",
    n_intro: "Semnaleaz\u{103}-i lui Warren un con\u{21b}inut de pe forum.warrenbrowse.com pe care \u{ee}l consideri ilegal. Nu ai nevoie de cont. Membrii forumului pot folosi \u{219}i butonul Semnaleaz\u{103} de sub o postare.",
    n_url_label: "Linkul c\u{103}tre con\u{21b}inut",
    n_url_hint: "Adresa exact\u{103} a post\u{103}rii, de exemplu https://forum.warrenbrowse.com/t/123/4",
    n_expl_label: "De ce este ilegal acest con\u{21b}inut?",
    n_expl_hint: "Descrie ce arat\u{103} sau ce spune con\u{21b}inutul \u{219}i de ce \u{ee}l consideri ilegal. Men\u{21b}ioneaz\u{103} legea sau infrac\u{21b}iunea, dac\u{103} po\u{21b}i.",
    n_identity_legend: "Numele \u{219}i adresa ta de e-mail",
    n_identity_hint: "Obligatorii, cu excep\u{21b}ia unei semnal\u{103}ri privind materiale cu abuzuri sexuale asupra copiilor. Warren folose\u{219}te adresa ta de e-mail doar pentru a r\u{103}spunde la aceast\u{103} semnalare.",
    n_name_label: "Nume",
    n_email_label: "E-mail",
    n_csam_label: "Aceast\u{103} semnalare prive\u{219}te materiale cu abuzuri sexuale asupra copiilor (infrac\u{21b}iuni prev\u{103}zute de Directiva 2011/93/UE). Numele \u{219}i adresa de e-mail devin atunci op\u{21b}ionale.",
    n_good_faith_label: "Sunt convins(\u{103}), cu bun\u{103}-credin\u{21b}\u{103}, c\u{103} informa\u{21b}iile \u{219}i afirma\u{21b}iile din aceast\u{103} semnalare sunt exacte \u{219}i complete.",
    n_submit: "Trimite semnalarea",
    n_after: "Pagina urm\u{103}toare \u{ee}\u{21b}i d\u{103} o referin\u{21b}\u{103}. Warren confirm\u{103} primirea \u{219}i \u{ee}\u{21b}i trimite decizia prin e-mail, de la legal@warrenbrowse.com.",
    n_privacy: "Aceast\u{103} pagin\u{103} nu seteaz\u{103} niciun cookie \u{219}i nu \u{ee}ncarc\u{103} nimic de pe alt site. Semnal\u{103}rile sunt p\u{103}strate 12 luni, apoi \u{219}terse.",
    n_err_heading: "Semnalarea nu a fost trimis\u{103}. Verific\u{103} aceste c\u{e2}mpuri:",
    n_err_url: "D\u{103} linkul complet c\u{103}tre con\u{21b}inut, care \u{ee}ncepe cu https://.",
    n_err_expl: "Explic\u{103} de ce este ilegal con\u{21b}inutul, \u{ee}n 10 p\u{e2}n\u{103} la 5000 de caractere.",
    n_err_name: "Scrie-\u{21b}i numele. Poate r\u{103}m\u{e2}ne gol doar pentru o semnalare privind materiale cu abuzuri sexuale asupra copiilor.",
    n_err_email: "D\u{103} o adres\u{103} de e-mail valid\u{103}. Poate r\u{103}m\u{e2}ne goal\u{103} doar pentru o semnalare privind materiale cu abuzuri sexuale asupra copiilor.",
    n_err_good_faith: "Bifeaz\u{103} declara\u{21b}ia de bun\u{103}-credin\u{21b}\u{103} pentru a trimite semnalarea.",
    n_undelivered: "Semnalarea nu a putut fi transmis\u{103} \u{219}i nu s-a \u{ee}nregistrat nimic. Trimite-o din nou peste c\u{e2}teva minute sau prin e-mail la legal@warrenbrowse.com.",
    n_done_heading: "Semnalare primit\u{103}",
    n_done_ref: "Referin\u{21b}a ta",
    n_done_keep: "Men\u{21b}ioneaz-o \u{ee}n orice mesaj despre aceast\u{103} semnalare.",
    n_done_email: "Warren va confirma primirea \u{219}i va trimite decizia la {email}, de la legal@warrenbrowse.com.",
    n_done_no_email: "Nu ai dat nicio adres\u{103} de e-mail, a\u{219}a c\u{103} Warren nu \u{ee}\u{21b}i poate trimite decizia. Pentru a afla rezultatul, scrie la legal@warrenbrowse.com \u{219}i men\u{21b}ioneaz\u{103} referin\u{21b}a.",
    n_refused_heading: "Semnalarea nu a fost trimis\u{103}",
    n_too_large: "Semnalarea este prea lung\u{103}. Scurteaz\u{103} explica\u{21b}ia \u{219}i trimite-o din nou.",
    n_busy: "Au fost trimise prea multe semnal\u{103}ri \u{ee}n ultima or\u{103}. Trimite-o din nou mai t\u{e2}rziu sau prin e-mail la legal@warrenbrowse.com.",
    n_cross_site: "Aceast\u{103} semnalare venea de pe alt site. Trimite-o din formularul Warren.",
    n_unavailable: "Formularul nu este disponibil momentan. Trimite semnalarea prin e-mail la legal@warrenbrowse.com.",
    n_back_hint: "Butonul \u{ce}napoi al browserului te duce la formular, cu ce ai scris.",
    n_back: "Deschide formularul",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_unknown_header_is_english() {
        assert_eq!(Lang::from_accept_language(None), Lang::En);
        assert_eq!(Lang::from_accept_language(Some("de,es;q=0.5")), Lang::En);
    }

    #[test]
    fn primary_subtag_matches() {
        assert_eq!(Lang::from_accept_language(Some("fr-CA")), Lang::Fr);
        assert_eq!(Lang::from_accept_language(Some("ro-RO,ro")), Lang::Ro);
    }

    #[test]
    fn q_weights_pick_the_highest() {
        // English is listed first but French outweighs it.
        assert_eq!(
            Lang::from_accept_language(Some("en;q=0.5, fr;q=0.9")),
            Lang::Fr
        );
        // An unknown high-q language is skipped in favor of a supported one.
        assert_eq!(
            Lang::from_accept_language(Some("de;q=1.0, ro;q=0.4")),
            Lang::Ro
        );
    }

    #[test]
    fn locale_subtag_passes_any_language_through() {
        // Unlike the page copy, the SSO locale is not clamped to en/fr/ro.
        assert_eq!(
            preferred_locale_subtag(Some("de-DE,de;q=0.9")),
            Some("de".to_owned())
        );
        assert_eq!(
            preferred_locale_subtag(Some("en;q=0.5, fr;q=0.9")),
            Some("fr".to_owned())
        );
    }

    #[test]
    fn locale_subtag_rejects_junk_and_missing() {
        assert_eq!(preferred_locale_subtag(None), None);
        assert_eq!(preferred_locale_subtag(Some("*;q=0.1, !!,")), None);
    }
}
