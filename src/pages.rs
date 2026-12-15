//! Server-rendered pages: the login approval page and the transparency page.
//! Fully self-contained (inline CSS/JS, server-side SVG QR, no web fonts): no
//! external resource is ever loaded, so the page itself cannot leak a request.
//! Visual identity mirrors warren-website (the "Terrier Warren" palette, oklch
//! tokens, a system serif for display and the system sans for body).

use qrcode::QrCode;
use qrcode::render::svg;
use std::sync::LazyLock;

use crate::i18n::Lang;

/// Shared design tokens + base typography (warren-website "Terrier Warren").
/// No web font is loaded; a system serif approximates the display face and the
/// system sans the body, keeping the page request-free.
const STYLE: &str = r#"
:root{
  --bg:oklch(0.92 0.028 78); --fg:oklch(0.25 0.028 60);
  --card:oklch(0.96 0.02 80); --muted:oklch(0.45 0.03 60);
  --primary:oklch(0.47 0.10 50); --primary-hover:oklch(0.40 0.11 48);
  --primary-fg:oklch(0.97 0.018 78); --gold:oklch(0.62 0.09 74);
  --border:oklch(0.82 0.045 78);
}
*{box-sizing:border-box}
body{margin:0;background:#efe6d1;background:var(--bg);color:#3a2f24;color:var(--fg);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,system-ui,sans-serif;
  line-height:1.6;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;}
.serif{font-family:"Iowan Old Style","Palatino Linotype",Palatino,"Book Antiqua",Georgia,serif;}
h1,h2{font-family:"Iowan Old Style","Palatino Linotype",Palatino,"Book Antiqua",Georgia,serif;
  font-weight:600;letter-spacing:.005em;color:var(--fg);}
a{color:var(--primary)}
.brand{font-family:"Iowan Old Style",Palatino,Georgia,serif;font-weight:600;
  text-transform:uppercase;letter-spacing:.34em;font-size:1.05rem;color:var(--fg);}
.label{text-transform:uppercase;letter-spacing:.22em;font-size:.72rem;font-weight:700;
  color:var(--primary);}
.spark{color:var(--gold);font-size:1rem;line-height:1;display:inline-block}
.rule{height:1px;border:0;background:linear-gradient(90deg,transparent,var(--gold),transparent);}
.muted{color:var(--muted);font-size:.85rem;}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  background:oklch(0.88 0.04 80);padding:.12rem .38rem;border-radius:5px;font-size:.9em;}
.tagline{font-style:italic;color:var(--gold);letter-spacing:.02em;}
"#;

/// URL scheme the app of THIS stack's environment registers. The app parses a
/// deep link against its own scheme and silently ignores any other, so serving
/// a production link to a beta install makes the app open and do nothing.
/// Unset means production, leaving an existing deployment untouched.
#[must_use]
pub fn configured_scheme_from(raw: Option<&str>) -> &str {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => v,
        None => "warren",
    }
}

fn scheme() -> &'static str {
    static SCHEME: LazyLock<String> = LazyLock::new(|| {
        configured_scheme_from(std::env::var("WARREN_DEEP_LINK_SCHEME").ok().as_deref()).to_owned()
    });
    &SCHEME
}

/// The deep link the app registers for forum logins, on the configured scheme.
#[must_use]
pub fn deep_link_with_scheme(scheme: &str, sid: &str, host: &str) -> String {
    format!("{scheme}://forum-login?sid={sid}&host={host}")
}

/// The `warren://` deep link the app registers for forum logins.
#[must_use]
pub fn deep_link(sid: &str, host: &str) -> String {
    deep_link_with_scheme(scheme(), sid, host)
}

/// The deep link carried by the QR, on the configured scheme.
///
/// It carries the session's SECOND id plus `xd=1`. Both halves matter: the id
/// is what lets the service refuse to assert staff on this path, and the flag
/// is what lets the app say plainly that the sign-in is happening on another
/// device, which is the only thing that can make a relayed approval look
/// wrong to the person approving it.
#[must_use]
pub fn cross_device_deep_link_with_scheme(scheme: &str, qr_sid: &str, host: &str) -> String {
    format!("{scheme}://forum-login?sid={qr_sid}&host={host}&xd=1")
}

/// The QR's deep link on the configured scheme.
#[must_use]
pub fn cross_device_deep_link(qr_sid: &str, host: &str) -> String {
    cross_device_deep_link_with_scheme(scheme(), qr_sid, host)
}

/// The Android application id registering `scheme`, one per product
/// environment (warren-app `android/app/build.gradle.kts`, `productFlavors`).
/// Chromium's `intent://` form needs it to open the app directly and to fall
/// back to a URL when the app is absent; an unknown scheme gets no intent link
/// and the page keeps the plain one.
#[must_use]
pub fn android_package_for_scheme(scheme: &str) -> Option<&'static str> {
    match scheme {
        "warren" => Some("com.warrenbrowse.vpn"),
        "warren-beta" => Some("com.warrenbrowse.vpn.beta"),
        "warren-staging" => Some("com.warrenbrowse.vpn.staging"),
        _ => None,
    }
}

/// The Chromium-on-Android form of the same-device login link: the app
/// package is named so Chrome opens it without a chooser, and the fallback
/// URL (appended by the page script, which alone knows its own address)
/// brings the user back to this page with the recovery block open instead of
/// dropping the tap silently. Everything before `#Intent` is the frozen deep
/// link the app parses, so the two forms cannot diverge.
#[must_use]
pub fn android_intent_link_with_scheme(scheme: &str, sid: &str, host: &str) -> Option<String> {
    let package = android_package_for_scheme(scheme)?;
    Some(format!(
        "intent://forum-login?sid={sid}&host={host}#Intent;scheme={scheme};package={package};S.browser_fallback_url="
    ))
}

/// Approval page shown to the browser while waiting for the app's signature.
#[must_use]
pub fn approval_page(
    lang: Lang,
    ids: &crate::sessions::SessionIds,
    host: &str,
    nonce: &str,
) -> String {
    let s = lang.strings();
    let code = lang.code();
    let sid = ids.sid.as_str();
    let link = deep_link(sid, host);
    let intent_link = android_intent_link_with_scheme(scheme(), sid, host).unwrap_or_default();
    let qr_link = cross_device_deep_link(&ids.qr_sid, host);
    let qr_svg = QrCode::new(qr_link.as_bytes()).map_or_else(
        |_| String::new(),
        |c| {
            c.render::<svg::Color<'_>>()
                .min_dimensions(180, 180)
                .quiet_zone(true)
                .build()
        },
    );
    format!(
        r##"<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{tab}</title>
<style nonce="{nonce}">{style}
  body{{display:flex;min-height:100vh;align-items:center;justify-content:center;padding:1.5rem;}}
  .card{{background:var(--card);border:1px solid var(--border);border-radius:16px;
    padding:2.4rem 2rem;max-width:27rem;width:100%;text-align:center;
    box-shadow:0 18px 40px -24px oklch(0.25 0.03 60 / .5);}}
  .brand{{display:block;margin-bottom:.5rem;}}
  h1{{font-size:1.5rem;margin:.5rem 0 1rem;}}
  p{{margin:.6rem 0;}}
  a.button{{display:inline-block;background:var(--primary);color:var(--primary-fg);
    padding:.75rem 1.6rem;border-radius:10px;text-decoration:none;font-weight:600;
    margin:1.1rem 0 .3rem;transition:background .15s ease;}}
  a.button:hover{{background:var(--primary-hover);}}
  .qr{{background:#fff;display:inline-block;padding:.55rem;border-radius:10px;
    margin-top:.6rem;line-height:0;border:1px solid var(--border);}}
  .qr svg{{width:180px;height:180px;display:block;}}
  .foot{{margin-top:1.6rem;}}
  /* Recovery block: hidden until a tap provably went nowhere. */
  #noapp{{text-align:left;background:oklch(0.9 0.035 80);border:1px solid var(--border);
    border-radius:12px;padding:.9rem 1rem;margin:1rem 0 .4rem;}}
  #noapp h2{{font-size:1.05rem;margin:0 0 .5rem;}}
  #noapp p{{font-size:.9rem;margin:.45rem 0;}}
  #noapp code{{font-size:1rem;letter-spacing:.06em;word-break:break-all;}}
  button.copy{{font:inherit;font-size:.85rem;font-weight:600;color:var(--primary);
    background:transparent;border:1px solid var(--primary);border-radius:8px;
    padding:.3rem .7rem;margin-left:.4rem;cursor:pointer;}}
  /* Confirm step: shown once the app approved. */
  #confirm{{background:oklch(0.9 0.035 80);border:1px solid var(--border);border-radius:12px;
    padding:.9rem 1rem;margin:1rem 0 .4rem;}}
  #confirm h2{{font-size:1.05rem;margin:0 0 .5rem;}}
  #confirm p{{font-size:.9rem;margin:.45rem 0;}}
  #code{{font:inherit;font-size:1.6rem;letter-spacing:.3em;text-align:center;width:9.5rem;
    padding:.35rem .5rem;border:1px solid var(--border);border-radius:8px;background:#fff;}}
  button.finish{{font:inherit;font-weight:600;background:var(--primary);color:var(--primary-fg);
    border:0;border-radius:10px;padding:.6rem 1.2rem;margin-top:.6rem;cursor:pointer;}}
</style>
</head>
<body>
<div class="card">
  <span class="brand">Warren</span>
  <div class="spark">&#10022;</div>
  <div class="label">{label}</div>
  <h1>{heading}</h1>
  <p>{body}</p>
  <a class="button" id="open" href="{link}" data-intent="{intent_link}">{button}</a>
  <div id="noapp" hidden>
    <h2>{noapp_heading}</h2>
    <p>{noapp_browser}</p>
    <p>{noapp_code}</p>
    <p><code>{sid}</code><button class="copy" id="copy" type="button"
       data-copied="{copied}">{copy}</button></p>
    <p>{noapp_install}</p>
  </div>
  <div id="confirm" hidden>
    <h2>{code_heading}</h2>
    <p>{code_body}</p>
    <p><input id="code" type="text" inputmode="numeric" autocomplete="one-time-code"
       maxlength="7" aria-label="{code_label}"></p>
    <p><button class="finish" id="finish" type="button">{code_button}</button></p>
    <p id="code-state" class="muted" aria-live="polite" data-wrong="{code_wrong}"
       data-shape="{code_shape}" data-retry="{code_retry}"></p>
  </div>
  <p class="muted">{scan}</p>
  <div class="qr">{qr_svg}</div>
  <p class="muted">{session} <code>{sid}</code> &middot; {expires}</p>
  <p id="state" class="muted" aria-live="polite"
     data-expired="{expired}" data-subscription="{subscription}"
     data-cancelled="{cancelled}" data-clock="{clock}" data-update="{update}"
     data-exhausted="{exhausted}" data-mismatch="{mismatch}"
     data-awaiting="{awaiting}" data-cookies="{cookies}">{waiting}</p>
  <hr class="rule">
  <p class="foot tagline">{tagline}</p>
</div>
<script nonce="{nonce}">
  const el = document.getElementById('state');
  let timer = null;
  let done = false;
  // Did the tap take the user to the app? Measured, never assumed: a page
  // that leaves (pagehide, or hidden visibility) was handed to the app; a
  // page still fully visible NOAPP_MS after the tap was not (Firefox's own
  // "open in app" sheet, a stale app without the handler, no app at all).
  // Live 2026-08-28/29: two such taps sat on "Waiting for approval" for the
  // whole session with nothing on screen saying what to do.
  const NOAPP_MS = 1500;
  const open = document.getElementById('open');
  const noapp = document.getElementById('noapp');
  let left = false;
  const leaving = () => {{ left = true; }};
  window.addEventListener('pagehide', leaving);
  document.addEventListener('visibilitychange', () => {{
    if (document.visibilityState === 'hidden') leaving();
  }});
  open.addEventListener('click', () => {{
    left = false;
    setTimeout(() => {{ if (!left && !done) noapp.hidden = false; }}, NOAPP_MS);
  }});
  // Chromium on Android drops a custom-scheme tap silently when nothing
  // handles it; the intent form names the package and a fallback URL, which
  // is this very page with the recovery block open. Firefox keeps the plain
  // link: it raises its own sheet on that form, and confirming it is the path
  // the live logins prove.
  const ua = navigator.userAgent;
  if (open.dataset.intent && /Android/i.test(ua) && !/Firefox|Fennec|Focus|FxiOS/i.test(ua)) {{
    const back = new URL(window.location.href);
    back.searchParams.set('noapp', '1');
    open.href = open.dataset.intent + encodeURIComponent(back.href) + ';end';
  }}
  if (new URLSearchParams(window.location.search).get('noapp') === '1') {{
    noapp.hidden = false;
  }}
  const copy = document.getElementById('copy');
  copy.addEventListener('click', async () => {{
    try {{
      await navigator.clipboard.writeText('{sid}');
      copy.textContent = copy.dataset.copied;
    }} catch (e) {{}}
  }});
  const confirmBox = document.getElementById('confirm');
  const codeInput = document.getElementById('code');
  const codeState = document.getElementById('code-state');
  // Completion is a navigation this page makes once the login is ready.
  // The cookie that binds it rides along; the code never leaves this page
  // except in the one POST below.
  const finish = () => {{ done = true; window.location = '/v1/session/{sid}/complete'; }};
  const stop = (message) => {{ done = true; confirmBox.hidden = true; el.textContent = message; }};
  const reasonText = (reason) =>
    reason === 'subscription_required' ? el.dataset.subscription
      : reason === 'clock_skew' ? el.dataset.clock
      : reason === 'app_update_required' ? el.dataset.update
      : reason === 'code_attempts_exhausted' ? el.dataset.exhausted
      : el.dataset.cancelled;
  // One state document shape for the poll and the confirm answer.
  const follow = (s) => {{
    if (s.status === 'approved' || s.status === 'completed') {{ finish(); return true; }}
    if (s.status === 'cancelled') {{ stop(reasonText(s.reason)); return true; }}
    if (s.status === 'awaiting_code' && confirmBox.hidden) {{
      confirmBox.hidden = false;
      noapp.hidden = true;
      el.textContent = el.dataset.awaiting;
      codeInput.focus();
    }}
    return false;
  }};
  const poll = async () => {{
    timer = null;
    if (done) return;
    try {{
      // Bounded: a fetch frozen by a background tab must settle, or the
      // chain is stranded with nothing left to reschedule it.
      const r = await fetch('/v1/session/{sid}/status',
        {{ signal: AbortSignal.timeout(5000) }});
      // A dead session and a lost binding are terminal; a 502 while the
      // service restarts is not, and the next poll recovers from it.
      if (r.status === 404) {{ stop(el.dataset.expired); return; }}
      if (r.status === 403) {{ stop(el.dataset.mismatch); return; }}
      if (!r.ok) {{ timer = setTimeout(poll, 700); return; }}
      if (follow(await r.json())) return;
    }} catch (e) {{}}
    timer = setTimeout(poll, 700);
  }};
  let sending = false;
  const submit = async () => {{
    const code = codeInput.value.replace(/\s+/g, '');
    if (!/^[0-9]{{6}}$/.test(code)) {{ codeState.textContent = codeState.dataset.shape; return; }}
    if (sending || done) return;
    sending = true;
    try {{
      const r = await fetch('/v1/session/{sid}/confirm', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ code }}),
        signal: AbortSignal.timeout(5000),
      }});
      if (r.status === 403) {{ stop(el.dataset.mismatch); return; }}
      const s = await r.json();
      if (r.status === 422) {{
        codeInput.value = '';
        codeState.textContent = codeState.dataset.wrong.replace('{{n}}', String(s.attempts_left));
        return;
      }}
      follow(s);
    }} catch (e) {{
      codeState.textContent = codeState.dataset.retry;
    }} finally {{
      sending = false;
    }}
  }};
  document.getElementById('finish').addEventListener('click', submit);
  codeInput.addEventListener('keydown', (e) => {{ if (e.key === 'Enter') submit(); }});
  // Tapping the button backgrounds this tab and the browser freezes its
  // timers (measured live 2026-08-18: an approved login sat on "waiting" for
  // ~50 s after the return). Poll the moment the page is visible again. A
  // pending timer is replaced so there is ever one chain; a fetch in flight
  // is left to settle (it is bounded above) and reschedules itself.
  document.addEventListener('visibilitychange', () => {{
    if (document.visibilityState === 'visible' && !done && timer !== null) {{
      clearTimeout(timer);
      poll();
    }}
  }});
  if (navigator.cookieEnabled) {{ poll(); }} else {{ stop(el.dataset.cookies); }}
</script>
</body>
</html>"##,
        style = STYLE,
        nonce = nonce,
        tab = s.a_tab,
        label = s.a_label,
        heading = s.a_heading,
        body = s.a_body,
        button = s.a_button,
        scan = s.a_scan,
        session = s.a_session,
        expires = s.a_expires,
        waiting = s.a_waiting,
        expired = s.a_expired,
        subscription = s.a_subscription,
        cancelled = s.a_cancelled,
        clock = s.a_clock,
        noapp_heading = s.a_noapp_heading,
        noapp_browser = s.a_noapp_browser,
        noapp_code = s.a_noapp_code,
        noapp_install = s.a_noapp_install,
        copy = s.a_copy,
        copied = s.a_copied,
        awaiting = s.a_awaiting,
        code_heading = s.a_code_heading,
        code_body = s.a_code_body,
        code_label = s.a_code_label,
        code_button = s.a_code_button,
        code_wrong = s.a_code_wrong,
        code_shape = s.a_code_shape,
        code_retry = s.a_code_retry,
        update = s.a_update,
        exhausted = s.a_exhausted,
        mismatch = s.a_mismatch,
        cookies = s.a_cookies,
        tagline = s.tagline,
    )
}

/// The card every short notice page shares: brand, heading, body.
const NOTICE_STYLE: &str = r#"
  body{display:flex;min-height:100vh;align-items:center;justify-content:center;padding:1.5rem;}
  .card{background:var(--card);border:1px solid var(--border);border-radius:16px;
    padding:2.4rem 2rem;max-width:27rem;width:100%;text-align:center;
    box-shadow:0 18px 40px -24px oklch(0.25 0.03 60 / .5);}
  .brand{display:block;margin-bottom:.5rem;}
  h1{font-size:1.4rem;margin:.5rem 0 1rem;}
  p{margin:.6rem 0;}
"#;

/// Served by `/sso` to a browser replaying a sign-in link another browser
/// opened first. Names nothing about that login.
#[must_use]
pub fn started_elsewhere_page(lang: Lang, nonce: &str) -> String {
    let s = lang.strings();
    format!(
        r##"<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{tab}</title>
<style nonce="{nonce}">{style}{notice}</style>
</head>
<body>
<div class="card">
  <span class="brand">Warren</span>
  <div class="spark">&#10022;</div>
  <h1>{heading}</h1>
  <p>{body}</p>
  <hr class="rule">
  <p class="tagline">{tagline}</p>
</div>
</body>
</html>"##,
        code = lang.code(),
        tab = s.a_tab,
        style = STYLE,
        notice = NOTICE_STYLE,
        heading = s.e_heading,
        body = s.e_body,
        tagline = s.tagline,
    )
}

/// The page the approving app opens in its own default browser after a
/// same-device approval (`/handoff#sid=<sid>&code=<code>`).
///
/// The id and the code arrive in the fragment, which never reaches a server,
/// and the script drops it from the address bar and the history before doing
/// anything else. It posts the confirm with this browser's cookie: the
/// browser that opened the login completes it; any other browser is told it
/// did not start this sign-in, which is what a relay victim needs to read.
/// The code is never written into the page.
#[must_use]
pub fn handoff_page(lang: Lang, nonce: &str) -> String {
    let s = lang.strings();
    format!(
        r##"<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{tab}</title>
<style nonce="{nonce}">{style}{notice}</style>
</head>
<body>
<div class="card">
  <span class="brand">Warren</span>
  <div class="spark">&#10022;</div>
  <h1 id="heading" data-mismatch="{mismatch_heading}">{heading}</h1>
  <p id="state" aria-live="polite" data-mismatch="{mismatch_body}" data-failed="{failed}"
     data-expired="{expired}" data-subscription="{subscription}" data-clock="{clock}"
     data-update="{update}" data-exhausted="{exhausted}"
     data-cancelled="{cancelled}" data-cookies="{cookies}">{working}</p>
  <hr class="rule">
  <p class="tagline">{tagline}</p>
</div>
<script nonce="{nonce}">
  const heading = document.getElementById('heading');
  const el = document.getElementById('state');
  const params = new URLSearchParams(window.location.hash.slice(1));
  const sid = params.get('sid') || '';
  const code = params.get('code') || '';
  // Out of the address bar and the history before anything can read it.
  history.replaceState(null, '', window.location.pathname);
  const show = (text) => {{ el.textContent = text; }};
  const mismatch = () => {{
    heading.textContent = heading.dataset.mismatch;
    show(el.dataset.mismatch);
  }};
  const reasonText = (reason) =>
    reason === 'subscription_required' ? el.dataset.subscription
      : reason === 'clock_skew' ? el.dataset.clock
      : reason === 'app_update_required' ? el.dataset.update
      : reason === 'code_attempts_exhausted' ? el.dataset.exhausted
      : el.dataset.cancelled;
  const run = async () => {{
    if (!navigator.cookieEnabled) {{ show(el.dataset.cookies); return; }}
    if (!/^[0-9a-f]{{32}}$/.test(sid) || !/^[0-9]{{6}}$/.test(code)) {{ show(el.dataset.failed); return; }}
    try {{
      const r = await fetch('/v1/session/' + sid + '/confirm', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ code }}),
        signal: AbortSignal.timeout(10000),
      }});
      if (r.status === 403) {{ mismatch(); return; }}
      const s = await r.json();
      if (r.ok || s.status === 'approved' || s.status === 'completed') {{
        window.location = '/v1/session/' + sid + '/complete';
        return;
      }}
      if (s.status === 'cancelled') {{ show(reasonText(s.reason)); return; }}
      show(el.dataset.failed);
    }} catch (e) {{
      show(el.dataset.failed);
    }}
  }};
  run();
</script>
</body>
</html>"##,
        code = lang.code(),
        tab = s.a_tab,
        style = STYLE,
        notice = NOTICE_STYLE,
        heading = s.h_heading,
        working = s.h_working,
        mismatch_heading = s.h_mismatch_heading,
        mismatch_body = s.h_mismatch_body,
        failed = s.h_failed,
        expired = s.a_expired,
        subscription = s.a_subscription,
        clock = s.a_clock,
        update = s.a_update,
        exhausted = s.a_exhausted,
        cancelled = s.a_cancelled,
        cookies = s.h_cookies,
        tagline = s.tagline,
    )
}

/// Whether the report-login page spends its ticket by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportLoginMode {
    /// A navigation no web page started: the page signs in at once.
    Auto,
    /// Any other navigation: the reader confirms with a button first.
    Confirm,
}

/// The page a report's sign-in link opens in the default browser
/// (`/report-login#t=<ticket>&topic=<id>`).
///
/// Like the handoff page it carries nothing in its markup: the ticket and the
/// topic arrive in the fragment, and the script drops it from the address bar
/// and the history before its one request. On any failure the reporter still
/// gets a link to their topic, signed out, the topic checked as digits so the
/// fragment cannot point the link anywhere else.
///
/// In [`ReportLoginMode::Auto`] the page asks to sign in at once, which the
/// server grants only while the ticket is as fresh as an app-opened browser
/// makes it; past that, and always in [`ReportLoginMode::Confirm`], the
/// server names the account the link signs in as (the name the app showed
/// under "Posted as") and the ticket is spent at the reader's click. A page
/// that ends on the expired state after a redeem (cookies blocked, a refused
/// redeem) never leaves a live ticket behind it.
#[must_use]
pub fn report_login_page(lang: Lang, mode: ReportLoginMode, nonce: &str) -> String {
    let s = lang.strings();
    let (mode_attr, state) = match mode {
        ReportLoginMode::Auto => ("auto", s.r_working),
        ReportLoginMode::Confirm => ("confirm", s.r_confirm),
    };
    format!(
        r##"<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{tab}</title>
<style nonce="{nonce}">{style}{notice}
  .button{{display:inline-block;background:var(--primary);color:var(--primary-fg);
    padding:.75rem 1.6rem;border-radius:10px;text-decoration:none;font-weight:600;
    margin:1.1rem 0 .3rem;transition:background .15s ease;}}
  button.button{{border:0;font:inherit;font-weight:600;cursor:pointer;}}
  .button:hover{{background:var(--primary-hover);}}
</style>
</head>
<body>
<div class="card" id="card" data-mode="{mode_attr}">
  <span class="brand">Warren</span>
  <div class="spark">&#10022;</div>
  <h1 id="heading" data-expired="{expired_heading}">{heading}</h1>
  <p id="state" aria-live="polite" data-expired="{expired}" data-working="{working}" data-confirm-as="{confirm_as}">{state}</p>
  <p id="confirm" hidden><button class="button" id="continue" type="button">{continue_label}</button></p>
  <p id="fallback" hidden><a class="button" id="topic" href="{forum}/">{open_topic}</a></p>
  <hr class="rule">
  <p class="tagline">{tagline}</p>
</div>
<script nonce="{nonce}">
  const heading = document.getElementById('heading');
  const el = document.getElementById('state');
  const confirmBox = document.getElementById('confirm');
  const params = new URLSearchParams(window.location.hash.slice(1));
  const token = params.get('t') || '';
  const topic = params.get('topic') || '';
  // Out of the address bar and the history before anything can read it.
  history.replaceState(null, '', window.location.pathname);
  const expired = () => {{
    confirmBox.hidden = true;
    heading.textContent = heading.dataset.expired;
    el.textContent = el.dataset.expired;
    if (/^[0-9]{{1,19}}$/.test(topic)) {{
      document.getElementById('topic').href = '{forum}/t/' + topic;
    }}
    document.getElementById('fallback').hidden = false;
  }};
  // The account by name, as text, then the reader's go spends the ticket.
  const ask = (c) => {{
    if (!c || typeof c.handle !== 'string' || !/^[0-9]{{1,19}}$/.test(String(c.topic_id))) {{
      expired();
      return;
    }}
    el.textContent = el.dataset.confirmAs
      .replace('{{handle}}', c.handle)
      .replace('{{topic}}', String(c.topic_id));
    confirmBox.hidden = false;
    document.getElementById('continue').addEventListener('click', () => {{
      confirmBox.hidden = true;
      el.textContent = el.dataset.working;
      redeem('confirmed');
    }}, {{ once: true }});
  }};
  const redeem = async (intent) => {{
    let next = '';
    let confirm = null;
    try {{
      const r = await fetch('/v1/report-login', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ token, intent }}),
        signal: AbortSignal.timeout(10000),
      }});
      if (r.ok) {{
        const s = await r.json();
        if (typeof s.next === 'string' && s.next.startsWith('{forum}/')) {{
          next = s.next;
        }} else if (s.confirm && intent !== 'confirmed') {{
          confirm = s.confirm;
        }}
      }}
    }} catch (e) {{}}
    if (confirm) {{ ask(confirm); return; }}
    // Without the cookie the forum round trip would meet the approval page.
    if (next && navigator.cookieEnabled) {{ location.replace(next); return; }}
    expired();
  }};
  if (!/^[A-Za-z0-9_-]{{43}}$/.test(token)) {{
    expired();
  }} else if (document.getElementById('card').dataset.mode === 'auto') {{
    redeem('auto');
  }} else {{
    redeem('peek');
  }}
</script>
</body>
</html>"##,
        code = lang.code(),
        tab = s.r_tab,
        style = STYLE,
        notice = NOTICE_STYLE,
        heading = s.r_heading,
        working = s.r_working,
        continue_label = s.r_continue,
        confirm_as = s.r_confirm_as,
        expired_heading = s.r_expired_heading,
        expired = s.r_expired,
        open_topic = s.r_open_topic,
        forum = FORUM_PUBLIC_URL,
        tagline = s.tagline,
    )
}

/// The attach-logs deep link on an explicit scheme. FROZEN shape past the
/// scheme: the app parses it verbatim. Topic 0 means "new report being
/// composed" (pre-topic session).
#[must_use]
pub fn attach_deep_link_with_scheme(scheme: &str, sid: &str, topic_id: u64, host: &str) -> String {
    format!("{scheme}://attach-logs?sid={sid}&topic={topic_id}&host={host}")
}

/// The deep link the app registers for attaching problem-report logs to a
/// forum topic, on the configured scheme.
#[must_use]
pub fn attach_deep_link(sid: &str, topic_id: u64, host: &str) -> String {
    attach_deep_link_with_scheme(scheme(), sid, topic_id, host)
}

use crate::FORUM_PUBLIC_URL;

/// Who is reading an attach page, read from the request headers.
///
/// The desktop apps register the `attach-logs` deep link and take it from the
/// page. Neither mobile app does: the Android manifest claims only
/// `forum-login`, so the tap goes nowhere, and the iOS app opens on the link
/// and rejects the action (`WarrenForumLogin.swift`, "wrong-action"). One
/// Android reporter tapped the dead button for weeks, then typed the session
/// id printed under it into the app's sign-in code screen and was told the
/// sign-in had expired (topic 199, 2026-09-07). Phone readers are told what
/// their platform can do instead, before any session is minted for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachReader {
    /// A reader whose app takes the link (the desktop apps), and any reader
    /// the headers cannot place.
    Desktop,
    /// A phone browser, whose app does not take the link.
    Mobile(MobileReader),
}

/// The two phone platforms, which differ in what they can do instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MobileReader {
    /// Has an in-app report (Settings, Report a problem) to send the user to.
    Android,
    /// Has no report screen: the user can only answer on the topic.
    Ios,
}

impl AttachReader {
    /// "Android" is the token every Android browser carries (Firefox drops
    /// "Linux" from its string, so that one word is the whole test). The
    /// `Sec-CH-UA-Platform` client hint (`"Android"`, quoted) is accepted as
    /// a second signal when a browser sends one; whether a browser keeps it
    /// truthful under "Request desktop site" was not measured. iPhone and
    /// iPad name themselves; an iPad in its default desktop mode presents as
    /// a Mac and cannot be told apart, so it lands on the desktop page.
    /// The headers, unless the page itself asked for a reader: the desktop
    /// attach page redirects an iPad in Safari's desktop mode (a Mac string,
    /// no client hint, but touch points) with `?reader=ios`. An unknown value
    /// is ignored.
    #[must_use]
    pub fn from_request(
        user_agent: Option<&str>,
        ua_platform: Option<&str>,
        override_reader: Option<&str>,
    ) -> Self {
        match override_reader {
            Some("ios") => Self::Mobile(MobileReader::Ios),
            Some("android") => Self::Mobile(MobileReader::Android),
            _ => Self::from_headers(user_agent, ua_platform),
        }
    }

    /// The headers alone: the User-Agent token, then the client hint.
    #[must_use]
    pub fn from_headers(user_agent: Option<&str>, ua_platform: Option<&str>) -> Self {
        let ua = user_agent.unwrap_or_default();
        let platform = ua_platform.unwrap_or_default().trim_matches('"');
        if ua.contains("Android") || platform == "Android" {
            Self::Mobile(MobileReader::Android)
        } else if ua.contains("iPhone") || ua.contains("iPad") {
            Self::Mobile(MobileReader::Ios)
        } else {
            Self::Desktop
        }
    }
}

/// The Chromium-on-Android form of the attach link, like the login one:
/// the package is named so Chrome opens the app without a chooser, and the
/// fallback URL (appended by the page script) brings the reader back here.
/// Everything before `#Intent` is the frozen deep link the app parses.
#[must_use]
pub fn android_attach_intent_link_with_scheme(
    scheme: &str,
    sid: &str,
    topic_id: u64,
    host: &str,
) -> Option<String> {
    let package = android_package_for_scheme(scheme)?;
    Some(format!(
        "intent://attach-logs?sid={sid}&topic={topic_id}&host={host}#Intent;scheme={scheme};package={package};S.browser_fallback_url="
    ))
}

/// Attach-logs page (topic mode): explains the flow, offers the deep link,
/// polls the attach session, and on success redirects back to the topic. A
/// phone reader gets the same page with a fallback block under the button
/// and without the auto-open (Chromium drops a navigation nobody tapped).
#[must_use]
pub fn attach_page(
    lang: Lang,
    sid: &str,
    topic_id: u64,
    host: &str,
    reader: AttachReader,
    nonce: &str,
) -> String {
    let s = lang.strings();
    // On done: show the success text briefly, then land back on the topic.
    let settle = format!(
        "if (s.status === 'done') {{ say(el.dataset.done, false);\n        \
         setTimeout(() => location.replace('{FORUM_PUBLIC_URL}/t/{topic_id}'), 1500); return; }}"
    );
    attach_page_shell(
        lang,
        sid,
        &attach_deep_link(sid, topic_id, host),
        android_attach_intent_link_with_scheme(scheme(), sid, topic_id, host),
        s.l_expires,
        s.l_done,
        &settle,
        reader,
        nonce,
        Some(topic_id),
    )
}

/// Attach-logs page (pre-topic mode, session minted by `/v1/attach/new`): the
/// composer lives in the forum tab, so on receipt the page tells the user to
/// return there (and tries `window.close()`, which succeeds when this tab was
/// script-opened) instead of redirecting.
#[must_use]
pub fn attach_page_pre(
    lang: Lang,
    sid: &str,
    host: &str,
    reader: AttachReader,
    nonce: &str,
) -> String {
    let s = lang.strings();
    let settle = "if (s.status === 'received' || s.status === 'done') {\n        \
         say(el.dataset.done, false);\n        \
         setTimeout(() => window.close(), 1500); return; }";
    attach_page_shell(
        lang,
        sid,
        &attach_deep_link(sid, 0, host),
        android_attach_intent_link_with_scheme(scheme(), sid, 0, host),
        s.l_expires_pre,
        s.l_received,
        settle,
        reader,
        nonce,
        None,
    )
}

/// Shared shell of the two attach pages; `settle_js` decides what the poll
/// does when the session reaches its success state (`el.dataset.done` carries
/// `done_text`). `topic_id` is `None` in pre-topic mode.
#[allow(clippy::too_many_arguments)]
fn attach_page_shell(
    lang: Lang,
    sid: &str,
    link: &str,
    intent_link: Option<String>,
    expires: &str,
    done_text: &str,
    settle_js: &str,
    reader: AttachReader,
    nonce: &str,
    topic_id: Option<u64>,
) -> String {
    let s = lang.strings();
    let code = lang.code();
    // A phone reader sees the fallback block from the start rather than after
    // a tap that provably went nowhere: apps older than the 2026-09-08 builds
    // never took this link, so most taps go nowhere for a while yet. No
    // session id line either: typed into the app's sign-in screen it once
    // read as a sign-in code.
    let (aside, autopen) = match reader {
        AttachReader::Desktop => (
            format!(
                r#"<p class="muted">{session} <code>{sid}</code> &middot; {expires}</p>"#,
                session = s.a_session
            ),
            format!(
                r#"  // An iPad in Safari's default desktop mode presents as a Mac and sends no
  // client hint; a Mac has no touch points. Such a reader gets the phone page
  // instead of a deep link its app would open and reject.
  if (navigator.maxTouchPoints > 1 && /Macintosh/.test(navigator.userAgent)) {{
    const u = new URL(window.location.href);
    u.searchParams.set('reader', 'ios');
    window.location.replace(u.href);
  }} else {{
    setTimeout(() => {{ window.location = '{link}'; }}, 300);
  }}"#
            ),
        ),
        AttachReader::Mobile(phone) => {
            let (body, back) = match (phone, topic_id) {
                (MobileReader::Android, Some(id)) => (
                    s.l_android_body.to_owned(),
                    format!(
                        r#"
    <p class="muted">{FORUM_PUBLIC_URL}/t/{id}</p>
    <p><a class="button" href="{FORUM_PUBLIC_URL}/t/{id}">{back}</a></p>"#,
                        back = s.l_back
                    ),
                ),
                (MobileReader::Android, None) => (s.l_android_body_pre.to_owned(), String::new()),
                (MobileReader::Ios, Some(id)) => (
                    s.l_ios_body.to_owned(),
                    format!(
                        r#"
    <p><a class="button" href="{FORUM_PUBLIC_URL}/t/{id}">{back}</a></p>"#,
                        back = s.l_back
                    ),
                ),
                (MobileReader::Ios, None) => (s.l_ios_body_pre.to_owned(), String::new()),
            };
            (
                format!(
                    r#"<div id="noapp">
    <h2>{heading}</h2>
    <p>{body}</p>{back}
  </div>
  <p class="muted">{expires}</p>"#,
                    heading = s.l_noapp_heading,
                ),
                // Chromium on Android drops a custom-scheme tap silently when
                // nothing handles it; the intent form names the package and a
                // fallback URL, which is this very page. Firefox keeps the plain
                // link and raises its own sheet. No auto-open on a phone.
                r#"  const open = document.getElementById('open');
  const ua = navigator.userAgent;
  if (open.dataset.intent && /Android/i.test(ua) && !/Firefox|Fennec|Focus|FxiOS/i.test(ua)) {{
    const back = new URL(window.location.href);
    back.searchParams.set('noapp', '1');
    open.href = open.dataset.intent + encodeURIComponent(back.href) + ';end';
  }}"#
                .to_owned(),
            )
        }
    };
    format!(
        r##"<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{tab}</title>
<style nonce="{nonce}">{style}
  body{{display:flex;min-height:100vh;align-items:center;justify-content:center;padding:1.5rem;}}
  .card{{background:var(--card);border:1px solid var(--border);border-radius:16px;
    padding:2.4rem 2rem;max-width:27rem;width:100%;text-align:center;
    box-shadow:0 18px 40px -24px oklch(0.25 0.03 60 / .5);}}
  .brand{{display:block;margin-bottom:.5rem;}}
  h1{{font-size:1.5rem;margin:.5rem 0 1rem;}}
  p{{margin:.6rem 0;}}
  a.button{{display:inline-block;background:var(--primary);color:var(--primary-fg);
    padding:.75rem 1.6rem;border-radius:10px;text-decoration:none;font-weight:600;
    margin:1.1rem 0 .3rem;transition:background .15s ease;}}
  a.button:hover{{background:var(--primary-hover);}}
  .foot{{margin-top:1.6rem;}}
  /* Fallback block for a phone whose app does not take the link. */
  #noapp{{text-align:left;background:oklch(0.9 0.035 80);border:1px solid var(--border);
    border-radius:12px;padding:.9rem 1rem;margin:1rem 0 .4rem;}}
  #noapp h2{{font-size:1.05rem;margin:0 0 .5rem;}}
  #noapp p{{font-size:.9rem;margin:.45rem 0;}}
  #noapp p.muted{{word-break:break-all;user-select:all;}}
  /* Live progress. The forum writes take seconds; without a moving indicator
     the page looks frozen right after the user approves in the app. */
  .spinner{{width:1.15rem;height:1.15rem;border-radius:50%;flex:0 0 auto;
    border:2px solid var(--border);border-top-color:var(--primary);
    animation:spin .8s linear infinite;}}
  #state{{display:flex;align-items:center;justify-content:center;gap:.6rem;
    min-height:1.6rem;transition:color .2s ease;}}
  #state[data-busy="1"]{{color:var(--fg);font-weight:600;}}
  .card[data-busy="1"] a.button{{opacity:.45;pointer-events:none;}}
  @keyframes spin{{to{{transform:rotate(360deg);}}}}
  @media (prefers-reduced-motion:reduce){{.spinner{{animation-duration:2.4s;}}}}
</style>
</head>
<body>
<div class="card" id="card">
  <span class="brand">Warren</span>
  <div class="spark">&#10022;</div>
  <div class="label">{label}</div>
  <h1>{heading}</h1>
  <p>{body}</p>
  <a class="button" id="open" href="{link}" data-intent="{intent}">{button}</a>
  {aside}
  <p id="state" class="muted"
     data-expired="{expired}" data-done="{done}"
     data-cancelled="{cancelled}" data-processing="{processing}"><span id="msg">{waiting}</span></p>
  <hr class="rule">
  <p class="foot tagline">{tagline}</p>
</div>
<script nonce="{nonce}">
{autopen}
  const el = document.getElementById('state');
  const msg = document.getElementById('msg');
  const card = document.getElementById('card');
  const say = (text, busy) => {{
    msg.textContent = text;
    el.dataset.busy = busy ? '1' : '0';
    card.dataset.busy = busy ? '1' : '0';
    let sp = el.querySelector('.spinner');
    if (busy && !sp) {{ sp = document.createElement('span'); sp.className = 'spinner'; el.prepend(sp); }}
    if (!busy && sp) {{ sp.remove(); }}
  }};
  // 700 ms, not 2 s: this poll is the only thing between approving in the app
  // and the page reacting, and the response is a tiny JSON.
  const POLL_MS = 700;
  const poll = async () => {{
    try {{
      const r = await fetch('/v1/attach/{sid}/status');
      if (!r.ok) {{ say(el.dataset.expired, false); return; }}
      const s = await r.json();
      {settle_js}
      if (s.status === 'cancelled') {{ say(el.dataset.cancelled, false); return; }}
      if (s.status === 'processing') {{ say(el.dataset.processing, true); }}
    }} catch (e) {{}}
    setTimeout(poll, POLL_MS);
  }};
  poll();
</script>
</body>
</html>"##,
        style = STYLE,
        nonce = nonce,
        tab = s.l_tab,
        label = s.a_label,
        heading = s.l_heading,
        body = s.l_body,
        button = s.a_button,
        intent = intent_link.unwrap_or_default(),
        aside = aside,
        autopen = autopen,
        waiting = s.l_waiting,
        expired = s.l_expired,
        done = done_text,
        cancelled = s.l_cancelled,
        processing = s.l_processing,
        tagline = s.tagline,
    )
}

/// Public transparency page: what this service and the forum can and cannot
/// see. Kept in lockstep with doc 55 of warren-core.
#[must_use]
pub fn transparency_page(lang: Lang, nonce: &str) -> String {
    let s = lang.strings();
    let code = lang.code();
    format!(
        r##"<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{tab}</title>
<style nonce="{nonce}">{style}
  body{{max-width:47rem;margin:0 auto;padding:2.5rem 1.25rem 4rem;}}
  .brand{{display:block;margin-bottom:.2rem;}}
  h1{{font-size:1.9rem;margin:.4rem 0 1.4rem;}}
  h2{{font-size:1.25rem;margin:2.2rem 0 .6rem;}}
  pre{{background:var(--card);border:1px solid var(--border);padding:1rem;
    border-radius:10px;overflow-x:auto;}}
  table{{border-collapse:collapse;width:100%;margin:.5rem 0;}}
  td,th{{border:1px solid var(--border);padding:.6rem .7rem;text-align:left;
    vertical-align:top;}}
  th{{background:var(--card);}}
  ul{{padding-left:1.2rem;}} li{{margin:.35rem 0;}}
  .foot{{margin-top:2.4rem;}}
</style>
</head>
<body>
<span class="brand">Warren</span>
<div class="label">{label}</div>
<h1>{heading}</h1>
<p>{intro}</p>
<hr class="rule">
<h2>{see_h}</h2>
<table>
<tr><th>{col_party}</th><th>{col_sees}</th></tr>
<tr><td>{r1p}</td><td>{r1s}</td></tr>
<tr><td>{r2p}</td><td>{r2s}</td></tr>
<tr><td>{r3p}</td><td>{r3s}</td></tr>
</table>
<p>{stored}</p>
<h2>{ip_h}</h2>
<p>{ip_p}</p>
<pre>reverse_proxy discourse:80 {{
    header_up X-Forwarded-For "0.0.0.0"
    header_up X-Real-IP "0.0.0.0"
}}</pre>
<p>{ip_note}</p>
<h2>{cannot_h}</h2>
<ul><li>{c1}</li><li>{c2}</li><li>{c3}</li></ul>
<hr class="rule">
<p class="foot tagline">{tagline}</p>
</body>
</html>"##,
        style = STYLE,
        nonce = nonce,
        tab = s.t_tab,
        label = s.a_label,
        heading = s.t_heading,
        intro = s.t_intro,
        see_h = s.t_see_h,
        col_party = s.t_col_party,
        col_sees = s.t_col_sees,
        r1p = s.t_row1_party,
        r1s = s.t_row1_sees,
        r2p = s.t_row2_party,
        r2s = s.t_row2_sees,
        r3p = s.t_row3_party,
        r3s = s.t_row3_sees,
        stored = s.t_stored,
        ip_h = s.t_ip_h,
        ip_p = s.t_ip_p,
        ip_note = s.t_ip_note,
        cannot_h = s.t_cannot_h,
        c1 = s.t_cannot_1,
        c2 = s.t_cannot_2,
        c3 = s.t_cannot_3,
        tagline = s.tagline,
    )
}

/// Escapes text for an HTML text node or a double-quoted attribute. Every
/// value a notifier typed goes through it before it is echoed back.
fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// What the notice form shows above its fields.
#[derive(Debug, Clone, Copy)]
pub enum NoticeBanner<'a> {
    /// A blank form.
    None,
    /// The fields to fix, in form order.
    Problems(&'a [crate::notice::Problem]),
    /// The forum refused the delivery; the notice can be sent again as is.
    Undelivered,
}

/// Why a notice was refused before its fields were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeRefusal {
    /// The body is over [`crate::notice::MAX_NOTICE_BODY`].
    TooLarge,
    /// The per-IP or the global budget is spent.
    Busy,
    /// The POST came from a page on another site.
    CrossSite,
    /// The form is not configured on this deployment.
    Unavailable,
}

const NOTICE_FORM_STYLE: &str = r#"
  body{max-width:40rem;margin:0 auto;padding:2.5rem 1.25rem 4rem;}
  .brand{display:block;margin-bottom:.2rem;}
  h1{font-size:1.8rem;margin:.4rem 0 1rem;}
  form{margin:1.6rem 0;}
  label{display:block;font-weight:600;margin:1.2rem 0 .3rem;}
  input[type=url],input[type=text],input[type=email],textarea{width:100%;font:inherit;
    padding:.55rem .7rem;border:1px solid var(--border);border-radius:8px;background:var(--card);
    color:var(--fg);}
  textarea{min-height:10rem;resize:vertical;}
  .hint{color:var(--muted);font-size:.85rem;margin:.3rem 0 0;}
  fieldset{border:1px solid var(--border);border-radius:10px;padding:.4rem 1rem 1rem;margin:1.4rem 0 0;}
  legend{font-weight:600;padding:0 .3rem;}
  label.check{display:flex;gap:.6rem;align-items:flex-start;font-weight:400;}
  label.check input{margin-top:.35rem;flex:none;}
  button{margin-top:1.6rem;font:inherit;font-weight:600;padding:.7rem 1.4rem;border:0;
    border-radius:10px;background:var(--primary);color:var(--primary-fg);cursor:pointer;}
  button:hover{background:var(--primary-hover);}
  .alert{border:1px solid var(--primary);border-radius:10px;padding:.6rem 1rem;
    background:var(--card);}
  .alert ul{margin:.3rem 0 .4rem;padding-left:1.2rem;}
"#;

/// The DSA art. 16 notice form, blank or filled with what the notifier
/// typed. Works without a script: the browser's own field checks cover what
/// they can, the server the rest (the name and the email depend on the CSAM
/// box, which no HTML attribute can express).
#[must_use]
pub fn notice_page(
    lang: Lang,
    form: &crate::notice::NoticeForm,
    banner: NoticeBanner<'_>,
    nonce: &str,
) -> String {
    use crate::notice::{MAX_EMAIL_CHARS, MAX_EXPLANATION_CHARS, MAX_NAME_CHARS, MAX_URL_CHARS};
    use crate::notice::{MIN_EXPLANATION_CHARS, Problem};

    let s = lang.strings();
    let banner = match banner {
        NoticeBanner::None => String::new(),
        NoticeBanner::Undelivered => {
            format!(
                r#"<div class="alert" role="alert"><p>{}</p></div>"#,
                s.n_undelivered
            )
        }
        NoticeBanner::Problems(problems) => {
            let items: String = problems
                .iter()
                .map(|p| {
                    let text = match p {
                        Problem::Url => s.n_err_url,
                        Problem::Explanation => s.n_err_expl,
                        Problem::Name => s.n_err_name,
                        Problem::Email => s.n_err_email,
                        Problem::GoodFaith => s.n_err_good_faith,
                    };
                    format!("<li>{text}</li>")
                })
                .collect();
            format!(
                r#"<div class="alert" role="alert"><p><strong>{}</strong></p><ul>{items}</ul></div>"#,
                s.n_err_heading
            )
        }
    };
    let checked = |on: bool| if on { " checked" } else { "" };
    format!(
        r##"<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{tab}</title>
<style nonce="{nonce}">{style}{form_style}</style>
</head>
<body>
<span class="brand">Warren</span>
<div class="label">{label}</div>
<h1>{heading}</h1>
<p>{intro}</p>
{banner}
<form method="post" action="/notice" accept-charset="utf-8">
<label for="content_url">{url_label}</label>
<input id="content_url" name="content_url" type="url" required maxlength="{max_url}" value="{url}" aria-describedby="content_url_hint">
<p class="hint" id="content_url_hint">{url_hint}</p>
<label for="explanation">{expl_label}</label>
<textarea id="explanation" name="explanation" required minlength="{min_expl}" maxlength="{max_expl}" rows="8" aria-describedby="explanation_hint">{explanation}</textarea>
<p class="hint" id="explanation_hint">{expl_hint}</p>
<fieldset>
<legend>{identity_legend}</legend>
<p class="hint">{identity_hint}</p>
<label for="name">{name_label}</label>
<input id="name" name="name" type="text" maxlength="{max_name}" autocomplete="name" value="{name}">
<label for="email">{email_label}</label>
<input id="email" name="email" type="email" maxlength="{max_email}" autocomplete="email" value="{email}">
<label class="check"><input type="checkbox" name="csam" value="yes"{csam}><span>{csam_label}</span></label>
</fieldset>
<label class="check"><input type="checkbox" name="good_faith" value="yes" required{good_faith}><span>{good_faith_label}</span></label>
<button type="submit">{submit}</button>
</form>
<p class="muted">{after}</p>
<p class="muted">{privacy}</p>
<hr class="rule">
<p class="tagline">{tagline}</p>
</body>
</html>"##,
        code = lang.code(),
        tab = s.n_tab,
        style = STYLE,
        form_style = NOTICE_FORM_STYLE,
        label = s.a_label,
        heading = s.n_heading,
        intro = s.n_intro,
        url_label = s.n_url_label,
        max_url = MAX_URL_CHARS,
        url = escape_html(&form.content_url),
        url_hint = s.n_url_hint,
        expl_label = s.n_expl_label,
        min_expl = MIN_EXPLANATION_CHARS,
        max_expl = MAX_EXPLANATION_CHARS,
        explanation = escape_html(&form.explanation),
        expl_hint = s.n_expl_hint,
        identity_legend = s.n_identity_legend,
        identity_hint = s.n_identity_hint,
        name_label = s.n_name_label,
        max_name = MAX_NAME_CHARS,
        name = escape_html(&form.name),
        email_label = s.n_email_label,
        max_email = MAX_EMAIL_CHARS,
        email = escape_html(&form.email),
        csam = checked(form.csam()),
        csam_label = s.n_csam_label,
        good_faith = checked(form.good_faith()),
        good_faith_label = s.n_good_faith_label,
        submit = s.n_submit,
        after = s.n_after,
        privacy = s.n_privacy,
        tagline = s.tagline,
    )
}

/// The receipt: the reference, and where the decision will go. The email is
/// the notifier's own, echoed escaped on a page served `no-store`.
#[must_use]
pub fn notice_receipt_page(
    lang: Lang,
    reference: &str,
    email: Option<&str>,
    nonce: &str,
) -> String {
    let s = lang.strings();
    let answer = match email {
        Some(email) => s.n_done_email.replace(
            "{email}",
            &format!("<strong>{}</strong>", escape_html(email)),
        ),
        None => s.n_done_no_email.to_owned(),
    };
    notice_card(
        lang,
        s.n_done_heading,
        &format!(
            "<p>{ref_label}</p>\n  <p><code>{reference}</code></p>\n  <p>{keep}</p>\n  <p>{answer}</p>",
            ref_label = s.n_done_ref,
            reference = escape_html(reference),
            keep = s.n_done_keep,
        ),
        nonce,
    )
}

/// A notice refused before its fields were read, with the other way to send
/// it.
#[must_use]
pub fn notice_refusal_page(lang: Lang, refusal: NoticeRefusal, nonce: &str) -> String {
    let s = lang.strings();
    let body = match refusal {
        NoticeRefusal::TooLarge => format!("<p>{}</p>\n  <p>{}</p>", s.n_too_large, s.n_back_hint),
        NoticeRefusal::Busy => format!("<p>{}</p>\n  <p>{}</p>", s.n_busy, s.n_back_hint),
        NoticeRefusal::CrossSite => format!(
            r#"<p>{}</p>
  <p><a href="/notice">{}</a></p>"#,
            s.n_cross_site, s.n_back
        ),
        NoticeRefusal::Unavailable => format!("<p>{}</p>", s.n_unavailable),
    };
    notice_card(lang, s.n_refused_heading, &body, nonce)
}

fn notice_card(lang: Lang, heading: &str, body: &str, nonce: &str) -> String {
    format!(
        r##"<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{tab}</title>
<style nonce="{nonce}">{style}{notice}</style>
</head>
<body>
<div class="card">
  <span class="brand">Warren</span>
  <div class="spark">&#10022;</div>
  <h1>{heading}</h1>
  {body}
  <hr class="rule">
  <p class="tagline">{tagline}</p>
</div>
</body>
</html>"##,
        code = lang.code(),
        tab = lang.strings().n_tab,
        style = STYLE,
        notice = NOTICE_STYLE,
        tagline = lang.strings().tagline,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_link_embeds_session_and_host() {
        assert_eq!(
            deep_link("abc", "connect.warrenbrowse.com"),
            "warren://forum-login?sid=abc&host=connect.warrenbrowse.com"
        );
    }

    #[test]
    fn deep_links_carry_the_configured_scheme() {
        // The app registers a scheme per product environment, and its parser
        // rejects any other one silently: a beta install handed a `warren://`
        // link simply does nothing, which is what a user reports as "the app
        // opens and nothing happens". The stack tells us which app it serves.
        assert_eq!(
            deep_link_with_scheme("warren-beta", "abc", "connect.warrenbrowse.com"),
            "warren-beta://forum-login?sid=abc&host=connect.warrenbrowse.com"
        );
        assert_eq!(
            attach_deep_link_with_scheme("warren-beta", "abc", 7, "connect.warrenbrowse.com"),
            "warren-beta://attach-logs?sid=abc&topic=7&host=connect.warrenbrowse.com"
        );
        // Unset means production, so an existing deployment is unaffected.
        assert_eq!(configured_scheme_from(None), "warren");
        assert_eq!(configured_scheme_from(Some("warren-beta")), "warren-beta");
    }

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn ids(sid: &str, qr_sid: &str) -> crate::sessions::SessionIds {
        crate::sessions::SessionIds {
            sid: sid.to_owned(),
            qr_sid: qr_sid.to_owned(),
        }
    }

    #[test]
    fn approval_page_contains_link_qr_and_poll() {
        let page = approval_page(
            Lang::En,
            &ids("deadbeef", "cafe"),
            "connect.warrenbrowse.com",
            NONCE,
        );
        assert!(page.contains("warren://forum-login?sid=deadbeef"));
        assert!(page.contains("<svg"), "QR must be rendered inline");
        assert!(page.contains("/v1/session/deadbeef/status"));
        assert!(!page.contains("http://cdn"), "no external resources");
        assert!(!page.contains("googleapis"), "no web fonts");
    }

    #[test]
    fn the_button_and_the_qr_never_carry_the_same_id() {
        // The button opens the app on THIS machine; the QR is read from
        // another one. Serving one id for both would erase the distinction the
        // login handler needs to refuse asserting staff over a relayed link.
        let page = approval_page(
            Lang::En,
            &ids("deadbeef", "cafe"),
            "connect.warrenbrowse.com",
            NONCE,
        );
        assert!(
            page.contains(
                r#"href="warren://forum-login?sid=deadbeef&host=connect.warrenbrowse.com""#
            ),
            "the button keeps the same-device id"
        );
        assert!(
            !page.contains("sid=cafe&host=connect.warrenbrowse.com\""),
            "the cross-device id must never be the button's"
        );
        assert_eq!(
            cross_device_deep_link_with_scheme("warren", "cafe", "connect.warrenbrowse.com"),
            "warren://forum-login?sid=cafe&host=connect.warrenbrowse.com&xd=1",
            "the marker is part of the frozen link shape the app parses"
        );
    }

    #[test]
    fn approval_page_is_localized() {
        let fr = approval_page(Lang::Fr, &ids("s", "q"), "h", NONCE);
        assert!(fr.contains("lang=\"fr\""));
        assert!(fr.contains("Ouvrir l'application Warren"));
        assert!(fr.contains("L'application ne s'est pas ouverte ?"));
        let ro = approval_page(Lang::Ro, &ids("s", "q"), "h", NONCE);
        assert!(ro.contains("lang=\"ro\""));
        assert!(ro.contains("Aplica\u{21b}ia nu s-a deschis?"));
    }

    #[test]
    fn approval_page_recovers_when_the_tap_does_not_open_the_app() {
        // Live 2026-08-28/29: two Firefox-for-Android users tapped the button,
        // the page never lost visibility (the app never came up), and they
        // watched "Waiting for approval" until they gave up. The page has to
        // notice that the tap went nowhere and say what to do: confirm the
        // browser's own "open in app" sheet, type the code in the app, or
        // install it.
        let page = approval_page(
            Lang::En,
            &ids("deadbeef", "cafe"),
            "connect.warrenbrowse.com",
            NONCE,
        );
        assert!(
            page.contains(r#"<div id="noapp" hidden>"#),
            "hidden until needed"
        );
        assert!(page.contains("The app did not open?"));
        assert!(page.contains("choose Open"), "names the browser's sheet");
        assert!(
            page.contains("Enter sign-in code"),
            "names the manual path in the app"
        );
        assert!(
            page.contains("1.1.21 or later"),
            "names the minimum app version"
        );
        assert!(
            page.contains("pagehide"),
            "departure is detected by the page leaving"
        );
        assert!(
            page.contains("NOAPP_MS = 1500"),
            "reveal after a bounded wait"
        );
        assert!(
            page.contains("navigator.clipboard"),
            "the code can be copied for the app"
        );
        assert!(page.contains("Copy code"));
        assert!(
            page.contains("get('noapp') === '1'"),
            "the intent fallback lands on the revealed block"
        );
    }

    #[test]
    fn the_install_hint_names_the_first_version_with_the_sign_in_code_screen() {
        // The intent filter exists from Android 1.0.0, but the "Enter sign-in
        // code" screen the recovery block sends the user to only exists from
        // 1.1.21: a user on 1.0.x who updates to what the page names must land
        // on a version that has the screen.
        for lang in [Lang::En, Lang::Fr, Lang::Ro] {
            let page = approval_page(lang, &ids("s", "q"), "h", NONCE);
            assert!(
                page.contains("1.1.21"),
                "{lang:?} names the code-screen minimum"
            );
            assert!(
                !page.contains("1.0.0"),
                "{lang:?} no longer names the intent-filter minimum"
            );
        }
    }

    #[test]
    fn approval_page_offers_a_chromium_intent_link_with_fallback() {
        // Chromium on Android drops a custom-scheme tap silently when no app
        // handles it. An `intent://` link names the package and a fallback URL,
        // so the browser either opens the app or brings the user back here
        // with the recovery block open. Firefox keeps the plain link: its
        // handling of the plain scheme is what the live evidence proved works
        // once the user confirms the sheet.
        let page = approval_page(
            Lang::En,
            &ids("deadbeef", "cafe"),
            "connect.warrenbrowse.com",
            NONCE,
        );
        assert!(page.contains(
            r#"data-intent="intent://forum-login?sid=deadbeef&host=connect.warrenbrowse.com#Intent;scheme=warren;package=com.warrenbrowse.vpn;S.browser_fallback_url="#
        ));
        assert!(
            page.contains("/Firefox|Fennec|Focus|FxiOS/"),
            "Firefox keeps the plain link"
        );
        assert!(
            page.contains(
                r#"href="warren://forum-login?sid=deadbeef&host=connect.warrenbrowse.com""#
            ),
            "the plain link stays the default"
        );
        assert_eq!(
            android_package_for_scheme("warren-beta"),
            Some("com.warrenbrowse.vpn.beta")
        );
        assert_eq!(
            android_package_for_scheme("warren-staging"),
            Some("com.warrenbrowse.vpn.staging")
        );
        assert_eq!(
            android_package_for_scheme("warren"),
            Some("com.warrenbrowse.vpn")
        );
        assert_eq!(android_package_for_scheme("other"), None);
    }

    #[test]
    fn approval_page_never_auto_navigates_to_the_deep_link() {
        // The attach page auto-attempts its link 300 ms after load. The login
        // page must not: Chromium blocks a script-initiated custom-scheme
        // navigation without a gesture, and Firefox would raise its sheet
        // before the user has read what they are approving.
        let page = approval_page(
            Lang::En,
            &ids("deadbeef", "cafe"),
            "connect.warrenbrowse.com",
            NONCE,
        );
        assert!(!page.contains("window.location = 'warren://"));
        assert!(!page.contains("setTimeout(() => { window.location"));
    }

    #[test]
    fn the_approval_page_asks_for_the_apps_code_once_the_app_approved() {
        let page = approval_page(
            Lang::En,
            &ids("deadbeef", "cafe"),
            "connect.warrenbrowse.com",
            NONCE,
        );
        assert!(
            page.contains(r#"<div id="confirm" hidden>"#),
            "the code field waits for the approval"
        );
        assert!(page.contains("s.status === 'awaiting_code'"));
        assert!(page.contains("Enter the code from your Warren app"));
        assert!(page.contains(r#"autocomplete="one-time-code""#));
        assert!(
            page.contains("'/v1/session/deadbeef/confirm'"),
            "the code goes to this login's confirm"
        );
        assert!(
            page.contains("'Content-Type': 'application/json'"),
            "the confirm refuses anything else"
        );
        assert!(
            page.contains("Never give this code to anyone"),
            "the person typing is told the code is theirs alone"
        );
        for reason in ["app_update_required", "code_attempts_exhausted"] {
            assert!(page.contains(reason), "the page explains {reason}");
        }
        assert!(
            page.contains("r.status === 403"),
            "a lost binding is terminal, not polled forever"
        );
    }

    #[test]
    fn the_confirm_step_and_the_new_endings_speak_every_page_language() {
        for (lang, heading, update) in [
            (Lang::En, "Enter the code from your Warren app", "too old"),
            (
                Lang::Fr,
                "Saisissez le code de votre application Warren",
                "trop ancienne",
            ),
            (
                Lang::Ro,
                "Introdu codul din aplica\u{21b}ia Warren",
                "prea veche",
            ),
        ] {
            let page = approval_page(lang, &ids("s", "q"), "h", NONCE);
            assert!(page.contains(heading), "{lang:?}");
            assert!(page.contains(update), "{lang:?}");
            let s = lang.strings();
            assert!(
                s.a_code_wrong.contains("{n}"),
                "{lang:?} counts the attempts"
            );
            for text in [
                s.a_awaiting,
                s.a_code_body,
                s.a_code_label,
                s.a_code_button,
                s.a_code_shape,
                s.a_code_retry,
                s.a_exhausted,
                s.a_mismatch,
                s.e_heading,
                s.e_body,
                s.h_heading,
                s.h_working,
                s.h_mismatch_heading,
                s.h_mismatch_body,
                s.h_failed,
            ] {
                assert!(!text.is_empty(), "{lang:?}");
                assert!(
                    !text.contains('"'),
                    "{lang:?}: the copy lands in attributes: {text}"
                );
            }
        }
        assert_ne!(
            Lang::Fr.strings().h_mismatch_body,
            Lang::En.strings().h_mismatch_body
        );
        assert_ne!(
            Lang::Ro.strings().h_mismatch_body,
            Lang::En.strings().h_mismatch_body
        );
    }

    #[test]
    fn the_handoff_page_carries_no_session_and_warns_a_browser_that_did_not_start_it() {
        for lang in [Lang::En, Lang::Fr, Lang::Ro] {
            let page = handoff_page(lang, NONCE);
            let s = lang.strings();
            assert!(page.contains(&format!(r#"lang="{}""#, lang.code())));
            assert!(page.contains(s.h_mismatch_body), "{lang:?}");
            assert!(page.contains(&format!(r#"<script nonce="{NONCE}">"#)));
            let dropped = page
                .find("history.replaceState")
                .expect("drops the fragment");
            let posted = page.find("fetch(").expect("posts the confirm");
            assert!(
                dropped < posted,
                "the fragment leaves the history before any request"
            );
            assert!(
                !page.contains("/v1/session/0") && !page.contains("#sid="),
                "no id is rendered, the fragment is the only carrier"
            );
        }
    }

    #[test]
    fn the_report_login_page_speaks_every_language_and_drops_its_fragment_first() {
        for (lang, mode) in [Lang::En, Lang::Fr, Lang::Ro].into_iter().flat_map(|lang| {
            [
                (lang, ReportLoginMode::Auto),
                (lang, ReportLoginMode::Confirm),
            ]
        }) {
            let page = report_login_page(lang, mode, NONCE);
            let s = lang.strings();
            assert!(page.contains(&format!(r#"lang="{}""#, lang.code())));
            for text in [
                s.r_heading,
                s.r_working,
                s.r_continue,
                s.r_expired_heading,
                s.r_expired,
                s.r_open_topic,
            ] {
                assert!(page.contains(text), "{lang:?}: {text}");
                assert!(!text.is_empty() && !text.contains('"'), "{lang:?}");
            }
            assert!(page.contains(&format!(r#"<script nonce="{NONCE}">"#)));
            let dropped = page
                .find("history.replaceState")
                .expect("drops the fragment");
            let posted = page.find("fetch(").expect("redeems the ticket");
            assert!(
                dropped < posted,
                "the fragment leaves the history before any request"
            );
            assert!(
                page.contains("https://forum.warrenbrowse.com/t/' + topic"),
                "the fallback names the topic on the forum"
            );
        }
        assert_ne!(Lang::Fr.strings().r_expired, Lang::En.strings().r_expired);
        assert_ne!(Lang::Ro.strings().r_expired, Lang::En.strings().r_expired);
        assert_ne!(Lang::Fr.strings().r_confirm, Lang::En.strings().r_confirm);
        assert_ne!(Lang::Ro.strings().r_confirm, Lang::En.strings().r_confirm);
    }

    #[test]
    fn the_report_login_page_spends_its_ticket_before_it_decides_what_to_show() {
        // A page that gave up before its request (cookies blocked) left the
        // ticket redeemable for its whole lifetime.
        let page = report_login_page(Lang::En, ReportLoginMode::Auto, NONCE);
        let redeem = page.find("const redeem").expect("one redeem");
        let posted = page[redeem..].find("fetch(").expect("posts") + redeem;
        let cookies = page[redeem..]
            .find("navigator.cookieEnabled")
            .expect("checks cookies")
            + redeem;
        assert!(
            posted < cookies,
            "the ticket is spent before the cookie check"
        );
        assert_eq!(
            page.matches("navigator.cookieEnabled").count(),
            1,
            "no cookie check ahead of the redeem"
        );
        assert_eq!(page.matches("fetch(").count(), 1);
        for call in ["redeem('auto')", "redeem('peek')", "redeem('confirmed')"] {
            assert_eq!(page.matches(call).count(), 1, "{call}");
        }
    }

    #[test]
    fn the_report_login_page_shows_its_button_only_once_the_account_is_named() {
        // The button would otherwise sign a reader in before they could see
        // whose account the link opens.
        let auto = report_login_page(Lang::En, ReportLoginMode::Auto, NONCE);
        assert!(auto.contains(&format!(">{}</p>", Lang::En.strings().r_working)));
        for lang in [Lang::En, Lang::Fr, Lang::Ro] {
            let confirm = report_login_page(lang, ReportLoginMode::Confirm, NONCE);
            let text = lang.strings().r_confirm;
            assert!(confirm.contains(&format!(">{text}</p>")), "{lang:?}");
            assert!(!text.contains('"'), "{lang:?}");
            for page in [&auto, &confirm] {
                assert!(
                    page.contains(r#"<p id="confirm" hidden><button"#),
                    "{lang:?}"
                );
                assert_eq!(page.matches("confirmBox.hidden = false").count(), 1);
                let shown = page.find("confirmBox.hidden = false").expect("shown");
                let ask = page.find("const ask = ").expect("ask");
                let redeem = page.find("const redeem = ").expect("redeem");
                assert!(ask < shown && shown < redeem, "only `ask` shows it");
            }
        }
    }

    #[test]
    fn the_report_login_page_names_the_account_in_every_language() {
        for lang in [Lang::En, Lang::Fr, Lang::Ro] {
            let text = lang.strings().r_confirm_as;
            assert!(
                text.contains("{handle}") && text.contains("{topic}"),
                "{lang:?}"
            );
            assert!(!text.contains('"'), "it sits in an attribute: {lang:?}");
            let page = report_login_page(lang, ReportLoginMode::Auto, NONCE);
            assert!(
                page.contains(&format!(r#"data-confirm-as="{text}""#)),
                "{lang:?}"
            );
        }
        assert_ne!(
            Lang::Fr.strings().r_confirm_as,
            Lang::En.strings().r_confirm_as
        );
        assert_ne!(
            Lang::Ro.strings().r_confirm_as,
            Lang::En.strings().r_confirm_as
        );
    }

    #[test]
    fn both_login_pages_tell_a_browser_that_blocks_cookies_before_it_waits() {
        // Without the cookie the poll reads the app's view of the session
        // and the handoff reads as another browser's: both would tell such a
        // user something false ("expired", "someone tried to sign in as you").
        for lang in [Lang::En, Lang::Fr, Lang::Ro] {
            let s = lang.strings();
            let approval = approval_page(lang, &ids("s", "q"), "h", NONCE);
            let handoff = handoff_page(lang, NONCE);
            for (page, text) in [(&approval, s.a_cookies), (&handoff, s.h_cookies)] {
                assert!(page.contains("navigator.cookieEnabled"), "{lang:?}");
                assert!(page.contains(text), "{lang:?}");
                assert!(!text.is_empty() && !text.contains('"'), "{lang:?}");
            }
            let checked = handoff.find("navigator.cookieEnabled").expect("checks");
            let posted = handoff.find("fetch(").expect("posts");
            assert!(checked < posted, "the handoff checks before it confirms");
        }
    }

    #[test]
    fn the_replay_page_names_nothing_about_the_login() {
        let page = started_elsewhere_page(Lang::En, NONCE);
        assert!(page.contains("This sign-in was started in another browser"));
        assert!(!page.contains("forum-login?sid="), "no deep link");
        assert!(!page.contains("<svg"), "no QR");
        assert!(!page.contains("<script"), "nothing to run");
        let fr = started_elsewhere_page(Lang::Fr, NONCE);
        assert!(fr.contains("autre navigateur"));
        let ro = started_elsewhere_page(Lang::Ro, NONCE);
        assert!(ro.contains("alt browser"));
    }

    #[test]
    fn attach_deep_link_is_the_frozen_shape() {
        assert_eq!(
            attach_deep_link(
                "00112233445566778899aabbccddeeff",
                42,
                "connect.warrenbrowse.com"
            ),
            "warren://attach-logs?sid=00112233445566778899aabbccddeeff&topic=42&host=connect.warrenbrowse.com"
        );
    }

    #[test]
    fn attach_page_contains_link_autopen_and_poll() {
        let page = attach_page(
            Lang::En,
            "deadbeef",
            42,
            "connect.warrenbrowse.com",
            AttachReader::Desktop,
            NONCE,
        );
        assert!(
            page.contains(
                "warren://attach-logs?sid=deadbeef&topic=42&host=connect.warrenbrowse.com"
            )
        );
        assert!(page.contains("/v1/attach/deadbeef/status"));
        assert!(page.contains("robots"), "noindex like the approval page");
        assert!(!page.contains("http://cdn"), "no external resources");
        assert!(!page.contains("googleapis"), "no web fonts");
    }

    #[test]
    fn attach_page_is_localized() {
        let fr = attach_page(Lang::Fr, "s", 1, "h", AttachReader::Desktop, NONCE);
        assert!(fr.contains("lang=\"fr\""));
        assert!(fr.contains("Ouvrir l'application Warren"));
        let ro = attach_page(Lang::Ro, "s", 1, "h", AttachReader::Desktop, NONCE);
        assert!(ro.contains("lang=\"ro\""));
    }

    #[test]
    fn attach_page_redirects_to_the_topic_on_done() {
        let page = attach_page(
            Lang::En,
            "deadbeef",
            42,
            "connect.warrenbrowse.com",
            AttachReader::Desktop,
            NONCE,
        );
        assert!(page.contains("location.replace('https://forum.warrenbrowse.com/t/42')"));
        assert!(page.contains("1500"), "brief success text before redirect");
    }

    #[test]
    fn attach_page_pre_deep_links_topic_zero_and_closes() {
        let page = attach_page_pre(
            Lang::En,
            "deadbeef",
            "connect.warrenbrowse.com",
            AttachReader::Desktop,
            NONCE,
        );
        assert!(
            page.contains(
                "warren://attach-logs?sid=deadbeef&topic=0&host=connect.warrenbrowse.com"
            )
        );
        assert!(page.contains("/v1/attach/deadbeef/status"));
        assert!(page.contains("s.status === 'received'"));
        assert!(page.contains("window.close()"));
        assert!(
            !page.contains("location.replace('"),
            "the composer lives in the other tab: no redirect to a topic in pre mode"
        );
        assert!(page.contains("expires in 30 minutes"));
        assert!(page.contains("Return to the forum tab"));
        assert!(!page.contains("http://cdn"), "no external resources");
    }

    #[test]
    fn attach_page_pre_is_localized() {
        let fr = attach_page_pre(Lang::Fr, "s", "h", AttachReader::Desktop, NONCE);
        assert!(fr.contains("lang=\"fr\""));
        assert!(fr.contains("l'onglet du forum"));
        let ro = attach_page_pre(Lang::Ro, "s", "h", AttachReader::Desktop, NONCE);
        assert!(ro.contains("lang=\"ro\""));
    }

    #[test]
    fn the_reader_is_placed_from_the_user_agent_and_the_platform_hint() {
        let android = AttachReader::Mobile(MobileReader::Android);
        let ios = AttachReader::Mobile(MobileReader::Ios);
        let chrome_android = "Mozilla/5.0 (Linux; Android 15; FP3) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36";
        let firefox_android =
            "Mozilla/5.0 (Android 15; Mobile; rv:148.0) Gecko/148.0 Firefox/148.0";
        let linux_desktop = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36";
        let chrome_os = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36";
        let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1";
        let ipad = "Mozilla/5.0 (iPad; CPU OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1";
        assert_eq!(
            AttachReader::from_headers(Some(chrome_android), None),
            android
        );
        assert_eq!(
            AttachReader::from_headers(Some(firefox_android), None),
            android
        );
        // Chrome's "Request desktop site" swaps the string for a desktop one;
        // the client hint still says where the reader is.
        assert_eq!(
            AttachReader::from_headers(Some(linux_desktop), Some("\"Android\"")),
            android
        );
        assert_eq!(AttachReader::from_headers(Some(iphone), None), ios);
        assert_eq!(AttachReader::from_headers(Some(ipad), None), ios);
        assert_eq!(
            AttachReader::from_headers(Some(linux_desktop), Some("\"Linux\"")),
            AttachReader::Desktop
        );
        assert_eq!(
            AttachReader::from_headers(Some(chrome_os), None),
            AttachReader::Desktop
        );
        assert_eq!(
            AttachReader::from_headers(None, None),
            AttachReader::Desktop
        );
    }

    #[test]
    fn the_attach_intent_link_is_the_frozen_deep_link_plus_the_package() {
        assert_eq!(
            android_attach_intent_link_with_scheme(
                "warren-beta",
                "deadbeef",
                42,
                "connect.warrenbrowse.com"
            )
            .as_deref(),
            Some(
                "intent://attach-logs?sid=deadbeef&topic=42&host=connect.warrenbrowse.com#Intent;scheme=warren-beta;package=com.warrenbrowse.vpn.beta;S.browser_fallback_url="
            )
        );
        assert_eq!(
            android_attach_intent_link_with_scheme("other", "s", 1, "h"),
            None
        );
    }

    #[test]
    fn the_android_attach_page_keeps_the_link_and_shows_the_in_app_fallback() {
        let page = attach_page(
            Lang::En,
            "deadbeef",
            42,
            "connect.warrenbrowse.com",
            AttachReader::Mobile(MobileReader::Android),
            NONCE,
        );
        assert!(page.contains(
            "href=\"warren://attach-logs?sid=deadbeef&topic=42&host=connect.warrenbrowse.com\""
        ));
        assert!(
            page.contains("data-intent=\"intent://attach-logs?sid=deadbeef&topic=42"),
            "the Chromium form"
        );
        assert!(
            page.contains("/v1/attach/deadbeef/status"),
            "the poll stays: an updated app does attach"
        );
        assert!(page.contains("Report a problem"));
        assert!(
            page.contains("<p class=\"muted\">https://forum.warrenbrowse.com/t/42</p>"),
            "the topic URL to paste"
        );
        assert!(
            page.contains("href=\"https://forum.warrenbrowse.com/t/42\""),
            "a way back"
        );
        assert!(
            !page.contains("<code>"),
            "no session id to mistake for a sign-in code"
        );
        assert!(!page.contains("}, 300)"), "no auto-open on a phone");
        assert!(
            !page.contains("maxTouchPoints"),
            "the iPad check belongs to the desktop page"
        );
    }

    #[test]
    fn the_android_pre_page_says_the_report_posts_the_topic_itself() {
        let page = attach_page_pre(
            Lang::En,
            "deadbeef",
            "connect.warrenbrowse.com",
            AttachReader::Mobile(MobileReader::Android),
            NONCE,
        );
        assert!(page.contains("attach-logs?sid=deadbeef&topic=0"));
        assert!(page.contains("discard the draft in the forum tab"));
        assert!(
            !page.contains("forum.warrenbrowse.com/t/"),
            "no topic exists yet"
        );
        assert!(!page.contains("<code>"));
    }

    #[test]
    fn the_ios_pages_ask_for_a_reply_because_ios_has_no_report_screen() {
        let page = attach_page(
            Lang::En,
            "deadbeef",
            42,
            "connect.warrenbrowse.com",
            AttachReader::Mobile(MobileReader::Ios),
            NONCE,
        );
        assert!(page.contains("href=\"warren://attach-logs?sid=deadbeef&topic=42"));
        assert!(page.contains("Reply on your topic"));
        assert!(!page.contains("Report a problem"), "iOS has no such screen");
        assert!(page.contains("href=\"https://forum.warrenbrowse.com/t/42\""));
        assert!(
            !page.contains("<p class=\"muted\">https://forum.warrenbrowse.com/t/42</p>"),
            "nothing asks an iOS reader to paste a link"
        );
        assert!(!page.contains("<code>"));
        let pre = attach_page_pre(
            Lang::En,
            "deadbeef",
            "connect.warrenbrowse.com",
            AttachReader::Mobile(MobileReader::Ios),
            NONCE,
        );
        assert!(pre.contains("without logs"));
    }

    #[test]
    fn the_phone_fallback_is_localized_and_every_locale_carries_the_topic_url() {
        for lang in [Lang::En, Lang::Fr, Lang::Ro] {
            let android = attach_page(
                lang,
                "s",
                7,
                "h",
                AttachReader::Mobile(MobileReader::Android),
                NONCE,
            );
            assert!(
                android.contains("<p class=\"muted\">https://forum.warrenbrowse.com/t/7</p>"),
                "{lang:?}: the topic URL is what pairs the two reports"
            );
            for reader in [MobileReader::Android, MobileReader::Ios] {
                let page = attach_page(lang, "s", 7, "h", AttachReader::Mobile(reader), NONCE);
                assert!(
                    page.contains("href=\"https://forum.warrenbrowse.com/t/7\""),
                    "{lang:?} {reader:?}"
                );
                assert!(page.contains(&format!("lang=\"{}\"", lang.code())));
            }
        }
        let fr = attach_page(
            Lang::Fr,
            "s",
            7,
            "h",
            AttachReader::Mobile(MobileReader::Android),
            NONCE,
        );
        assert!(fr.contains("Signaler un probl\u{e8}me"));
        let ro = attach_page(
            Lang::Ro,
            "s",
            7,
            "h",
            AttachReader::Mobile(MobileReader::Android),
            NONCE,
        );
        assert!(ro.contains("Raporta\u{21b}i o problem\u{103}"));
        let ro_ios = attach_page_pre(
            Lang::Ro,
            "s",
            "h",
            AttachReader::Mobile(MobileReader::Ios),
            NONCE,
        );
        assert!(ro_ios.contains("f\u{103}r\u{103} jurnale"));
    }

    #[test]
    fn a_reader_override_beats_the_headers() {
        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15";
        assert_eq!(
            AttachReader::from_request(Some(mac), None, Some("ios")),
            AttachReader::Mobile(MobileReader::Ios)
        );
        assert_eq!(
            AttachReader::from_request(Some(mac), None, Some("android")),
            AttachReader::Mobile(MobileReader::Android)
        );
        assert_eq!(
            AttachReader::from_request(Some(mac), None, Some("toaster")),
            AttachReader::Desktop,
            "an unknown override falls back to the headers"
        );
        assert_eq!(
            AttachReader::from_request(Some(mac), None, None),
            AttachReader::Desktop
        );
    }

    #[test]
    fn the_desktop_attach_pages_send_an_ipad_in_desktop_mode_to_the_phone_page() {
        // Safari on iPadOS presents as a Mac by default and sends no client
        // hint; a Mac has no touch points, so the page itself can tell.
        for page in [
            attach_page(
                Lang::En,
                "deadbeef",
                42,
                "connect.warrenbrowse.com",
                AttachReader::Desktop,
                NONCE,
            ),
            attach_page_pre(
                Lang::En,
                "deadbeef",
                "connect.warrenbrowse.com",
                AttachReader::Desktop,
                NONCE,
            ),
        ] {
            assert!(page.contains("navigator.maxTouchPoints > 1"));
            assert!(page.contains("/Macintosh/.test(navigator.userAgent)"));
            assert!(page.contains("searchParams.set('reader', 'ios')"));
            assert!(
                page.contains(
                    "}} else {{
    setTimeout(() => {{ window.location = "
                ) || page.contains(
                    "} else {
    setTimeout(() => { window.location = "
                ),
                "the deep link only fires when the reader is not redirected"
            );
        }
    }

    #[test]
    fn transparency_page_is_localized() {
        assert!(transparency_page(Lang::En, NONCE).contains("How forum sign-in protects you"));
        assert!(transparency_page(Lang::Fr, NONCE).contains("transparence"));
        assert!(transparency_page(Lang::Ro, NONCE).contains("Discourse"));
    }

    #[test]
    fn transparency_page_states_no_cleartext_wallet_at_rest() {
        // `forum_links` lost its cleartext `pubkey_ss58` column, so a handle
        // can no longer be turned back into a wallet by anyone, ourselves
        // included. The page used to promise only that the reversing database
        // was access-controlled, which understates the guarantee and would go
        // stale in the wrong direction if the column ever came back.
        for (lang, stale) in [
            (Lang::En, "linkage database"),
            (Lang::Fr, "base de liaison"),
            (Lang::Ro, "baza de date privat"),
        ] {
            let page = transparency_page(lang, NONCE);
            assert!(
                !page.contains(stale),
                "no wallet is stored at rest: the page must not present a reversing database as the only barrier"
            );
            assert!(
                page.contains("HMAC"),
                "the page must name what is kept instead of the address"
            );
        }
        assert!(transparency_page(Lang::En, NONCE).contains("two years"));
        assert!(transparency_page(Lang::Fr, NONCE).contains("deux ans"));
        assert!(transparency_page(Lang::Ro, NONCE).contains("doi ani"));
    }
}
