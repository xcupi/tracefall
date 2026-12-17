// Tracefall dashboard. Plain JS, no build step, no framework -- it only
// ever talks to the JSON API under /api/; it contains no forensic logic
// of its own (see internal/api's package doc for why that boundary
// matters).

const app = document.getElementById("app");
const connStatus = document.getElementById("conn-status");

// currentCollections holds the active case's evidence collections
// (fetched once per page render) so every tab can label an event/finding
// with "Collection #N" without a separate fetch per tab. Collections are
// numbered by upload order, not stored -- see collectionLabel().
let currentCollections = [];

// Which case/tab is currently mounted, and each tab's last scroll offset.
// Together these let a tab change re-render only #tab-content and put the
// investigator back where they were, instead of rebuilding the page and
// losing their position -- see switchTab.
let renderedCaseId = null;
let renderedTab = null;
const tabScroll = new Map();

// apiError builds an Error from a failed response body. A 409 carrying
// duplicate_collection_label (see api.DuplicateEvidenceError) or
// duplicate_case_name (see api.DuplicateCaseError) is tagged so callers
// can show a dedicated "already exists" message instead of a generic
// error -- rejecting a duplicate upload/ingest/case must never look
// silent or like an unrelated failure.
function apiError(res, body) {
  const err = new Error((body && body.error) || res.statusText);
  err.status = res.status;
  if (res.status === 409 && body && body.duplicate_collection_label) {
    err.duplicateCollectionLabel = body.duplicate_collection_label;
  }
  if (res.status === 409 && body && body.duplicate_case_name) {
    err.duplicateCaseName = body.duplicate_case_name;
  }
  return err;
}

// csrfToken reads the CSRF cookie the server set at login.
//
// Deliberately NOT HttpOnly on the server side: the double-submit check
// requires this page to read the value and echo it back in a header,
// which is precisely what a cross-site attacker cannot do. Its only
// power is to prove the request came from Tracefall's own page.
function csrfToken() {
  const m = document.cookie.match(/(?:^|;\s*)tracefall_csrf=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

// SAFE_METHODS need no CSRF token; the server applies the same rule.
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

async function api(path, opts) {
  const method = ((opts && opts.method) || "GET").toUpperCase();
  const headers = { "Content-Type": "application/json", ...((opts && opts.headers) || {}) };
  if (!SAFE_METHODS.has(method)) {
    // Required on every write in every auth mode; see clientHeader in the server's middleware.
    headers["X-Tracefall-Client"] = "dashboard";
    const t = csrfToken();
    if (t) headers["X-Tracefall-CSRF"] = t;
  }
  const res = await fetch("/api" + path, { ...opts, headers });
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    // A 401 mid-session means the session expired or was revoked. Send
    // the analyst to the login screen rather than surfacing a confusing
    // error on whatever they happened to be reading.
    //
    // The login endpoint itself is excluded: a 401 there means "wrong
    // password", not "session lost". Treating it as a session loss
    // re-rendered the login form and destroyed the error box before the
    // caller could write the message into it, so a failed sign-in
    // silently did nothing.
    if (res.status === 401 && authState.enabled && !path.startsWith("/auth/login")) {
      handleSessionLost();
    }
    // The server refuses everything but the password change while the
    // account is gated. Honour that rather than showing the refusal as a
    // generic error on whatever view happened to make the request.
    if (res.status === 403 && body && /change your password/i.test(body.error || "")) {
      authState.mustChangePassword = true;
      renderPasswordChange();
    }
    throw apiError(res, body);
  }
  return body;
}

// ---------------- authentication (Phase 12) ----------------

// authState is what the dashboard knows about the current session. It is
// a CONVENIENCE for rendering only: every permission it reflects is
// re-checked by the server on every request, so hiding a button is never
// the thing that stops an action.
const authState = { enabled: false, authenticated: false, username: "", role: "", canDelete: true, setupRequired: false, mustChangePassword: false };

async function loadSession() {
  try {
    const info = await api("/auth/session");
    authState.enabled = !!info.auth_enabled;
    authState.authenticated = !!info.authenticated;
    authState.username = info.username || "";
    authState.role = info.role || "";
    // With authentication off, the single local operator is unrestricted
    // -- exactly as before Phase 12.
    authState.canDelete = info.auth_enabled ? !!info.can_delete : true;
    authState.setupRequired = !!info.setup_required;
    authState.mustChangePassword = !!info.must_change_password;
  } catch (e) {
    authState.enabled = false;
  }
}

function handleSessionLost() {
  authState.authenticated = false;
  renderLogin("Your session has expired. Sign in again to continue.");
}

// renderLogin replaces the whole application with the sign-in form.
function renderLogin(message) {
  document.getElementById("user-bar").innerHTML = "";
  app.innerHTML = `
    <div class="login-wrap">
      <form class="login-card panel" id="login-form" autocomplete="on">
        <h1 class="login-title">Tracefall</h1>
        <p class="muted small">Sign in to continue.</p>
        ${message ? `<div class="login-message" role="status">${esc(message)}</div>` : ""}
        <div class="field">
          <label for="login-username">Username</label>
          <div class="input-wrap"><input id="login-username" name="username" autocomplete="username" required autofocus /></div>
        </div>
        <div class="field">
          <label for="login-password">Password</label>
          <div class="input-wrap"><input id="login-password" name="password" type="password" autocomplete="current-password" required /></div>
        </div>
        <div id="login-error" role="alert"></div>
        <button type="submit" id="login-submit">Sign in</button>
      </form>
    </div>`;

  const form = document.getElementById("login-form");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("login-submit");
    const errBox = document.getElementById("login-error");
    errBox.innerHTML = "";
    btn.disabled = true;
    btn.textContent = "Signing in...";
    try {
      const info = await api("/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: document.getElementById("login-username").value,
          password: document.getElementById("login-password").value,
        }),
      });
      authState.enabled = true;
      authState.authenticated = true;
      authState.username = info.username;
      authState.role = info.role;
      authState.canDelete = !!info.can_delete;
      authState.mustChangePassword = !!info.must_change_password;
      renderUserBar();
      if (authState.mustChangePassword) {
        renderPasswordChange();
        return;
      }
      route();
    } catch (err) {
      errBox.innerHTML = errorBox(err);
      btn.disabled = false;
      btn.textContent = "Sign in";
      document.getElementById("login-password").value = "";
      document.getElementById("login-password").focus();
    }
  });
}

// canDelete reports whether the signed-in user may destroy evidence.
//
// Used ONLY to decide whether to render a destructive control. It is not
// a security boundary: the server re-checks the role on every
// destructive request (see requiredRole in internal/api/middleware.go),
// so a user who forges the UI state still gets a 403. Hiding the button
// exists so an analyst is not offered an action that can only fail.
function canDelete() {
  return !authState.enabled || authState.canDelete;
}

// renderPasswordChange is the mandatory password-change screen.
//
// It replaces the whole application rather than appearing as a banner:
// the account genuinely cannot do anything else, and the server enforces
// that independently (see isPasswordChangeRoute in
// internal/api/middleware.go), so an interface that let the user browse
// around would only be showing them things every request would refuse.
function renderPasswordChange(message) {
  app.innerHTML = `
    <div class="login-wrap">
      <form class="login-card panel" id="pwchange-form" autocomplete="on">
        <h1 class="login-title">Change your password</h1>
        <p class="muted small">
          This account was created with a password generated by the server and shown once in the
          startup output. Choose your own password to continue.
        </p>
        ${message ? `<div class="login-message" role="status">${esc(message)}</div>` : ""}
        <input type="text" name="username" autocomplete="username" value="${esc(authState.username)}" hidden readonly />
        <div class="field">
          <label for="pw-current">Current password</label>
          <div class="input-wrap"><input id="pw-current" type="password" autocomplete="current-password" required autofocus /></div>
        </div>
        <div class="field">
          <label for="pw-new">New password</label>
          <div class="input-wrap"><input id="pw-new" type="password" autocomplete="new-password" required minlength="12" /></div>
          <p class="muted small">At least 12 characters. Length matters more than symbols.</p>
        </div>
        <div class="field">
          <label for="pw-confirm">Confirm new password</label>
          <div class="input-wrap"><input id="pw-confirm" type="password" autocomplete="new-password" required minlength="12" /></div>
        </div>
        <div id="pw-error" role="alert"></div>
        <button type="submit" id="pw-submit">Set new password</button>
      </form>
    </div>`;

  const form = document.getElementById("pwchange-form");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("pw-submit");
    const errBox = document.getElementById("pw-error");
    const next = document.getElementById("pw-new").value;
    const confirm = document.getElementById("pw-confirm").value;
    errBox.innerHTML = "";

    // Checked here purely to save a round trip; every other rule
    // (length, correctness of the current password, difference from it)
    // is enforced by the server.
    if (next !== confirm) {
      errBox.innerHTML = errorBox(new Error("The two new passwords do not match."));
      return;
    }
    btn.disabled = true;
    btn.textContent = "Saving...";
    try {
      const info = await api("/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: document.getElementById("pw-current").value,
          new_password: next,
        }),
      });
      authState.mustChangePassword = false;
      if (info && info.authenticated) {
        authState.authenticated = true;
        authState.username = info.username;
        authState.role = info.role;
        authState.canDelete = !!info.can_delete;
        renderUserBar();
        route();
        return;
      }
      // The change succeeded but the fresh session was not issued; sign
      // in again rather than pretending to be authenticated.
      authState.authenticated = false;
      renderLogin("Your password has been changed. Sign in with your new password.");
    } catch (err) {
      errBox.innerHTML = errorBox(err);
      btn.disabled = false;
      btn.textContent = "Set new password";
      document.getElementById("pw-current").value = "";
      document.getElementById("pw-current").focus();
    }
  });
}

// renderTimezoneControl puts the display-timezone setting in the top
// bar, next to the session controls.
//
// In the top bar rather than behind a settings page because the value it
// carries is CONTEXT for everything on screen: an analyst reading a
// timeline needs to know which zone they are reading, and a setting they
// have to go looking for is a setting they will forget they changed.
//
// The control shows the human-readable zone with its current
// abbreviation and offset, and persists the canonical IANA identifier.
function renderTimezoneControl() {
  const host = document.getElementById("timezone-control");
  if (!host) return;
  const zones = timezoneOptions();
  host.innerHTML = `
    <label class="tz-label" for="tz-select">${shellIcon("clock")}<span class="sr-only">Timezone</span></label>
    <select id="tz-select" class="tz-select" title="Timezone used to display every timestamp. Stored evidence timestamps are always UTC and are never changed by this.">
      ${zones
        .map((z) => `<option value="${esc(z)}" ${z === displayTimezone ? "selected" : ""}>${esc(timezoneOptionLabel(z))}</option>`)
        .join("")}
    </select>
    <span class="tz-error small" id="tz-error"></span>`;

  document.getElementById("tz-select").addEventListener("change", async (e) => {
    const chosen = e.target.value;
    const errBox = document.getElementById("tz-error");
    errBox.textContent = "";
    try {
      const res = await api("/settings", { method: "PUT", body: JSON.stringify({ timezone: chosen }) });
      applyDisplaySettings(res.display);
      // Re-render the current view so every timestamp on screen converts
      // at once. Nothing is re-fetched from the server and no analysis is
      // re-run: the instants are unchanged, only their rendering is.
      renderTimezoneControl();
      // route() alone is not enough. When the same case is already on
      // screen it takes the switchTab fast path, which swaps only the tab
      // body -- leaving the case header, and the Created / Last analyzed
      // timestamps in it, rendered in the PREVIOUS zone. Two timestamps
      // on one screen disagreeing about which zone they are in is exactly
      // the misreading this feature exists to prevent, so the fast path
      // is deliberately given up here and the whole case view rebuilt.
      renderedCaseId = null;
      renderedTab = null;
      route();
    } catch (err) {
      // Keep the previous zone selected rather than leaving the control
      // showing a zone that was refused.
      errBox.textContent = err.message || String(err);
      renderTimezoneControl();
    }
  });
}

// timezoneOptions is the shortlist plus whatever is currently set, so a
// zone chosen outside the shortlist still displays correctly rather than
// silently reverting the control to UTC.
function timezoneOptions() {
  const list = [...COMMON_TIMEZONES];
  if (displayTimezone && !list.includes(displayTimezone)) list.unshift(displayTimezone);
  return list;
}

// timezoneOptionLabel shows the zone the way an analyst reads it. The
// currently-active zone carries its live abbreviation and offset; the
// others show only their identifier, because computing an offset for
// every option would be both slow and, for a zone on the other side of a
// DST boundary, misleading.
function timezoneOptionLabel(z) {
  // "UTC \u2014 UTC" is noise; the abbreviation only adds information
  // when it differs from the identifier.
  if (z === displayTimezone && displayTimezoneAbbr && displayTimezoneAbbr !== z) {
    return `${z} \u2014 ${displayTimezoneAbbr}`;
  }
  return z;
}

// COMMON_TIMEZONES mirrors api.CommonTimezones. Populated from the
// server at startup so the two cannot drift; the literal here is only
// the fallback used if that request fails.
let COMMON_TIMEZONES = [
  "UTC",
  "Asia/Jakarta",
  "Asia/Singapore",
  "Asia/Tokyo",
  "Europe/London",
  "America/New_York",
];

// renderUserBar shows who is signed in and offers sign-out.
function renderUserBar() {
  const bar = document.getElementById("user-bar");
  if (!bar) return;
  if (!authState.enabled) {
    // Single-operator mode: say so plainly rather than implying an
    // identity Tracefall does not have.
    bar.innerHTML = `${integrationSettingsLink()}<span class="user-chip muted small" title="Authentication is disabled; Tracefall is bound to localhost.">Local operator &middot; no authentication</span>`;
    return;
  }
  if (!authState.authenticated) {
    bar.innerHTML = "";
    return;
  }
  bar.innerHTML = `
    <span class="user-chip">
      <span class="user-name">${esc(authState.username)}</span>
      <span class="badge status user-role">${esc(authState.role)}</span>
    </span>
    ${integrationSettingsLink()}
    <button type="button" class="secondary small" id="logout-btn">Sign out</button>`;
  document.getElementById("logout-btn").addEventListener("click", async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } catch (e) {
      /* signing out locally regardless is the safer failure mode */
    }
    authState.authenticated = false;
    window.location.hash = "#/";
    renderLogin("You have been signed out.");
  });
}

// apiUpload posts a file as multipart/form-data. Deliberately not using
// api() above: fetch needs to set its own multipart boundary in
// Content-Type, which api()'s hardcoded "application/json" header would
// clobber.
// apiUpload posts a file as multipart/form-data, reporting genuine
// byte-level upload progress.
//
// It uses XMLHttpRequest rather than fetch because fetch still has no
// upload-progress event: a fetch-based upload can report that it started
// and that it finished, and nothing in between. For a two-gigabyte AD1
// that is the difference between an investigator watching a real
// transfer and watching a spinner with no idea whether anything is
// happening.
//
// onProgress receives {loaded, total, lengthComputable}. When the browser
// cannot determine the total (lengthComputable false), the caller is told
// so and shows an indeterminate indicator rather than inventing a
// percentage.
function apiUpload(path, file, onProgress) {
  return new Promise((resolve, reject) => {
    const fd = new FormData();
    fd.append("file", file);

    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api" + path, true);

    // An upload is a state-changing POST and needs the same CSRF token
    // every other write carries. api() sets this for fetch-based calls;
    // this function predates authentication and bypassed it, so uploads
    // were rejected by the middleware with 403 before the handler ever
    // ran.
    //
    // The failure was invisible for a small file and looked like a
    // network fault for a large one: the middleware rejects without
    // reading the body, and Go's server refuses to drain more than
    // maxPostHandlerReadBytes (256 KB) of an unread body, closing the
    // connection instead. A browser still uploading then reports
    // net::ERR_CONNECTION_RESET rather than the 403 that actually
    // occurred.
    xhr.setRequestHeader("X-Tracefall-Client", "dashboard");
    const token = csrfToken();
    if (token) xhr.setRequestHeader("X-Tracefall-CSRF", token);

    if (onProgress) {
      xhr.upload.addEventListener("progress", (e) => {
        onProgress({ loaded: e.loaded, total: e.total, lengthComputable: e.lengthComputable });
      });
      // The last byte leaving the browser is NOT the end of the
      // operation: the server still has to hash, inspect and catalog the
      // evidence. Signalling that transition is the whole point of
      // distinguishing the stages.
      xhr.upload.addEventListener("load", () => {
        onProgress({ loaded: file.size, total: file.size, lengthComputable: true, uploadComplete: true });
      });
    }

    xhr.addEventListener("load", () => {
      let body = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch (_) {
        body = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(body);
        return;
      }
      // Preserve the existing error shape so duplicate-evidence and
      // validation errors render exactly as they did before.
      reject(apiError({ status: xhr.status, statusText: xhr.statusText || `HTTP ${xhr.status}` }, body));
    });
    xhr.addEventListener("error", () => reject(new Error("the upload failed to reach the server")));
    xhr.addEventListener("abort", () => reject(new Error("the upload was cancelled")));

    xhr.send(fd);
  });
}

function h(html) {
  const t = document.createElement("template");
  t.innerHTML = html.trim();
  return t.content.firstElementChild;
}

function esc(s) {
  if (s === null || s === undefined) return "";
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// ---------------- Clipboard ----------------
//
// Tracefall is normally reached over plain HTTP on a LAN address, which
// is NOT a secure context. navigator.clipboard is undefined there in
// Chrome and rejects in Firefox, so the async Clipboard API cannot be
// the only path -- a Copy button that only works on localhost is a
// button that does not work where the tool is actually used.
//
// The secure-context check is deliberately made BEFORE any await. If we
// awaited a clipboard promise that then rejected, the browser's
// transient user activation from the click may already have expired by
// the time execCommand runs, and the fallback would fail too. On plain
// HTTP we therefore go straight to the synchronous fallback and keep
// the gesture intact; the async API is still tried first wherever it
// can actually succeed.

// copyText copies the COMPLETE text and reports whether it worked. It
// never reports success it did not get: a false return has to reach the
// analyst, or they paste whatever was on the clipboard before into a
// report believing it is the value they clicked.
async function copyText(text) {
  const value = text === null || text === undefined ? "" : String(text);
  if (value === "") return false;
  if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch (_) {
      // Permission denied or a non-focused document: fall through.
    }
  }
  return copyTextFallback(value);
}

// copyTextFallback is the plain-HTTP path: a temporary off-screen
// textarea holding the full value, selected and copied with the legacy
// command, then removed again whatever the outcome. Focus is returned
// to whatever had it so the page does not visibly jump.
function copyTextFallback(value) {
  const previous = document.activeElement;
  const ta = document.createElement("textarea");
  ta.value = value;
  ta.setAttribute("readonly", "");
  ta.setAttribute("aria-hidden", "true");
  // position:fixed with a zero opacity keeps the textarea out of the
  // layout and off the screen without using display:none or
  // visibility:hidden, neither of which can be selected.
  ta.style.position = "fixed";
  ta.style.top = "0";
  ta.style.left = "0";
  ta.style.width = "1px";
  ta.style.height = "1px";
  ta.style.padding = "0";
  ta.style.border = "none";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  let ok = false;
  try {
    ta.focus();
    ta.select();
    // iOS Safari ignores select() on a readonly textarea.
    if (ta.setSelectionRange) ta.setSelectionRange(0, value.length);
    ok = document.execCommand("copy") === true;
  } catch (_) {
    ok = false;
  } finally {
    ta.remove();
  }
  if (previous && typeof previous.focus === "function") previous.focus();
  return ok;
}

// flashCopyState shows the outcome on the button that was clicked and
// restores its normal label afterwards. State lives on the button, so
// several Copy buttons on one page never interfere with each other, and
// a second click while a state is showing does not capture "Copied" as
// the label to restore.
function flashCopyState(btn, ok) {
  if (btn.dataset.copyTimer) clearTimeout(Number(btn.dataset.copyTimer));
  else btn.dataset.copyLabel = btn.textContent;
  btn.textContent = ok ? "Copied" : "Copy failed";
  btn.classList.toggle("copy-ok", ok);
  btn.classList.toggle("copy-failed", !ok);
  if (!ok) btn.title = "Could not write to the clipboard. Select the value and press Ctrl+C.";
  const timer = setTimeout(() => {
    btn.textContent = btn.dataset.copyLabel || "Copy";
    btn.classList.remove("copy-ok", "copy-failed");
    btn.removeAttribute("title");
    delete btn.dataset.copyTimer;
  }, ok ? 1500 : 2500);
  btn.dataset.copyTimer = String(timer);
}

// fmtTime renders a timestamp with an explicit "UTC" label rather than
// just an ISO "Z" suffix (Phase 6: "the investigator must be able to
// distinguish event timestamp / collection timestamp / analysis
// timestamp" -- part of that is never leaving a reader to infer the
// timezone from an easily-missed single letter). Every timestamp
// Tracefall's API returns is always UTC already (see
// internal/normalize.Timestamp) -- this only formats for display, it
// never converts a timezone.
// isNoTimestamp recognizes an event whose artifact records no time at
// all. Go marshals such a zero time.Time as "0001-01-01T00:00:00Z", and
// rendering that literally puts a year-1 date on the screen -- a date
// that was never in the evidence. The parsers deliberately refuse to
// substitute a file mtime for a missing execution time (see
// internal/parsers/pshistory), and the UI must not undo that by
// displaying a fabricated one.
function isNoTimestamp(ts) {
  if (!ts) return true;
  const d = new Date(ts);
  return isNaN(d.getTime()) ? false : d.getUTCFullYear() <= 1;
}

const NO_TIMESTAMP_LABEL = "No timestamp";

// ---------------- display timezone ----------------
//
// Every timestamp Tracefall stores is an INSTANT in UTC, and stays that
// way (see internal/normalize.Timestamp). The analyst can choose the
// zone those instants are RENDERED in, and that choice lives here --
// in the two formatters every view already calls -- rather than being
// reimplemented per page. One conversion point is the only way the
// Timeline, Findings, Investigations, Activity Chains and Audit History
// can be guaranteed to agree about what a given event's time was.
//
// Conversion goes through Intl.DateTimeFormat with an IANA timeZone,
// which uses the browser's own copy of the timezone database and is
// therefore DST-correct. No offset arithmetic is performed anywhere in
// this file; adding hours by hand is exactly how a timestamp ends up an
// hour wrong for half the year.

// displayTimezone is the IANA identifier currently in effect. UTC until
// the settings load, so a slow settings request can never cause a
// timestamp to render in an unexpected zone.
let displayTimezone = "UTC";
let displayTimezoneAbbr = "UTC";

// tzFormatterCache avoids rebuilding an Intl.DateTimeFormat per row; on
// a 10,000-row timeline that cost is real.
const tzFormatterCache = new Map();

function tzFormatter(zone, opts) {
  const key = zone + "|" + JSON.stringify(opts);
  let f = tzFormatterCache.get(key);
  if (!f) {
    try {
      f = new Intl.DateTimeFormat("en-GB", { ...opts, timeZone: zone });
    } catch {
      // An unknown zone must never break rendering. Fall back to UTC and
      // keep the label honest about what is actually being shown.
      f = new Intl.DateTimeFormat("en-GB", { ...opts, timeZone: "UTC" });
    }
    tzFormatterCache.set(key, f);
  }
  return f;
}

// tzLabel is the suffix shown after every timestamp. It is never
// omitted: a timestamp with no zone on it is the thing that gets
// misread, which is the whole reason this feature exists.
function tzLabel() {
  return displayTimezoneAbbr || displayTimezone || "UTC";
}

// applyDisplaySettings sets the zone used by every formatter. The
// formatter cache is not cleared because it is keyed by zone.
function applyDisplaySettings(display) {
  if (!display || !display.timezone) return;
  displayTimezone = display.timezone;
  displayTimezoneAbbr = display.abbreviation || display.timezone;
}

// loadDisplaySettings fetches the stored preference once at startup.
// A failure leaves UTC in place rather than blocking the dashboard.
async function loadDisplaySettings() {
  try {
    const s = await api("/settings");
    applyDisplaySettings(s.display);
    if (Array.isArray(s.common_timezones) && s.common_timezones.length) {
      COMMON_TIMEZONES = s.common_timezones;
    }
    return s;
  } catch {
    return null;
  }
}

const TZ_DATE_TIME_OPTS = {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
};

// tzParts renders one instant into the display zone as y/m/d h:m:s.
function tzParts(d, opts) {
  const parts = tzFormatter(displayTimezone, opts).formatToParts(d);
  const get = (t) => (parts.find((p) => p.type === t) || {}).value || "";
  return get;
}

// TZ_WALL_OPTS is TZ_DATE_TIME_OPTS pinned to the h23 hour cycle.
//
// hour12:false alone is not enough: some engines render midnight as
// "24" under that setting, and an hour of 24 fed back into Date.UTC
// silently becomes the next day. The wall-clock arithmetic below depends
// on reading the hour back exactly as written, so it asks for h23
// explicitly.
const TZ_WALL_OPTS = { ...TZ_DATE_TIME_OPTS, hourCycle: "h23" };

// zoneOffsetMs is the display zone's offset from UTC at instant ts.
//
// Derived by asking Intl what the wall clock reads there and subtracting
// -- there is no direct offset API, and hardcoding one would be wrong
// twice a year for every zone that observes daylight saving.
function zoneOffsetMs(ts) {
  const g = tzParts(new Date(ts), TZ_WALL_OPTS);
  const hour = Number(g("hour")) % 24;
  const asIfUTC = Date.UTC(
    Number(g("year")), Number(g("month")) - 1, Number(g("day")),
    hour, Number(g("minute")), Number(g("second"))
  );
  return asIfUTC - ts;
}

// wallTimeToInstant interprets a wall-clock reading in the DISPLAY
// timezone and returns the instant it names.
//
// This is what makes a date filter mean what the analyst sees. Every
// timestamp on screen is rendered in the configured display zone, so
// "29 April, 00:00" typed into a date box has to mean midnight in that
// same zone. Before this it was parsed with `new Date("2021-04-29T00:00")`,
// which is midnight in the BROWSER's zone -- so an analyst in a UTC
// browser reading Jakarta timestamps filtered a window seven hours away
// from the one they were looking at, and quietly got the wrong day's
// evidence.
//
// The offset is applied twice because the offset itself depends on the
// instant: the first pass gets close enough to land in the right side of
// a daylight-saving transition, and the second uses the offset actually
// in force there.
function wallTimeToInstant(y, month, day, hour, minute, second) {
  const guess = Date.UTC(y, month - 1, day, hour, minute, second);
  const first = guess - zoneOffsetMs(guess);
  return new Date(guess - zoneOffsetMs(first));
}

function fmtTime(ts) {
  if (!ts) return "-";
  if (isNoTimestamp(ts)) return NO_TIMESTAMP_LABEL;
  const d = new Date(ts);
  if (isNaN(d.getTime())) return ts;
  const g = tzParts(d, TZ_DATE_TIME_OPTS);
  return `${g("year")}-${g("month")}-${g("day")} ${g("hour")}:${g("minute")}:${g("second")} ${tzLabel()}`;
}

function fmtDate(ts) {
  if (!ts) return "-";
  if (isNoTimestamp(ts)) return NO_TIMESTAMP_LABEL;
  const d = new Date(ts);
  if (isNaN(d.getTime())) return ts;
  const g = tzParts(d, { ...TZ_DATE_TIME_OPTS, month: "short" });
  return `${g("day")} ${g("month")} ${g("year")} ${g("hour")}:${g("minute")} ${tzLabel()}`;
}

function severityBadge(sev) {
  return `<span class="badge ${esc(sev)}">${esc(sev)}</span>`;
}

function confBadge(conf) {
  return `<span class="badge conf">${esc(conf)} confidence</span>`;
}

function statusBadge(status) {
  return `<span class="badge status ${esc(status)}">${esc(status)}</span>`;
}

function techChips(techniques) {
  if (!techniques || techniques.length === 0) return "";
  return techniques.map((t) => `<span class="tech-chip">${esc(t)}</span>`).join("");
}

function errorBox(err) {
  if (err.duplicateCollectionLabel) {
    return `<div class="error-box">
      <strong>Evidence already exists</strong>
      <div>This evidence package has already been added to this case as ${esc(err.duplicateCollectionLabel)}.</div>
    </div>`;
  }
  return `<div class="error-box">${esc(sentenceCase(err.message || String(err)))}</div>`;
}

// sentenceCase capitalizes the first letter of a backend error message.
// Go error strings are lowercase by convention ("evidence path does not
// exist..."), which is right for a log line and wrong for a sentence
// shown to an investigator. Presentation-only: the API contract keeps
// the Go convention.
function sentenceCase(msg) {
  const s = String(msg);
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

// nameFieldError/setNameFieldError/clearNameFieldError render the New
// Case form's Name validation as a compact, field-scoped component
// (red input border + icon + a small error box directly beneath the
// input) rather than the full-width .error-box used elsewhere -- the
// error belongs visually to the Name field, not to whatever happens to
// be below it in the form.
function nameFieldError(err) {
  if (err.duplicateCaseName) {
    return `<div class="field-error-box">
      <strong>Case already exists</strong>
      <div>This case name is already in use. Please choose a different name.</div>
    </div>`;
  }
  return `<div class="field-error-box">${esc(err.message || String(err))}</div>`;
}

function setNameFieldError(err) {
  document.getElementById("new-case-name").classList.add("input-error");
  document.getElementById("new-case-name-icon").classList.remove("hidden");
  document.getElementById("new-case-error").innerHTML = nameFieldError(err);
}

function clearNameFieldError() {
  document.getElementById("new-case-name").classList.remove("input-error");
  document.getElementById("new-case-name-icon").classList.add("hidden");
  document.getElementById("new-case-error").innerHTML = "";
}

// ---------------- Collection labeling ----------------

// collectionLabel returns "Collection #N" for a collection ID, numbered
// by upload order (1-based) against the currently loaded collections
// list. Falls back gracefully if the ID isn't found (e.g. stale data).
function collectionLabel(collectionId) {
  const idx = currentCollections.findIndex((c) => c.collection_id === collectionId);
  if (idx === -1) return collectionId ? esc(collectionId).slice(0, 8) : "-";
  return `Collection #${idx + 1}`;
}

function collectionBadge(collectionId) {
  if (!collectionId) return "";
  return `<span class="badge conf collection-badge">${esc(collectionLabel(collectionId))}</span>`;
}

const SOURCE_TYPE_LABELS = {
  kape_upload: "KAPE Upload",
  local_path: "Local Path",
  legacy: "Legacy",
  ad1_image: "AD1 Forensic Image",
  disk_image: "Disk Image",
  memory_image: "Memory Image",
};

// ARTIFACT_TYPE_LABELS renders internal/model's Artifact* constants for
// an investigator. The raw constants are stable identifiers meant for
// code and provenance, not for reading -- "windows_event_log" tells an
// analyst less than "Windows Event Log (EVTX)" does, especially now that
// the same artifact type can arrive either as a raw .evtx or as an
// EvtxECmd CSV export of one.
// ARTIFACT_TYPE_LABELS names an artifact type for the views that do NOT
// receive a label from the server.
//
// The SERVER is authoritative: the forensic timeline reads
// `artifact_label` off each event, which comes from the capability
// registry (internal/artifacts), and the evidence views prefer
// `type_label` for the same reason. This table exists only for the
// endpoints that return a bare model.Event -- the investigation detail
// view and the correlation cards -- and its values must match the
// registry's, or the same artifact would be called two things in one
// application.
//
// It is kept in step by TestUI_ArtifactLabelsMatchTheServerRegistry,
// which fails if a supported artifact type is missing here or is named
// differently from the registry.
const ARTIFACT_TYPE_LABELS = {
  mssql_extended_events: "SQL Server Extended Events",
  mssql_audit: "SQL Server Audit",
  mssql_error_log: "SQL Server ERRORLOG",
  sql_agent_log: "SQL Server Agent text log",
  sql_instance_configuration: "SQL Server instance configuration",
  sql_trace_file: "SQL Server default trace",
  sql_msdb_database: "SQL Server msdb database",
  windows_event_log: "Windows Event Log (EVTX)",
  prefetch: "Prefetch",
  registry_run_key: "Registry (RECmd export)",
  registry_hive: "Windows Registry Hive",
  scheduled_task: "Scheduled Task XML",
  task_cache: "Windows TaskCache (Registry)",
  powershell_history: "PowerShell console history",
  bash_history: "Bash history",
  wtmp: "Login records (wtmp)",
  auth_log: "Authentication log (auth.log)",
  syslog: "System log (syslog)",
  web_access_log: "Web server access log",
  cryptnet_url_cache: "CryptoAPI URL cache (CryptnetUrlCache)",
  srum_db: "System Resource Usage Monitor (SRUM)",
  webcache_db: "IE / Edge Legacy web cache (WebCache)",
  defender_cmd_log: "Defender command-line log (MpCmdRun.log)",
  defender_mplog: "Defender antimalware support log (MPLog / MPDetection)",
  defender_detection_history: "Defender detection history",
  wmi_repository: "WMI repository configuration",
  wmi_repository_companion: "WMI repository companion",
  iis_w3c_log: "IIS web log (W3C)",
  container_json_log: "Container log (Docker json-file)",
  container_config: "Container configuration (Docker)",
  grafana_log: "Grafana log",
  grafana_database: "Grafana database",
  network_capture: "Network capture (pcap)",
  package_log: "Package log (dpkg)",
  journal: "Systemd journal",
  browser_history: "Browser history (Chromium / Firefox)",
  browser_download: "Browser download",
  browser_extension: "Browser Extensions & Native Messaging Hosts (Chromium / Firefox)",
  email_message: "Email Message & MIME Attachments (.eml)",
  outlook_mailbox: "Microsoft Outlook Mailbox (.ost / .pst)",
  office_document: "Office Document Macro & Template Triage (.doc/.docm/.xls/.xlsm)",
  script_file: "Standalone Script, Webshell & Plasmoid Static Triage",
  mmc_console: "Microsoft Management Console (.msc)",
  onenote_document: "Microsoft OneNote Embedded Attachments (.one)",
  browser_credentials: "Browser Saved Credentials Metadata & DPAPI Keys",
  git_repository: "Git Repository Commit History Secret Triage",
  ntfs_mft: "NTFS $MFT",
  ntfs_usnjrnl: "NTFS $UsnJrnl change journal",
  ntfs_logfile: "NTFS $LogFile transaction log",
  browser_cache: "Browser cache entry",
  browser_cache_index: "Browser cache container/index",
  windows_lnk: "Windows LNK shortcut",
  jumplist_automatic: "Windows Jump List (Automatic Destinations)",
  jumplist_custom: "Windows Jump List (Custom Destinations)",
  recycle_bin_metadata: "Recycle Bin",
  recycle_bin_content: "Recycle Bin content ($R)",
  userassist: "UserAssist",
  shellbags: "ShellBags",
  amcache: "Amcache",
  shimcache: "Shimcache (AppCompatCache)",
  recent_docs: "RecentDocs",
  run_mru: "Run dialog (RunMRU)",
  typed_paths: "TypedPaths",
  opensave_mru: "Open/Save dialog (OpenSavePidlMRU)",
  muicache: "MUICache",
  sam_account: "Windows SAM",
  windows_cached_domain_logon: "Windows SECURITY Cached Domain Logons (LSA / DCC2)",
  activities_cache: "Windows Timeline (ActivitiesCache)",
  filezilla_server: "FileZilla server entry",
  image_metadata: "Image metadata (EXIF)",
  image_gps: "Image location (EXIF GPS)",
  memory_analysis: "Memory Analysis",
  powershell_transcript: "PowerShell transcript",
  windows_firewall_log: "Host firewall log (pfirewall.log)",
  linux_audit_log: "Linux audit log (auditd)",
  linux_persistence: "Linux persistence configuration",
  linux_cron: "Linux cron configuration",
  linux_systemd_unit: "Linux systemd unit",
  linux_ssh_authorized_keys: "Linux SSH authorized_keys",
  mongodb_log: "MongoDB JSON log (mongod.log)",
  postgresql_log: "PostgreSQL server log",
  windows_notification: "Windows Push Notifications (wpndatabase.db)",
  notepadpp_session: "Notepad++ Session & Backup",
  exim_log: "Exim4 mail log",
  velociraptor_collection: "Velociraptor collection (NDJSON)",
  linux_kdump: "Linux kernel crash dump (kdump)",
  windows_pca: "Windows 11 Program Compatibility Assistant (PCA)",
  bodyfile: "Sleuth Kit Bodyfile (MACB timeline)",
  php_error_log: "PHP / WordPress debug & error log",
  windows_usb_device: "Windows USB & Mounted Volumes (Registry)",
  windows_rdp_client_mru: "Windows Outbound RDP Client History (Registry)",
  windows_rdp_profile: "Windows RDP Connection Profile (.rdp)",
  windows_wordwheel_query: "Windows Explorer Search History (WordWheelQuery)",
  windows_feature_usage: "Windows 10/11 Explorer FeatureUsage (Registry)",
  windows_wer: "Windows Error Reporting (Report.wer)",
  windows_setupapi: "Windows SetupAPI Device Install Log (setupapi.dev.log)",
  hosts_file: "System Hosts File (hosts)",
  windows_bits_qmgr: "Windows BITS Queue Database (qmgr.db / qmgr*.dat)",
  windows_search_index: "Windows Search Index (Windows.edb / Windows-gather.db)",
  windows_sysvol_gpo: "Active Directory SYSVOL GPO (Registry.pol / GptTmpl.inf / GPP XML)",
  windows_ntds_dit: "Active Directory NTDS.dit (Read-Only Posture Audit)",
  windows_thumbcache: "Windows Explorer Thumbcache (thumbcache_*.db)",
  windows_rdp_bitmap_cache: "Windows RDP Bitmap Cache (Cache*.bin / bcache*.bmc)",
  windows_etl: "Windows Event Trace Log (.etl)",
  rmm_log: "RMM Remote Access Logs (AnyDesk / TeamViewer / ScreenConnect)",
  windows_appcompat_sdb: "Windows AppCompat Shim Database (.sdb)",
  zeek_log: "Zeek (Bro) NSM Logs",
  suricata_eve: "Suricata EVE JSON (eve.json)",
  squid_proxy_log: "Squid Web Proxy Log (access.log)",
  netflow_ipfix: "NetFlow / IPFIX / nfdump Flow Telemetry",
  perimeter_firewall_log: "Perimeter Firewall Logs (ASA / PAN-OS / FortiGate / pfSense)",
  edr_falcon_nest: "EDR Quarantine Container (FalconComplete / Falcon Nest)",
  softether_config: "SoftEther VPN Configuration (Cascade / C2 Bridge)",
  windows_minidump: "Windows Minidump (MDMP)",
  windows_pagefile: "Page / Swap / Hibernation File",
  memprocfs_forensic: "MemProcFS Forensic Output",
  linux_system_config: "Linux System & Account Configuration",
  linux_login_history: "Linux Binary Login History (btmp / lastlog)",
  mysql_log: "MySQL / MariaDB Server Log",
  linux_elf_binary: "Linux ELF Binary (Static Triage)",
  linux_live_response: "Linux Live Response / UAC Triage",
  aws_cloudtrail: "AWS CloudTrail Audit Log",
  aws_vpc_flow: "AWS VPC Flow Log",
  aws_guardduty: "AWS GuardDuty Finding",
  m365_unified_audit_log: "Microsoft 365 Unified Audit Log (UAL)",
  azure_entra_log: "Microsoft Entra ID (Sign-In / Audit Log)",
  azure_activity_log: "Azure Activity / NSG Flow / Key Vault Log",
  gcp_cloud_audit: "Google Cloud Audit / VPC Flow Log",
  google_workspace_log: "Google Workspace Reports Audit Log",
  k8s_audit_log: "Kubernetes API Server Audit Log",
  macos_launchd: "macOS Launchd / SystemExtensions / LoginItems",
  macos_tcc: "macOS Privacy Permissions (TCC.db)",
  macos_quarantine: "macOS Gatekeeper Quarantine Events",
  macos_dslocal_users: "macOS Local User Account (dslocal)",
  macos_unified_log: "macOS Unified Log (log show / tracev3)",
  macos_fsevents: "macOS FSEvents Journal (.fseventsd)",
  macos_install_alf: "macOS Install Log / Application Firewall (ALF)",
  macos_knowledgec: "macOS KnowledgeC Pattern-of-Life DB",
  macos_biome: "macOS / iOS Biome Stream (SEGB)",
  macos_safari: "Apple Safari History & Downloads",
  ios_logical_backup: "iOS Logical Backup (Manifest.db / Info.plist)",
  apple_sysdiagnose: "Apple Sysdiagnose / Crash Report (.ips)",
  apple_encrypted_dmg: "macOS Encrypted Disk Image (DMG / UDIF)",
  sqlite_wal: "SQLite Write-Ahead Log (-wal) Carved Records",
  ms_teams: "Microsoft Teams Desktop (Classic & New Teams)",
  slack_desktop: "Slack Desktop Client (Workspaces, Downloads & LevelDB)",
  zoom_desktop: "Zoom Desktop Client (Config, Encrypted DB Inventory & XMPP)",
  onedrive: "Microsoft OneDrive Sync Client (Logs, INI, DB & ODL)",
  linux_shell_history: "Linux Shell & SSH Client Artifacts (Fish / SSH Config / Known Hosts)",
  linux_bpf_firewall: "Linux eBPF, Netfilter Firewall & LSOF Live Triage",
  android_system: "Android System, Backups, Packages & UsageStats (FOR585)",
  android_database: "Android Core Evidentiary Databases (SMS, Calls, Downloads, Wi-Fi)",
  ios_core_artifact: "iOS Core Forensics & Spyware Triage (SMS, Calls, DataUsage, Shutdown.log)",
  mobile_messaging: "Mobile Third-Party & Secure Chat Apps (WhatsApp, Telegram, Signal)",
  gnome_tracker: "GNOME Tracker3 File Indexer DB / WAL",
  archive_triage: "Archive Threat Triage (RAR5/RAR4/ZIP ADS & Traversal)",
  disk_image_triage: "Disk Image Container Triage (VHDX/VHD/VMDK/E01)",
  windows_dedup: "Windows Server Data Deduplication (Config, State & ChunkStore)",
  criu_checkpoint: "CRIU Container Checkpoint (Files, Ghost Binaries, TCP & Memory)",
  cloud_json_telemetry: "Enterprise & Cloud JSON Telemetry (Okta, WinSec/Sysmon, Defender, SharePoint, DNS, NetFlow)",
  windows_defender_mplog: "Windows Defender Support Log Triage (SDN Hashes & Sideloading)",
  android_apk: "Android APK Static Triage (Manifest AXML & DEX URL/C2 Scan)",
  pdf_document: "PDF Document Static Triage (JS, Actions & Embedded Files)",
  k8s_manifest: "Kubernetes Cluster YAML Manifest Snapshot",
  procmon_pml: "Sysinternals Process Monitor Log (.PML)",
  api_monitor: "Rohitab API Monitor Capture (.apmx64/.apmx86)",
  mavlink_telemetry: "MAVLink UAV Telemetry Log (.tlog)",
};

// artifactLabel names an artifact type for display.
//
// An unlisted type is HUMANIZED rather than shown raw. A new artifact
// type reaching this path is a gap in the table above, and rendering
// "recycle_bin_metadata" in a column an analyst reads is a worse way to
// surface that gap than rendering "Recycle Bin Metadata" -- the test
// catches the omission; the UI should not punish the reader for it.
function artifactLabel(t) {
  if (!t) return "-";
  if (ARTIFACT_TYPE_LABELS[t]) return ARTIFACT_TYPE_LABELS[t];
  return t
    .split("_")
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}

// ---------------- Investigation cross-referencing ----------------
//
// Tracefall's API already returns everything these helpers need --
// Finding.supporting_event_ids, Correlation.event_ids, and each
// technique's tactic from GET /attack -- so linking "this timeline row
// is part of finding X, which maps to ATT&CK technique Y, which is part
// of activity chain Z" is done here, client-side, from data already
// fetched once per tab. This is a join over real IDs already present in
// the data model, never an invented relationship -- see this phase's
// "no fabricated confidence" rule.

// EVENT_TYPE_LABELS names the native memory event types for display.
//
// Every other event type keeps showing the model's own vocabulary in the
// Type column: those words are already forensic terms (logon_failure,
// process_create), and humanizing them here would rename evidence the
// analyst matches against the data model. The native memory types are
// different -- "memory_string_indicator" says nothing a reader can use,
// and the distinction that matters (a string was present in memory, not
// that a program ran) has to survive into the label.
//
// The fallback is the raw type, never a guess.
const EVENT_TYPE_LABELS = {
  memory_image_coverage: "Memory image coverage",
  memory_string_indicator: "String indicator in memory",
  memory_command_fragment: "Command fragment in memory",
  memory_evtx_record: "Carved event log record",
  memory_pe_header: "PE header in memory",
};

function eventTypeLabel(t) {
  return EVENT_TYPE_LABELS[t] || t;
}

// EVENT_CATEGORIES buckets internal/model's EventType constants into the
// coarse forensic categories the timeline/filters distinguish -- see
// Phase's "Unified Forensic Timeline" requirement. Deliberately a fixed,
// exhaustive table (not inferred from the string) so a new event type
// added later fails visibly (falls into "other") rather than silently
// miscategorized.
const EVENT_CATEGORIES = {
  mssql_xe_event: "other",
  mssql_audit_event: "other",
  sql_message: "other",
  sql_login_failed: "authentication",
  sql_login_success: "authentication",
  sql_agent_message: "other",
  sql_instance_configuration: "other",
  // SQL Server default-trace event classes (model/sqltrace.go). A login is
  // authentication, whatever its outcome. Principal and permission changes
  // are account/authorization state, never a logon. The engine's lifecycle,
  // DDL, error-log, audit and trace-configuration records change the service
  // or its schema, so they sit with service configuration rather than
  // execution on the host. A trace class the parser could not interpret
  // stays explicitly "other".
  sql_trace_login: "authentication",
  sql_trace_login_failed: "authentication",
  sql_trace_logout: "authentication",
  sql_trace_server_start_stop: "system",
  sql_trace_error_log: "system",
  sql_trace_object_created: "system",
  sql_trace_object_deleted: "system",
  sql_trace_object_altered: "system",
  sql_trace_principal_change: "account",
  sql_trace_permission_change: "account",
  sql_trace_audit_change: "system",
  sql_trace_alter_trace: "system",
  sql_trace_event: "other",
  // SQL Server msdb (model/msdb.go). A job definition, its steps, schedules,
  // target server and proxy are configuration that can persist execution, so
  // they are "persistence" -- not execution. A recorded run outcome is "other":
  // the Agent's history says what it logged, not what the command did. Backup
  // and media rows are operational records; the database row is the file's own
  // identity.
  sql_msdb_job_definition: "persistence",
  sql_msdb_job_step: "persistence",
  sql_msdb_job_run: "other",
  sql_msdb_job_schedule: "persistence",
  sql_msdb_schedule: "persistence",
  sql_msdb_job_target: "persistence",
  sql_msdb_operator: "other",
  sql_msdb_proxy: "persistence",
  sql_msdb_ssis_package: "persistence",
  sql_msdb_backup: "other",
  sql_msdb_backup_media: "other",
  sql_msdb_database: "system",
  logon_success: "authentication",
  logon_failure: "authentication",
  process_create: "execution",
  powershell_script_block: "execution",
  prefetch_execution: "execution",
  registry_run_key_set: "persistence",
  scheduled_task_created: "persistence",
  task_cache_entry: "persistence",
  network_connection: "network",
  // An RDP client record is a connection attempt or a disconnect observed
  // BY THE CLIENT -- network activity, never authentication or connectivity
  // success (see model.EventRDPClientActivity).
  rdp_client_activity: "network",
  crypto_url_retrieval: "network",
  defender_command: "execution",
  antimalware_detection: "other",
  antimalware_history_observation: "other",
  wmi_configuration_snapshot: "other",
  antimalware_action: "other",
  antimalware_process_blocked: "other",
  srum_app_usage: "execution",
  srum_app_timeline: "execution",
  srum_network_usage: "network",
  srum_network_connection: "network",
  srum_push_notification: "other",
  srum_sdp_network: "network",
  // Phase 4 additions.
  logon_explicit_credentials: "authentication",
  privileged_logon: "authentication",
  kerberos_tgt_request: "authentication",
  kerberos_service_ticket_request: "authentication",
  ntlm_authentication: "authentication",
  service_install: "persistence",
  registry_persistence: "persistence",
  file_create: "execution",
  dns_query: "network",
  // Phase 9: a registry key's last-write time, observed in a raw hive.
  // Not persistence in itself -- see model.EventRegistryKeyLastWrite.
  registry_key_last_write: "other",
  // Phase 15: NTFS $MFT filesystem metadata. Its own category, not
  // "execution": a file's creation time says the file came into
  // existence, not that anything ran. Four types rather than one so an
  // examiner can filter "created" apart from "accessed".
  filesystem_created: "filesystem",
  filesystem_modified: "filesystem",
  filesystem_changed: "filesystem",
  filesystem_accessed: "filesystem",
  // Phase 16: USN change journal. A SEPARATE category from "filesystem"
  // on purpose -- an $MFT event is a file's current metadata, a journal
  // event is a historical record that the volume observed a change. An
  // examiner filtering the timeline needs to be able to hold them apart.
  usnjrnl_create: "filesystem_journal",
  usnjrnl_delete: "filesystem_journal",
  usnjrnl_modify: "filesystem_journal",
  usnjrnl_rename: "filesystem_journal",
  usnjrnl_metadata_change: "filesystem_journal",
  // Phase 14: browser cache, and browser history alongside it. Two
  // categories, NOT one and not "network": history is navigation
  // evidence, cache is response evidence, and an analyst filtering a
  // timeline has to be able to keep them apart. Before cache support
  // browser_visit had no entry at all and fell into "other", which put
  // a recorded navigation in the same bucket as everything unclassified.
  browser_visit: "browser_history",
  browser_cache_entry: "browser_cache",
  // Phase 17: shortcut target metadata and Recycle Bin deletions. Both
  // sit in the filesystem category: a shortcut describes a target FILE
  // and a $I record describes a deleted one. Neither is execution, and
  // putting either under "execution" would say it was.
  // A Jump List ties an APPLICATION to a target. Its own access event
  // belongs with execution-adjacent application activity; the target
  // timestamps it carries describe a file, exactly as the standalone
  // shortcut events do, and sit with them under filesystem.
  jumplist_entry_access: "execution",
  jumplist_target_metadata: "filesystem",
  lnk_target_created: "filesystem",
  lnk_target_modified: "filesystem",
  lnk_target_accessed: "filesystem",
  recyclebin_deletion: "filesystem",
  // Phase 15/16 artifacts. Each is bucketed by what the OBSERVATION is,
  // not by where it was stored -- a UserAssist entry is user activity
  // whether or not it lives in a registry hive. Leaving these unmapped
  // dropped every one of them into "Other", which told an analyst
  // scanning the Category column nothing at all.
  userassist_activity: "execution",
  amcache_application: "execution",
  // Shimcache (AppCompatCache) sits beside Amcache as application-compatibility
  // evidence; its evidence_meaning states explicitly that presence alone does
  // not prove execution and the timestamp is NTFS LastModified, not run time.
  shimcache_entry: "execution",
  // BAM/DAM record an application path's last-execution time. Like
  // UserAssist and Amcache that is recorded application activity -- not a
  // process-creation record (see model/bam.go), and not a persistence claim.
  bam_activity: "execution",
  dam_activity: "execution",
  // An account record is not activity of any kind -- see
  // model.EventSAMLocalAccount. Its own category so it can never be
  // read off the timeline as a logon or an execution.
  sam_local_account: "account",
  cached_domain_logon: "account",
  lsa_secret_inventory: "account",
  activity_recorded: "execution",
  shellbag_navigation: "user_activity",
  recent_document: "user_activity",
  run_mru_command: "user_activity",
  typed_path: "user_activity",
  opensave_mru: "user_activity",
  muicache_entry: "other",
  powershell_history_command: "execution",
  // Shell history records a command was TYPED, like PowerShell history.
  bash_history_command: "execution",
  // Login records: a session opening or closing is an authentication event.
  // A boot has no category of its own, so it is "other" rather than invented.
  session_start: "authentication",
  remote_authentication: "authentication",
  session_change: "authentication",
  scheduled_task_change: "persistence",
  // Task Scheduler execution-side records: the scheduler observed a run.
  scheduled_task_run: "execution",
  // Engine lifecycle only; says nothing about which command ran.
  powershell_engine_lifecycle: "other",
  event_log_cleared: "other",
  audit_policy_change: "other",
  // EVTX coverage additions: configuration, attempt and lifecycle records.
  // None of them is execution evidence, so none is filed under "execution".
  antimalware_configuration_change: "other",
  antimalware_history_deleted: "other",
  wmi_activity: "other",
  scheduled_task_launch: "other",
  smb_security_event: "authentication",
  token_right_adjusted: "other",
  process_exit: "other",
  powershell_pipeline_error: "other",
  // Windows Server 2016-2025 extended operational & AD/DC audit channels.
  winrm_session: "authentication",
  firewall_change: "system",
  bits_transfer: "network",
  directory_service_access: "account",
  directory_service_modify: "account",
  certificate_service: "account",
  dns_server_audit: "system",
  session_end: "authentication",
  system_boot: "other",
  // An su attempt is a change of account, so it is an authentication event.
  privilege_switch: "authentication",
  // sudo authorised the command; it is execution evidence like shell history.
  sudo_command: "execution",
  // Server and host logs. An account change is recorded by the system, not
  // by a person's activity, so it sits with accounts. A web request is what
  // a server was asked, not what a host did, so it has its own category,
  // and package and service messages describe the host's configuration.
  account_change: "account",
  web_request: "web",
  package_change: "system",
  service_message: "system",
  // A capture summary and a clock reading describe the capture, not a host.
  clock_observation: "network",
  capture_summary: "network",
  // cron started a scheduled job as an account: execution, and a persistence lead.
  scheduled_job_run: "execution",
  // Generic service log entries: context, not a classified action.
  journal_entry: "other",
  browser_download: "browser_download",
  logoff: "authentication",
  // Phase 20. A FileZilla entry is a CONFIGURATION record naming a
  // remote endpoint -- "network" is where an analyst looks for it, and
  // the event's own evidence_meaning is what stops it reading as an
  // observed connection.
  filezilla_server_entry: "network",
  // Image metadata is neither activity nor filesystem evidence: it is
  // what a file CONTAINS. Its own category so it can never be read off
  // the timeline as something having happened on this machine.
  image_metadata_recorded: "image_metadata",
  image_gps_recorded: "image_metadata",
  // Memory-image events. The first two are what a process or socket was
  // doing; a malfind hit is a heuristic indicator of injected code, and a
  // service in memory is a state, not an installation.
  network_listener: "network",
  memory_injection_suspect: "execution",
  service_in_memory: "persistence",
  // What a console still held, and the files the kernel still had open.
  console_command_in_memory: "execution",
  console_screen_in_memory: "execution",
  file_object_in_memory: "filesystem",
  file_content_from_memory: "filesystem",
  memory_snapshot: "other",
  memory_process_env: "execution",
  memory_handle: "system",
  memory_mutant: "system",
  memory_crash_metadata: "system",
  memory_yara_match: "execution",
  memory_kernel_callback: "system",
  memory_kernel_hook: "system",
  memory_kernel_module: "system",
  memory_orphan_kernel_thread: "system",
  memory_kernel_timer: "system",
  memory_syscall_evasion: "execution",
  memory_etw_patch: "execution",
  memory_skeleton_key: "authentication",
  memory_vad_region: "execution",
  memory_certificate: "system",
  memory_mft_entry: "filesystem",
  memory_cred_posture: "account",
  minidump_summary: "system",
  minidump_module: "execution",
  minidump_memory_region: "execution",
  pagefile_indicator: "other",
  // Native memory events recovered by the scanner. Every one is filed
  // under "other" on purpose: a string, a command fragment, a PE header
  // or a carved record is what was present in memory at acquisition, not
  // an observed execution or connection. A coverage warning is a limit of
  // the acquisition, not host activity. None of them may inherit the
  // "execution" or "network" category just because its content looks like
  // a command or an address.
  memory_image_coverage: "other",
  memory_string_indicator: "other",
  memory_command_fragment: "other",
  memory_evtx_record: "other",
  memory_pe_header: "other",
  powershell_transcript_command: "execution",
  firewall_connection: "network",
  account_created: "account",
  linux_cron_entry: "persistence",
  linux_systemd_unit: "persistence",
  ssh_authorized_key: "persistence",
  windows_notification: "user_activity",
  editor_session: "user_activity",
  file_delete: "filesystem",
  database_query: "system",
  windows_pca_entry: "execution",
  memory_linux_hidden_module: "system",
  memory_linux_kernel_module: "system",
  memory_linux_ftrace_hook: "system",
  memory_linux_tracepoint_hook: "system",
  memory_linux_syscall_hook: "system",
  memory_linux_kmsg: "system",
  memory_linux_envvar: "execution",
  memory_linux_ebpf: "system",
  memory_linux_netfilter_hook: "system",
  memory_linux_malfind: "execution",
  memory_linux_proc_map: "execution",
  memory_linux_capability: "system",
  memory_linux_ptrace: "execution",
  memory_linux_mount: "system",
  memory_linux_idt_hook: "system",
  memory_mac_kernel_hook: "system",
  memory_mac_filter_hook: "system",
  memory_mac_malfind: "execution",
  memory_mac_kext: "system",
  memory_mac_file_handle: "filesystem",
  memory_mac_envvar: "execution",
  memory_findevil_hit: "execution",
  php_error: "system",
  smb_share_access: "network",
  device_activity: "filesystem",
  rdp_client_history: "network",
  rdp_connection_profile: "network",
  user_search_query: "user_activity",
  app_feature_usage: "execution",
  application_crash: "execution",
  hosts_entry: "network",
  search_index_entry: "filesystem",
  gpo_policy_entry: "persistence",
  ad_account_record: "authentication",
  thumbcache_entry: "filesystem",
  rdp_bitmap_cache: "network",
  etw_record: "system",
  rmm_session: "network",
  appcompat_shim: "persistence",
  tls_handshake: "network",
  network_alert: "network",
  network_file_transfer: "network",
  network_kerberos: "authentication",
  antimalware_lowfi_cmdline: "execution",
  antimalware_lua_file_touch: "filesystem",
  antimalware_unsuccessful_scan: "filesystem",
  antimalware_perf_file_access: "filesystem",
  softether_cascade_config: "network",
  edr_quarantine_encrypted: "other",
  edr_quarantine_manifest: "filesystem",
  edr_quarantine_binary: "execution",
  edr_quarantine_script_ioc: "execution",
  linux_passwd_entry: "account",
  linux_shadow_posture: "account",
  linux_group_entry: "account",
  linux_sudoers_rule: "account",
  linux_sshd_config: "system",
  linux_timezone: "system",
  linux_lastlog: "authentication",
  linux_ext4_capability: "filesystem",
  linux_inode_anomaly: "filesystem",
  linux_persistence_entry: "persistence",
  linux_audit_tty: "execution",
  linux_audit_kernel: "system",
  mysql_log_entry: "system",
  linux_elf_triage: "execution",
  linux_live_metadata: "system",
  aws_cloudtrail_event: "system",
  aws_guardduty_finding: "network",
  m365_ual_entry: "system",
  azure_entra_event: "authentication",
  azure_activity_event: "system",
  gcp_audit_event: "system",
  gworkspace_audit_event: "system",
  k8s_audit_event: "system",
  macos_launchd_entry: "persistence",
  macos_tcc_grant: "account",
  macos_quarantine_event: "browser_download",
  macos_user_account: "account",
  macos_unified_log_entry: "system",
  macos_fsevents_entry: "filesystem_journal",
  macos_install_alf_entry: "system",
  macos_knowledgec_entry: "user_activity",
  macos_biome_entry: "user_activity",
  macos_safari_visit: "browser_history",
  macos_safari_download: "browser_download",
  ios_backup_entry: "filesystem",
  apple_sysdiagnose_entry: "system",
  apple_dmg_metadata: "filesystem",
  sqlite_wal_carved_record: "filesystem",
  collab_message: "user_activity",
  collab_file_transfer: "browser_download",
  collab_session: "authentication",
  cloud_sync_config: "system",
  cloud_sync_activity: "filesystem",
  memory_pooltag_artifact: "execution",
  linux_shell_command: "execution",
  linux_bpf_program: "persistence",
  linux_netfilter_rule: "network",
  linux_lsof_entry: "execution",
  network_http2_stream: "network",
  network_tunnel_detected: "network",
  mobile_message: "user_activity",
  mobile_call: "user_activity",
  mobile_package: "persistence",
  mobile_download: "browser_download",
  mobile_network_usage: "network",
  mobile_system_lifecycle: "system",
  minidump_exception: "execution",
  websocket_session: "network",
  browser_extension: "persistence",
  browser_native_host: "persistence",
  email_message: "network",
  outlook_mailbox: "network",
  email_attachment: "execution",
  office_macro: "execution",
  script_triage: "execution",
  webshell_file: "web",
  mmc_console: "execution",
  onenote_attachment: "execution",
  browser_credential: "account",
  git_secret: "account",
  network_ldap: "network",
  network_mysql: "network",
  network_redis: "network",
  disk_ads_stream: "filesystem",
  pdf_triage: "execution",
  k8s_manifest: "system",
  network_pjl: "network",
  network_sip: "network",
  system_time_changed: "system",
  smb_share_config: "system",
  procmon_activity: "execution",
  api_monitor_call: "execution",
  uav_telemetry_event: "system",
  usb_hid_keyboard: "system",
};
const EVENT_CATEGORY_LABELS = {
  authentication: "Authentication",
  execution: "Execution",
  persistence: "Persistence",
  network: "Network",
  filesystem: "File System",
  filesystem_journal: "File System Journal",
  browser_history: "Browser History",
  browser_cache: "Browser Cache",
  browser_download: "Browser Download",
  // "User activity" covers the shell artifacts that record what a person
  // did through Explorer -- navigation, recent documents, typed paths,
  // dialog selections. Deliberately not "Execution": none of them
  // records a process.
  user_activity: "User Activity",
  account: "Account / Credential",
  web: "Web Server",
  system: "System / Service",
  // Metadata carried INSIDE a file, as opposed to anything the machine
  // did. An EXIF timestamp is the writing device's clock, not this
  // host's, and the category keeps that distinction visible in the
  // column an analyst scans.
  image_metadata: "Image Metadata",
  other: "Other",
};
function eventCategory(e) {
  return EVENT_CATEGORIES[e.event_type] || "other";
}

// CANONICAL_TACTICS is MITRE ATT&CK's own tactic ordering (kill-chain
// order), used to group and sort the ATT&CK tab and the Investigation
// Summary -- not alphabetical, since tactic order itself carries
// forensic meaning (an investigator reads left-to-right as "how did they
// get in, then what did they do").
const CANONICAL_TACTICS = [
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
];

// splitTactics turns attck.Technique's comma-joined Tactic string (e.g.
// "Persistence, Privilege Escalation" -- a technique can genuinely belong
// to more than one MITRE tactic) into a list.
function splitTactics(tacticStr) {
  return (tacticStr || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

// buildEventFindingIndex maps event ID -> every finding that lists it in
// supporting_event_ids, so a timeline row or activity-chain node can show
// "this event is part of finding X" (severity, techniques) without a
// per-row fetch.
function buildEventFindingIndex(findings) {
  const idx = {};
  (findings || []).forEach((f) => {
    (f.supporting_event_ids || []).forEach((eid) => {
      (idx[eid] = idx[eid] || []).push(f);
    });
  });
  return idx;
}

// buildEventCorrelationIndex maps event ID -> every correlation
// (including activity chains) whose event_ids includes it.
function buildEventCorrelationIndex(correlations) {
  const idx = {};
  (correlations || []).forEach((c) => {
    (c.event_ids || []).forEach((eid) => {
      (idx[eid] = idx[eid] || []).push(c);
    });
  });
  return idx;
}

// findingsForEvents resolves a set of event IDs to the union of findings
// that support any of them, deduplicated by finding_id -- used to show
// "this activity chain node is covered by finding X" without refetching.
function findingsForEvents(eventFindingIndex, eventIds) {
  const seen = {};
  const out = [];
  (eventIds || []).forEach((eid) => {
    (eventFindingIndex[eid] || []).forEach((f) => {
      if (!seen[f.finding_id]) {
        seen[f.finding_id] = true;
        out.push(f);
      }
    });
  });
  return out;
}

// maxSeverity returns the highest of a list of severities (critical >
// high > medium > low), or "" if the list is empty -- used to roll up a
// single badge for a timeline row or chain node backed by more than one
// finding.
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
function maxSeverity(severities) {
  let best = "";
  (severities || []).forEach((s) => {
    if (!best || (SEVERITY_RANK[s] || 0) > (SEVERITY_RANK[best] || 0)) best = s;
  });
  return best;
}

// techniquesForFindings unions attack_techniques across a list of
// findings, deduplicated.
function techniquesForFindings(findings) {
  const seen = {};
  const out = [];
  (findings || []).forEach((f) => {
    (f.attack_techniques || []).forEach((t) => {
      if (!seen[t]) {
        seen[t] = true;
        out.push(t);
      }
    });
  });
  return out;
}

// buildInvestigationSummary composes a short, deterministic-facts-only
// paragraph from counts Tracefall already computed -- never an AI
// narrative (see this phase's "Do NOT generate an AI narrative yet"
// rule). Every number here is a direct count or a grouping of existing
// finding/technique data; nothing is inferred or estimated. attackTechniques
// is GET /attack's response, used only for its technique_id -> tactic
// mapping (real MITRE data already resolved server-side by
// internal/attck) so findings can be grouped the same way the ATT&CK tab
// groups them.
function buildInvestigationSummary(summary, findings, attackTechniques) {
  if (!Array.isArray(findings) || (!findings.length && summary.findings !== 0)) {
    return `<p class="small">Finding details unavailable. Open Findings to retry.</p>`;
  }
  if (!findings.length) {
    return `<p class="small">This run produced no findings. Check evidence coverage before drawing conclusions.</p>`;
  }

  const tacticByTechnique = {};
  (attackTechniques || []).forEach((t) => (tacticByTechnique[t.id] = t.tactic));

  const findingsByTactic = {};
  findings.forEach((f) => {
    const mapped = new Set();
    (f.attack_techniques || []).forEach((tid) => splitTactics(tacticByTechnique[tid]).forEach((t) => mapped.add(t)));
    mapped.forEach((t) => (findingsByTactic[t] = (findingsByTactic[t] || 0) + 1));
  });
  const tacticList = CANONICAL_TACTICS.filter((t) => findingsByTactic[t]).map((t) => `${t} (${fmtCount(findingsByTactic[t])})`);
  const highConfidence = findings.filter((f) => f.confidence === "high").length;
  return `<p class="small"><strong>Findings in this run.</strong>${highConfidence ? ` High confidence: ${fmtCount(highConfidence)}.` : ""}${tacticList.length ? ` Mapped tactics: ${tacticList.join(", ")}. A finding can map to multiple tactics.` : ""}</p>`;
}

// ---------------- Shared filter bar (Timeline + Findings) ----------------
//
// One small, config-driven filter component shared by both tabs rather
// than two bespoke ones -- each tab passes which fields it has data for
// (Timeline: category/process; Findings: confidence/rule), and filtering
// itself always runs client-side over that tab's already-fetched data
// (see renderTimelineTab/renderFindingsTab) rather than round-tripping
// to the server per filter change.

function categoryBadge(cat) {
  return `<span class="badge status category-${esc(cat)}">${esc(EVENT_CATEGORY_LABELS[cat] || cat)}</span>`;
}

// memoryProvenanceBadges marks how an event left a memory image.
//
// "from memory" is the native scanner's mark: the event was emitted from
// raw image bytes, not parsed from a file on disk. "carved" is narrower:
// the record was recovered whole from memory instead of read from its own
// log file. Both are provenance, and the tooltip has to stop either from
// being read as a verdict -- a string in memory does not show that it was
// used, and a carved record does not show how it got there.
function memoryProvenanceBadges(e) {
  const x = (e && e.extra) || {};
  const badges = [];
  if (x.native_scanner) {
    badges.push(
      `<span class="badge conf memory-badge" title="Recovered by the native memory scanner (${esc(
        x.native_scanner
      )}): present in memory at acquisition, not evidence of execution or of a connection.">from memory</span>`
    );
  }
  if (x.carved_from_memory === "true") {
    badges.push(
      `<span class="badge conf carved-badge" title="Carved from memory bytes rather than read from a log file. The record's own fields are preserved; the carve does not show when or how it was written.">carved</span>`
    );
  }
  return badges.length ? " " + badges.join(" ") : "";
}

// FILTER_UNKNOWN is the option value standing in for "this record has no
// value for this field" (a Prefetch event with no user, say). Records
// with a blank value are neither silently dropped nor shown as an
// unlabelled blank row -- they're selectable explicitly, under this
// sentinel. A NUL would be mangled inside an HTML attribute, so the
// bracketed form is used: it round-trips through the checkbox value
// intact and can't collide with a real host/user/process/rule value.
const FILTER_UNKNOWN = "<<tracefall:unknown>>";

const FILTER_FIELD_LABELS = {
  severity: "Severity",
  confidence: "Confidence",
  category: "Category",
  host: "Host",
  user: "User",
  process: "Process",
  technique: "ATT&CK",
  rule: "Rule",
  collection: "Collection",
  // Phase 9A: the evidence-selection toolbar reuses this same filter
  // component rather than growing a second one -- so search inside a
  // dropdown, the selected/total counts, keyboard handling and the
  // active-filter chips all behave identically to the Timeline and
  // Findings bars an investigator already knows.
  family: "Artifact type",
  priority: "Priority",
  status: "Status",
  // Phase 14 forensic timeline. "Artifact" and "Event type" are the
  // model's own vocabularies (model.Artifact* / model.Event*), offered
  // as the values the case actually contains -- not a UI-invented
  // grouping over them.
  artifact: "Artifact",
  eventType: "Event type",
};

// filterStates holds ONE state object per filter bar (keyed by prefix).
// Both the dropdown checkboxes and the active-filter chips read and
// write this same object -- the selection is never mirrored into a
// second place that could drift out of sync with it.
const filterStates = new Map();

// filterOptions turns raw values into deduped, sorted {value,label}
// options. Blank/missing values collapse into a single explicit
// "Unknown" entry rather than appearing as an unlabelled blank row.
function filterOptions(values, labelFor) {
  const seen = new Map();
  let sawBlank = false;
  for (const v of values) {
    if (v === undefined || v === null || v === "") {
      sawBlank = true;
      continue;
    }
    if (!seen.has(v)) seen.set(v, labelFor ? labelFor(v) : String(v));
  }
  const out = Array.from(seen, ([value, label]) => ({ value, label }));
  out.sort((a, b) => a.label.localeCompare(b.label));
  if (sawBlank) out.push({ value: FILTER_UNKNOWN, label: "(Unknown)" });
  return out;
}

const SEVERITY_FILTER_OPTIONS = [
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
];
const CONFIDENCE_FILTER_OPTIONS = [
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
];

// hasSel / selMatches / selMatchesAny are the multi-select predicates
// every tab's filter logic runs through. An empty set means "no filter
// on this field" (matches everything), which is what keeps an untouched
// filter a no-op exactly as the previous single-select version was.
function hasSel(set) {
  return !!set && set.size > 0;
}
function selMatches(set, value) {
  if (!hasSel(set)) return true;
  return set.has(value ? value : FILTER_UNKNOWN);
}
function selMatchesAny(set, values) {
  if (!hasSel(set)) return true;
  if (!values || values.length === 0) return set.has(FILTER_UNKNOWN);
  return values.some((v) => set.has(v));
}

// renderFilterBar builds a compact filter bar: one dropdown button per
// categorical field, an optional date-range popover, a Clear all button,
// and a reserved row beneath for the active-filter chips.
//
// cfg keys map to FILTER_FIELD_LABELS. severity/confidence take `true`
// (their vocabularies are fixed); every other field takes an options
// array built by the calling tab from its own already-loaded dataset --
// see renderTimelineTab/renderFindingsTab. A field with no options is
// omitted entirely rather than rendered as an empty dropdown.
function renderFilterBar(prefix, cfg) {
  const fields = [];
  const add = (key, options) => {
    if (options && options.length) fields.push({ key, label: FILTER_FIELD_LABELS[key], options });
  };
  if (cfg.severity) add("severity", SEVERITY_FILTER_OPTIONS);
  if (cfg.confidence) add("confidence", CONFIDENCE_FILTER_OPTIONS);
  add("category", cfg.category);
  add("artifact", cfg.artifact);
  add("eventType", cfg.eventType);
  add("host", cfg.host);
  add("user", cfg.user);
  add("process", cfg.process);
  add("technique", cfg.technique);
  add("rule", cfg.rule);
  // Evidence-selection fields (Phase 9A).
  add("family", cfg.family);
  add("priority", cfg.priority);
  add("status", cfg.status);
  // A single-collection case has nothing to filter between.
  if (cfg.collection && cfg.collection.length > 1) add("collection", cfg.collection);

  // Carry the previous selection across a re-render of this same bar.
  // Switching tabs re-runs the owning tab's render (see switchTab), and
  // an investigator who filters the Timeline, glances at Findings and
  // comes back expects their filter still applied -- especially now that
  // their scroll position is restored, which would otherwise put them at
  // the same offset in a silently unfiltered list. Selections whose
  // value no longer exists in the data (evidence deleted since) are
  // dropped rather than silently matching nothing.
  // Carry-over is scoped to one case. A date range set while triaging
  // case A must never silently pre-filter case B's timeline: unlike a
  // host selection, a range can't be validated away against the new
  // case's data, so it would survive into an unrelated investigation
  // and hide events the analyst never chose to exclude.
  const stored = filterStates.get(prefix);
  const prev = stored && stored.scope === cfg.scope ? stored : null;
  const state = {
    fields,
    scope: cfg.scope,
    sel: {},
    from: prev ? prev.from : null,
    to: prev ? prev.to : null,
    raw: prev ? prev.raw : {},
    timeRange: !!cfg.timeRange,
    // q is the free-text search term. It lives in the same carried state
    // as the dropdowns, so a search survives a tab switch exactly as a
    // filter selection does -- an investigator who searched the Timeline,
    // glanced at Findings and came back expects their search still
    // applied, and their scroll position restored into a list that still
    // matches it.
    hasSearch: !!cfg.search,
    q: prev ? prev.q || "" : "",
    // searchFields, when given, turns the one search box into a
    // field-scoped one: the analyst picks WHICH forensic field the term
    // applies to. It is a select next to the box rather than seven
    // separate inputs, because a forensic search is one term looked for
    // in one place, and seven boxes would imply they combine.
    searchFields: cfg.searchFields || null,
    qField: prev && prev.searchFields ? prev.qField || "" : "",
    // searchDebounceMs is longer for a bar that queries the SERVER on
    // each change: 120ms is right for re-rendering an in-memory table
    // and wrong for issuing a request per keystroke.
    searchDebounceMs: cfg.searchDebounceMs || 120,
  };
  fields.forEach((f) => {
    const carried = prev && prev.sel[f.key] ? f.options.filter((o) => prev.sel[f.key].has(o.value)).map((o) => o.value) : [];
    state.sel[f.key] = new Set(carried);
  });
  filterStates.set(prefix, state);

  const dropdowns = fields.map((f) => renderFilterDropdown(prefix, f, state.sel[f.key])).join("");
  const dateBtn = cfg.timeRange
    ? `<div class="filter-dd" data-field="__date">
         <button type="button" class="filter-trigger" id="${prefix}-f-date-btn"
                 aria-haspopup="dialog" aria-expanded="false" aria-controls="${prefix}-f-date-pop">
           <span class="filter-trigger-label">Date range</span><span class="filter-caret">&#9662;</span>
         </button>
         ${renderDatePopover(prefix)}
       </div>`
    : "";

  // The search box sits ABOVE the dropdown row: search is how an
  // investigator finds something they can already name, filters are how
  // they narrow a set they cannot. They reach for them in that order.
  const fieldSelect = cfg.searchFields
    ? `<select class="filter-q-field" id="${prefix}-f-qfield"
               aria-label="Field to search">
         ${cfg.searchFields
           .map((f) => `<option value="${esc(f.value)}" ${f.value === state.qField ? "selected" : ""}>${esc(f.label)}</option>`)
           .join("")}
       </select>`
    : "";
  const searchBox = cfg.search
    ? `<div class="filter-search-row">
         ${fieldSelect}
         <input type="search" class="filter-q" id="${prefix}-f-q"
                placeholder="${esc(cfg.search)}" aria-label="${esc(cfg.search)}" autocomplete="off"
                value="${esc(state.q)}" />
       </div>`
    : "";

  if (prefix === "tl") return `
    <div class="filter-bar" id="tl-filter-bar">
      ${searchBox}
      ${dateBtn}
      <button type="button" id="tl-more" class="secondary" aria-expanded="false" aria-controls="tl-facets">
        <svg class="shell-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 7h4m4 0h10M3 17h10m4 0h4"/><circle cx="9" cy="7" r="2"/><circle cx="15" cy="17" r="2"/></svg>
        Filters
      </button>
      <button type="button" class="secondary small" id="tl-f-clear">Clear all</button>
      <div id="tl-facets" hidden>${dropdowns}</div>
    </div>
    <div class="filter-chips-host" id="tl-filter-chips"></div>`;

  return `
    ${searchBox}
    <div class="filter-bar" id="${prefix}-filter-bar">
      ${dropdowns}
      ${dateBtn}
      <button type="button" class="secondary small" id="${prefix}-f-clear">Clear all</button>
    </div>
    <div class="filter-chips-host" id="${prefix}-filter-chips"></div>`;
}

// Search haystacks.
//
// Each builds the lower-cased text one row is searchable by, from fields
// the investigator can actually see or would reasonably type. They are
// cached on the object (a non-enumerable property, so it never reaches
// JSON or a re-render) because a 100,000-event timeline would otherwise
// rebuild every string on every keystroke.
function searchHaystack(obj, build) {
  let v = obj.__hay;
  if (v === undefined) {
    v = build().filter(Boolean).join(" \u0001 ").toLowerCase();
    Object.defineProperty(obj, "__hay", { value: v, enumerable: false, configurable: true });
  }
  return v;
}

function eventSearchHaystack(e, eventFindingIdx) {
  return searchHaystack(e, () => [
    e.host, e.user, e.process_name, e.process_path, e.parent_process, e.parent_process_path,
    e.event_type, e.command_line, e.file_path, e.registry_path,
    e.network_source, e.network_dest, e.provider, e.artifact_type, e.parser,
    e.event_id ? "eventid:" + e.event_id : "",
    // Web evidence -- browser history visits, browser cache entries --
    // carries its URL in extra, not in a top-level column. Searching
    // "payload.exe" or a full URL has to reach it, and matching only
    // network_dest would restrict the analyst to bare hostnames.
    (e.extra && e.extra.url) || "",
    (e.extra && e.extra.content_type) || "",
    // A shortcut's target and a deleted file's original path are what an
    // investigator actually knows to search for -- neither is a
    // top-level column.
    (e.extra && e.extra.target_path) || "",
    (e.extra && e.extra.original_path) || "",
    // ATT&CK techniques reach a timeline row through the findings that
    // cite it, which the tab has already indexed.
    (eventFindingIdx[e.id] || []).flatMap((f) => f.attack_techniques || []).join(" "),
  ]);
}

function findingSearchHaystack(f) {
  return searchHaystack(f, () => [
    f.title, f.description, f.detection_rule, f.severity, f.confidence,
    (f.attack_techniques || []).join(" "),
  ]);
}

function investigationSearchHaystack(inv) {
  return searchHaystack(inv, () => [
    inv.title, inv.summary, inv.severity, inv.confidence,
    (inv.attack_techniques || []).join(" "),
    (inv.hosts || []).join(" "),
    (inv.users || []).join(" "),
  ]);
}

// Below this many options a search field is more visual noise than help
// -- a four-item Severity list is faster to read than to type into.
const FILTER_SEARCH_THRESHOLD = 10;

function renderFilterDropdown(prefix, f, selected) {
  const id = `${prefix}-f-${f.key}`;
  const sel = selected || new Set();
  const withSearch = f.options.length > FILTER_SEARCH_THRESHOLD;
  const searchBox = withSearch
    ? `<input type="search" class="filter-search" id="${id}-search"
              placeholder="Search ${esc(f.label.toLowerCase())}..."
              aria-label="Search ${esc(f.label)} options" autocomplete="off" />`
    : "";

  return `
    <div class="filter-dd" data-field="${esc(f.key)}">
      <button type="button" class="filter-trigger" id="${id}-btn"
              aria-haspopup="true" aria-expanded="false" aria-controls="${id}-pop">
        <span class="filter-trigger-label">${esc(f.label)}</span><span class="filter-caret">&#9662;</span>
      </button>
      <div class="filter-pop" id="${id}-pop" role="group" aria-label="${esc(f.label)} filter" hidden>
        <div class="filter-pop-head">
          <span class="filter-pop-title">${esc(f.label)}</span>
          <span class="filter-pop-count" id="${id}-count"></span>
        </div>
        ${searchBox}
        <div class="filter-pop-list">
          ${f.options
            .map(
              (o) => `<label class="filter-opt" title="${esc(o.label)}" data-search="${esc(o.label.toLowerCase())}">
                        <input type="checkbox" data-field="${esc(f.key)}" value="${esc(o.value)}" ${sel.has(o.value) ? "checked" : ""} />
                        <span class="filter-opt-label">${esc(o.label)}</span>
                      </label>`
            )
            .join("")}
        </div>
        <p class="filter-pop-empty empty" hidden>No matching options.</p>
        <div class="filter-pop-actions">
          <button type="button" class="secondary small" data-act="all">Select all</button>
          <button type="button" class="secondary small" data-act="none">Clear</button>
        </div>
      </div>
    </div>`;
}

// filterSearchApply hides option rows that don't match the search term.
// It only ever changes row VISIBILITY -- never a checkbox's checked state
// and never the selection set -- so an option selected earlier stays
// selected while hidden, and reappears still ticked when the term is
// cleared. That separation is what makes "search then select more"
// behave the way an investigator expects.
function filterSearchApply(dd) {
  const input = dd.querySelector(".filter-search");
  const term = input ? input.value.trim().toLowerCase() : "";
  let visible = 0;
  dd.querySelectorAll(".filter-opt").forEach((opt) => {
    const match = !term || opt.dataset.search.includes(term);
    opt.hidden = !match;
    if (match) visible++;
  });
  const empty = dd.querySelector(".filter-pop-empty");
  if (empty) empty.hidden = visible !== 0;
}

// The date range is entered through native date/time inputs, kept inside
// a compact popover instead of stretched across the bar as four
// full-width rows.
//
// The header states ONE zone, because since Phase 14 there is only one:
// the bounds typed here are read as wall-clock readings in the display
// timezone (readDateTime -> wallTimeToInstant), which is the same zone
// every timestamp in the table is rendered in. Previously the inputs
// were read in the browser's zone while the table showed another, and
// the popover had to explain the mismatch rather than not have one.
function renderDatePopover(prefix) {
  return `
    <div class="filter-pop filter-pop-date" id="${prefix}-f-date-pop" role="dialog" aria-label="Date range filter" hidden>
      <div class="filter-pop-head">
        <span class="filter-pop-title">Date range</span>
      </div>
      <p class="filter-tz-note small muted">
        Entered and displayed in <strong>${esc(displayTimezone)}</strong> (${esc(tzLabel())}),
        the same zone as every timestamp shown.
      </p>
      <div class="filter-date-row">
        <label for="${prefix}-f-from-d">From</label>
        <div class="row" style="gap:var(--space-2)">
          <input type="date" id="${prefix}-f-from-d" class="filter-date-input" />
          <input type="time" id="${prefix}-f-from-t" class="filter-time-input" aria-label="From time" step="1" />
        </div>
      </div>
      <div class="filter-date-row">
        <label for="${prefix}-f-to-d">To</label>
        <div class="row" style="gap:var(--space-2)">
          <input type="date" id="${prefix}-f-to-d" class="filter-date-input" />
          <input type="time" id="${prefix}-f-to-t" class="filter-time-input" aria-label="To time" step="1" />
        </div>
      </div>
      <div class="filter-pop-actions">
        <button type="button" class="secondary small" data-act="clear-date">Clear</button>
        <button type="button" class="small" data-act="apply-date">Apply</button>
      </div>
    </div>`;
}

// fmtFilterDate renders a bound compactly for the trigger label, e.g.
// "Jan 15, 09:00". Uses the same local-time reading the input itself
// shows (see readFilterBar's note on bound parsing).
function fmtFilterDate(d) {
  // Rendered in the DISPLAY timezone, matching how the bound was
  // entered and how the table below shows its timestamps. Using the
  // browser's zone here (as this did before Phase 14) put a chip on
  // screen that disagreed with both.
  //
  // SECONDS are always shown. The filter resolves to second precision,
  // so a chip reading "18:17 → 18:17" described a one-second range and a
  // whole-minute range identically -- and the chip is the only place an
  // analyst can see what a collapsed popover is still filtering by.
  const g = tzParts(d, { ...TZ_WALL_OPTS, month: "short" });
  return `${g("month")} ${Number(g("day"))}, ${g("hour")}:${g("minute")}:${g("second")}`;
}

// dateRangeLabel names the zone the bounds are expressed in. It is shown
// always, not only when it differs from UTC: a range with no zone on it
// is exactly the thing that gets misread, and "Apr 29, 00:00" means two
// different windows depending on an answer the chip would otherwise
// leave to the reader.
function dateRangeLabel(state) {
  const tz = ` (${tzLabel()})`;
  if (state.from && state.to) return `Date: ${fmtFilterDate(state.from)} → ${fmtFilterDate(state.to)}${tz}`;
  if (state.from) return `Date: From ${fmtFilterDate(state.from)}${tz}`;
  if (state.to) return `Date: Until ${fmtFilterDate(state.to)}${tz}`;
  return "Date range";
}

// refreshFilterBar re-paints every trigger label and the chip row from
// the single state object, then calls onChange. Only text/ chips are
// rewritten -- the dropdown checkboxes are left in the DOM as-is, so an
// open popover doesn't close or lose scroll while the investigator is
// still ticking boxes.
function refreshFilterBar(prefix, onChange) {
  const state = filterStates.get(prefix);
  if (!state) return;

  for (const f of state.fields) {
    const btn = document.getElementById(`${prefix}-f-${f.key}-btn`);
    if (!btn) continue;
    const sel = state.sel[f.key];
    const labelEl = btn.querySelector(".filter-trigger-label");

    // "3 of 12 selected" inside the popover -- the context the compact
    // trigger label deliberately can't carry.
    const countEl = document.getElementById(`${prefix}-f-${f.key}-count`);
    if (countEl) countEl.textContent = sel.size ? `${sel.size} of ${f.options.length} selected` : `${f.options.length} available`;
    if (sel.size === 0) {
      labelEl.textContent = f.label;
      btn.classList.remove("active");
      btn.title = "";
    } else if (sel.size === 1) {
      const only = f.options.find((o) => sel.has(o.value));
      labelEl.textContent = `${f.label}: ${only ? only.label : ""}`;
      btn.classList.add("active");
      btn.title = only ? only.label : "";
    } else {
      labelEl.textContent = `${f.label}: ${sel.size} selected`;
      btn.classList.add("active");
      btn.title = f.options.filter((o) => sel.has(o.value)).map((o) => o.label).join(", ");
    }
  }

  if (state.timeRange) {
    const dbtn = document.getElementById(`${prefix}-f-date-btn`);
    if (dbtn) {
      dbtn.querySelector(".filter-trigger-label").textContent = dateRangeLabel(state);
      dbtn.classList.toggle("active", !!(state.from || state.to));
    }
  }

  renderFilterChips(prefix);
  if (onChange) onChange();
}

// Active filters, each individually removable. Rendered into a host row
// whose height is reserved by CSS (.filter-chips-host) so chips
// appearing or disappearing never shift the table below them.
function renderFilterChips(prefix) {
  const state = filterStates.get(prefix);
  const host = document.getElementById(`${prefix}-filter-chips`);
  if (!state || !host) return;

  const chips = [];
  for (const f of state.fields) {
    for (const o of f.options) {
      if (state.sel[f.key].has(o.value)) {
        chips.push(`<button type="button" class="filter-chip" data-field="${esc(f.key)}" data-value="${esc(o.value)}"
                      title="Remove ${esc(f.label)} filter: ${esc(o.label)}"
                      aria-label="Remove ${esc(f.label)} filter ${esc(o.label)}">
                      <span class="filter-chip-text">${esc(o.label)}</span><span aria-hidden="true">&times;</span>
                    </button>`);
      }
    }
  }
  if (state.from || state.to) {
    chips.push(`<button type="button" class="filter-chip" data-field="__date"
                  title="Remove date range filter" aria-label="Remove date range filter">
                  <span class="filter-chip-text">${esc(dateRangeLabel(state))}</span><span aria-hidden="true">&times;</span>
                </button>`);
  }
  if ((state.q || "").trim()) {
    chips.push(`<button type="button" class="filter-chip" data-field="__search"
                  title="Clear search" aria-label="Clear search">
                  <span class="filter-chip-text">Search: ${esc(state.q.trim())}</span><span aria-hidden="true">&times;</span>
                </button>`);
  }

  host.innerHTML = chips.length
    ? `<span class="filter-chips-label muted small">Active filters:</span>${chips.join("")}`
    : "";
}

function wireFilterBar(prefix, onChange) {
  const bar = document.getElementById(`${prefix}-filter-bar`);
  const state = filterStates.get(prefix);
  if (!bar || !state) return;

  const closeAll = (except) => {
    bar.querySelectorAll(".filter-pop").forEach((pop) => {
      if (pop === except) return;
      pop.hidden = true;
      const btn = pop.parentElement.querySelector(".filter-trigger");
      if (btn) btn.setAttribute("aria-expanded", "false");
    });
  };

  // Trigger buttons open their own popover and close any other.
  bar.querySelectorAll(".filter-dd").forEach((dd) => {
    const btn = dd.querySelector(".filter-trigger");
    const pop = dd.querySelector(".filter-pop");
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = pop.hidden;
      closeAll(pop);
      pop.hidden = !willOpen;
      btn.setAttribute("aria-expanded", String(willOpen));
      if (!willOpen) return;
      positionFilterPop(dd, pop);
      // Focus goes where typing is most likely to be useful: the search
      // box when there is one, otherwise the first option. Focus is not
      // trapped -- Tab continues out of the popover normally.
      const search = dd.querySelector(".filter-search");
      if (search) {
        search.focus();
        search.select();
      } else {
        const first = dd.querySelector('.filter-opt:not([hidden]) input[type="checkbox"]');
        if (first) first.focus();
      }
    });
  });

  // Type-ahead: filters which options are VISIBLE only (see
  // filterSearchApply) -- selections are untouched.
  bar.querySelectorAll(".filter-search").forEach((input) => {
    const dd = input.closest(".filter-dd");
    input.addEventListener("input", () => filterSearchApply(dd));
    // Keep typing (and the native clear "x") from closing the popover.
    input.addEventListener("click", (e) => e.stopPropagation());
    input.addEventListener("keydown", (e) => {
      if (e.key === "Escape") return; // let the bar-level Escape handler close it
      e.stopPropagation();
    });
  });

  // Checkbox toggles write straight into the shared state.
  bar.querySelectorAll('.filter-pop-list input[type="checkbox"]').forEach((cb) => {
    cb.addEventListener("change", () => {
      const set = state.sel[cb.dataset.field];
      if (cb.checked) set.add(cb.value);
      else set.delete(cb.value);
      refreshFilterBar(prefix, onChange);
    });
  });

  // Per-dropdown Select all / Clear.
  bar.querySelectorAll(".filter-pop .filter-pop-actions [data-act]").forEach((btn) => {
    const act = btn.dataset.act;
    if (act !== "all" && act !== "none") return;
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const dd = btn.closest(".filter-dd");
      const key = dd.dataset.field;
      // Scoped to what the search currently shows: with a term typed,
      // "Select all" means "all of these matches", which is the obvious
      // reading and the useful one. With no term every option is
      // visible, so this is a plain select-all/clear.
      const rows = Array.from(dd.querySelectorAll(".filter-opt")).filter((r) => !r.hidden);
      rows.forEach((row) => {
        const cb = row.querySelector('input[type="checkbox"]');
        cb.checked = act === "all";
        if (act === "all") state.sel[key].add(cb.value);
        else state.sel[key].delete(cb.value);
      });
      refreshFilterBar(prefix, onChange);
    });
  });

  // Date popover Apply / Clear.
  const dateDD = bar.querySelector('.filter-dd[data-field="__date"]');
  if (dateDD) {
    // Restore any previously-applied range into the inputs, so a bar
    // re-rendered by a tab switch shows the range it's actually applying.
    ["from-d", "from-t", "to-d", "to-t"].forEach((s) => {
      const el = document.getElementById(`${prefix}-f-${s}`);
      if (el && state.raw[s]) el.value = state.raw[s];
    });

    dateDD.querySelector('[data-act="apply-date"]').addEventListener("click", (e) => {
      e.stopPropagation();
      const old = state.raw;
      state.raw = {};
      ["from-d", "from-t", "to-d", "to-t"].forEach((s) => {
        const el = document.getElementById(`${prefix}-f-${s}`);
        state.raw[s] = el ? el.value : "";
      });
      // A displayed wall time can name two instants when clocks go back.
      // Reapplying an unchanged Timeline bound must keep the original instant.
      for (const side of ["from", "to"]) {
        if (prefix === "tl" && ["d", "t"].every(k => old[`${side}-${k}`] === state.raw[`${side}-${k}`])) continue;
        state[side] = readDateTime(prefix, side);
      }
      dateDD.querySelector(".filter-pop").hidden = true;
      dateDD.querySelector(".filter-trigger").setAttribute("aria-expanded", "false");
      if (prefix === "tl") dateDD.querySelector(".filter-trigger").focus();
      refreshFilterBar(prefix, onChange);
    });
    dateDD.querySelector('[data-act="clear-date"]').addEventListener("click", (e) => {
      e.stopPropagation();
      ["from-d", "from-t", "to-d", "to-t"].forEach((s) => {
        const el = document.getElementById(`${prefix}-f-${s}`);
        if (el) el.value = "";
        state.raw[s] = "";
      });
      state.from = null;
      state.to = null;
      refreshFilterBar(prefix, onChange);
    });
    // Keep clicks inside the date popover from bubbling to the
    // close-on-outside-click handler below.
    dateDD.querySelector(".filter-pop").addEventListener("click", (e) => e.stopPropagation());
  }

  // Chips remove exactly one selection (or the whole date range).
  document.getElementById(`${prefix}-filter-chips`).addEventListener("click", (e) => {
    const chip = e.target.closest(".filter-chip");
    if (!chip) return;
    if (prefix === "tl") {
      const field = chip.dataset.field;
      const trigger = field === "__search" ? "tl-f-q" : `tl-f-${field === "__date" ? "date" : field}-btn`;
      const target = document.getElementById(trigger);
      (target?.offsetWidth ? target : document.getElementById("tl-more")).focus();
    }
    if (chip.dataset.field === "__search") {
      state.q = "";
      const q = document.getElementById(`${prefix}-f-q`);
      if (q) q.value = "";
      refreshFilterBar(prefix, onChange);
      return;
    }
    if (chip.dataset.field === "__date") {
      ["from-d", "from-t", "to-d", "to-t"].forEach((s) => {
        const el = document.getElementById(`${prefix}-f-${s}`);
        if (el) el.value = "";
        state.raw[s] = "";
      });
      state.from = null;
      state.to = null;
    } else {
      state.sel[chip.dataset.field].delete(chip.dataset.value);
      const cb = bar.querySelector(`.filter-pop-list input[data-field="${CSS.escape(chip.dataset.field)}"][value="${CSS.escape(chip.dataset.value)}"]`);
      if (cb) cb.checked = false;
    }
    refreshFilterBar(prefix, onChange);
  });

  // The debounce keeps a keystroke from costing a full re-render -- and,
  // for a server-driven bar like the forensic timeline, a full request.
  // Its length comes from the bar's own config (searchDebounceMs) rather
  // than being fixed here, because those two costs are not comparable.
  const qInput = document.getElementById(`${prefix}-f-q`);
  if (qInput) {
    let timer = null;
    qInput.addEventListener("input", () => {
      state.q = qInput.value;
      clearTimeout(timer);
      timer = setTimeout(() => refreshFilterBar(prefix, onChange), state.searchDebounceMs);
    });
  }

  // Changing WHICH field is searched re-runs the search immediately: the
  // analyst has already typed the term and is telling us where to look.
  const qField = document.getElementById(`${prefix}-f-qfield`);
  if (qField) {
    qField.addEventListener("change", () => {
      state.qField = qField.value;
      refreshFilterBar(prefix, onChange);
    });
  }

  document.getElementById(`${prefix}-f-clear`).addEventListener("click", () => {
    state.fields.forEach((f) => state.sel[f.key].clear());
    state.from = null;
    state.to = null;
    state.raw = {};
    state.q = "";
    state.qField = "";
    const q = document.getElementById(`${prefix}-f-q`);
    if (q) q.value = "";
    const qf = document.getElementById(`${prefix}-f-qfield`);
    if (qf) qf.value = "";

    // Some screens own a search box OUTSIDE the filter bar -- the
    // evidence triage screen's #ev-search sits next to the bar rather
    // than inside it, because it drives a server-side query rather than
    // the bar's own client-side matching.
    //
    // "Clear all" cleared only the in-bar input, so a search-only filter
    // survived the button that says it clears everything: the chips
    // disappeared while the result set stayed narrowed, with no visible
    // cause. Clearing by the same prefix convention keeps one control
    // responsible for the whole filter state.
    const screenSearch = document.getElementById(`${prefix}-search`);
    if (screenSearch) screenSearch.value = "";
    bar.querySelectorAll('input[type="checkbox"]').forEach((cb) => (cb.checked = false));
    bar.querySelectorAll('input[type="date"], input[type="time"]').forEach((el) => (el.value = ""));
    closeAll(null);
    refreshFilterBar(prefix, onChange);
  });

  // Keeping the popover open while ticking boxes is the point of the
  // stopPropagation here -- only clicks outside any popover dismiss.
  bar.querySelectorAll(".filter-pop-list").forEach((list) => list.addEventListener("click", (e) => e.stopPropagation()));
  document.addEventListener("click", () => closeAll(null));
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    const open = bar.querySelector(".filter-pop:not([hidden])");
    if (!open) return;
    closeAll(null);
    const btn = open.parentElement.querySelector(".filter-trigger");
    if (btn) btn.focus();
  });

  refreshFilterBar(prefix, null);
}

// positionFilterPop flips a popover to right-aligned when opening it
// left-aligned would push it past the viewport edge, so a dropdown near
// the right of the bar stays fully visible instead of being clipped.
function positionFilterPop(dd, pop) {
  pop.classList.remove("align-right");
  const r = pop.getBoundingClientRect();
  if (r.right > window.innerWidth - 8) pop.classList.add("align-right");
}

// readDateTime combines the date + time inputs of one bound into a Date,
// or null if no date was given (a time alone has nothing to anchor to).
// An empty time defaults to 00:00:00 for `from` and 23:59:59 for `to`,
// so picking whole days does the obviously-intended thing.
function readDateTime(prefix, which) {
  const d = (document.getElementById(`${prefix}-f-${which}-d`) || {}).value || "";
  const t = (document.getElementById(`${prefix}-f-${which}-t`) || {}).value || "";
  if (!d) return null;

  const [yy, mm, dd] = d.split("-").map(Number);
  if (!yy || !mm || !dd) return null;

  // The bound is read as a wall-clock reading in the DISPLAY timezone,
  // not in the browser's -- see wallTimeToInstant for why that
  // distinction is a correctness matter and not a nicety. The value
  // returned is still a plain instant, so every comparison downstream is
  // instant-against-instant.
  //
  // A `to` bound is extended to the END of whatever unit the analyst
  // actually specified. Stored event times carry sub-second precision,
  // so a range written [18:17:38, 18:17:38] and taken literally is one
  // nanosecond wide and excludes an event at 18:17:38.900891 -- the
  // range names the second the event is in, and returns nothing. The
  // rule is uniform: no time given means the whole day, HH:MM means
  // that whole minute, HH:MM:SS means that whole second.
  const isEnd = which === "to";
  if (!t) {
    const start = wallTimeToInstant(yy, mm, dd, 0, 0, 0);
    if (isNaN(start.getTime())) return null;
    return isEnd ? endOfUnit(start, 24 * 3600 * 1000) : start;
  }

  const parts = t.split(":");
  const hh = Number(parts[0]);
  const mi = Number(parts[1]);
  const hasSeconds = parts.length > 2 && parts[2] !== "";
  const ss = hasSeconds ? Number(parts[2]) : 0;
  if (Number.isNaN(hh) || Number.isNaN(mi) || Number.isNaN(ss)) return null;

  const at = wallTimeToInstant(yy, mm, dd, hh, mi, ss);
  if (isNaN(at.getTime())) return null;
  if (!isEnd) return at;
  return endOfUnit(at, hasSeconds ? 1000 : 60 * 1000);
}

// endOfUnit returns the last representable instant of a unit beginning
// at start. One millisecond short of the next unit, because a JS Date
// cannot hold anything finer -- the backend widens its own bounds to the
// nanosecond, and this bound is sent as an instant, so the millisecond
// granularity here only ever affects the client-side Findings filter,
// where finding timestamps are second-resolution anyway.
function endOfUnit(start, widthMs) {
  return new Date(start.getTime() + widthMs - 1);
}

// readFilterBar returns the live state object for prefix. Fields this
// tab didn't configure are absent, and their predicates (selMatches /
// selMatchesAny) treat that as "no filter", so an unconfigured field is
// a no-op exactly as before.
//
// Time bounds keep the original semantics: the value is read in the
// browser's local time zone and compared against each record's own
// absolute timestamp. That comparison is instant-against-instant and is
// intentionally unchanged from the previous datetime-local controls.
function readFilterBar(prefix) {
  const state = filterStates.get(prefix);
  if (!state) return { from: null, to: null };
  return {
    ...state.sel,
    from: state.from,
    to: state.to,
    q: (state.q || "").trim().toLowerCase(),
    // qRaw preserves the analyst's own casing. Server-side search is
    // case-insensitive in the database, so lowercasing before sending
    // would only throw away what they typed -- which matters when the
    // term is echoed back in a chip or an empty-state message.
    qRaw: (state.q || "").trim(),
    qField: state.qField || "",
  };
}

// ---------------- Long-value rendering (findings UI fix) ----------------
//
// Long values (a base64-encoded PowerShell command, in particular) must
// never be allowed to force a container wider than its layout -- see
// the .finding-desc / .detail-cell CSS rules (overflow-wrap) -- and a
// value long enough to hurt readability is truncated with an expandable
// "Show full value" + Copy affordance, never silently cut off with no
// way to see the rest.

let cellIdCounter = 0;

// detailCell renders a table-cell-safe value. EVERY non-empty value
// gets a Copy button, whatever its length: the Detail column is the
// column an analyst pastes into a report, and a short browser URL or a
// deleted file's original path is no less worth copying than a long
// PowerShell command line. Only the truncation toggle is conditional,
// because only a truncated value has anything to reveal.
//
// The two controls are independent. "Show full" changes what is
// DISPLAYED; Copy always copies the complete original value, which is
// carried on the button in data-copy and is never read back out of the
// rendered text -- that text may be the truncated form ending in an
// ellipsis, and copying it would silently hand the analyst a value that
// is not the one on the event.
const DETAIL_TRUNCATE_AT = 100;

function detailCell(value, opts) {
  if (value === null || value === undefined) return "";
  const str = String(value);
  if (str === "") return "";

  // truncateAt is overridable so a value that should be shown shorter
  // than a timeline cell -- a credential hash in the evidence panel --
  // reuses this one Copy implementation instead of growing a second.
  const at = (opts && opts.truncateAt) || DETAIL_TRUNCATE_AT;
  const revealLabel = (opts && opts.revealLabel) || "Show full";
  const long = str.length > at;
  const short = str.slice(0, at);
  const id = `detail-${++cellIdCounter}`;
  // A short value keeps its controls on the same line so a dense
  // timeline does not double in height; a long one stacks them under
  // the wrapped text.
  const layout = long ? "detail-cell-long" : "detail-cell-inline";
  const toggle = long
    ? `<button type="button" class="secondary small detail-toggle-btn" data-target="${id}" data-full="${esc(str)}" data-short="${esc(short)}&hellip;" data-label="${esc(revealLabel)}">${esc(revealLabel)}</button>`
    : "";
  return `
    <div class="detail-cell ${layout}">
      <span id="${id}" class="detail-text${long ? " truncated" : ""}">${long ? esc(short) + "&hellip;" : esc(str)}</span>
      <div class="detail-actions">
        ${toggle}
        <button type="button" class="secondary small detail-copy-btn" data-copy="${esc(str)}" title="Copy the full value">Copy</button>
      </div>
    </div>`;
}

// wireDetailCells attaches the show-full/copy handlers for every
// detailCell rendered under root. Safe to call repeatedly.
function wireDetailCells(root) {
  root.querySelectorAll(".detail-toggle-btn").forEach((btn) => {
    if (btn.dataset.wired) return;
    btn.dataset.wired = "1";
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const target = document.getElementById(btn.dataset.target);
      if (!target) return;
      const expanded = target.classList.toggle("truncated") === false;
      if (expanded) {
        target.textContent = btn.dataset.full;
        btn.textContent = "Show less";
      } else {
        // textContent, not innerHTML: the attribute value has already
        // been decoded by the HTML parser, so re-parsing it would
        // reinterpret any "&" the value legitimately contains.
        target.textContent = btn.dataset.short;
        btn.textContent = btn.dataset.label || "Show full";
      }
    });
  });
  root.querySelectorAll(".detail-copy-btn").forEach((btn) => {
    if (btn.dataset.wired) return;
    btn.dataset.wired = "1";
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      // data-copy, never the cell's text: the cell may be showing the
      // truncated form, and the toggle's state must not change what a
      // copy produces.
      flashCopyState(btn, await copyText(btn.dataset.copy));
    });
  });
}

// eventDetailValue picks the most relevant single field to show for an
// event in a "Detail" column.
function eventDetailValue(e) {
  // For web evidence the URL is the detail -- a browser-cache row whose
  // detail read "0a1b2c3d_0" would name the cache file on disk rather
  // than the resource that was cached. A shortcut is the same shape of
  // problem: the row exists to say which TARGET was referenced, not
  // which .lnk file recorded it.
  const url = e.extra && e.extra.url;
  const target = e.extra && e.extra.target_path;

  // The same argument covers the two artifacts a registry hive yields
  // (Phase 15). A UserAssist row exists to say WHICH ITEM the shell
  // launched, and a ShellBag row to say WHICH LOCATION Explorer
  // recorded -- not to repeat the registry key both happen to live
  // under, which is nearly identical on every row and pushes the one
  // distinguishing value off the end of the cell. The key is still on
  // the event, and the detail view still shows it.
  const extra = e.extra || {};
  const shellItem = extra.reconstructed_path;
  const launched = extra.resolved_path || extra.decoded_name;

  // Phase 16 extends the same rule to the application and MRU
  // artifacts. Every one of them lives under a registry key that is
  // nearly identical on every row of its kind, so falling through to
  // registry_path filled the column with
  // "HKCU\Software\...\Explorer\RecentDocs" repeated down the page
  // while the value that actually distinguishes the rows was not shown.
  //
  // Selected by artifact_class rather than by reordering the fallbacks,
  // so the detail shown for every OTHER kind of event -- a registry Run
  // key in particular, where the key itself is the point -- is
  // unchanged.
  const p16 = {
    amcache: extra.application_path || extra.application_name,
    activities_cache: extra.display_text || extra.content_uri,
    recent_docs: e.file_path,
    muicache: extra.display_name || e.file_path,
    typed_paths: e.file_path,
    opensave_mru: e.file_path,
    // Phase 18. The account is what distinguishes one SAM row from the
    // next; the registry key differs only in the RID and would fill the
    // column with HKLM\SAM\Domains\Account\Users repeated down the page.
    //
    // The NTLM hash is deliberately NOT here. The Detail column is
    // rendered into every timeline row, is what the Copy button beside
    // it copies by default, and is the column an analyst screenshots.
    // Credential material belongs in the event's own detail view, where
    // it has its own labelled field and its own Copy control.
    sam_account: extra.account_name
      ? `${extra.account_name} (RID ${extra.rid})`
      : `RID ${extra.rid || "?"}`,
    // Phase 20. The endpoint is the whole point of a FileZilla row --
    // which host, over what, as whom. Falling through would have shown
    // the source filename, identical on every entry in the file.
    filezilla_server_entry: filezillaDetail(extra),
    // An image row is identified by its file; a GPS row by the position
    // it carries, which is the one value an analyst is scanning for.
    image_metadata: e.file_path,
    image_gps: extra.gps_coordinates
      ? `${extra.gps_coordinates}${extra.country ? ` (${extra.country})` : ""} - ${e.file_path || ""}`.trim()
      : e.file_path,
  }[extra.artifact_class];

  const cloudOrAppleDetail =
    (extra.verb && extra.resource
      ? `${extra.verb} ${extra.resource}${extra.object_name ? "/" + extra.object_name : ""}`
      : "") ||
    (extra.service && extra.client ? `${extra.service} -> ${extra.client}` : "") ||
    extra.event_name ||
    extra.operation ||
    extra.method_name ||
    extra.finding_type ||
    extra.label ||
    (extra.stream_name && extra.bundle_id ? `${extra.stream_name}: ${extra.bundle_id}` : "") ||
    extra.data_url ||
    extra.message;

  const usnDetail =
    e.artifact_type === "ntfs_usnjrnl" && e.file_path
      ? `${e.file_path}${extra.usn_reason_flags || extra.reason_flags ? ` [${extra.usn_reason_flags || extra.reason_flags}]` : ""}`
      : "";

  return e.command_line || shellItem || launched || p16 || usnDetail ||
    e.registry_path || url || target || cloudOrAppleDetail || e.file_path || e.network_dest || "";
}

// filezillaDetail renders a FileZilla entry as the connection it
// describes. The password is not part of it and never can be: the field
// does not exist on the event -- see internal/filezilla.
function filezillaDetail(extra) {
  const host = extra.server_ipv4 || extra.server_ipv6 || extra.server_hostname || extra.server_host;
  if (!host) return "";
  const proto = extra.protocol && extra.protocol !== "unrecognized" ? extra.protocol : "";
  const port = extra.server_port ? `:${extra.server_port}` : "";
  const user = extra.server_username ? ` as ${extra.server_username}` : "";
  return `${proto ? proto + " " : ""}${host}${port}${user}`;
}


// ---------------- Photo Map (Phase 21) ----------------
//
// A map of the images in this case whose EXIF recorded a coordinate.
//
// # It shows evidence, and says which part is which
//
// A marker's POSITION is observed: the latitude and longitude the image
// itself carries. Its COUNTRY is derived -- an offline point-in-polygon
// test Tracefall performed against a bundled boundary dataset, not
// something the camera wrote. Every card and the lightbox header keep
// the two apart, because a country name rendered beside a pin is exactly
// the value an analyst will otherwise assume came out of the file.
//
// # It creates nothing
//
// Every marker IS an existing image_gps event. The map neither parses an
// image nor derives a coordinate; it reads back what the EXIF parser
// already produced, which is why "View timeline event" can go straight
// to the same event rather than to a copy of it.
//
// # Why the map is drawn here rather than fetched
//
// The basemap is country outlines from the dataset already compiled into
// the binary, drawn to a canvas. No tile server, no API key, no network
// request -- and no third party learns which coordinates are being
// investigated, which a tile request would disclose one tile at a time.
// The trade is that this is a plain political outline rather than
// streets and terrain; for placing a photograph in a country and
// verifying a coordinate, that is what is needed.

const GEO_MAP_MIN_ZOOM = 0;
const GEO_MAP_MAX_ZOOM = 12;
// Screen-space cell size for clustering. Markers are ~64px, so a cell
// this size means two markers cluster exactly when they would overlap.
const GEO_CLUSTER_CELL_PX = 76;

// geoState holds the current map view and dataset. Module-level so
// switching tabs and returning does not refetch the basemap, which is
// the largest payload the UI ever requests.
const geoState = {
  caseId: null,
  photos: [],
  result: null,
  basemap: null,
  // View: the world-pixel centre and integer-ish zoom. Fractional zoom
  // is allowed so wheel zooming is smooth.
  zoom: 2,
  centerLon: 0,
  centerLat: 20,
  sort: "time",
  filters: { country: "", collection: "", filename: "", from: "", to: "" },
  selected: null,
  dragging: null,
};

// --- Web Mercator ---
//
// The standard projection for slippy maps, used here so the drawn
// outlines and the markers share one coordinate system. Latitude is
// clamped to the Mercator limit rather than allowed to run to infinity
// at the poles.
const GEO_MERCATOR_MAX_LAT = 85.05112878;

function geoWorldSize(zoom) {
  return 256 * Math.pow(2, zoom);
}

function geoLonToX(lon, zoom) {
  return ((lon + 180) / 360) * geoWorldSize(zoom);
}

function geoLatToY(lat, zoom) {
  const clamped = Math.max(-GEO_MERCATOR_MAX_LAT, Math.min(GEO_MERCATOR_MAX_LAT, lat));
  const rad = (clamped * Math.PI) / 180;
  const y = Math.log(Math.tan(Math.PI / 4 + rad / 2));
  return (1 - y / Math.PI) / 2 * geoWorldSize(zoom);
}

function geoXToLon(x, zoom) {
  return (x / geoWorldSize(zoom)) * 360 - 180;
}

function geoYToLat(y, zoom) {
  const n = Math.PI * (1 - (2 * y) / geoWorldSize(zoom));
  return (180 / Math.PI) * Math.atan(Math.sinh(n));
}

// Canvas and marker offsets are local CSS pixels; pointer coordinates are viewport pixels.
function geoMapRect(el) {
  const rect = el.getBoundingClientRect();
  const scale = el.currentCSSZoom || 1;
  return { width: rect.width / scale, height: rect.height / scale, left: rect.left, top: rect.top, scale };
}

function geoViewport(el) {
  const rect = geoMapRect(el);
  const cx = geoLonToX(geoState.centerLon, geoState.zoom);
  const cy = geoLatToY(geoState.centerLat, geoState.zoom);
  return {
    width: rect.width,
    height: rect.height,
    originX: cx - rect.width / 2,
    originY: cy - rect.height / 2,
    toScreen(lon, lat) {
      return {
        x: geoLonToX(lon, geoState.zoom) - this.originX,
        y: geoLatToY(lat, geoState.zoom) - this.originY,
      };
    },
  };
}

// currentCaseId reads the case out of the current route, for the few
// places that build a cross-view link without having been handed one.
function currentCaseId() {
  return (window.location.hash.match(/^#\/cases\/([^/?]+)/) || [])[1] || "";
}

// geoFocusEvent is set by a "View on map" link so the map, once it
// loads, selects and centres the photo the analyst came from.
let geoFocusEvent = null;

document.addEventListener("click", (e) => {
  const link = e.target.closest("a[data-geo-focus]");
  if (link) geoFocusEvent = link.dataset.geoFocus || null;
});

// geoAfterLayout runs fn once the browser has had a chance to lay the
// page out.
//
// requestAnimationFrame alone is not enough: a frame callback does not
// fire while the tab is not being composited (backgrounded, or a
// non-visible embedded view), and the map then sat unrendered with a
// default 300x150 canvas until the tab was looked at again. A timeout
// still fires there, so whichever mechanism runs first wins and the
// other becomes a no-op.
function geoAfterLayout(fn) {
  let done = false;
  const run = () => {
    if (done) return;
    done = true;
    fn();
  };
  requestAnimationFrame(run);
  setTimeout(run, 0);
}

// ---------------- Tab ----------------

async function renderGeoMapTab(content, caseId) {
  content.innerHTML = `<p class="empty">Loading photo map...</p>`;

  if (geoState.caseId !== caseId) {
    geoState.caseId = caseId;
    geoState.filters = { country: "", collection: "", filename: "", from: "", to: "" };
    geoState.selected = null;
    geoState.zoom = 2;
    geoState.centerLon = 0;
    geoState.centerLat = 20;
    geoState.hasFitted = false;
  }

  let result;
  try {
    // The basemap is fetched once per session and reused: it is world
    // geography, identical for every case.
    const [photos, basemap] = await Promise.all([
      api(`/cases/${caseId}/geo/photos${geoQueryString()}`),
      geoState.basemap ? Promise.resolve(geoState.basemap) : api(`/geo/basemap`),
    ]);
    geoState.basemap = basemap;
    result = photos;
  } catch (e) {
    content.innerHTML = errorBox(e);
    return;
  }

  if (!content.isConnected) return;
  geoState.result = result;
  geoState.photos = result.photos || [];
  geoState.selected = geoState.photos.find((p) => p.event_id === geoState.selected?.event_id) || null;

  content.innerHTML = geoMapShell(result);
  wireGeoMap(content, caseId);
  geoRenderSide(content);

  // Fit and first paint after layout: both measure the map element, and
  // measuring it in the same turn that created it can read a width the
  // grid has not resolved yet.
  geoAfterLayout(() => {
    if (!content.isConnected) return;
    const live = content.querySelector(".geo-wrap");
    if (!live) return;
    if (geoState.photos.length > 0 && !geoState.hasFitted) {
      geoFitToPhotos(live);
      geoState.hasFitted = true;
    }

    // Arrived from a Timeline event's "View on map": select that exact
    // photo rather than leaving the analyst to find it again.
    if (geoFocusEvent) {
      const target = geoFocusEvent;
      geoFocusEvent = null;
      if (geoState.photos.some((p) => p.event_id === target)) {
        geoState.zoom = Math.max(geoState.zoom, 5);
        geoSelect(live, target, { center: true });
        return;
      }
    }
    geoRender(live);
  });


}

function geoQueryString() {
  const f = geoState.filters;
  const q = new URLSearchParams();
  if (f.country) q.set("country", f.country);
  if (f.collection) q.set("collection_id", f.collection);
  if (f.filename) q.set("filename", f.filename);
  if (f.from) q.set("from", f.from);
  if (f.to) q.set("to", f.to);
  const s = q.toString();
  return s ? `?${s}` : "";
}

function geoMapShell(result) {
  const total = result.total || 0;
  const withoutGPS = result.images_without_gps || 0;

  // The empty state must never be an empty map: a map with no markers
  // and no explanation reads as "nothing was found here", which is a
  // different claim from "no image in this case carries a coordinate".
  if (total === 0 && !geoAnyFilterActive()) {
    return `
      <section class="geo-wrap">
        ${geoIntro(result)}
        <div class="empty-panel">
          <h3>No geolocated photos found in this case.</h3>
          <p>No image in this case's imported evidence carries a usable EXIF GPS coordinate.</p>
          ${
            withoutGPS > 0
              ? `<p>${withoutGPS} image artifact${withoutGPS === 1 ? "" : "s"} ${
                  withoutGPS === 1 ? "was" : "were"
                } found and parsed, but ${
                  withoutGPS === 1 ? "it records" : "they record"
                } no coordinate. ${
                  withoutGPS === 1 ? "It is" : "They are"
                } in the Evidence and Timeline views; nothing is placed on the map at a guessed position.</p>`
              : ""
          }
        </div>
      </section>`;
  }

  return `
    <section class="geo-wrap">
      ${geoIntro(result)}
      ${geoFilterBar(result)}
      <div class="geo-legend" id="geo-legend">
        <span>Pin: stored GPS</span><span>Number: grouped photos</span><span>✓ Selected photo</span>
        <span>Country: derived offline</span>
      </div>
      <div class="geo-layout">
        <div class="geo-map" id="geo-map" tabindex="0" role="application"
             aria-label="Map of photographs with EXIF GPS coordinates" aria-describedby="geo-legend">
          <canvas id="geo-canvas"></canvas>
          <div class="geo-markers" id="geo-markers"></div>
          <div class="geo-controls">
            <button type="button" class="geo-btn" id="geo-zoom-in" aria-label="Zoom in">+</button>
            <button type="button" class="geo-btn" id="geo-zoom-out" aria-label="Zoom out">&minus;</button>
            <button type="button" class="geo-btn geo-btn-wide" id="geo-fit">Fit</button>
          </div>
          <div class="geo-attrib" id="geo-attrib"></div>
        </div>
        <aside class="geo-side" id="geo-side"></aside>
      </div>
    </section>`;
}

function geoIntro(result) {
  const total = result.total || 0;
  const withoutGPS = result.images_without_gps || 0;
  return `
    <div class="geo-intro">
      <h2>Photo Map</h2>
      <p class="geo-lede">
        ${total} image${total === 1 ? "" : "s"} with an EXIF GPS coordinate${
          withoutGPS > 0
            ? ` &middot; ${withoutGPS} image${withoutGPS === 1 ? "" : "s"} in this case record${
                withoutGPS === 1 ? "s" : ""
              } no coordinate and ${withoutGPS === 1 ? "is" : "are"} not shown`
            : ""
        }
      </p>
      <p class="geo-note">${esc(result.note || "")}</p>
    </div>`;
}

function geoAnyFilterActive() {
  const f = geoState.filters;
  return Boolean(f.country || f.collection || f.filename || f.from || f.to);
}

function geoFilterBar(result) {
  const countries = result.countries || [];
  const opt = (v, label, sel) =>
    `<option value="${esc(v)}"${sel === v ? " selected" : ""}>${esc(label)}</option>`;
  const f = geoState.filters;

  return `
    <div class="geo-filters">
      <label class="geo-field">
        <span>Country</span>
        <select id="geo-f-country">
          ${opt("", "All countries", f.country)}
          ${countries.map((c) => opt(c, c, f.country)).join("")}
        </select>
      </label>
      <label class="geo-field">
        <span>Filename</span>
        <input type="search" id="geo-f-filename" placeholder="contains..." value="${esc(f.filename)}">
      </label>
      <label class="geo-field">
        <span>From</span>
        <input type="text" id="geo-f-from" placeholder="YYYY-MM-DD" value="${esc(f.from)}">
      </label>
      <label class="geo-field">
        <span>To</span>
        <input type="text" id="geo-f-to" placeholder="YYYY-MM-DD" value="${esc(f.to)}">
      </label>
      <label class="geo-field">
        <span>Sort</span>
        <select id="geo-f-sort">
          ${opt("time", "Chronological", geoState.sort)}
          ${opt("filename", "Filename", geoState.sort)}
          ${opt("country", "Country", geoState.sort)}
        </select>
      </label>
      <button type="button" class="btn-secondary" id="geo-f-clear">Clear</button>
      <span class="geo-gps-only" title="Images without a coordinate are never placed on the map">
        Showing only images with GPS
      </span>
    </div>`;
}

// ---------------- Rendering ----------------

function geoRender(root) {
  const el = root.querySelector("#geo-map");
  if (!el) return;

  // A render is only as good as the measurement behind it. The first
  // one after mounting can land before the grid has resolved its
  // columns, which produced a 2px-wide canvas and markers projected off
  // the left edge -- and, because the markers were then outside a 2px
  // viewport, lazy-loaded thumbnails that never loaded at all.
  //
  // Rather than trust a suspicious rect, retry on the next frame. The
  // ResizeObserver below is the steady-state mechanism; this is what
  // stops a bad first measurement from being baked in before it runs.
  const rect = geoMapRect(el);
  if (rect.width < 50 || rect.height < 50) {
    if (!geoState.pendingFrame) {
      geoState.pendingFrame = true;
      geoAfterLayout(() => {
        geoState.pendingFrame = false;
        const live = document.querySelector(".geo-wrap");
        if (live) geoRender(live);
      });
    }
    return;
  }

  geoDrawBasemap(el);
  geoDrawMarkers(el);
  const attrib = root.querySelector("#geo-attrib");
  if (attrib && geoState.basemap && geoState.basemap.dataset) {
    const d = geoState.basemap.dataset;
    attrib.textContent = `${d.source || "boundaries"} v${d.version || "?"} - drawn offline`;
    attrib.title = geoState.basemap.note || "";
  }
}

// Auto theme changes update CSS immediately; the existing canvas needs repainting.
window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => {
  const map = document.getElementById("geo-map");
  if (map) geoDrawBasemap(map);
});

// geoDrawBasemap paints the country outlines to the canvas.
//
// Canvas rather than SVG or DOM: 1,100 rings is far more path data than
// is comfortable as elements, and it repaints on every pan frame.
function geoDrawBasemap(el) {
  const canvas = el.querySelector("#geo-canvas");
  if (!canvas || !geoState.basemap) return;

  const rect = geoMapRect(el);
  const dpr = window.devicePixelRatio || 1;
  const w = Math.max(1, Math.round(rect.width));
  const h = Math.max(1, Math.round(rect.height));
  if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    canvas.style.width = `${w}px`;
    canvas.style.height = `${h}px`;
  }

  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  const css = getComputedStyle(document.documentElement);
  const sea = css.getPropertyValue("--geo-sea").trim() || "#0f1720";
  const land = css.getPropertyValue("--geo-land").trim() || "#1d2a35";
  const line = css.getPropertyValue("--geo-outline").trim() || "#3a5064";

  ctx.fillStyle = sea;
  ctx.fillRect(0, 0, w, h);

  const vp = geoViewport(el);
  const world = geoWorldSize(geoState.zoom);

  ctx.fillStyle = land;
  ctx.strokeStyle = line;
  ctx.lineWidth = 1;

  for (const ring of geoState.basemap.rings || []) {
    // Two passes, offset by one world width, so a ring is drawn on
    // whichever copy of the world is currently on screen. Without this
    // the map goes blank when panned past the antimeridian.
    for (const shift of [0, -world, world]) {
      let started = false;
      let anyVisible = false;
      ctx.beginPath();
      for (let i = 0; i < ring.length; i += 2) {
        const x = geoLonToX(ring[i], geoState.zoom) - vp.originX + shift;
        const y = geoLatToY(ring[i + 1], geoState.zoom) - vp.originY;
        if (x > -200 && x < w + 200 && y > -200 && y < h + 200) anyVisible = true;
        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
      }
      if (!anyVisible) {
        continue;
      }
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    }
  }
}

// geoCluster groups photos that would overlap on screen into one marker.
//
// A grid in SCREEN space, not in degrees: what matters is whether two
// markers collide at the current zoom, and a degree is a different
// distance at different latitudes.
function geoCluster(el) {
  const vp = geoViewport(el);
  const cells = new Map();

  for (const p of geoState.photos) {
    const pt = vp.toScreen(p.longitude, p.latitude);
    // Off-screen photos are still clustered, so a cluster count is the
    // true count and not "the ones that happened to be visible".
    const key = `${Math.floor(pt.x / GEO_CLUSTER_CELL_PX)}:${Math.floor(pt.y / GEO_CLUSTER_CELL_PX)}`;
    let c = cells.get(key);
    if (!c) {
      c = { photos: [], x: 0, y: 0 };
      cells.set(key, c);
    }
    c.photos.push(p);
    c.x += pt.x;
    c.y += pt.y;
  }

  const out = [];
  for (const c of cells.values()) {
    out.push({
      photos: c.photos,
      x: c.x / c.photos.length,
      y: c.y / c.photos.length,
    });
  }
  return out;
}

function geoDrawMarkers(el) {
  const host = el.querySelector("#geo-markers");
  if (!host) return;

  const rect = geoMapRect(el);
  const clusters = geoCluster(el);
  const parts = [];

  for (const c of clusters) {
    // Only markers on (or near) the screen become DOM. A case with
    // thousands of photos still produces a handful of elements.
    if (c.x < -120 || c.x > rect.width + 120 || c.y < -120 || c.y > rect.height + 120) continue;

    const sel = geoState.selected && c.photos.includes(geoState.selected);
    if (c.photos.length === 1) {
      const p = c.photos[0];
      geoPreloadThumb(p);
      parts.push(`
        <button type="button" class="geo-marker${sel ? " selected" : ""}" aria-current="${!!sel}" aria-label="${esc(p.filename)}"
                style="left:${c.x}px;top:${c.y}px"
                data-event-id="${esc(p.event_id)}"
                title="${esc(p.filename)}">
          <span class="geo-marker-img">${geoThumbTag(p)}</span>
          <span class="geo-marker-tail" aria-hidden="true"></span>
        </button>`);
    } else {
      // Only the cluster's lead image is fetched -- a cluster of two
      // hundred photos costs one preview, not two hundred.
      const lead = c.photos[0];
      geoPreloadThumb(lead);
      parts.push(`
        <button type="button" class="geo-marker geo-cluster${sel ? " selected" : ""}" aria-current="${!!sel}"
                aria-label="${c.photos.length} grouped photos${sel ? `, includes ${esc(geoState.selected.filename)}` : ""}"
                style="left:${c.x}px;top:${c.y}px"
                data-cluster="${esc(c.photos.map((p) => p.event_id).join(","))}"
                title="Explore ${c.photos.length} grouped photos">
          <span class="geo-marker-img">${geoThumbTag(lead)}
            <span class="geo-cluster-count">${c.photos.length}</span>
          </span>
          <span class="geo-marker-tail" aria-hidden="true"></span>
        </button>`);
    }
  }
  const focused = host.contains(document.activeElement) ? document.activeElement.dataset : null;
  host.innerHTML = parts.join("");
  if (focused) {
    const match = [...host.children].find((m) => focused.eventId
      ? m.dataset.eventId === focused.eventId : m.dataset.cluster === focused.cluster);
    (match || el).focus({ preventScroll: true });
  }
}

// geoThumbCache remembers which thumbnails have been requested, and
// whether each one loaded.
//
// It exists because markers are rebuilt from scratch on every pan and
// zoom frame. An <img loading="lazy"> in that markup is destroyed and
// recreated before the browser ever gets round to fetching it, so the
// previews simply never appeared -- which is exactly what happened
// before this cache was added.
//
// Fetching stays LAZY in the sense that matters forensically and for
// performance: a thumbnail is requested only for a photo whose marker is
// actually on screen (markers are clustered and viewport-culled before
// any of this runs), and only once per session. A case with ten thousand
// photographs never generates ten thousand previews; it generates the
// handful the analyst has actually looked at.
const geoThumbCache = new Map(); // source_file_id -> "loading" | "ok" | "failed"

function geoThumbURL(sourceFileID) {
  return `/api/cases/${encodeURIComponent(geoState.caseId)}/images/${encodeURIComponent(
    sourceFileID
  )}/thumbnail`;
}

// geoPreloadThumb warms the browser cache for one photo, then repaints
// the markers once so the newly available image is drawn. The repaint is
// deferred to a frame so a screenful arriving at once costs one repaint
// rather than one per image.
function geoPreloadThumb(p) {
  if (!p.available || geoThumbCache.has(p.source_file_id)) return;
  geoThumbCache.set(p.source_file_id, "loading");

  const img = new Image();
  img.decoding = "async";
  const settle = (state) => {
    geoThumbCache.set(p.source_file_id, state);
    if (geoState.repaintFrame) return;
    geoState.repaintFrame = true;
    geoAfterLayout(() => {
      geoState.repaintFrame = false;
      const live = document.querySelector(".geo-wrap");
      if (live) geoRender(live);
    });
  };
  img.onload = () => settle("ok");
  // A preview that cannot be produced is a displayable fact, not a
  // failure to hide: the marker keeps its place and says so.
  img.onerror = () => settle("failed");
  img.src = geoThumbURL(p.source_file_id);
}

// geoThumbTag renders a marker's preview from whatever the cache knows.
// An image that has not loaded yet, failed, or has no servable bytes all
// render as a labelled placeholder rather than a browser broken-image
// icon.
function geoThumbTag(p) {
  if (!p.available) {
    return `<span class="geo-thumb-missing" title="image bytes unavailable">!</span>`;
  }
  const state = geoThumbCache.get(p.source_file_id);
  if (state === "ok") {
    return `<img src="${esc(geoThumbURL(p.source_file_id))}" alt="" decoding="async">`;
  }
  if (state === "failed") {
    return `<span class="geo-thumb-missing" title="preview unavailable">!</span>`;
  }
  return `<span class="geo-thumb-pending" aria-hidden="true"></span>`;
}

// ---------------- Side panel (the photo card) ----------------

function geoRenderSide(root) {
  const side = root.querySelector("#geo-side");
  if (!side) return;

  if (!geoState.selected) {
    const n = geoState.photos.length;
    if (!n) {
      side.innerHTML = `<div class="geo-card geo-card-empty" role="status"><h3>No photos match these filters.</h3><p>Clear the filters to see all photos with GPS.</p></div>`;
      return;
    }
    side.innerHTML = `
      <div class="geo-card geo-card-empty">
        <h3>${n} photo${n === 1 ? "" : "s"} on the map</h3>
        <p>Select a pin or filename to inspect the photo and its source.</p>
        ${geoSortedList()}
      </div>`;
    return;
  }

  const p = geoState.selected;
  const caseId = geoState.caseId;
  const thumb = p.available
    ? `<img class="geo-card-thumb" src="/api/cases/${encodeURIComponent(caseId)}/images/${encodeURIComponent(
        p.source_file_id
      )}/thumbnail" alt="Preview of ${esc(p.filename)}" loading="lazy">`
    : `<div class="geo-card-thumb geo-card-thumb-missing">image unavailable</div>`;

  const row = (label, value, opts) =>
    value
      ? `<div class="cred-field"><span class="cred-label">${esc(label)}</span>
           <span class="cred-value">${detailCell(value, opts)}</span></div>`
      : "";

  side.innerHTML = `
    <div class="geo-card">
      <div class="geo-selected">
        <h3 class="geo-card-name">${esc(p.filename)}</h3>
        <button type="button" class="secondary small geo-card-close" id="geo-card-close">All photos</button>
      </div>
      ${thumb}

      <div class="img-section">Observed &mdash; stored in the file</div>
      ${row("GPS", `${p.latitude}, ${p.longitude}`)}
      ${row("As stored", [p.latitude_raw, p.longitude_raw].filter(Boolean).join(" / "))}
      ${row("EXIF taken", p.exif_taken)}
      ${row("Camera", [p.camera_make, p.camera_model].filter(Boolean).join(" "))}
      ${row("Dimensions", p.image_dimensions)}

      <div class="img-section">Derived &mdash; computed by Tracefall</div>
      ${row("Country", p.country || "unavailable")}
      ${row("Country code", p.country_iso)}
      ${row("Confidence", p.country_confidence)}
      ${row("Coordinate precision", p.coordinate_precision)}

      <div class="img-section">Evidence</div>
      ${row("Source path", p.path)}
      ${row("Collection", p.collection_label || p.collection_id)}
      ${row("Evidence SHA-256", p.sha256)}
      ${row("Event time", p.timestamp ? fmtTime(p.timestamp) : NO_TIMESTAMP_LABEL)}
      ${p.unavailable_reason ? `<p class="cred-note geo-warn">${esc(p.unavailable_reason)}</p>` : ""}

      <div class="geo-card-actions">
        <button type="button" class="btn-primary" id="geo-view-image"${p.available ? "" : " disabled"}>View image</button>
        <button type="button" class="btn-secondary" id="geo-view-meta">Show metadata</button>
        <a class="btn-secondary" href="#/cases/${esc(caseId)}/evidence">View evidence</a>
        <a class="btn-secondary" href="#/cases/${esc(caseId)}/summary?event=${encodeURIComponent(
          p.event_id
        )}">View timeline event</a>
      </div>
      <p class="cred-note">The position is what this image CONTAINS. The country is derived from that
      coordinate by Tracefall and is not stored in the image.</p>
    </div>`;
  wireDetailCells(side);
  side.querySelectorAll(".detail-copy-btn").forEach((btn) => {
    const label = btn.closest(".cred-field").querySelector(".cred-label").textContent;
    btn.setAttribute("aria-label", `Copy ${label}`);
  });
}

// geoSortedList is the "many photos" fallback: a plain list, ordered the
// way the analyst asked. It exists because a map is bad at answering
// "what have I got", and because photos with no timestamp must still be
// reachable without being given an invented position in a sequence.
function geoSortedList() {
  const sorted = geoSortPhotos(geoState.photos.slice());
  if (sorted.length === 0) return "";
  const untimed = sorted.filter((p) => !p.timestamp).length;
  return `
    <ol class="geo-list">
      ${sorted
        .map(
          (p) => `<li><button type="button" class="geo-list-item" data-event-id="${esc(p.event_id)}">
            <span class="geo-list-name">${esc(p.filename)}</span>
            <span class="geo-list-meta">${esc(p.country || "country unavailable")} &middot; ${
            p.timestamp ? esc(fmtTime(p.timestamp)) : NO_TIMESTAMP_LABEL
          }</span>
          </button></li>`
        )
        .join("")}
    </ol>
    ${
      untimed > 0
        ? `<p class="cred-note">${untimed} photo${untimed === 1 ? " has" : "s have"} no recorded time.
           In chronological view, ${untimed === 1 ? "it is" : "they are"} shown after timed photos, in filename order &mdash;
           not placed in a sequence the evidence does not support.</p>`
        : ""
    }`;
}

function geoSortPhotos(list) {
  const byName = (a, b) => (a.filename || "").localeCompare(b.filename || "");
  switch (geoState.sort) {
    case "filename":
      return list.sort(byName);
    case "country":
      return list.sort((a, b) => (a.country || "").localeCompare(b.country || "") || byName(a, b));
    default:
      // Chronological, with the untimed after -- never interleaved into
      // an order the evidence does not establish.
      return list.sort((a, b) => {
        if (a.timestamp && b.timestamp) return a.timestamp.localeCompare(b.timestamp) || byName(a, b);
        if (a.timestamp) return -1;
        if (b.timestamp) return 1;
        return byName(a, b);
      });
  }
}

// ---------------- Interaction ----------------

function wireGeoMap(root, caseId) {
  const el = root.querySelector("#geo-map");
  if (!el) return;

  const rerender = () => geoRender(root);

  // Pan.
  el.addEventListener("pointerdown", (e) => {
    if (e.target.closest(".geo-marker") || e.target.closest(".geo-controls")) return;
    el.setPointerCapture(e.pointerId);
    geoState.dragging = { x: e.clientX, y: e.clientY, moved: false };
    el.classList.add("dragging");
  });
  el.addEventListener("pointermove", (e) => {
    if (!geoState.dragging) return;
    const scale = el.currentCSSZoom || 1;
    const dx = (e.clientX - geoState.dragging.x) / scale;
    const dy = (e.clientY - geoState.dragging.y) / scale;
    if (Math.abs(dx) + Math.abs(dy) > 2) geoState.dragging.moved = true;
    geoState.dragging.x = e.clientX;
    geoState.dragging.y = e.clientY;

    const z = geoState.zoom;
    const cx = geoLonToX(geoState.centerLon, z) - dx;
    const cy = geoLatToY(geoState.centerLat, z) - dy;
    geoState.centerLon = geoXToLon(cx, z);
    geoState.centerLat = geoYToLat(Math.max(0, Math.min(geoWorldSize(z), cy)), z);
    rerender();
  });
  const endDrag = (e) => {
    if (!geoState.dragging) return;
    geoState.dragging = null;
    el.classList.remove("dragging");
    if (e && e.pointerId !== undefined && el.hasPointerCapture(e.pointerId)) {
      el.releasePointerCapture(e.pointerId);
    }
  };
  el.addEventListener("pointerup", endDrag);
  el.addEventListener("pointercancel", endDrag);

  // Zoom, anchored on the cursor so the point under it stays put.
  el.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      geoZoomAt(el, e.deltaY < 0 ? 0.5 : -0.5, e.clientX, e.clientY);
      rerender();
    },
    { passive: false }
  );

  root.querySelector("#geo-zoom-in")?.addEventListener("click", () => {
    geoZoomAt(el, 1);
    rerender();
  });
  root.querySelector("#geo-zoom-out")?.addEventListener("click", () => {
    geoZoomAt(el, -1);
    rerender();
  });
  root.querySelector("#geo-fit")?.addEventListener("click", () => {
    geoFitToPhotos(root);
    rerender();
  });

  // Keyboard: the map is focusable, so it must be operable without a
  // pointer.
  el.addEventListener("keydown", (e) => {
    const step = 60;
    const z = geoState.zoom;
    let dx = 0;
    let dy = 0;
    switch (e.key) {
      case "ArrowLeft": dx = -step; break;
      case "ArrowRight": dx = step; break;
      case "ArrowUp": dy = -step; break;
      case "ArrowDown": dy = step; break;
      case "+": case "=": geoZoomAt(el, 1); rerender(); e.preventDefault(); return;
      case "-": geoZoomAt(el, -1); rerender(); e.preventDefault(); return;
      default: return;
    }
    e.preventDefault();
    geoState.centerLon = geoXToLon(geoLonToX(geoState.centerLon, z) + dx, z);
    geoState.centerLat = geoYToLat(geoLatToY(geoState.centerLat, z) + dy, z);
    rerender();
  });

  // Markers.
  root.querySelector("#geo-markers")?.addEventListener("click", (e) => {
    const marker = e.target.closest(".geo-marker");
    if (!marker) return;
    if (marker.dataset.cluster) {
      geoZoomToCluster(root, marker.dataset.cluster.split(","));
      return;
    }
    geoSelect(root, marker.dataset.eventId);
  });

  // The side list.
  root.querySelector("#geo-side")?.addEventListener("click", (e) => {
    const item = e.target.closest(".geo-list-item");
    if (item) {
      geoSelect(root, item.dataset.eventId, { center: true });
      return;
    }
    if (e.target.closest("#geo-card-close")) {
      const id = geoState.selected?.event_id;
      geoState.selected = null;
      geoRender(root);
      geoRenderSide(root);
      const list = root.querySelectorAll(".geo-list-item");
      ([...list].find((item) => item.dataset.eventId === id) || list[0])?.focus();
      return;
    }
    if (e.target.closest("#geo-view-image")) {
      geoOpenLightbox(geoState.selected);
      return;
    }
    if (e.target.closest("#geo-view-meta")) {
      geoOpenMetadata(geoState.selected);
    }
  });

  // Filters.
  const reload = async (id) => {
    await renderGeoMapTab(root, caseId);
    root.querySelector(id)?.focus({ preventScroll: true });
  };
  const bind = (id, key) => root.querySelector(id)?.addEventListener("change", (e) => {
    geoState.filters[key] = e.target.value.trim();
    reload(id);
  });
  bind("#geo-f-country", "country");
  bind("#geo-f-from", "from");
  bind("#geo-f-to", "to");
  bind("#geo-f-filename", "filename");
  root.querySelector("#geo-f-sort")?.addEventListener("change", (e) => {
    geoState.sort = e.target.value;
    geoRenderSide(root);
  });
  root.querySelector("#geo-f-clear")?.addEventListener("click", () => {
    geoState.filters = { country: "", collection: "", filename: "", from: "", to: "" };
    reload("#geo-f-clear");
  });

  // The canvas must follow the element's size.
  if (window.ResizeObserver && !geoState.observer) {
    geoState.observer = new ResizeObserver(() => {
      const live = document.getElementById("geo-map");
      if (live) geoRender(live.closest(".geo-wrap") || document);
    });
  }
  if (geoState.observer) {
    geoState.observer.disconnect();
    geoState.observer.observe(el);
  }
}

function geoZoomAt(el, delta, clientX, clientY) {
  const before = geoState.zoom;
  const next = Math.max(GEO_MAP_MIN_ZOOM, Math.min(GEO_MAP_MAX_ZOOM, before + delta));
  if (next === before) return;

  if (clientX === undefined) {
    geoState.zoom = next;
    return;
  }
  // Keep the geographic point under the cursor fixed across the zoom.
  const rect = geoMapRect(el);
  const px = (clientX - rect.left) / rect.scale;
  const py = (clientY - rect.top) / rect.scale;
  const vp = geoViewport(el);
  const lon = geoXToLon(vp.originX + px, before);
  const lat = geoYToLat(vp.originY + py, before);

  geoState.zoom = next;
  const nx = geoLonToX(lon, next) - px + rect.width / 2;
  const ny = geoLatToY(lat, next) - py + rect.height / 2;
  geoState.centerLon = geoXToLon(nx, next);
  geoState.centerLat = geoYToLat(ny, next);
}

function geoFitToPhotos(root) {
  const el = (root.querySelector ? root.querySelector("#geo-map") : null) || document.getElementById("geo-map");
  if (!el || geoState.photos.length === 0) return;

  let minLon = 180;
  let maxLon = -180;
  let minLat = 90;
  let maxLat = -90;
  for (const p of geoState.photos) {
    minLon = Math.min(minLon, p.longitude);
    maxLon = Math.max(maxLon, p.longitude);
    minLat = Math.min(minLat, p.latitude);
    maxLat = Math.max(maxLat, p.latitude);
  }
  geoState.centerLon = (minLon + maxLon) / 2;
  geoState.centerLat = (minLat + maxLat) / 2;

  const rect = geoMapRect(el);
  // Find the largest zoom at which every photo still fits, with margin
  // for the marker artwork itself.
  let best = GEO_MAP_MIN_ZOOM;
  for (let z = GEO_MAP_MAX_ZOOM; z >= GEO_MAP_MIN_ZOOM; z -= 0.25) {
    const w = Math.abs(geoLonToX(maxLon, z) - geoLonToX(minLon, z));
    const h = Math.abs(geoLatToY(minLat, z) - geoLatToY(maxLat, z));
    if (w < rect.width - 160 && h < rect.height - 160) {
      best = z;
      break;
    }
  }
  geoState.zoom = best;
}

function geoZoomToCluster(root, eventIds) {
  const set = new Set(eventIds);
  const members = geoState.photos.filter((p) => set.has(p.event_id));
  if (members.length === 0) return;

  // Photos at IDENTICAL coordinates can never be separated by zooming.
  // Expanding the cluster into the side list is the honest answer --
  // zooming forever would look broken.
  const allSame = members.every(
    (p) => p.latitude === members[0].latitude && p.longitude === members[0].longitude
  );
  if (allSame || geoState.zoom >= GEO_MAP_MAX_ZOOM) {
    geoShowClusterMembers(root, members, allSame);
    return;
  }

  const saved = geoState.photos;
  geoState.photos = members;
  geoFitToPhotos(root);
  geoState.photos = saved;
  geoRender(root);
  root.querySelector("#geo-map")?.focus({ preventScroll: true });
}

function geoShowClusterMembers(root, members, allSame) {
  const side = root.querySelector("#geo-side");
  if (!side) return;
  geoState.selected = null;
  geoDrawMarkers(root.querySelector("#geo-map"));
  side.innerHTML = `
    <div class="geo-card geo-card-empty">
      <div class="geo-selected">
        <h3>${members.length} grouped photos</h3>
        <button type="button" class="secondary small" id="geo-card-close">All photos</button>
      </div>
      <p>${allSame ? "These photographs record the same coordinate, so zooming cannot separate them." : "At maximum zoom these photos still overlap. Check each coordinate separately."}</p>
      <ol class="geo-list">
        ${members
          .map(
            (p) => `<li><button type="button" class="geo-list-item" data-event-id="${esc(p.event_id)}">
              <span class="geo-list-name">${esc(p.filename)}</span>
              <span class="geo-list-meta">${
                p.timestamp ? esc(fmtTime(p.timestamp)) : NO_TIMESTAMP_LABEL
              }</span>
            </button></li>`
          )
          .join("")}
      </ol>
    </div>`;
  side.querySelector(".geo-list-item")?.focus();
}

function geoSelect(root, eventId, opts) {
  const p = geoState.photos.find((x) => x.event_id === eventId);
  if (!p) return;
  geoState.selected = p;
  if (opts && opts.center) {
    geoState.centerLon = p.longitude;
    geoState.centerLat = p.latitude;
  }
  geoRender(root);
  geoRenderSide(root);
  root.querySelector("#geo-card-close")?.focus();
}

// ---------------- Lightbox ----------------
//
// The full-resolution evidence image, served from the authorized
// endpoint. It is displayed by the browser's own image pipeline -- no
// canvas, no re-encode, nothing that would decode a 50-megapixel file
// into a JavaScript buffer.

function geoOpenLightbox(p) {
  if (!p || !p.available) return;
  const caseId = geoState.caseId;
  const src = `/api/cases/${encodeURIComponent(caseId)}/images/${encodeURIComponent(
    p.source_file_id
  )}/content`;

  const host = document.createElement("dialog");
  host.className = "geo-lightbox";
  host.setAttribute("role", "dialog");
  host.setAttribute("aria-modal", "true");
  host.setAttribute("aria-label", `Image ${p.filename}`);
  host.innerHTML = `
    <div class="geo-lb-bar">
      <div class="geo-lb-meta">
        <strong>${esc(p.filename)}</strong>
        <span>GPS ${esc(String(p.latitude))}, ${esc(String(p.longitude))} <em>(observed)</em></span>
        <span>${esc(p.country || "country unavailable")} <em>(derived)</em></span>
        <span>${p.exif_taken ? esc(p.exif_taken) + " <em>(EXIF)</em>" : "no EXIF timestamp"}</span>
      </div>
      <div class="geo-lb-tools">
        <button type="button" class="geo-btn" data-lb="out" aria-label="Zoom out">&minus;</button>
        <button type="button" class="geo-btn geo-btn-wide" data-lb="fit">Fit</button>
        <button type="button" class="geo-btn geo-btn-wide" data-lb="full">100%</button>
        <button type="button" class="geo-btn" data-lb="in" aria-label="Zoom in">+</button>
        <button type="button" class="geo-btn geo-btn-wide" data-lb="close">Close</button>
      </div>
    </div>
    <div class="geo-lb-stage" id="geo-lb-stage">
      <p class="geo-lb-status" id="geo-lb-status">Loading image...</p>
      <img id="geo-lb-img" alt="${esc(p.filename)}" hidden>
    </div>
    <p class="geo-lb-foot">Original evidence bytes, served unmodified. SHA-256 ${esc(p.sha256 || "unknown")}</p>`;

  document.body.appendChild(host);
  host.showModal();
  document.body.classList.add("geo-lb-open");

  const img = host.querySelector("#geo-lb-img");
  const status = host.querySelector("#geo-lb-status");
  const stage = host.querySelector("#geo-lb-stage");
  const view = { scale: 1, fit: true, x: 0, y: 0, drag: null };

  const apply = () => {
    img.style.transform = view.fit
      ? ""
      : `translate(${view.x}px, ${view.y}px) scale(${view.scale})`;
    img.classList.toggle("fit", view.fit);
  };

  img.addEventListener("load", () => {
    status.hidden = true;
    img.hidden = false;
    apply();
  });
  img.addEventListener("error", () => {
    // A failure here must not lose the record: the metadata stays on
    // screen behind the lightbox, and the reason is stated.
    status.textContent =
      "This image's bytes could not be served. Its metadata and provenance are unaffected " +
      "and remain available in the Evidence and Timeline views.";
    status.classList.add("geo-warn");
  });
  img.src = src;

  const close = () => {
    host.close();
    host.remove();
    document.body.classList.remove("geo-lb-open");
    document.getElementById("geo-view-image")?.focus();
  };
  host.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      close();
    }
  });
  host.addEventListener("cancel", close);

  host.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-lb]");
    if (!btn) {
      if (e.target === host || e.target === stage) close();
      return;
    }
    switch (btn.dataset.lb) {
      case "close": close(); break;
      case "fit": view.fit = true; view.scale = 1; view.x = 0; view.y = 0; apply(); break;
      case "full": view.fit = false; view.scale = 1; view.x = 0; view.y = 0; apply(); break;
      case "in": view.fit = false; view.scale = Math.min(8, view.scale * 1.5); apply(); break;
      case "out": view.fit = false; view.scale = Math.max(0.1, view.scale / 1.5); apply(); break;
    }
  });

  // Pan when zoomed in.
  stage.addEventListener("pointerdown", (e) => {
    if (view.fit) return;
    view.drag = { x: e.clientX, y: e.clientY };
    stage.setPointerCapture(e.pointerId);
  });
  stage.addEventListener("pointermove", (e) => {
    if (!view.drag) return;
    view.x += e.clientX - view.drag.x;
    view.y += e.clientY - view.drag.y;
    view.drag = { x: e.clientX, y: e.clientY };
    apply();
  });
  const stop = () => (view.drag = null);
  stage.addEventListener("pointerup", stop);
  stage.addEventListener("pointercancel", stop);

  host.querySelector('[data-lb="close"]').focus();
}

// geoOpenMetadata reaches the FULL EXIF record by going to the event the
// image metadata parser produced -- the same event the Timeline shows.
// The map does not keep a second copy of the metadata to drift from.
function geoOpenMetadata(p) {
  if (!p) return;
  const target = p.metadata_event_id || p.event_id;
  window.location.hash = `#/cases/${geoState.caseId}/summary?event=${encodeURIComponent(target)}`;
}

// ---------------- Router ----------------

// Navigation is guarded: an in-app move away from a case with unsaved
// changes asks first. hashchange fires AFTER the hash has changed, so a
// cancelled navigation has to restore the previous hash -- suppressing
// the resulting second event with a flag, or it would re-ask forever.
let lastHash = window.location.hash;
let restoringHash = false;
window.addEventListener("hashchange", async () => {
  if (restoringHash) {
    restoringHash = false;
    return;
  }
  // A deletion in flight pins the route.
  //
  // The modal covers the page and the navigation behind it is
  // pointer-inert, which stops a mouse -- but not a keyboard activating
  // a focused link, and not the back button. Either would leave the
  // modal reporting a deletion while the app rendered some other view,
  // or navigate INTO the case currently being destroyed. The route is
  // simply held until the request resolves; nothing is asked of the
  // analyst, because there is no useful choice to offer while a
  // destructive operation is already running.
  if (deleteInFlight) {
    restoringHash = true;
    window.location.hash = lastHash;
    return;
  }
  const target = window.location.hash;
  if (caseGuard.check() && !sameCaseSection(lastHash, target)) {
    const proceed = await confirmLeave();
    if (!proceed) {
      restoringHash = true;
      window.location.hash = lastHash;
      return;
    }
  }
  lastHash = target;
  route();
});

// sameCaseSection reports whether two hashes are the same case, so
// moving BETWEEN sections of the case being edited does not prompt --
// the pending change is still on screen and still saveable.
function sameCaseSection(a, b) {
  const caseOf = (h) => (h.match(/^#\/cases\/([^/]+)/) || [])[1] || "";
  const ca = caseOf(a);
  return ca !== "" && ca === caseOf(b);
}
window.addEventListener("DOMContentLoaded", async () => {
  checkHealth();
  // The session is resolved BEFORE the first route render, so an
  // unauthenticated visitor never briefly sees a case list shell before
  // being sent to the login form.
  await loadSession();
  renderUserBar();
  initGlobalSearch();
  if (authState.enabled && !authState.authenticated) {
    updateGlobalSearchTrigger();
    renderLogin(authState.setupRequired
      ? "No accounts exist yet. Sign in with the administrator account printed in the server's startup output."
      : "");
    return;
  }
  // A gated account goes straight to the change-password screen, on this
  // load and on every subsequent one until the change is made.
  if (authState.enabled && authState.mustChangePassword) {
    updateGlobalSearchTrigger();
    renderPasswordChange();
    return;
  }
  // Display settings load BEFORE the first render, so no timestamp is
  // ever painted in UTC and then silently repainted in another zone --
  // a flicker between two different readings of the same instant is
  // exactly the kind of thing that gets a time written down wrong.
  await loadDisplaySettings();
  renderTimezoneControl();
  route();
});

async function checkHealth() {
  try {
    const health = await api("/healthz");
    connStatus.textContent = "connected";
    connStatus.classList.remove("is-disconnected");
    document.getElementById("lan-warning").classList.toggle("hidden", !health.lan_exposed);
  } catch (e) {
    connStatus.textContent = "disconnected";
    connStatus.classList.add("is-disconnected");
  }
}

let routeRenderGen = 0;

function route() {
  const gen = ++routeRenderGen;
  const hash = window.location.hash.replace(/^#/, "") || "/";
  updateGlobalSearchTrigger();
  if (hash === "/settings/integrations") {
    renderedCaseId = null;
    renderedTab = null;
    tabScroll.clear();
    caseGuard.reset();
    setSidebarOpen(false);
    renderIntegrationSettings();
    return;
  }
  // Checked before the general case-detail pattern below, since both
  // start with /cases/{id}/investigations -- this one requires a third
  // segment (the investigation ID).
  const invMatch = hash.match(/^\/cases\/([^/]+)\/investigations\/([^/]+)$/);
  if (invMatch) {
    renderInvestigationDetail(invMatch[1], invMatch[2], gen);
    return;
  }
  // Photo Map links carry an event ID. Reuse the same selection and
  // provenance handling as Quick Search, scoped to this case.
  const eventLink = hash.match(/^\/cases\/([^/?]+)\/(summary|timeline)\?event=([\w-]+)$/);
  const caseMatch = eventLink || hash.match(/^\/cases\/([^/]+)(?:\/(\w+))?$/);
  if (caseMatch) {
    const [, caseId, rawTab, eventId] = caseMatch;
    // Older Quick Search links used /timeline; the sidebar key is /summary.
    const tab = rawTab === "timeline" ? "summary" : rawTab || "overview";
    if (eventId) pendingSearchJump = { caseId, type: "event", id: eventId };
    // Same case already on screen: swap just the tab body. Falls through
    // to a full render when switchTab declines (different case, or the
    // chrome isn't mounted).
    if (renderedCaseId === caseId && renderedTab !== null) {
      switchTab(caseId, tab).then((handled) => {
        if (gen !== routeRenderGen) return;
        if (!handled) renderCaseDetail(caseId, tab, gen);
      });
      return;
    }
    renderCaseDetail(caseId, tab, gen);
    return;
  }
  renderedCaseId = null;
  renderedTab = null;
  tabScroll.clear();
  // No case on screen: a stale guard must not block navigation.
  caseGuard.reset();
  renderCaseList();
}

// ---------------- Unsaved-changes guard (Phase 13) ----------------
//
// Case status and priority are pending until saved, so leaving the page
// can lose them. Two mechanisms are needed, because they protect
// different exits:
//
//   * In-app navigation (sidebar, All Cases, another case) is fully
//     under our control, so it gets a real three-way choice:
//     Save / Discard / Cancel.
//   * A browser reload, a closed tab or the back button cannot be
//     intercepted with a custom dialog -- browsers deliberately only
//     allow the native beforeunload prompt, with wording they control.
//     Pretending otherwise would be a guard that silently does nothing.
const caseGuard = {
  // check reports whether unsaved changes exist. Replaced by
  // wireCaseMetadataControls while a case is on screen.
  check: () => false,
  save: async () => true,
  discard: () => {},
  // reset is called when leaving a case, so a stale guard from a
  // previous case cannot block navigation in a new one.
  reset() {
    this.check = () => false;
    this.save = async () => true;
    this.discard = () => {};
  },
};

// confirmLeave asks what to do about pending changes.
//
// Returns true if navigation may continue. window.confirm is used
// rather than a bespoke modal because it is synchronous and cannot be
// missed; the three-way choice is expressed as two sequential questions
// so Cancel is always reachable.
async function confirmLeave() {
  if (!caseGuard.check()) return true;
  const save = window.confirm(
    "You have unsaved changes to this case's status or priority.\n\n" +
      "OK  - save them now and continue\n" +
      "Cancel - decide whether to discard them"
  );
  if (save) {
    const ok = await caseGuard.save();
    if (!ok) {
      window.alert("The changes could not be saved. You are still on the case, and your changes are intact.");
      return false;
    }
    return true;
  }
  const discard = window.confirm(
    "Discard your unsaved changes and leave?\n\n" +
      "OK  - discard them and continue\n" +
      "Cancel - stay here and keep them"
  );
  if (discard) {
    caseGuard.discard();
    return true;
  }
  return false; // stay put, changes intact
}

// The browser-native guard for reload / close / back. Browsers require
// preventDefault plus returnValue and show their OWN wording; no custom
// message is possible, which is why this is not used for in-app links.
window.addEventListener("beforeunload", (e) => {
  if (!caseGuard.check()) return;
  e.preventDefault();
  e.returnValue = "";
});

// refreshLifecycleLocks re-reads the server's authoritative view of what
// this case still permits, and applies it to the controls.
//
// Called after a save, because saving may have just contained or closed
// the case. The server is asked rather than the rule re-derived here:
// there must be exactly one source of truth for the locks, and it is the
// server that enforces them.
async function refreshLifecycleLocks(caseId) {
  try {
    const data = await api(`/cases/${caseId}`);
    if (caseId !== renderedCaseId) return;
    applyLifecycleLocks(data);
    // Refresh the two saved labels from the same response as the lock banner.
    // The analysis badge belongs to the displayed results, not this edit.
    const badges = document.querySelector(".case-header .case-state-badges");
    if (badges && data.case) {
      badges.querySelector(".case-state").outerHTML = caseWorkflowBadge(data.case.case_status);
      badges.querySelector(".prio").outerHTML = casePriorityBadge(data.case.priority);
    }
  } catch (e) {
    /* a failed refresh leaves the controls as they were; the server
       still refuses anything it should refuse */
  }
}

// applyLifecycleLocks disables the controls a locked case forbids.
//
// This is presentation only. Every one of these operations is re-checked
// server-side (internal/api/lifecycle.go), so a user who re-enables a
// control in devtools still gets a 409.
function applyLifecycleLocks(data) {
  if (!data || !data.case) return;
  lifecycleState.evidenceMutable = data.evidence_mutable !== false;
  lifecycleState.priorityEditable = data.priority_editable !== false;
  lifecycleState.caseStatus = data.case.case_status;

  const prioritySel = document.getElementById("case-priority-select");
  if (prioritySel) {
    prioritySel.disabled = !lifecycleState.priorityEditable;
    prioritySel.title = lifecycleState.priorityEditable
      ? ""
      : "This case is closed. Reopen it to change its priority.";
  }
  const banner = document.getElementById("case-lock-banner");
  if (banner) banner.innerHTML = renderLockBanner();

  // The lock UI is split across the case chrome (this function) and the
  // tab body (applyTabLifecycleLocks). Both must be refreshed whenever
  // the lifecycle changes, or they disagree.
  //
  // They did: saving a status change called only this function, so the
  // header updated while the Evidence Collections panel kept rendering
  // the OLD banner -- a case saved from Contained to Investigating
  // showed "Investigating" at the top and "This case is contained" below
  // it. Driving both from one entry point is what makes that state
  // unreachable, rather than relying on every future caller to remember
  // the second one.
  applyTabLifecycleLocks();
}

// lifecycleState mirrors the server's answer for the case on screen.
const lifecycleState = { evidenceMutable: true, priorityEditable: true, caseStatus: "open" };

// renderLockBanner states the lock in words wherever evidence would
// otherwise appear editable.
function renderLockBanner() {
  if (lifecycleState.evidenceMutable) return "";
  return `<div class="lock-banner" role="status">
    <strong>Evidence is locked</strong>
    <div class="small">This case is <strong>${esc(lifecycleState.caseStatus)}</strong>, so its evidence set cannot be added to, imported or deleted.
    Reading, analysis, export and integrity verification all remain available.
    Set the status back to Open or Investigating to make changes.</div>
  </div>`;
}

// ---------------- Case list ----------------

function integrationSettingsLink(className = "", label = "Settings") {
  if (authState.enabled && authState.role !== "admin") return "";
  return `<a class="${esc(className)}" href="#/settings/integrations">${className === "sidenav-item" ? shellIcon("settings") : ""}${esc(label)}</a>`;
}

function renderVTIntegrationForm(st) {
  const managed = st.source === "environment";
  return `<section class="panel integration-settings" aria-labelledby="vt-integration-title">
    <h2 id="vt-integration-title">VirusTotal</h2>
    <p id="vt-key-state" role="status"><strong>${st.configured ? "Configured" : "Not configured"}</strong> · ${managed ? "Managed by server environment" : st.configured ? "Saved on this server" : "No API key saved"}</p>
    <p class="small muted">Global server setting. Saving a key sends no provider request and does not change any case's data policy. Case lookups still require permission in Outside services.</p>
    ${managed ? `<p class="external-notice">The active key comes from <code>TRACEFALL_VT_API_KEY</code>. Change or remove that environment variable and restart the server to manage the key here.</p>` : ""}
    <form id="vt-key-form" autocomplete="off">
      <label for="vt-key-input">${st.configured ? "Replace API key" : "API key"}</label>
      <div class="row integration-key-row">
        <input type="password" id="vt-key-input" autocomplete="new-password" spellcheck="false" autocapitalize="off" maxlength="64" minlength="64" pattern="[a-fA-F0-9]{64}" placeholder="Paste your 64-character VirusTotal API key" required ${st.editable ? "" : "disabled"} aria-describedby="vt-key-storage" />
        <button class="btn-primary" id="vt-key-save" type="submit" ${st.editable ? "" : "disabled"}>Save key</button>
        <button class="danger" id="vt-key-remove" type="button" ${st.editable && st.configured ? "" : "disabled"}>Remove key</button>
      </div>
    </form>
    <p class="small muted" id="vt-key-storage">Saved keys are not returned to this page, stored in the case database, or included in reports. Storage is an owner-only server file (0600 in a 0700 directory), <strong>not encrypted</strong>: the server's OS account and administrators can read it. Protect server backups too. Remove does not erase backups or old filesystem snapshots.</p>
    ${!st.editable && !managed ? `<p class="field-error-box">Credential storage is unavailable. Check the server configuration.</p>` : ""}
    <hr>
    <h3>Test connection</h3>
    <p class="small">Uses the saved key, sends one fixed public EICAR test-file hash to VirusTotal and consumes one API request. It sends <strong>no case data</strong>, uploads no file, and shares the same rate and daily/monthly limits as case lookups. Free-tier keys are for non-commercial use under VirusTotal's terms.</p>
    <p class="small"><label><input id="vt-test-ack" type="checkbox" ${st.configured ? "" : "disabled"}> I authorize this external connection test and its quota usage.</label></p>
    <button id="vt-key-test" type="button" class="secondary" disabled>Test connection</button>
    <p id="vt-settings-msg" class="small" role="status" aria-live="polite"></p>
  </section>`;
}

function defaultReasoningEffortForModel(model) {
  let m = String(model || "").trim().toLowerCase();
  if (!m) return "";
  const slash = m.lastIndexOf("/");
  if (slash >= 0) m = m.slice(slash + 1);
  if (m === "gemini-4-neon" || m === "gemini-4-hydrogen" || m === "gpt-6.1-terra") return "high";
  if (
    m === "claude-sonnet-5.5" ||
    m === "claude-opus-5.5" ||
    m === "gpt-6.2-sol" ||
    m === "o1" || m.startsWith("o1-") ||
    m === "o3" || m.startsWith("o3-") ||
    m === "o4-mini" || m.startsWith("o4-mini-")
  ) {
    return "medium";
  }
  return "";
}

function renderLLMIntegrationForm(st) {
  const managed = st.source === "environment";
  const destNote = st.configured && st.destination
    ? ` · ${esc(st.destination)} (${st.local ? "local" : "external"})`
    : "";
  const presets = [
    { id: "custom", label: "Custom OpenAI-compatible", base_url: "", model_placeholder: "e.g. gemini-4-neon, gpt-4o-mini, llama3.1" },
    { id: "openai", label: "OpenAI", base_url: "https://api.openai.com/v1", model_placeholder: "gpt-4o-mini" },
    { id: "gemini", label: "Google Gemini (OpenAI-compat)", base_url: "https://generativelanguage.googleapis.com/v1beta/openai", model_placeholder: "gemini-2.5-flash" },
    { id: "openrouter", label: "OpenRouter", base_url: "https://openrouter.ai/api/v1", model_placeholder: "anthropic/claude-sonnet-4" },
    { id: "ollama", label: "Local Ollama", base_url: "http://127.0.0.1:11434/v1", model_placeholder: "llama3.1" },
  ];
  const normBase = String(st.base_url || "").trim().replace(/\/+$/, "");
  const matched = presets.find((p) => p.base_url && p.base_url === normBase);
  const selectedPreset = matched ? matched.id : "custom";
  const modelPlaceholder = matched ? matched.model_placeholder : presets[0].model_placeholder;
  const rawEffort = String(st.reasoning_effort || "").trim().toLowerCase();
  const effortVal = ["auto", "low", "medium", "high", "max", "none"].includes(rawEffort)
    ? rawEffort
    : (rawEffort === "off" ? "none" : "auto");
  const modelDefault = typeof defaultReasoningEffortForModel === "function"
    ? defaultReasoningEffortForModel(st.model || "")
    : (effortVal === "auto" ? String(st.effective_reasoning_effort || "") : "");
  const effortHint = effortVal === "auto"
    ? (modelDefault ? `Model default: ${modelDefault}` : "Model default: standard (omitted)")
    : effortVal === "none"
      ? "Disabled (omitted from requests)"
      : `Override: ${effortVal}`;
  const effortOptions = [
    { value: "auto", label: "Auto (model default)" },
    { value: "low", label: "Low" },
    { value: "medium", label: "Medium" },
    { value: "high", label: "High" },
    { value: "max", label: "Max" },
    { value: "none", label: "Off" },
  ];
  return `<section class="panel integration-settings" aria-labelledby="llm-integration-title">
    <h2 id="llm-integration-title">LLM API Integration</h2>
    <p id="llm-state" role="status"><strong>${st.configured ? "Configured" : "Not configured"}</strong> · ${managed ? "Managed by server environment" : st.configured ? "Saved on this server" : "No API key saved"}${destNote}</p>
    <p class="small muted">Use an OpenAI-compatible endpoint with an API key for optional summaries, case reviews and Q&amp;A. AI drafts are not engine findings or evidence.</p>
    <p class="small" id="llm-privacy-note"><strong>Mandatory pseudonymization:</strong> All case data (hostnames, usernames, domains, emails, IPs, SIDs, hashes, and paths) is pseudonymized before sending and secrets are removed. Each external case request still requires case egress level <code>pseudonymized</code> and explicit analyst acknowledgement.</p>
    ${managed ? `<p class="external-notice">Active LLM settings are managed by server environment variables (<code>TRACEFALL_LLM_API_KEY</code>, <code>TRACEFALL_LLM_MODEL</code>, <code>TRACEFALL_LLM_BASE_URL</code>, <code>TRACEFALL_LLM_PROVIDER</code>, <code>TRACEFALL_LLM_REASONING_EFFORT</code>). Change or remove them in the server environment and restart to edit here.</p>` : ""}
    <form id="llm-settings-form" autocomplete="off">
      <div class="row">
        <div style="flex:1;min-width:0">
          <label for="llm-provider-preset">Provider preset (API key only)</label>
          <select id="llm-provider-preset" ${st.editable ? "" : "disabled"}>
            ${presets.map((p) => `<option value="${esc(p.id)}" data-base-url="${esc(p.base_url)}" data-model-placeholder="${esc(p.model_placeholder)}"${p.id === selectedPreset ? " selected" : ""}>${esc(p.label)}</option>`).join("")}
          </select>
        </div>
      </div>
      <div class="row" style="align-items:flex-start;margin-top:8px">
        <div style="flex:1 1 100%;min-width:0">
          <label for="llm-base-url">Base URL</label>
          <input type="url" id="llm-base-url" spellcheck="false" autocapitalize="off" placeholder="https://api.openai.com/v1" value="${esc(st.base_url || "")}" ${st.editable ? "" : "disabled"} />
        </div>
        <div style="flex:1 1 300px;min-width:0">
          <label for="llm-model">Model</label>
          <div class="row" style="gap:8px;align-items:center">
            <input type="text" id="llm-model" style="flex:1 1 280px;min-width:0;width:auto" spellcheck="false" autocapitalize="off" placeholder="${esc(modelPlaceholder)}" value="${esc(st.model || "")}" required ${st.editable ? "" : "disabled"} />
            <button id="llm-load-models" aria-describedby="llm-load-note" type="button" class="secondary" ${st.configured ? "" : "disabled"}>Load models</button>
          </div>
          <div class="small muted" id="llm-load-note">Check the Base URL first. Load models contacts that endpoint with the entered or saved API key, but no case data.</div>
          <select id="llm-model-select" hidden style="margin-top:6px;width:100%" aria-label="Available models from endpoint" ${st.editable ? "" : "disabled"}></select>
        </div>
        <div style="flex:1 1 180px;min-width:0">
          <label for="llm-reasoning-effort">Reasoning effort</label>
          <select id="llm-reasoning-effort" style="width:100%" ${st.editable ? "" : "disabled"}>
            ${effortOptions.map((o) => `<option value="${esc(o.value)}"${o.value === effortVal ? " selected" : ""}>${esc(o.label)}</option>`).join("")}
          </select>
          <span id="llm-effort-hint" class="small muted" style="display:block;margin-top:4px">${esc(effortHint)}</span>
        </div>
      </div>
      <label for="llm-api-key" style="margin-top:8px">${st.configured && !managed ? "API key (leave blank to keep saved key)" : "API key"}</label>
      <div class="row integration-key-row">
        <input type="password" id="llm-api-key" autocomplete="new-password" spellcheck="false" autocapitalize="off" placeholder="${st.configured && !managed ? "Leave blank to keep saved API key" : "Paste your provider API key"}" ${st.configured && !managed ? "" : "required"} ${st.editable ? "" : "disabled"} aria-describedby="llm-key-storage" />
        <button class="btn-primary" id="llm-save" type="submit" ${st.editable ? "" : "disabled"}>Save</button>
        <button class="danger" id="llm-remove" type="button" ${st.editable && st.configured ? "" : "disabled"}>Remove</button>
      </div>
    </form>
    <p class="small muted" id="llm-key-storage">Saved credentials are never returned to this page, stored in the case database, or included in reports. Storage is an owner-only server file (0600 in a 0700 directory under <code>.integrations/</code>), <strong>not encrypted</strong>: the server's OS account and administrators can read it. Protect server backups too. Remove does not erase backups or old filesystem snapshots.</p>
    ${!st.editable && !managed ? `<p class="field-error-box">Credential storage is unavailable. Check the server configuration.</p>` : ""}
    <hr>
    <h3>Test connection</h3>
    <p class="small">Sends one fixed synthetic test prompt to the configured LLM endpoint. <strong>No case data</strong> is included. May consume provider quota.</p>
    <p class="small"><label><input id="llm-test-ack" type="checkbox" ${st.configured ? "" : "disabled"}> I authorize sending one fixed synthetic test prompt (no case data).</label></p>
    <button id="llm-test" type="button" class="secondary" disabled>Test connection</button>
    <p id="llm-settings-msg" class="small" role="status" aria-live="polite"></p>
  </section>`;
}

function applyLLMProviderPreset(presetSelect, baseInput, modelInput) {
  if (!presetSelect || !baseInput || !modelInput) return;
  const opt = presetSelect.options && presetSelect.selectedIndex >= 0
    ? presetSelect.options[presetSelect.selectedIndex]
    : null;
  if (!opt) return;
  const presetBase = (opt.getAttribute("data-base-url") || "").trim();
  const presetModel = (opt.getAttribute("data-model-placeholder") || "").trim();
  if (presetBase) {
    baseInput.value = presetBase;
  }
  if (presetModel) {
    modelInput.placeholder = presetModel;
    const currentModel = modelInput.value.trim();
    const isPresetDefault = Array.from(presetSelect.options || []).some(
      (o) => (o.getAttribute("data-base-url") || "").trim() && (o.getAttribute("data-model-placeholder") || "").trim() === currentModel
    );
    if (presetBase && (!currentModel || isPresetDefault)) {
      modelInput.value = presetModel;
    }
  }
}

async function renderLLMIntegration(root) {
  const content = root.querySelector("#llm-settings-content");
  const endpoint = "/admin/integrations/llm";
  try {
    let st = await api(endpoint);
    if (!root.isConnected) return;
    const mount = () => {
      content.innerHTML = renderLLMIntegrationForm(st);
      const form = content.querySelector("#llm-settings-form");
      const presetSelect = content.querySelector("#llm-provider-preset");
      const baseInput = content.querySelector("#llm-base-url");
      const modelInput = content.querySelector("#llm-model");
      const loadModelsBtn = content.querySelector("#llm-load-models");
      const modelSelect = content.querySelector("#llm-model-select");
      const effortSelect = content.querySelector("#llm-reasoning-effort");
      const effortHint = content.querySelector("#llm-effort-hint");
      const keyInput = content.querySelector("#llm-api-key");
      const save = content.querySelector("#llm-save");
      const remove = content.querySelector("#llm-remove");
      const ack = content.querySelector("#llm-test-ack");
      const test = content.querySelector("#llm-test");
      const msg = content.querySelector("#llm-settings-msg");
      let busy = false;
      const updateEffortHint = () => {
        if (!effortHint || !effortSelect) return;
        const val = effortSelect.value || "auto";
        if (val === "auto") {
          const def = defaultReasoningEffortForModel(modelInput.value);
          effortHint.textContent = def ? `Model default: ${def}` : "Model default: standard (omitted)";
        } else if (val === "none") {
          effortHint.textContent = "Disabled (omitted from requests)";
        } else {
          effortHint.textContent = `Override: ${val}`;
        }
      };
      const sync = () => {
        if (presetSelect) presetSelect.disabled = busy || !st.editable;
        baseInput.disabled = busy || !st.editable;
        modelInput.disabled = busy || !st.editable;
        if (modelSelect) modelSelect.disabled = busy || !st.editable;
        if (effortSelect) effortSelect.disabled = busy || !st.editable;
        if (loadModelsBtn) {
          loadModelsBtn.disabled = busy || (!st.configured && (!st.editable || keyInput.value.trim().length === 0));
        }
        keyInput.disabled = busy || !st.editable;
        save.disabled = busy || !st.editable;
        remove.disabled = busy || !st.editable || !st.configured;
        ack.disabled = busy || !st.configured;
        test.disabled = busy || !st.configured || !ack.checked || keyInput.value.length > 0;
      };
      if (presetSelect) {
        presetSelect.addEventListener("change", () => {
          applyLLMProviderPreset(presetSelect, baseInput, modelInput);
          updateEffortHint();
        });
      }
      baseInput.addEventListener("input", () => {
        if (!presetSelect) return;
        const norm = baseInput.value.trim().replace(/\/+$/, "");
        let matched = "custom";
        for (const opt of presetSelect.options) {
          const b = (opt.getAttribute("data-base-url") || "").trim();
          if (b && b === norm) {
            matched = opt.value;
            break;
          }
        }
        presetSelect.value = matched;
      });
      modelInput.addEventListener("input", updateEffortHint);
      if (effortSelect) {
        effortSelect.addEventListener("change", updateEffortHint);
      }
      if (modelSelect) {
        modelSelect.addEventListener("change", () => {
          if (!st.editable || !modelSelect.value) return;
          modelInput.value = modelSelect.value;
          updateEffortHint();
        });
      }
      if (loadModelsBtn) {
        loadModelsBtn.addEventListener("click", async () => {
          if (busy) return;
          busy = true;
          sync();
          msg.textContent = "Loading available models from endpoint…";
          msg.className = "small";
          try {
            const payload = st.editable
              ? { base_url: baseInput.value.trim(), api_key: keyInput.value.trim() }
              : {};
            const res = await api(endpoint + "/models", {
              method: "POST",
              body: JSON.stringify(payload),
            });
            if (!root.isConnected || !form.isConnected) return;
            const list = Array.isArray(res && res.models) ? res.models : [];
            if (modelSelect) {
              modelSelect.textContent = "";
              if (list.length === 0) {
                modelSelect.hidden = true;
              } else {
                const placeholder = document.createElement("option");
                placeholder.value = "";
                placeholder.textContent = `Select a model (${list.length} available)…`;
                modelSelect.appendChild(placeholder);
                const current = modelInput.value.trim();
                for (const item of list) {
                  if (!item || !item.id) continue;
                  const opt = document.createElement("option");
                  opt.value = item.id;
                  opt.textContent = item.default_reasoning_effort
                    ? `${item.id} (default: ${item.default_reasoning_effort})`
                    : item.id;
                  if (item.id === current) opt.selected = true;
                  modelSelect.appendChild(opt);
                }
                modelSelect.hidden = false;
              }
            }
            msg.textContent = list.length > 0
              ? `Loaded ${list.length} model(s) from endpoint.`
              : "Endpoint returned no models.";
            msg.className = "small";
          } catch (e) {
            if (!root.isConnected || !form.isConnected) return;
            msg.textContent = e.message || "Could not load models from endpoint.";
            msg.className = "small field-error-box";
          } finally {
            busy = false;
            if (form.isConnected) sync();
          }
        });
      }
      ack.addEventListener("change", sync);
      keyInput.addEventListener("input", sync);
      const act = async (method, suffix, body) => {
        if (busy) return;
        busy = true; sync();
        msg.textContent = suffix ? "Sending synthetic test prompt…" : "Updating server LLM configuration…";
        msg.className = "small";
        try {
          const result = await api(endpoint + suffix, { method, ...(body ? { body: JSON.stringify(body) } : {}) });
          const next = await api(endpoint);
          if (!root.isConnected) return;
          st = next;
          mount();
          const m = content.querySelector("#llm-settings-msg");
          if (m) {
            m.textContent = suffix
              ? (result.message || "Connection test succeeded. No case data was sent.")
              : method === "DELETE"
                ? "LLM credentials removed. Stored case drafts are unchanged."
                : "LLM API settings saved and active. No provider request was sent.";
          }
        } catch (e) {
          if (!root.isConnected) return;
          msg.textContent = e.message || "The operation failed.";
          msg.className = "small field-error-box";
        } finally {
          busy = false;
          if (form.isConnected) sync();
        }
      };
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        if (busy || !form.reportValidity()) return;
        const payload = {
          base_url: baseInput.value.trim(),
          model: modelInput.value.trim(),
          api_key: keyInput.value.trim(),
          reasoning_effort: effortSelect ? effortSelect.value : "auto",
        };
        keyInput.value = "";
        act("PUT", "", payload);
      });
      remove.addEventListener("click", () => {
        if (!window.confirm("Remove the saved LLM API credentials? Future AI requests will be disabled. Stored case drafts are kept.")) return;
        keyInput.value = "";
        act("DELETE", "");
      });
      test.addEventListener("click", () => {
        if (busy || !ack.checked || keyInput.value.length > 0) return;
        act("POST", "/test", { acknowledge: true });
      });
      updateEffortHint();
      sync();
    };
    mount();
  } catch (e) {
    if (root.isConnected) content.textContent = "Could not load LLM API settings: " + e.message;
  }
}

async function renderIntegrationSettings() {
  const app = document.getElementById("app");
  app.innerHTML = `<div id="integration-settings-root">
    <header><a href="#/">All Cases</a> / Settings / Integrations
      <h1>Integrations</h1>
      <p>Optional server settings. Saving credentials does not contact a provider or grant case permission. Manage each case in Outside services.</p>
    </header>
    <div id="llm-settings-content">Loading configuration…</div>
    <div id="vt-settings-content">Loading configuration…</div>
  </div>`;
  const root = document.getElementById("integration-settings-root");
  const content = root.querySelector("#vt-settings-content");
  if (authState.enabled && authState.role !== "admin") {
    root.querySelector("#llm-settings-content").textContent = "";
    content.textContent = "Only an administrator can manage server integrations.";
    return;
  }
  try {
    renderLLMIntegration(root);
    let st = await api("/admin/integrations/virustotal");
    if (!root.isConnected) return;
    const mount = () => {
      content.innerHTML = renderVTIntegrationForm(st);
      const form = root.querySelector("#vt-key-form");
      const input = root.querySelector("#vt-key-input");
      const save = root.querySelector("#vt-key-save");
      const remove = root.querySelector("#vt-key-remove");
      const test = root.querySelector("#vt-key-test");
      const ack = root.querySelector("#vt-test-ack");
      const msg = root.querySelector("#vt-settings-msg");
      let busy = false;
      const sync = () => {
        input.disabled = busy || !st.editable;
        save.disabled = busy || !st.editable;
        remove.disabled = busy || !st.editable || !st.configured;
        ack.disabled = busy || !st.configured;
        test.disabled = busy || !st.configured || !ack.checked || input.value.length > 0;
      };
      ack.addEventListener("change", sync);
      input.addEventListener("input", sync);
      const act = async (method, suffix, body) => {
        if (busy) return;
        busy = true; sync();
        msg.textContent = suffix ? "Testing connection… rate limiting may delay this request." : "Updating server configuration…";
        msg.className = "small";
        try {
          const result = await api("/admin/integrations/virustotal" + suffix, { method, ...(body ? { body: JSON.stringify(body) } : {}) });
          const next = await api("/admin/integrations/virustotal");
          if (!root.isConnected) return;
          st = next;
          mount();
          root.querySelector("#vt-settings-msg").textContent = suffix ? result.message : method === "DELETE" ? "Key removed. Stored case results are unchanged." : "Key saved and active. No restart needed. No provider request was sent.";
        } catch (e) {
          if (!root.isConnected) return;
          msg.textContent = e.message || "The operation failed.";
          msg.className = "small field-error-box";
        } finally {
          busy = false;
          if (form.isConnected) sync();
        }
      };
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        if (busy || !form.reportValidity()) return;
        const key = input.value.trim();
        input.value = "";
        act("PUT", "", { api_key: key });
      });
      remove.addEventListener("click", () => {
        if (!window.confirm("Remove the saved VirusTotal key? Future lookups will be disabled. Stored case results are kept.")) return;
        input.value = "";
        act("DELETE", "");
      });
      test.addEventListener("click", () => {
        if (!ack.checked || input.value || busy) return;
        act("POST", "/test", { acknowledge: true });
      });
      sync();
    };
    mount();
  } catch (e) {
    if (root.isConnected) content.textContent = "Could not load integration settings: " + (e.message || String(e));
  }
}

async function renderCaseList() {
  const gen = routeRenderGen;
  const folder = `<svg class="case-folder" width="32" height="30" viewBox="0 0 32 30" fill="none" aria-hidden="true">
    <path d="M2 8a3 3 0 0 1 3-3h7l3 3h12a3 3 0 0 1 3 3v12a3 3 0 0 1-3 3H5a3 3 0 0 1-3-3Z" fill="currentColor" fill-opacity=".38"/>
    <rect x="6" y="10" width="20" height="10" rx="1.5" fill="var(--bg-panel)"/>
    <path d="M2 15a2 2 0 0 1 2-2h24a2 2 0 0 1 2 2v8a3 3 0 0 1-3 3H5a3 3 0 0 1-3-3Z" fill="currentColor"/>
    <path d="M7 18h7" stroke="var(--bg-panel)" stroke-width="1.6" stroke-linecap="round"/>
  </svg>`;
  app.innerHTML = `
    <section class="case-workspace" aria-labelledby="cases-heading">
      <header class="cases-heading">
        <h1 id="cases-heading">All cases</h1>
        <button type="button" id="new-case-toggle" aria-expanded="false" aria-controls="new-case-panel">
          <svg width="18" height="18" viewBox="0 0 20 20" aria-hidden="true"><path d="M4 10h12M10 4v12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>
          New case
        </button>
      </header>
      <form id="new-case-panel" class="new-case-panel" aria-labelledby="new-case-title" novalidate hidden>
        <h2 id="new-case-title">New case</h2>
        <div class="new-case-form">
          <div class="field">
            <label for="new-case-name">Case name</label>
            <div class="input-wrap">
              <input id="new-case-name" required aria-describedby="new-case-hint new-case-error" placeholder="e.g. Workstation triage" />
              <span id="new-case-name-icon" class="input-error-icon hidden" aria-hidden="true">!</span>
            </div>
            <div id="new-case-error" role="alert"></div>
          </div>
          <div class="field">
            <label for="new-case-desc">Description <span>(optional)</span></label>
            <input id="new-case-desc" placeholder="Describe the scope of this investigation" />
          </div>
        </div>
        <p class="field-info-note" id="new-case-hint">Case names must be unique. Capitalization and spaces at either end don’t count.</p>
        <label class="optin-checkbox" for="new-case-allow-ai">
          <input type="checkbox" id="new-case-allow-ai" />
          <span>Allow AI narrative and additional review (optional)
            <span class="case-ai-note">Hostnames, users, IPs, hashes and paths are pseudonymized before sending.</span>
          </span>
        </label>
        <div class="new-case-actions">
          <button type="submit" id="create-case-btn">Create case</button>
          <button type="button" class="secondary" id="new-case-cancel">Cancel</button>
        </div>
      </form>
      <div class="cases-surface">
        <div id="case-selection-controls" hidden>
          <div id="case-filters" role="group" aria-label="Filter by case status"></div>
          <label class="case-priority-filter">
            <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M2 4h12M4 8h8m-6 4h4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
            <select id="case-priority-filter" aria-label="Filter by priority">
              <option value="">All priorities</option>
              <option value="critical">Critical</option><option value="high">High</option>
              <option value="medium">Medium</option><option value="low">Low</option>
            </select>
          </label>
        </div>
        <div id="case-bulk-bar"></div>
        <div id="case-list" class="case-list"></div>
        <p id="case-result-count" class="sr-only" role="status"></p>
      </div>
    </section>`;

  const form = document.getElementById("new-case-panel");
  const toggle = document.getElementById("new-case-toggle");
  const cancel = document.getElementById("new-case-cancel");
  const submit = document.getElementById("create-case-btn");
  const nameInput = document.getElementById("new-case-name");
  const descInput = document.getElementById("new-case-desc");
  const aiInput = document.getElementById("new-case-allow-ai");
  const list = document.getElementById("case-list");
  const controls = document.getElementById("case-selection-controls");
  const filters = document.getElementById("case-filters");
  const priority = document.getElementById("case-priority-filter");
  const count = document.getElementById("case-result-count");

  function showForm(open) {
    if (submit.disabled) return;
    form.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
    (open ? nameInput : toggle).focus();
  }
  toggle.addEventListener("click", () => showForm(form.hidden));
  form.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !ev.isComposing && !ev.defaultPrevented) showForm(false);
  });
  cancel.addEventListener("click", () => {
    form.reset();
    clearError();
    showForm(false);
  });
  function clearError() {
    nameInput.removeAttribute("aria-invalid");
    clearNameFieldError();
  }
  function rejectName(err) {
    setNameFieldError(err);
    nameInput.setAttribute("aria-invalid", "true");
    nameInput.focus();
  }
  nameInput.addEventListener("input", clearError);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (submit.disabled) return;
    const name = nameInput.value.trim();
    const description = descInput.value.trim();
    const allow_pseudonymized_ai = aiInput.checked;
    clearError();
    if (!name) {
      rejectName(new Error("Name is required"));
      return;
    }
    const fields = [toggle, nameInput, descInput, aiInput, cancel, submit];
    fields.forEach((el) => (el.disabled = true));
    submit.textContent = "Creating…";
    try {
      const c = await api("/cases", { method: "POST", body: JSON.stringify({ name, description, allow_pseudonymized_ai }) });
      if (gen === routeRenderGen && form.isConnected) window.location.hash = `#/cases/${c.id}`;
    } catch (e) {
      if (gen !== routeRenderGen || !form.isConnected) return;
      fields.forEach((el) => (el.disabled = false));
      submit.textContent = "Create case";
      rejectName(e);
    }
  });

  async function loadCases() {
    list.innerHTML = `<div class="case-placeholder" role="status">Loading cases…</div>`;
    let cases;
    try {
      cases = await api("/cases");
      if (!Array.isArray(cases)) throw new Error("Unexpected case list response.");
    } catch (e) {
      if (!list.isConnected) return;
      list.innerHTML = `<div class="case-placeholder" role="alert"><h2>Could not load cases</h2>
        ${errorBox(e)}<button class="secondary" type="button">Try again</button></div>`;
      list.querySelector("button").addEventListener("click", loadCases);
      return;
    }
    if (gen !== routeRenderGen || !list.isConnected) return;
    if (cases.length === 0) {
      list.innerHTML = `<div class="case-placeholder" role="status">${folder}<h2>No cases yet</h2>
        <p>Choose New case to start an investigation and organize its evidence.</p></div>`;
      return;
    }

    // Counts reflect the priority filter. Keep the API's ordering and use the
    // same status, priority and analysis helpers as the case detail page.
    const states = ["All", "Open", "Investigating", "Contained", "Closed"];
    let status = "";
    controls.hidden = false;
    filters.innerHTML = states.map((label, i) => `
      <button type="button" data-status="${i ? label.toLowerCase() : ""}">${label} <span></span></button>`).join("");
    filters.addEventListener("click", (ev) => {
      const button = ev.target.closest("button");
      if (!button || status === button.dataset.status) return;
      status = button.dataset.status;
      drawList();
    });
    priority.addEventListener("change", drawList);

    function drawList() {
      const pool = priority.value ? cases.filter((c) => (c.priority || "medium") === priority.value) : cases;
      const matches = (c, key) => !key || (c.case_status || "open") === key;
      for (const button of filters.children) {
        const key = button.dataset.status;
        button.setAttribute("aria-pressed", String(key === status));
        button.querySelector("span").textContent = fmtCount(pool.filter((c) => matches(c, key)).length);
      }
      const shown = pool.filter((c) => matches(c, status));
      count.textContent = `${shown.length} of ${cases.length} cases shown`;
      if (!shown.length) {
        list.innerHTML = `<div class="case-placeholder">${folder}<h2>No matching cases</h2>
          <button type="button" class="secondary">Clear filters</button></div>`;
        list.querySelector("button").addEventListener("click", () => {
          priority.value = status = "";
          drawList();
          filters.firstElementChild.focus();
        });
        return;
      }
      list.innerHTML = `
        <div class="case-columns">
          <label class="case-check"><input type="checkbox" id="case-select-all-btn" aria-label="Select all ${shown.length} visible cases" />
            <span>Select all (${fmtCount(shown.length)})</span></label>
          <div class="case-column-labels" aria-hidden="true">
            <span>Case</span><span>Status</span><span>Priority</span><span>Analysis</span><span>Created</span>
          </div>
        </div>
        <div role="list" aria-label="Cases">${shown.map((c) => `
          <div class="case-card-row" role="listitem">
            <label class="case-check">
              <input type="checkbox" class="case-checkbox" data-id="${esc(c.id)}" aria-label="Select case ${esc(c.name)}" />
            </label>
            <a class="case-card" href="#/cases/${esc(c.id)}">
              <div class="case-card-info">
                ${folder}
                <div class="case-card-text">
                  <span class="case-card-name">${esc(c.name)}</span>
                  ${c.description ? `<div class="case-card-meta">${esc(c.description)}</div>` : ""}
                  <div class="case-card-id"><span class="sr-only">Case ID: </span>${esc(c.id)}</div>
                </div>
              </div>
              <div class="case-signals">
                <div class="case-card-col"><span class="sr-only">Status: </span>${caseWorkflowBadge(c.case_status)}</div>
                <div class="case-card-col"><span class="sr-only">Priority: </span>${casePriorityBadge(c.priority)}</div>
                <div class="case-card-col"><span class="sr-only">Analysis: </span>${analysisStateBadge(c)}</div>
              </div>
              <div class="case-created"><span>Created </span>${esc(fmtTime(c.created_at))}</div>
              <svg class="case-open" width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden="true"><path d="m7 4 5 5-5 5" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </a>
          </div>`).join("")}</div>`;
      wireCaseSelection();
    }
    drawList();
  }
  await loadCases();
}

// Selection belongs only to the rows on screen. While selecting, replace
// the filter strip with actions so no hidden case can be deleted.
function wireCaseSelection() {
  const boxes = Array.from(document.querySelectorAll("#case-list .case-checkbox"));
  const master = document.getElementById("case-select-all-btn");
  const controls = document.getElementById("case-selection-controls");
  const bulkBar = document.getElementById("case-bulk-bar");
  const count = document.getElementById("case-result-count");

  function update() {
    const selected = boxes.filter((cb) => cb.checked).map((cb) => cb.dataset.id);
    master.indeterminate = selected.length > 0 && selected.length < boxes.length;
    master.checked = selected.length === boxes.length;
    controls.hidden = selected.length > 0;
    count.textContent = `${selected.length} of ${boxes.length} selected`;
    if (!selected.length) {
      bulkBar.replaceChildren();
      return;
    }
    bulkBar.innerHTML = `
      <strong>${fmtCount(selected.length)} of ${fmtCount(boxes.length)} selected</strong>
      <button type="button" class="secondary" id="case-clear-btn">Clear selection</button>
      ${canDelete() ? `<button type="button" class="danger" id="case-delete-selected-btn">Delete selected (${fmtCount(selected.length)})</button>` : ""}`;
    document.getElementById("case-clear-btn").addEventListener("click", () => {
      boxes.forEach((cb) => (cb.checked = false));
      update();
      master.focus();
    });
    document.getElementById("case-delete-selected-btn")?.addEventListener("click", (ev) =>
      confirmAndDeleteCases(selected, undefined, ev.currentTarget));
  }
  boxes.forEach((cb) => cb.addEventListener("change", update));
  master.addEventListener("change", () => {
    boxes.forEach((cb) => (cb.checked = master.checked));
    update();
  });
}

// ---------------- Case deletion progress ----------------
//
// Deletion is SYNCHRONOUS and, on this hardware, fast: the database work
// is one transaction (27 ms at 1,000 events, 2.4 s at 100,000) and the
// evidence directory removal is 127 ms for 8,000 files. A whole-case
// delete therefore takes roughly a tenth of a second to a few seconds.
//
// # Why there is no percentage, and no per-table stage
//
// Two separate reasons, and both are about honesty rather than effort:
//
//   * The server reports no position. It returns once, when everything
//     is gone. Any number rendered here would be invented, so the bar is
//     indeterminate -- it says "working", never "how far".
//
//   * The obvious stages cannot be claimed. "Removing events" and
//     "Removing findings" are separate DELETE statements, but they run
//     inside ONE transaction that can still roll back. Reporting
//     "events removed" before the commit would announce a completed
//     stage that may never have happened, which is exactly what must not
//     be done with a destructive operation.
//
// So what this panel shows is what is genuinely known: that deletion is
// running, what it is removing (from counts the case already loaded),
// and how long it has been going. Elapsed time is measured, not
// estimated, and is never presented as progress toward a total.

// DELETION_STAGE_LABELS mirrors DeletionStageLabels in
// internal/api/deleteprogress.go. The server sends its own label too;
// this is the fallback so a stage can never render as a raw identifier.
const DELETION_STAGE_LABELS = {
  preparing: "Preparing deletion",
  removing_records: "Removing case records",
  removing_evidence_files: "Removing evidence files",
  complete: "Complete",
  failed: "Failed",
};

// deletionCountsNote states what the committed transaction actually
// removed, from the row counts the database reported. Every number here
// is confirmed: it is read back after the commit, so nothing shown can
// still be rolled back.
function deletionCountsNote(c) {
  const parts = [];
  const add = (n, one, many) => {
    if (n > 0) parts.push(`${Number(n).toLocaleString()} ${n === 1 ? one : many}`);
  };
  add(c.collections, "collection", "collections");
  add(c.source_files, "evidence file", "evidence files");
  add(c.events, "event", "events");
  add(c.findings, "finding", "findings");
  add(c.correlations, "correlation", "correlations");
  if (parts.length === 0) return "no records to remove";
  return parts.join(" \u00b7 ");
}

const deletionProgress = {
  host: null,
  timer: null,
  pollTimer: null,
  startedAt: 0,

  // open mounts the modal panel. It is modal on purpose: it covers the
  // application, so a stray click cannot start another action or make
  // the case look navigable-away-from while its deletion is still
  // running (requirement 10). Nothing here closes on Escape or on a
  // backdrop click while the request is in flight.
  open(title, detail) {
    this.close();
    this.startedAt = Date.now();

    const host = document.createElement("div");
    host.className = "deletion-overlay";
    host.setAttribute("role", "alertdialog");
    host.setAttribute("aria-modal", "true");
    host.setAttribute("aria-labelledby", "deletion-title");
    host.setAttribute("aria-describedby", "deletion-summary");
    host.innerHTML = `
      <div class="deletion-panel" id="deletion-panel">
        <div class="deletion-head">
          <span class="deletion-spinner" aria-hidden="true"></span>
          <h2 id="deletion-title">${esc(title)}</h2>
        </div>
        <div class="deletion-activity" role="progressbar"
             aria-valuetext="in progress" aria-label="Deletion in progress"></div>
        <p class="deletion-lede">Deletion is in progress. Please keep this tab open until it finishes.</p>
        <ol class="deletion-stages" id="deletion-stages" aria-live="polite"></ol>
        <div class="deletion-summary" id="deletion-summary">${detail}</div>
        <p class="deletion-elapsed muted small" id="deletion-elapsed" aria-live="off"></p>
      </div>`;
    document.body.appendChild(host);
    document.body.classList.add("deletion-open");
    this.host = host;

    // Elapsed time is the one number here, and it is measured. It is
    // deliberately not styled as progress: a case with a large evidence
    // tree simply takes longer, and saying so beats a bar that stalls.
    const elapsed = host.querySelector("#deletion-elapsed");
    const tick = () => {
      const s = Math.floor((Date.now() - this.startedAt) / 1000);
      elapsed.textContent = s < 1 ? "" : `Elapsed ${s}s`;
    };
    tick();
    this.timer = window.setInterval(tick, 1000);

    // Focus moves into the dialog so a screen reader announces it and a
    // keyboard user is not left on a button that is now behind a modal.
    host.querySelector("#deletion-panel").setAttribute("tabindex", "-1");
    host.querySelector("#deletion-panel").focus({ preventScroll: true });
  },

  // track polls the server for the stages a deletion has actually
  // reached. Single-case deletion only: the bulk endpoint deletes cases
  // one at a time and publishes no combined progress, so claiming a
  // stage there would be inventing one.
  track(caseId) {
    if (!caseId) return;
    this.stopTracking();

    // Polling is deliberately frugal. Before the server has registered
    // the deletion the endpoint answers 404, and a 250ms poll through a
    // long deletion filled the console and the network log with a
    // hundred of them for no added information. So: a slow poll until
    // the first real answer, a fast one after it, and a full stop once
    // the server says the deletion is done -- there is nothing further
    // to learn after that.
    const fast = 250;
    const slow = 1000;
    let seen = false;
    let interval = slow;

    const schedule = (ms) => {
      window.clearInterval(this.pollTimer);
      interval = ms;
      this.pollTimer = window.setInterval(poll, ms);
    };

    const poll = async () => {
      try {
        const p = await api(`/cases/${caseId}/deletion-progress`);
        if (!seen) {
          seen = true;
          schedule(fast);
        }
        this.renderStages(p);
        if (p.done) {
          // The server has finished. The request's own resolution is
          // what closes the panel; nothing more can be learned here.
          this.stopTracking();
        }
      } catch {
        // 404 until the server registers the deletion, and again once
        // the record expires. Neither is an error worth showing: the
        // request itself is what reports success or failure.
        if (seen) this.stopTracking();
      }
    };

    poll();
    this.pollTimer = window.setInterval(poll, interval);
  },

  stopTracking() {
    if (this.pollTimer) {
      window.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  },

  // renderStages draws only what the backend has confirmed.
  //
  // A stage is ticked when the server says it is past it -- never when
  // the UI guesses it should be. Row counts appear against "Removing
  // case records" only once that transaction has COMMITTED, which is the
  // first moment any record can truthfully be called deleted.
  renderStages(p) {
    const host = this.host && this.host.querySelector("#deletion-stages");
    if (!host || !p) return;

    const order = ["preparing", "removing_records", "removing_evidence_files", "complete"];
    const current = order.indexOf(p.stage);
    const failedAt = p.stage === "failed";

    const rows = order.slice(0, 3).map((stage, i) => {
      let state = "pending";
      let note = "";
      if (failedAt) {
        // A failed deletion still shows what it had confirmed. Nothing
        // beyond that is marked either way.
        if (stage === "removing_records" && p.records_confirmed) state = "done";
        else if (stage === "preparing") state = "done";
      } else if (p.done) {
        state = "done";
      } else if (i < current) {
        state = "done";
      } else if (i === current) {
        state = "active";
      }

      if (stage === "removing_records" && p.records_confirmed && p.records_removed) {
        state = "done";
        note = deletionCountsNote(p.records_removed);
      }
      if (stage === "removing_evidence_files" && p.evidence_files_removed) state = "done";

      const mark = state === "done" ? "&#10003;" : state === "active" ? "&#8226;" : "";
      return `<li class="deletion-stage ${state}">
        <span class="deletion-stage-mark" aria-hidden="true">${mark}</span>
        <span class="deletion-stage-name">${esc(DELETION_STAGE_LABELS[stage] || stage)}</span>
        ${note ? `<span class="deletion-stage-note">${esc(note)}</span>` : ""}
      </li>`;
    });
    host.innerHTML = rows.join("");
  },

  // fail converts the panel in place into an error state. The running
  // state is stopped, and the word "Deleted" never appears: a failed
  // deletion has not deleted anything it is willing to claim.
  fail(message, onClose) {
    if (!this.host) return;
    this.stopTracking();
    window.clearInterval(this.timer);
    this.timer = null;

    const panel = this.host.querySelector(".deletion-panel");
    this.host.setAttribute("aria-describedby", "deletion-detail");
    panel.classList.add("failed");
    panel.innerHTML = `
      <div class="deletion-head">
        <span class="deletion-fail-mark" aria-hidden="true">!</span>
        <h2 id="deletion-title">Deletion failed</h2>
      </div>
      <p class="deletion-detail" id="deletion-detail">${esc(message)}</p>
      <p class="deletion-note small">The case has not been reported as deleted. Some of its
      records or files may already have been removed &mdash; reopen the case to see its
      current state, or repeat the deletion to finish it.</p>
      <div class="deletion-actions">
        <button type="button" class="secondary small" id="deletion-dismiss">Close</button>
      </div>`;
    panel.querySelector("#deletion-dismiss").addEventListener("click", () => {
      this.close();
      if (onClose) onClose();
    });
    panel.querySelector("#deletion-dismiss").focus({ preventScroll: true });
  },

  close() {
    this.stopTracking();
    if (this.timer) {
      window.clearInterval(this.timer);
      this.timer = null;
    }
    if (this.host) {
      this.host.remove();
      this.host = null;
    }
    document.body.classList.remove("deletion-open");
  },
};

// deletionSummaryHTML lists what is about to be removed, as a table
// rather than a sentence.
//
// The prose version ("Removing 1 collection, 7,074 evidence files, 2,319
// events, 1,023 findings and 35 correlations...") put six numbers in one
// run-on line, which is the hardest possible shape to read at the moment
// an analyst most wants to check them.
//
// Every figure comes from the summary the case page has ALREADY loaded.
// Nothing is fetched or estimated for this panel, and a count that is
// not available is omitted rather than shown as zero-by-default.
function deletionSummaryHTML(ids, evidence) {
  if (ids.length !== 1) {
    return `<p class="deletion-summary-note">Removing ${fmtCount(ids.length)} cases and all of their
      evidence, events and analysis.</p>`;
  }

  const loaded =
    overviewData && overviewData.c && overviewData.c.id === ids[0] ? overviewData.summary : null;
  if (!loaded) {
    return `<p class="deletion-summary-note">Removing this case's evidence, events and analysis.</p>`;
  }

  // Order matches how the case itself is built up: evidence first, then
  // what was derived from it.
  const rows = [
    ["Collections", loaded.collections],
    ["Evidence files", loaded.source_files],
    ["Events", loaded.events],
    ["Findings", loaded.findings],
    ["Correlations", loaded.correlations],
    ["ATT&CK techniques", loaded.technique_count],
    ["Investigations", loaded.investigations],
  ].filter(([, n]) => Number(n) > 0);

  if (rows.length === 0) {
    return `<p class="deletion-summary-note">This case holds no evidence, events or analysis.</p>`;
  }

  const table = rows
    .map(
      ([label, n]) => `<div class="deletion-row">
        <span class="deletion-row-label">${esc(label)}</span>
        <span class="deletion-row-value">${esc(fmtCount(n))}</span>
      </div>`
    )
    .join("");

  // The on-disk figure, and only what is true of THIS case.
  //
  // A size is a size: nothing derives a position from it.
  //
  // Three distinct answers, because they are three different facts. A
  // measured zero is not "unknown" -- it means Tracefall stores none of
  // this case's evidence itself, which is exactly what a local-path
  // collection looks like: it points at the investigator's own folder,
  // and deletion never touches it. Saying "evidence files are also being
  // removed" there would claim a deletion that will not happen.
  let disk;
  if (evidence && evidence.measured && evidence.files > 0) {
    disk = `<p class="deletion-summary-note">
      Evidence on disk: ${esc(fmtCount(evidence.files))} files &middot; ${esc(fmtBytes(evidence.bytes))}
    </p>`;
  } else if (evidence && evidence.measured) {
    disk = `<p class="deletion-summary-note">
      No evidence files are stored by Tracefall for this case, so none are removed from disk.
      Evidence you ingested from a local folder is left where it is.
    </p>`;
  } else {
    disk = `<p class="deletion-summary-note">Evidence files stored by Tracefall are also being removed.</p>`;
  }

  return `<div class="deletion-table">${table}</div>${disk}`;
}

// deletionNavGuard warns before a reload or tab close while a deletion
// is running.
//
// It cannot stop the request -- that is on the server and will finish
// either way -- but leaving the page mid-deletion loses the only
// indication of whether it succeeded, and a browser warning is the one
// mechanism available for that. In-app navigation needs no handler: the
// panel is modal and covers the sidebar.
const deletionNavGuard = {
  handler: null,
  arm() {
    if (this.handler) return;
    this.handler = (e) => {
      e.preventDefault();
      // Browsers show their own wording; returnValue is what enables it.
      e.returnValue = "";
      return "";
    };
    window.addEventListener("beforeunload", this.handler);
  },
  disarm() {
    if (!this.handler) return;
    window.removeEventListener("beforeunload", this.handler);
    this.handler = null;
  },
};

// confirmAndDeleteCases requires explicit confirmation (never a silent
// destructive action -- see requirement 13) before permanently deleting
// one or more cases and everything associated with them. onSuccess
// defaults to reloading the current page (right for the case list, where
// "the current page" is still valid afterward); the case detail page
// passes its own onSuccess to navigate back to the list instead, since
// its own case no longer exists to reload.
// confirmAndDeleteCases warns, deletes, and does not pretend to be
// finished before the server says it is.
//
// Deletion is SYNCHRONOUS: the request returns only after every row and
// the case's evidence directory are gone. So the honest UI is an
// in-flight state held until the response arrives -- not an optimistic
// navigation, and not a progress percentage. The server does not report
// how far through a deletion it is, so any number shown here would be
// invented; an indeterminate "Deleting..." is the truthful shape.
//
// The button is disabled for the duration. Without that, a second click
// on a large case fires a second DELETE while the first is still
// running, and the second one fails with "not found" -- an error message
// about an operation that is in fact succeeding.
async function confirmAndDeleteCases(ids, onSuccess, trigger) {
  const title = ids.length === 1 ? "Delete Case?" : `Delete ${ids.length} Cases?`;
  // The warning states exactly what goes and exactly what stays. It is
  // checked against the implementation by a test -- a deletion warning
  // that overstates or understates what it destroys is worse than none.
  const what =
    ids.length === 1
      ? "This permanently deletes this case and everything belonging to it:"
      : `This permanently deletes the ${ids.length} selected cases and everything belonging to them:`;
  const detail =
    `${what}\n\n` +
    "  \u2022 every evidence collection, and its files on disk\n" +
    "  \u2022 the original uploaded archive or disk image\n" +
    "  \u2022 every discovered and imported source file record\n" +
    "  \u2022 every parsed event, observation and raw evidence record\n" +
    "  \u2022 every finding, correlation, investigation and ATT&CK mapping\n" +
    "  \u2022 notes, tags, analyst status, analysis runs and the case audit history\n\n" +
    "Evidence you ingested from a local folder is NOT deleted: Tracefall only " +
    "removes storage it owns. The system security log is also kept, so the record " +
    "that this case existed and was deleted survives.\n\n" +
    "This cannot be undone.";
  // Measured BEFORE the confirmation is shown, so the walk never runs
  // during the deletion itself and cannot race the removal it would be
  // measuring. A failure here is not worth surfacing: the summary simply
  // says that evidence files are being removed, without a size.
  let evidence = null;
  if (ids.length === 1) {
    try {
      evidence = await api(`/cases/${ids[0]}/evidence-size`);
    } catch {
      evidence = null;
    }
  }

  if (!window.confirm(`${title}\n\n${detail}`)) return;

  const restore = beginDeleting(trigger, ids.length);
  if (!restore.started) return; // a deletion is already running

  // The summary is built BEFORE the request, while the case's own counts
  // are still loaded and still true.
  deletionProgress.open(
    ids.length === 1 ? "Deleting case\u2026" : `Deleting ${ids.length} cases\u2026`,
    deletionSummaryHTML(ids, evidence)
  );
  // Real stages, polled from the server, for a single-case deletion. A
  // bulk delete removes cases one at a time and publishes no combined
  // progress, so it stays on the indeterminate state rather than being
  // given a stage list it cannot substantiate.
  if (ids.length === 1) deletionProgress.track(ids[0]);
  deletionNavGuard.arm();

  const stop = () => {
    deletionNavGuard.disarm();
    restore();
  };

  try {
    if (ids.length === 1) {
      await api(`/cases/${ids[0]}`, { method: "DELETE" });
    } else {
      // A bulk delete answers 200 even when some cases failed: the
      // result carries a Failed map (see Service.DeleteCases). Treating
      // the 200 alone as success reported "deleted" for cases that are
      // still there, which is the one thing a deletion UI must never do.
      const res = await api(`/cases`, {
        method: "DELETE",
        body: JSON.stringify({ case_ids: ids }),
      });
      const failed = (res && res.failed) || {};
      const failedIDs = Object.keys(failed);
      if (failedIDs.length > 0) {
        const deleted = (res && res.deleted_case_ids) || [];
        stop();
        deletionProgress.fail(
          `${deleted.length} of ${ids.length} cases were deleted. ` +
            `${failedIDs.length} could not be: ` +
            failedIDs.map((id) => `${id} (${failed[id]})`).join("; "),
          () => window.location.reload()
        );
        return;
      }
    }

    // Drop the cached case payload before navigating. It is overwritten
    // on the next case open and the deleted case can no longer be
    // fetched anyway, so nothing could actually resurrect it -- but a
    // deleted case's data sitting in a module variable is not a thing to
    // leave to that argument.
    overviewData = null;
    renderedCaseId = null;
    currentCollections = [];
    // Only now. The server has finished; nothing before this point
    // claims completion, and the panel is torn down as the view it was
    // covering is replaced.
    stop();
    deletionProgress.close();
    (onSuccess || (() => window.location.reload()))();
  } catch (e) {
    stop();
    deletionProgress.fail(e.message || String(e));
  }
}

// beginDeleting disables every delete control and blocks a second
// attempt. Returns the undo, for the failure path -- on success the view
// is replaced, so nothing is restored.
//
// It deliberately does NOT relabel or animate the button.
//
// It used to: the trigger became "Deleting case..." with a sweeping
// underline, which put a second live status indicator on screen
// underneath the modal that was already reporting the same thing. Two
// indicators for one operation is worse than one -- an analyst has to
// work out whether they are showing the same deletion, and a button
// that animates behind a backdrop reads as something still interactive.
// The modal is the single authoritative deletion status; the button
// behind it is simply disabled, keeping its own label.
function beginDeleting(trigger, count) {
  // The returned function carries `started`, so the caller can tell a
  // real start from a refused duplicate. Without it a second click
  // opened a second progress panel over the first and then tore both
  // down on one response.
  if (deleteInFlight) {
    const noop = () => {};
    noop.started = false;
    return noop;
  }
  deleteInFlight = true;

  // Every delete control is disabled, including the one that was
  // clicked, so the block cannot be walked around by clicking a
  // different button for the same case.
  const others = [
    ...document.querySelectorAll("#delete-case-btn, #case-delete-selected-btn, .delete-collection-btn"),
  ];
  const btn = trigger instanceof HTMLElement ? trigger : null;
  if (btn && !others.includes(btn)) others.push(btn);
  others.forEach((b) => (b.disabled = true));

  // Everything else on the case is inert too, so nothing underneath can
  // be operated while its case is being removed.
  document.querySelectorAll(".case-header-actions, .sidenav").forEach((el) => {
    el.classList.add("deletion-inert");
  });

  const restore = () => {
    deleteInFlight = false;
    others.forEach((b) => (b.disabled = false));
    document.querySelectorAll(".deletion-inert").forEach((el) => {
      el.classList.remove("deletion-inert");
    });
  };
  restore.started = true;
  return restore;
}

// deleteInFlight guards against a second delete being started while one
// is still running. Deletion is synchronous and can take seconds on a
// large case; a second request would fail with "not found" and report an
// error for an operation that was actually succeeding.
let deleteInFlight = false;

// ---------------- Case detail ----------------

async function renderCaseDetail(caseId, tab, gen = ++routeRenderGen) {
  app.innerHTML = `<p class="empty">Loading case...</p>`;
  let data, collections, findings, attackTechniques, investigations;
  try {
    [data, collections, findings, attackTechniques, investigations] = await Promise.all([
      api(`/cases/${caseId}`),
      api(`/cases/${caseId}/evidence`),
      api(`/cases/${caseId}/findings`).catch(() => null),
      api(`/cases/${caseId}/attack`).catch(() => null),
      api(`/cases/${caseId}/investigations`).catch(() => null),
    ]);
  } catch (e) {
    if (gen !== routeRenderGen) return;
    app.innerHTML = errorBox(e);
    return;
  }
  if (gen !== routeRenderGen) return;
  const c = data.case;
  const summary = data.summary;
  currentCollections = collections;
  // A previous run can have zero findings. Use its timestamp too, as in
  // the case list, but never present invalidated results as merely stale.
  const invalidated = !!summary.analysis_invalidated;
  const staleAnalysis =
    !invalidated && c.status !== "analyzed" && (!!c.analyzed_at || summary.findings > 0 || summary.correlations > 0);

  // ---- Application shell (Phase 10B) ----
  //
  // The horizontal tab strip is replaced by a sidebar. Two things follow
  // from that and both matter:
  //
  //  * The case header stays mounted in <main>, so case identity, status
  //    and priority are visible from every view -- an investigator must
  //    never have to remember which case they are reading.
  //  * The panels that used to sit permanently above the tabs (notes,
  //    investigations preview, evidence collections, analysis) move into
  //    an "Overview" view. They were several screens of scrolling in
  //    front of every other tab; as a destination they cost nothing to
  //    reach and nothing to scroll past.
  app.innerHTML = `
    <div class="app-shell">
      ${renderSidebar(caseId, c, tab)}
      <div class="app-main" id="app-main" tabindex="-1">
        ${renderCaseHeader(caseId, c, summary, staleAnalysis, invalidated)}
        <div id="tab-content"><p class="empty">Loading...</p></div>
      </div>
    </div>
  `;

  // Data the Overview view needs but that is fetched once, here, with
  // the rest of the case. Held so switching away and back does not
  // refetch what has not changed.
  overviewData = { c, summary, collections, findings, attackTechniques, investigations, staleAnalysis, invalidated };

  wireSidebar(caseId);
  wireCaseMetadataControls(caseId);
  // Apply the server's authoritative lock state to the controls as soon
  // as the case renders, not only after a save.
  applyLifecycleLocks(data);
  // Absent for a non-admin: the control is not rendered at all.
  document.getElementById("delete-case-btn")?.addEventListener("click", (ev) =>
    confirmAndDeleteCases(
      [caseId],
      () => {
        window.location.hash = "#/";
      },
      ev.currentTarget
    )
  );

  if (renderedCaseId !== caseId) tabScroll.delete("summary");
  renderedCaseId = caseId;
  renderedTab = tab;
  await renderTabContent(caseId, tab, collections);
}

// overviewData caches the case-level payloads the Overview view renders,
// so moving between views does not refetch them.
let overviewData = null;

// latestCompletedPipelineJob retains the most recent succeeded pipeline job
// across the post-pipeline dashboard refresh so the Report Ready card remains
// prominently visible once findings, correlations, and summary counts update.
let latestCompletedPipelineJob = null;

// CASE_NAV is the single definition of the case's navigation: order,
// labels, and the route key each maps to. The sidebar renders from it
// and switchTab marks the active item from it, so the two can never
// disagree about what "findings" means.
const CASE_NAV = [
  { key: "overview", label: "Overview" },
  { key: "evidence", label: "Evidence" },
  { key: "summary", label: "Timeline" },
  { key: "findings", label: "Findings" },
  { key: "investigations", label: "Investigations" },
  { key: "correlations", label: "Activity Chains" },
  { key: "attack", label: "ATT&CK" },
  // Phase 21. Placed after the analysis views and before the audit
  // trail: it is a way of LOOKING at evidence, like the Timeline, not a
  // record of what was done to the case.
  { key: "geomap", label: "Photo Map" },
  // Outside services sits before the audit trail: what it does is recorded there.
  { key: "external", label: "Outside services" },
  { key: "audit", label: "Audit History" },
];

// Local line icons stay decorative. The anchors and labels in CASE_NAV
// remain the complete navigation model, also used by keyboard and touch.
const SHELL_ICONS = {
  overview: "M3 3h7v8H3zM14 3h7v5h-7zM3 15h7v6H3zM14 12h7v9h-7z",
  evidence: "M3 7V5a1 1 0 0 1 1-1h6l2 3h8a1 1 0 0 1 1 1v11H3zM3 10h18",
  summary: "M6 3v3m0 4v4m0 4v3M4 8a2 2 0 1 0 4 0 2 2 0 1 0-4 0M4 16a2 2 0 1 0 4 0 2 2 0 1 0-4 0M12 8h9m-9 8h6",
  findings: "M5 21V4c5-4 9 4 15 0v10c-6 4-10-4-15 0",
  investigations: "M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 1 1 13 0ZM15.5 15.5 21 21M8 11l2 2 3-4",
  correlations: "M9 14l6-6M8 10l-3 3a4 4 0 0 0 6 6l3-3m-4-8 3-3a4 4 0 0 1 6 6l-3 3",
  attack: "M3 4h18v16H3zM3 10h18M9 4v16m6-16v16m0-5h6M3 15h6",
  geomap: "M20 10c0 5-8 12-8 12S4 15 4 10a8 8 0 1 1 16 0Zm-5 0a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z",
  external: "M10 4H4v16h16v-6M13 3h8v8M21 3 10 14",
  audit: "M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v5l3 2",
  cases: "M3 8h18v13H3zM6 5h12M9 2h6",
  settings: "M3 7h4m4 0h10M3 17h10m4 0h4M7 5h4v4H7zM13 15h4v4h-4z",
  close: "M6 6l12 12m0-12L6 18",
  download: "M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3 2",
};

function shellIcon(key) {
  return `<svg class="shell-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${SHELL_ICONS[key]}"/></svg>`;
}

// renderSidebar draws the application navigation.
//
// It is a real <nav> of <a href> elements: these DO change location
// (the hash route), so they are links, and middle-click/open-in-new-tab
// keep working. The active item carries aria-current="page".
function renderSidebar(caseId, c, tab) {
  const item = (n) => {
    const active = n.key === tab;
    return `<a class="sidenav-item${active ? " active" : ""}" data-tab="${n.key}"
               href="#/cases/${caseId}/${n.key}"${active ? ' aria-current="page"' : ""}>${shellIcon(n.key)}<span>${n.label}</span></a>`;
  };
  return `
    <a class="skip-link" href="#app-main">Skip to main content</a>
    <button type="button" class="sidebar-toggle" id="sidebar-toggle"
            aria-expanded="false" aria-controls="sidebar" aria-describedby="sidebar-current" aria-label="Open navigation menu">
      <span class="sidebar-toggle-bars" aria-hidden="true"></span>
      <span>Menu</span>
      <span id="sidebar-current">${esc(CASE_NAV.find((n) => n.key === tab)?.label || "")}</span>
    </button>
    <div class="sidebar-scrim" id="sidebar-scrim" hidden></div>
    <aside class="sidebar" id="sidebar">
      <button type="button" class="secondary" id="sidebar-close" aria-label="Close navigation menu">${shellIcon("close")}</button>
      <nav class="sidenav" aria-label="Case navigation">
        <div class="sidenav-group">
          <div class="sidenav-heading" id="sidenav-case-heading">Case</div>
          <div class="sidenav-case" title="${esc(c.name)}">${esc(c.name)}</div>
          ${CASE_NAV.map(item).join("")}
        </div>
        <div class="sidenav-group">
          <div class="sidenav-heading">System</div>
          <a class="sidenav-item" href="#/">${shellIcon("cases")}All Cases</a>
          ${integrationSettingsLink("sidenav-item")}
        </div>
      </nav>
    </aside>`;
}

// wireSidebar handles the small-viewport menu.
//
// aria-expanded tracks the real state, focus moves into the panel when
// it opens and back to the button when it closes, Escape closes it, and
// choosing a destination closes it -- a menu that stayed open over the
// content it just navigated to would hide the answer.
function wireSidebar(caseId) {
  const toggle = document.getElementById("sidebar-toggle");
  const sidebar = document.getElementById("sidebar");
  const scrim = document.getElementById("sidebar-scrim");
  if (!toggle || !sidebar) return;

  // This is a focus jump, not a new hash route.
  document.querySelector(".skip-link").addEventListener("click", (e) => {
    e.preventDefault();
    document.getElementById("app-main").focus();
  });
  document.getElementById("sidebar-close").addEventListener("click", closeSidebarAndRestoreFocus);
  sidebar.addEventListener("keydown", (e) => {
    if (document.body.classList.contains("sidebar-open")) keepTabInside(e, sidebar);
  });
  toggle.addEventListener("click", () => setSidebarOpen(!document.body.classList.contains("sidebar-open")));
  scrim.addEventListener("click", () => closeSidebarAndRestoreFocus());
  sidebar.addEventListener("click", (e) => {
    if (e.target.closest("a") && document.body.classList.contains("sidebar-open")) closeSidebarAndRestoreFocus();
  });
}

// setSidebarOpen looks its elements up at CALL TIME rather than closing
// over them.
//
// The sidebar is re-rendered on every case render, so a handler that
// captured the elements would keep driving a detached toggle from a
// previous render: Escape closed the menu (the body class is global) but
// set aria-expanded on an element no longer in the document, leaving the
// real button announcing "expanded" over a closed menu, and moving focus
// to a detached node.
function setSidebarOpen(open) {
  const toggle = document.getElementById("sidebar-toggle");
  const sidebar = document.getElementById("sidebar");
  const scrim = document.getElementById("sidebar-scrim");
  document.body.classList.toggle("sidebar-open", open);
  if (toggle) {
    toggle.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-label", open ? "Close navigation menu" : "Open navigation menu");
  }
  if (scrim) scrim.hidden = !open;
  if (open && sidebar) (sidebar.querySelector('[aria-current="page"]') || sidebar.querySelector(".sidenav-item"))?.focus();
}

function closeSidebarAndRestoreFocus() {
  setSidebarOpen(false);
  document.getElementById("sidebar-toggle")?.focus();
}

// Only contain Tab while an overlay is open. Search rebuilds its results,
// so look up the focusable controls on each Tab rather than caching them.
function keepTabInside(event, host) {
  if (event.key !== "Tab" || !host) return;
  const stops = Array.from(host.querySelectorAll('a[href], button:enabled, input:enabled'))
    .filter((el) => el.tabIndex >= 0 && el.getClientRects().length);
  const first = stops[0];
  const last = stops[stops.length - 1];
  if (event.target === (event.shiftKey ? first : last)) {
    event.preventDefault();
    (event.shiftKey ? last : first).focus();
  }
}

window.matchMedia("(max-width: 900px)").addEventListener("change", (event) => {
  const sidebar = document.getElementById("sidebar");
  if (!sidebar) return;
  if (event.matches && sidebar.contains(document.activeElement)) closeSidebarAndRestoreFocus();
  else setSidebarOpen(false);
});

// Registered ONCE for the life of the page, not per render -- see
// setSidebarOpen. Re-registering per render accumulated a listener for
// every case ever opened.
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && document.body.classList.contains("sidebar-open")) {
    closeSidebarAndRestoreFocus();
  }
});

// renderCaseStateBadges is the case's state, at a glance, in the header.
//
// Three questions an analyst asks before anything else -- where is this
// case in the workflow, how urgent is it, and can I trust what is on
// screen -- previously required reading three separate places: a badge
// for the engine status, and two dropdowns further down for workflow
// status and priority. Answering them now takes one look.
//
// These badges are DISPLAY ONLY. Editing still happens through the
// selects below, which remain the single place state is changed, so
// there is exactly one control per piece of state and no ambiguity
// about which one is authoritative.
function renderCaseStateBadges(c, staleAnalysis, invalidated) {
  return `
    <div class="case-state-badges" role="group" aria-label="Case state">
      ${caseWorkflowBadge(c.case_status)}
      ${casePriorityBadge(c.priority)}
      ${analysisStateBadge(c, staleAnalysis, invalidated)}
    </div>`;
}

// caseWorkflowBadge shows the ANALYST workflow state (open /
// investigating / contained / closed). Deliberately not the engine
// status: the two are different axes and conflating them has been a
// standing bug risk in this codebase -- see statusBadge's own note.
function caseWorkflowBadge(caseStatus) {
  const st = caseStatus || "open";
  const locked = st === "contained" || st === "closed";
  const title = locked
    ? `Case is ${st}: its evidence set is locked and cannot be added to, imported or deleted.`
    : `Case is ${st}: evidence can still be added, imported and deleted.`;
  return `<span class="badge case-state case-state-${esc(st)}" title="${esc(title)}">${esc(st.toUpperCase())}</span>`;
}

// casePriorityBadge shows triage priority, styled with the SAME
// vocabulary as artifact priority elsewhere and deliberately apart from
// finding severity -- an analyst's urgency judgement is not a detection
// verdict.
function casePriorityBadge(priority) {
  const p = priority || "medium";
  return `<span class="badge prio prio-${esc(p)}" title="Analyst triage priority: ${esc(p)}">${esc(p.toUpperCase())}</span>`;
}

// analysisStateBadge answers "can I trust what is on screen?".
//
// Three distinct states, never collapsed: analysis has never been run,
// analysis is current, or analysis exists but the evidence has changed
// underneath it. The third is the dangerous one -- results that look
// authoritative but describe evidence that is no longer what the case
// holds -- so it is the one that gets the warning styling.
// The case LIST has no summary to compute staleAnalysis from -- /api/cases
// returns bare cases -- so when the flag is not supplied it is derived
// from fields the case itself carries: an analysis timestamp plus an
// engine status that has since moved off "analyzed" means evidence
// changed after the last run. That is the same fact the detail page's
// flag encodes, read from data the list already has, so the two views
// agree without widening the API.
function analysisStateBadge(c, staleAnalysis, invalidated) {
  const stale = staleAnalysis === undefined ? !!c.analyzed_at && c.status !== "analyzed" : staleAnalysis;
  // Invalidated outranks everything. A case whose evidence was deleted
  // has no valid analysis at all, so it is neither stale (which means
  // results still describe evidence that EXISTS) nor never-analyzed
  // (which would deny that analysis ever ran).
  if (invalidated) {
    return `<span class="badge analysis-state analysis-never"
                  title="The evidence this case's analysis was derived from has been deleted, so there is no valid analysis for the evidence the case now holds. The previous run is retained in the case history, marked invalidated.">NOT ANALYZED</span>`;
  }
  if (stale) {
    return `<span class="badge analysis-state analysis-stale"
                  title="Findings, correlations, investigations and ATT&amp;CK results were produced before the evidence last changed. Re-run analysis before treating them as current.">ANALYSIS STALE</span>`;
  }
  if (c.status === "analyzed") {
    return `<span class="badge analysis-state analysis-current"
                  title="Analysis is current for the evidence this case holds${c.analyzed_at ? ", last run " + esc(fmtTime(c.analyzed_at)) : ""}.">ANALYZED</span>`;
  }
  return `<span class="badge analysis-state analysis-never"
                title="Analysis has never been run for this case.">NEVER ANALYZED</span>`;
}

// renderCaseHeader is the always-visible case identity band.
//
// Two rows by design (section 15): identity and actions on top,
// metadata below. Both wrap rather than overflow, so a narrow viewport
// stacks them instead of introducing a horizontal scrollbar -- and
// nothing is hidden to achieve that, because case status and priority
// are forensic context, not decoration.
function renderCaseHeader(caseId, c, summary, staleAnalysis, invalidated) {
  return `
    <header class="case-header">
      <div class="case-header-top">
        <div class="case-identity">
          <div class="case-title-line">
            <h1>${esc(c.name)}</h1>
            <span class="muted small mono case-id">${esc(c.id)}</span>
          </div>
          ${c.description ? `<div class="case-description muted small">${esc(c.description)}</div>` : ""}
        </div>
        <div class="case-header-actions">
          ${renderCaseStateBadges(c, staleAnalysis, invalidated)}
          <div class="case-tools">
            <div class="dropdown">
              <button type="button" class="secondary small" id="export-case-btn"
                      aria-haspopup="true" aria-expanded="false" aria-controls="export-menu">${shellIcon("download")}Export &#9662;</button>
              <div id="export-menu" class="dropdown-menu hidden" role="menu" aria-labelledby="export-case-btn">
                <a role="menuitem" href="/api/cases/${caseId}/export" target="_blank" rel="noopener">Case JSON</a>
                <a role="menuitem" href="/api/cases/${caseId}/export/timeline.csv" target="_blank" rel="noopener">Timeline CSV</a>
                <a role="menuitem" href="/api/cases/${caseId}/export/findings.csv" target="_blank" rel="noopener">Findings CSV</a>
                <div class="dropdown-divider" role="separator"></div>
                <a role="menuitem" href="/api/cases/${caseId}/export/iocs.csv" target="_blank" rel="noopener">IOCs (CSV)</a>
                <a role="menuitem" href="/api/cases/${caseId}/export/iocs.stix.json" target="_blank" rel="noopener">IOCs (STIX 2.1)</a>
                <a role="menuitem" href="/api/cases/${caseId}/export/iocs.txt" target="_blank" rel="noopener">IOCs (Defanged TXT)</a>
                <div class="dropdown-divider" role="separator"></div>
                <a role="menuitem" href="/api/cases/${caseId}/report.html" target="_blank" rel="noopener">Forensic report (HTML)</a>
                <a role="menuitem" href="/api/cases/${caseId}/report.pdf" target="_blank" rel="noopener">Forensic report (PDF)</a>
                <a role="menuitem" href="/api/cases/${caseId}/report.zip">Report bundle (ZIP + hash manifest)</a>
              </div>
            </div>
            ${canDelete() ? `<button type="button" class="danger small" id="delete-case-btn">Delete Case</button>` : ""}
          </div>
        </div>
      </div>

      <div class="case-meta">
        <div class="case-meta-edit-label muted small">Edit case state</div>
        <div class="case-meta-edit">
          <div class="case-meta-fields">
            <div class="case-meta-item">
              <label class="muted small" for="case-status-select">Case status</label>
              <select id="case-status-select" class="filter-input">
                ${["open", "investigating", "contained", "closed"].map((st) => `<option value="${st}" ${c.case_status === st ? "selected" : ""}>${st[0].toUpperCase() + st.slice(1)}</option>`).join("")}
              </select>
            </div>
            <div class="case-meta-item">
              <label class="muted small" for="case-priority-select">Priority</label>
              <select id="case-priority-select" class="filter-input">
                ${["low", "medium", "high", "critical"].map((pr) => `<option value="${pr}" ${c.priority === pr ? "selected" : ""}>${pr[0].toUpperCase() + pr.slice(1)}</option>`).join("")}
              </select>
            </div>
          </div>
        </div>
        <dl class="case-meta-facts">
          <div class="case-fact">
            <dt class="muted small">Created</dt>
            <dd class="small">${esc(fmtTime(c.created_at))}</dd>
          </div>
          <div class="case-fact">
            <dt class="muted small">Last analyzed</dt>
            <dd class="small">${invalidated ? "Invalidated" : c.analyzed_at ? esc(fmtTime(c.analyzed_at)) : staleAnalysis || c.status === "analyzed" ? NO_TIMESTAMP_LABEL : "Never analyzed"}</dd>
          </div>
        </dl>
      </div>
      <div id="case-save-bar" hidden></div>
      <div id="case-metadata-error"></div>
      <div id="case-lock-banner"></div>
      ${
        invalidated
          ? `<div class="stale-banner" role="status">
        <strong>Analysis invalidated: its evidence was deleted</strong>
        <div>Past findings, correlations, investigations and ATT&amp;CK results are no longer valid. The previous run remains in the case history.${summary.collections > 0 ? " Run analysis on the remaining evidence for new results." : ""}</div>
      </div>`
          : staleAnalysis
          ? `<div class="stale-banner" role="status">
        <strong>Evidence changed since last analysis</strong>
        <div>Findings, correlations, investigations and ATT&amp;CK techniques on every view reflect the previous run${c.analyzed_at ? ` (${esc(fmtTime(c.analyzed_at))})` : ""}, not the current evidence. Re-run analysis in Overview before treating these results as current.</div>
      </div>`
          : ""
      }
    </header>`;
}

// Missing counts and runs without results must not look like measured zeroes.
function overviewCount(value) {
  return Number.isFinite(value) ? fmtCount(value) : "N/A";
}

function overviewSeverity(kind, counts) {
  return `<div class="overview-severity" data-severity-for="${kind}">${Object.keys(SEVERITY_RANK)
    .map((level) => `<span data-level="${level}"${counts?.[level] > 0 ? "" : ' class="muted"'}>${severityBadge(level)} <strong>${overviewCount(counts?.[level])}</strong></span>`)
    .join("")}</div>`;
}

function renderOverviewTab(content, caseId) {
  if (!overviewData) {
    content.innerHTML = `<p class="empty">Loading...</p>`;
    return;
  }
  const { c, summary, collections, findings, attackTechniques, investigations, staleAnalysis, invalidated } = overviewData;
  const current = !invalidated && c.status === "analyzed";
  const hasResults = current || staleAnalysis;
  content.classList.add("case-overview");

  const completedBanner =
    latestCompletedPipelineJob && latestCompletedPipelineJob.caseId === caseId && current
      ? renderPipelineOutcome(latestCompletedPipelineJob.job)
      : "";
  const evidence = `
    <section class="panel overview-evidence">
      <div class="row between">
        <h2>Evidence Collections</h2>
        <button type="button" id="add-evidence-btn">+ Add Evidence</button>
        <div id="tab-lock-banner"></div>
      </div>
      ${renderAddEvidenceForm(caseId, false)}
      <div id="memory-watch-list"></div>
      <div id="collections-list">${renderCollectionsList(caseId, collections)}</div>
    </section>`;
  const analysis = `<div class="panel" id="analysis-panel">${renderAnalysisAction(c, summary, staleAnalysis)}</div>`;
  const stat = (label, value) =>
    `<div class="stat"><div class="n">${overviewCount(value)}</div><div class="l">${label}</div></div>`;
  const resultStats = hasResults ? `
    <div class="overview-stats">
      ${stat("Findings", summary.findings)}
      ${stat("Investigations", summary.investigations)}
      ${stat("Correlations", summary.correlations)}
      ${stat("ATT&amp;CK techniques", summary.technique_count)}
    </div>` : `<p class="muted small">${invalidated ? "No valid results for the current evidence." : "Results will appear after analysis."}</p>`;
  const metrics = `
    <section class="panel overview-summary">
      ${hasResults ? `
        <div class="overview-breakdown">
          <div>
            <div class="row between overview-heading">
              <h2>Findings by severity</h2>
              <a href="#/cases/${caseId}/findings">Review findings &rarr;</a>
            </div>
            ${overviewSeverity("findings", summary.severity_counts)}
          </div>
          <div>
            <div class="row between overview-heading">
              <h2>Investigations by severity</h2>
              <a href="#/cases/${caseId}/investigations">View all investigations &rarr;</a>
            </div>
            ${overviewSeverity("investigations", summary.investigation_severity_counts)}
          </div>
        </div>
        <p class="overview-context small">Investigations group related activity. Their severity can differ from that of individual findings.</p>` : ""}
      <div class="summary-grid">
        <div>
          <h3>${staleAnalysis ? "Previous analysis results" : "Analysis results"}</h3>
          ${resultStats}
        </div>
        <div>
          <h3>Evidence coverage</h3>
          <div class="overview-stats">
            ${stat("Collections", summary.collections)}
            ${stat("Imported source files", summary.imported_source_files)}
            ${stat("Events", summary.events)}
          </div>
        </div>
      </div>
    </section>`;

  const top = hasResults ? sortInvestigationsForUI(investigations, "risk").slice(0, 5) : [];
  const priority = hasResults ? `
    <section class="panel" id="investigations-panel">
      <div class="row between overview-heading">
        <h2>Priority investigations${staleAnalysis ? " (previous run)" : ""}</h2>
        ${top.length ? `<span class="small muted">Highest risk first</span>` : ""}
      </div>
      ${top.length ? renderInvestigationList(caseId, top) : `<p class="muted small">${
        investigations && summary.investigations === 0 ? "This run produced no investigations." : "Investigation details unavailable. Open Investigations to retry."
      }</p>`}
      <div class="investigation-summary">${buildInvestigationSummary(summary, findings, attackTechniques)}</div>
    </section>` : "";


  // Keep visual and keyboard order together. Each form mounts only once.
  content.innerHTML = `
    <div id="pipeline-outcome-banner">${completedBanner}</div>
    ${!collections.length ? evidence : ""}
    ${!current ? analysis : ""}
    ${metrics}
    ${priority}
    ${current ? analysis : ""}
    ${collections.length ? evidence : ""}

    <div class="panel">
      <h2>Analyst Notes &amp; Tags</h2>
      <p class="muted small">Analyst observations and labels do not change the detection results.</p>
      <div id="case-notes"></div>
      <div id="case-tags"></div>
    </div>

    <div class="panel ai-overview-card" id="overview-ai-synthesis">
      <div class="row between">
        <h2>AI-Assisted Executive Synthesis <span class="external-optional">Optional &middot; Draft, not evidence</span></h2>
        <a class="small" href="#/cases/${caseId}/external">Open AI &amp; Ask AI &rarr;</a>
      </div>
      <p class="muted small">Checking optional AI synthesis status...</p>
    </div>
  `;

  const bannerCont = document.querySelector("#pipeline-outcome-banner #import-continue-btn");
  if (bannerCont) {
    bannerCont.addEventListener("click", () => {
      latestCompletedPipelineJob = null;
      const b = document.getElementById("pipeline-outcome-banner");
      if (b) b.innerHTML = "";
    });
  }

  wireEvidenceHeader(caseId);
  wireAnalysisAction(caseId);
  wireCollectionIntegrity(caseId, document.getElementById("collections-list"));
  wireMemoryNovelty(caseId, document.getElementById("collections-list"));
  wirePendingScanRefresh(caseId, document.getElementById("collections-list"));
  const watchListEl = document.getElementById("memory-watch-list");
  wireMemoryWatch(caseId, watchListEl);
  wireMemoryWatchForm(caseId, document.getElementById("memory-watch-panel"), watchListEl);
  renderNotesSection(document.getElementById("case-notes"), caseId, "case", caseId);
  renderTagsSection(document.getElementById("case-tags"), caseId, "case", caseId);
  renderOverviewAISynthesis(document.getElementById("overview-ai-synthesis"), caseId);
}

async function renderOverviewAISynthesis(box, caseId) {
  if (!box) return;
  try {
    const [nvRes, rvRes] = await Promise.allSettled([
      api(`/cases/${caseId}/enrich/narrative`),
      api(`/cases/${caseId}/enrich/case-review`),
    ]);
    if (!box.isConnected) return;
    const nv = nvRes.status === "fulfilled" ? nvRes.value : null;
    const rv = rvRes.status === "fulfilled" ? rvRes.value : null;
    if (!nv && !rv) throw (nvRes.reason || rvRes.reason || new Error("AI synthesis status unavailable"));
    const nvOk = nv?.latest && nv.latest.status === "ok" && (nv.latest.sentences || []).length > 0;
    const rvOk = rv?.latest && rv.latest.status === "ok" && (rv.latest.sentences || []).length > 0;
    if (!nvOk && !rvOk) {
      const configured = nv?.configured || rv?.configured;
      box.innerHTML = `
        <div class="row between">
          <h2>AI-Assisted Executive Synthesis <span class="external-optional">Optional &middot; Not yet requested</span></h2>
          <a class="btn-secondary small" href="#/cases/${caseId}/external">${configured ? "Generate AI Synthesis or Ask AI &rarr;" : "Configure LLM / Outside services &rarr;"}</a>
        </div>
        <p class="muted small">Detection and correlation do not depend on AI. Optional drafts and cited Q&amp;A are available through <strong>Outside services</strong>.</p>`;
      return;
    }
    const primary = nvOk ? nv.latest : rv.latest;
    const label = nvOk ? "AI Executive Narrative" : "AI Bounded Case Review";
    const items = (primary.sentences || [])
      .slice(0, 6)
      .map((x) => {
        const allCites = x.cites || [];
        const shownCites = allCites.slice(0, 4).map((c) => externalCitation(c.kind, c.id)).join(" ");
        const extraCites =
          allCites.length > 4
            ? ` <details style="display:inline-block"><summary class="small">+${allCites.length - 4} more</summary>${allCites.slice(4).map((c) => externalCitation(c.kind, c.id)).join(" ")}</details>`
            : "";
        return `<li>${x.kind ? `<span class="badge">${esc(x.kind)}</span> ` : ""}${esc(x.text)} <span class="source-links">${shownCites}${extraCites}</span></li>`;
      })
      .join("");
    const extraCount = Math.max(0, (primary.sentences || []).length - 6);
    const rvBadge = nvOk && rvOk ? ` &middot; +${rv.latest.sentences.length} bounded review insight(s)` : "";
    box.innerHTML = `
      <div class="row between">
        <h2>AI-Assisted Executive Synthesis <span class="external-optional">${esc(label)} &middot; Draft, not evidence</span></h2>
        <a class="small" href="#/cases/${caseId}/external">Full AI Analysis &amp; Ask AI &rarr;</a>
      </div>
      <p class="small muted">Model: <span class="mono">${esc(primary.model || "")}</span> &middot; ${esc(fmtTime(primary.created_at))}${primary.prompt_tokens || primary.completion_tokens ? ` &middot; ${primary.prompt_tokens} in / ${primary.completion_tokens} out tokens` : ""}${rvBadge}</p>
      ${primary.stale ? `<p class="small"><strong>Note:</strong> Case evidence changed after this draft was written; regenerate under Outside services.</p>` : ""}
      <ol>${items}</ol>
      ${extraCount ? `<p class="small muted">+${extraCount} more cited point(s) in <a href="#/cases/${caseId}/external">Outside services</a>.</p>` : ""}`;
    wireExternalCitations(box, caseId);
  } catch {
    if (!box.isConnected) return;
    box.innerHTML = `
      <div class="row between">
        <h2>AI-Assisted Executive Synthesis <span class="external-optional">Optional</span></h2>
        <a class="small" href="#/cases/${caseId}/external">Open Outside services &rarr;</a>
      </div>
      <p class="muted small">AI synthesis status unavailable. Deterministic findings above are unaffected.</p>`;
  }
}

// renderTabContent renders exactly one tab into #tab-content. Split out
// of renderCaseDetail so switching tabs can re-render only this, leaving
// the page chrome (header, evidence, analysis panels) untouched -- see
// switchTab.
async function renderTabContent(caseId, tab, collections) {
  const host = document.getElementById("tab-content");
  if (!host) return;
  // Mount an isolated slot per tab render so any stale async tab renderer that
  // resolves after the user switches tabs sees content.isConnected === false
  // and can never overwrite the newly active tab's DOM.
  const content = document.createElement("div");
  content.className = "tab-content-slot";
  host.replaceChildren(content);
  try {
    switch (tab) {
      case "overview":
        renderOverviewTab(content, caseId);
        break;
      case "investigations":
        await renderInvestigationsTab(content, caseId);
        break;
      case "findings":
        await renderFindingsTab(content, caseId);
        break;
      case "attack":
        await renderAttackTab(content, caseId);
        break;
      case "correlations":
        await renderCorrelationsTab(content, caseId);
        break;
      case "evidence":
        await renderEvidenceTab(content, caseId, collections);
        break;
      case "geomap":
        await renderGeoMapTab(content, caseId);
        break;
      case "external":
        await renderExternalTab(content, caseId);
        break;
      case "audit":
        await renderAuditTab(content, caseId);
        break;
      default:
        await renderTimelineTab(content, caseId, collections);
    }
  } catch (e) {
    if (content.isConnected) content.innerHTML = errorBox(e);
  }
  if (!content.isConnected) return;
  // Controls that live INSIDE the tab body -- "+ Add Evidence" is the
  // one that matters -- are created after the case chrome, so the lock
  // has to be re-applied once the body exists. Without this the button
  // is offered on a locked case and can only fail with a 409.
  applyTabLifecycleLocks();
}

// applyTabLifecycleLocks hides evidence-mutating controls inside the
// current tab body. Presentation only: the server refuses these
// operations regardless (internal/api/lifecycle.go).
function applyTabLifecycleLocks() {
  const locked = !lifecycleState.evidenceMutable;

  const addBtn = document.getElementById("add-evidence-btn");
  if (addBtn) addBtn.hidden = locked;

  // Every branch below is SYMMETRIC -- it restores the control when the
  // case is mutable, not only hides it when locked. The hiding used to
  // be one-way, which was invisible while this only ever ran on a
  // freshly rendered tab (whose controls start visible) but leaves a
  // reopened case permanently stripped now that it also runs against an
  // already-rendered one.
  const form = document.getElementById("add-evidence-form");
  if (form && locked) {
    form.classList.add("hidden");
    if (addBtn) syncEvidenceToggle(addBtn, form);
  }

  document.querySelectorAll(".evidence-file-delete-btn, #evidence-delete-selected-btn, .collection-danger, #evidence-select-all-btn, #evidence-clear-btn")
    .forEach((b) => (b.hidden = locked || !canDelete()));
  document.querySelectorAll(".evidence-file-checkbox").forEach((cb) => (cb.disabled = locked || !canDelete()));

  const host = document.getElementById("tab-lock-banner");
  if (host) host.innerHTML = host.closest(".overview-evidence")
    ? (locked ? `<span class="lock-banner">Changes locked</span>` : "")
    : renderLockBanner();
}

// switchTab handles a tab change within the case already on screen.
//
// The whole point is NOT re-running renderCaseDetail: that starts by
// blanking #app to "Loading case..." while it refetches, which collapses
// the document to ~190px. The browser clamps scrollY to 0 against that
// height, and the position is gone before the new content restores the
// height -- which is exactly the "clicking a tab jumps me back to the
// top" the investigator sees after scrolling deep into a Timeline.
//
// Instead the chrome stays mounted and only #tab-content is replaced.
// Each tab's scroll offset is remembered on the way out and restored on
// the way back in, so returning to a tab returns to where you were.
async function switchTab(caseId, tab) {
  if (renderedCaseId !== caseId) return false; // different case -- full render needed
  const content = document.getElementById("tab-content");
  if (!content) return false;

  tabScroll.set(renderedTab, window.scrollY);
  renderedTab = tab;
  const jumping = pendingSearchJump?.caseId === caseId && (
    (tab === "summary" && pendingSearchJump.type === "event") ||
    (tab === "findings" && pendingSearchJump.type === "finding") ||
    (tab === "correlations" && pendingSearchJump.type === "correlation")
  );

  document.querySelectorAll(".sidenav-item[data-tab]").forEach((a) => {
    const active = a.dataset.tab === tab;
    a.classList.toggle("active", active);
    if (active) {
      a.setAttribute("aria-current", "page");
      document.getElementById("sidebar-current").textContent = a.textContent;
    } else a.removeAttribute("aria-current");
  });

  // Hold the content box at its current height while the new tab loads,
  // so the page can't collapse (and lose scroll) in the gap between
  // clearing the old content and the new content arriving.
  const heightFloor = content.getBoundingClientRect().height;
  content.style.minHeight = `${heightFloor}px`;
  try {
    await renderTabContent(caseId, tab, currentCollections);
  } finally {
    content.style.minHeight = "";
  }

  const saved = tabScroll.get(tab);
  if (saved !== undefined && !jumping && renderedTab === tab && renderedCaseId === caseId) {
    // Only restore if the new content is actually tall enough; otherwise
    // leave the browser's own clamped position rather than fighting it.
    const max = document.documentElement.scrollHeight - window.innerHeight;
    window.scrollTo({ top: Math.min(saved, Math.max(max, 0)), behavior: "instant" });
  }
  return true;
}

// ---------------- Pagination (Phase 10B) ----------------
//
// ONE pagination implementation, shared by Evidence, Timeline, Findings
// and Investigations. Four screens needing the same control is exactly
// how four subtly different controls get written -- one that clamps an
// out-of-range page and one that blanks, one that resets on filter and
// one that does not -- so the behaviour is defined once here.
//
// The rule that matters forensically: a page is a VIEW, never a filter
// on what exists. Every pager states the true total of matching records,
// so a page boundary is never mistaken for the end of the evidence.

// pagerStates holds one state object per pager, keyed by prefix. Like
// filterStates it is scoped, so paging one case's Findings never
// restores a page number from a different case.
const pagerStates = new Map();

// pagerFor returns the live state for a pager, creating it (or replacing
// a state belonging to a different scope) as needed.
function pagerFor(prefix, cfg) {
  const sizes = cfg.sizes || [25, 50, 100];
  const scope = cfg.scope || "";
  const stored = pagerStates.get(prefix);
  if (stored && stored.scope === scope) return stored;
  const fresh = {
    scope,
    sizes,
    page: 1,
    pageSize: sizes.includes(cfg.defaultSize) ? cfg.defaultSize : sizes[0],
  };
  pagerStates.set(prefix, fresh);
  return fresh;
}

// resetPage sends a pager back to page 1. Called whenever the RESULT SET
// changes -- a filter, a search, a page-size change -- because staying on
// page 7 of a result that now has two pages shows an empty screen and
// reads as "no results".
function resetPage(prefix) {
  const st = pagerStates.get(prefix);
  if (st) st.page = 1;
}

// paginate slices the current page out of an already-filtered, ordered
// array, clamping the page if the set shrank underneath it.
function paginate(prefix, items) {
  const st = pagerStates.get(prefix);
  if (!st) return { items, page: 1, pageSize: items.length, total: items.length, totalPages: 1, from: 1, to: items.length };
  const total = items.length;
  const totalPages = Math.max(1, Math.ceil(total / st.pageSize));
  if (st.page > totalPages) st.page = totalPages;
  if (st.page < 1) st.page = 1;
  const start = (st.page - 1) * st.pageSize;
  const slice = items.slice(start, start + st.pageSize);
  return {
    items: slice,
    page: st.page,
    pageSize: st.pageSize,
    total,
    totalPages,
    from: total === 0 ? 0 : start + 1,
    to: start + slice.length,
  };
}

// renderPager draws the control. `p` is either the object paginate()
// returned (client-side pagers) or the same shape built from a server
// page response, so both kinds render identically.
//
// It is a <nav> with labelled buttons rather than links: these change a
// view, not a location, and a screen reader announcing "link" for
// something that does not navigate is a lie.
function renderPager(prefix, p, opts) {
  const o = opts || {};
  const noun = o.noun || "records";
  const sizes = (pagerStates.get(prefix) || {}).sizes || [25, 50, 100];
  const first = p.page <= 1;
  const last = p.page >= p.totalPages;
  const btn = (action, label, aria, disabled) =>
    `<button type="button" class="pager-btn" data-pager="${esc(prefix)}" data-page-action="${action}"
             aria-label="${esc(aria)}"${disabled ? " disabled" : ""}>${label}</button>`;

  return `
    <nav class="pager" data-total-pages="${p.totalPages}" aria-label="${esc(o.label || "Pagination")}">
      <div class="pager-summary small muted" role="status" aria-live="polite">
        ${p.total === 0
          ? `No ${esc(noun)}`
          : `Showing <strong>${fmtCount(p.from)}–${fmtCount(p.to)}</strong> of <strong>${fmtCount(p.total)}</strong> ${esc(noun)}`}
      </div>
      <div class="pager-controls">
        <label class="pager-size small muted" for="pager-size-${esc(prefix)}">
          <span>Per page</span>
          <select id="pager-size-${esc(prefix)}" name="pager-size-${esc(prefix)}" class="filter-input" data-pager="${esc(prefix)}" data-page-size aria-label="Records per page">
            ${sizes.map((n) => `<option value="${n}"${n === p.pageSize ? " selected" : ""}>${n}</option>`).join("")}
          </select>
        </label>
        <div class="pager-nav">
          ${btn("first", "&laquo;", "First page", first)}
          ${btn("prev", "&lsaquo;", "Previous page", first)}
          <span class="pager-position small" aria-current="page">Page ${fmtCount(p.page)} of ${fmtCount(p.totalPages)}</span>
          ${btn("next", "&rsaquo;", "Next page", last)}
          ${btn("last", "&raquo;", "Last page", last)}
        </div>
      </div>
    </nav>`;
}

// wirePager delegates from a container, so the pager can be re-rendered
// as part of the content it pages without needing to be re-wired.
//
// onChange is called after the state has already been updated, so a
// caller only ever has to re-render.
function wirePager(prefix, container, onChange) {
  // The "already wired" marker is keyed by a SANITIZED prefix.
  //
  // dataset property names become data-* attributes, and a name
  // containing "-" followed by a lowercase letter is rejected with a
  // SyntaxError. A prefix carrying a collection UUID therefore threw for
  // some UUIDs and not others, depending purely on whether a hyphen in
  // the id happened to be followed by a letter -- which made the failure
  // look intermittent. Stripping non-alphanumerics removes the class of
  // bug rather than the one id that exposed it.
  const key = `pagerWired${String(prefix).replace(/[^A-Za-z0-9]/g, "")}`;
  if (!container || container.dataset[key]) return;
  container.dataset[key] = "1";

  // Review lists replace their pager synchronously along with the rows.
  const redraw = (control) => {
    const restore = control === document.activeElement && control.closest(".case-review");
    onChange();
    if (!restore || control.isConnected) return;
    const size = document.getElementById(`pager-size-${prefix}`);
    const action = control.dataset.pageAction;
    const button = action && size?.closest(".pager").querySelector(`[data-page-action="${action}"]:enabled`);
    (button || size)?.focus();
  };

  container.addEventListener("click", (e) => {
    const b = e.target.closest(`.pager-btn[data-pager="${prefix}"]`);
    if (!b || b.disabled) return;
    const st = pagerStates.get(prefix);
    if (!st) return;
    const totalPages = Number(b.closest(".pager").dataset.totalPages || 1);
    switch (b.dataset.pageAction) {
      case "first": st.page = 1; break;
      case "prev": st.page = Math.max(1, st.page - 1); break;
      case "next": st.page = st.page + 1; break;
      case "last": st.page = totalPages; break;
    }
    redraw(b);
  });

  container.addEventListener("change", (e) => {
    const sel = e.target.closest(`select[data-pager="${prefix}"][data-page-size]`);
    if (!sel) return;
    const st = pagerStates.get(prefix);
    if (!st) return;
    st.pageSize = Number(sel.value);
    // A page-size change re-cuts the whole result, so the old page
    // number means nothing against the new pages.
    st.page = 1;
    redraw(sel);
  });
}

// ---------------- Evidence Collections header ----------------

// FAILED_COLLECTION_NOTE explains a collection that only a database
// written by an older Tracefall version can contain. Discovery is now
// atomic -- it either creates a fully-cataloged collection or creates
// nothing -- so no new collection can reach this state. The note exists
// so an investigator meeting a legacy row understands it is a dead end
// holding no evidence, rather than assuming evidence was lost.
const FAILED_COLLECTION_NOTE = `<p class="collection-failed-note small">This collection was left behind by a discovery that never finished cataloging. It contains no evidence and cannot be imported or analyzed. Add the evidence again to create a new collection; this one can be ignored.</p>`;

// collectionCoverageWarning returns the coverage warning recorded for a
// memory-image collection, or "".
//
// A memory image can be truncated, mostly zero-filled, or hold data only
// in its first region; the acquisition is still evidence, but it is not
// the whole system. The server records that as coverage_warning on the
// collection. It is shown on the card because the file/event counts above
// it otherwise read as a complete picture of the image.
function collectionCoverageWarning(col) {
  const warning = col && col.coverage_warning;
  return typeof warning === "string" ? warning.trim() : "";
}

function renderCollectionCoverageWarning(col) {
  const warning = collectionCoverageWarning(col);
  if (!warning) return "";
  return `<p class="collection-coverage-warning small" role="note"><strong>Memory image coverage warning:</strong> ${esc(warning)}</p>`;
}

// analysisModeLabel names how a memory image was actually analysed. The
// server sends analysis_mode on the card; an unrecognised value is shown raw
// rather than guessed at, so a future mode cannot silently read as Volatility.
function analysisModeLabel(mode) {
  switch (mode) {
    case "native_only": return "native scanner only (Volatility did not identify the image)";
    case "volatility+native": return "Volatility and the native scanner";
    case "volatility": return "Volatility 3";
    default: return mode || "";
  }
}

// collectionMemorySummary states, on the card, what the coverage pass measured,
// how the image was analysed, how far the scan got, and what the native pass
// found. Without it the file/event counts above it read as a complete picture
// of an image that may hold data in a fraction of its bytes.
function collectionMemorySummary(col) {
  const m = col && col.memory;
  if (!m) return "";
  const parts = [];
  const mode = analysisModeLabel(col.analysis_mode);
  if (mode) parts.push(`Analysis: ${mode}`);
  if (col.analysis_reason) parts.push(col.analysis_reason);
  if (typeof m.size_bytes === "number" && typeof m.data_bytes === "number" && m.size_bytes > 0) {
    const extents = m.extent_count ? ` in ${m.extent_count} extent(s)` : "";
    parts.push(`${fmtBytes(m.data_bytes)} of ${fmtBytes(m.size_bytes)} holds data${extents}`);
  }
  if (m.scan_status) {
    const read = typeof m.bytes_total === "number" && m.bytes_total > 0
      ? ` (${fmtBytes(m.bytes_read)} of ${fmtBytes(m.bytes_total)} read)` : "";
    // "pass", not "image": scan_status is how far the reading pass got.
    // Whether the IMAGE is complete is coverage_warning's job.
    parts.push(`Coverage pass: ${m.scan_status}${read}`);
  }
  if (typeof m.native_events === "number" && m.native_events > 0) {
    parts.push(`${m.native_events} event(s) from ${m.native_scanner || "the native memory scan"}`);
  }
  if (!parts.length) return "";
  return `<p class="collection-memory-summary muted small" role="note">${parts.map(esc).join(" &middot; ")}</p>`;
}

// pendingMemoryScanInfo returns the server's pending_scan object for a card
// that is a memory coverage pass rather than a collection. The server adds
// such a card while a multi-terabyte image is being hashed, before the
// collection row (which needs the hash) exists.
function pendingMemoryScanInfo(col) {
  const p = col && col.pending_scan;
  return p && typeof p === "object" ? p : null;
}

// scanPhaseLabel names what a memory pass is doing, in the analyst's words.
// An unrecognised phase is shown raw rather than guessed at.
function scanPhaseLabel(phase) {
  switch (phase) {
    case "scanning": return "hashing and mapping";
    case "complete": return "finishing cataloguing";
    case "failed": return "failed";
    case "cancelled": return "cancelled";
    default: return phase || "pending";
  }
}

// scanETALabel states the server's measured remaining-time estimate. An
// unknown estimate (-1) renders nothing; no number is invented.
function scanETALabel(seconds) {
  if (typeof seconds !== "number" || seconds < 0) return "";
  if (seconds === 0) return "finishing";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (h > 0) return `about ${h}h ${m}m remaining`;
  if (m > 0) return `about ${m}m remaining`;
  return "under a minute remaining";
}

// renderPendingMemoryScanCard renders the progress of one memory coverage
// pass that has no collection row yet -- or of a pass that failed/was
// cancelled and therefore never got one. It carries a bar fed only by
// measured bytes_read/bytes_total, never a timer.
function renderPendingMemoryScanCard(col) {
  const p = pendingMemoryScanInfo(col);
  if (!p) return "";
  const pct = typeof p.percent === "number" ? p.percent : -1;
  const bar = pct < 0
    ? `<div class="progress-track indeterminate" role="progressbar" aria-valuetext="in progress"><div class="progress-fill"></div></div>`
    : `<div class="progress-track" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100"><div class="progress-fill" style="width:${pct}%"></div></div>`;
  const total = typeof p.bytes_total === "number" && p.bytes_total > 0 ? p.bytes_total : 0;
  const read = total
    ? `${fmtBytes(p.bytes_read || 0)} of ${fmtBytes(total)} read`
    : "image size not measured yet";
  const rate = typeof p.bytes_per_second === "number" && p.bytes_per_second > 0
    ? ` &middot; ${fmtBytes(p.bytes_per_second)}/s` : "";
  const eta = scanETALabel(p.eta_seconds);
  const failed = p.phase === "failed";
  const cancelled = p.phase === "cancelled";
  const title = failed ? "Memory scan failed" : cancelled ? "Memory scan cancelled" : "Pending memory scan";
  const note = failed
    ? `<p class="collection-failed-note small">The scan did not finish, so no collection was recorded for it. The image was not catalogued as evidence by this attempt.</p>`
    : cancelled
      ? `<p class="collection-failed-note small">Discovery cancelled this plan, so no collection was recorded for it.</p>`
      : `<p class="muted small">No collection row exists yet: the image is still being hashed and mapped. This card shows the scan's progress; it is not evidence yet.</p>`;
  return `
      <div class="collection-card pending-scan" data-collection="${esc(p.collection_id)}" data-pending-scan="${esc(p.phase || "pending")}" tabindex="0">
        <div class="row between">
          <strong>${title}</strong>
          <span class="badge ${failed ? "critical" : "medium"}">${esc(scanPhaseLabel(p.phase))}</span>
        </div>
        <div class="muted small">Memory image &middot; ${esc(p.path || col.original_filename || "")}</div>
        <div class="muted small">${esc(fmtDate(p.started_at || col.created_at))}</div>
        ${bar}
        <div class="small" style="margin-top:4px">${read}${pct >= 0 ? ` &middot; ${pct}%` : ""}${rate}${eta ? " &middot; " + eta : ""}</div>
        ${(failed || cancelled) && p.error ? `<p class="collection-coverage-warning small" role="note"><strong>Scan error:</strong> ${esc(p.error)}</p>` : ""}
        ${note}
      </div>`;
}

// ---------------- durable memory-image watches ----------------
//
// A watch waits for a still-being-written image to stop changing, verifies
// its hash, then runs the existing import + analysis. Its state lives on the
// server (GET /cases/{id}/memory-watch), so this card is only a view: the work
// continues after the browser closes and after a server restart.
const MEMORY_WATCH_PHASE_LABELS = {
  waiting_for_writer: "waiting for writer",
  stable_check: "checking stability",
  hashing: "hashing",
  hash_verified: "hash verified",
  hash_mismatch: "hash mismatch",
  hash_unverified: "hash unverified",
  importing: "importing",
  analyzing: "analyzing",
  done: "done",
  failed: "failed",
  cancelled: "cancelled"
};

function memoryWatchPhaseLabel(phase) {
  return MEMORY_WATCH_PHASE_LABELS[phase] || phase || "pending";
}

// memoryWatchIsTerminal mirrors the server's rule exactly: a hash phase is
// terminal when the flags say the next step was not requested.
function memoryWatchIsTerminal(w) {
  if (!w) return true;
  switch (w.phase) {
    case "done":
    case "failed":
    case "cancelled":
      return true;
    case "hash_mismatch":
      return !(w.auto_analyze && w.analyze_on_mismatch);
    case "hash_verified":
    case "hash_unverified":
      return !w.auto_analyze;
    default:
      return false;
  }
}

function memoryWatchHashLine(w) {
  const bits = [];
  if (w.expected_sha256) bits.push(`expected SHA-256 ${w.expected_sha256}`);
  if (w.expected_md5) bits.push(`expected MD5 ${w.expected_md5}`);
  if (w.expected_sha1) bits.push(`expected SHA-1 ${w.expected_sha1}`);
  if (w.observed_sha256) bits.push(`observed SHA-256 ${w.observed_sha256}`);
  return bits.join(" \u00b7 ");
}

function renderAddEvidenceForm(caseId, expanded) {
  return `
      <div id="add-evidence-form" class="add-evidence-form${expanded ? "" : " hidden"}">
        <fieldset class="intake-controls" id="upload-controls">
          <legend class="sr-only">Upload evidence</legend>
          <div class="intake-grid">
            <div>
              <h3><label for="upload-file">Evidence files</label></h3>
              <div id="upload-dropzone" class="upload-dropzone">
                <div class="upload-dropzone-row">
                  <input type="file" id="upload-file" multiple aria-label="Evidence files to upload" accept=".zip,.ad1,.e01,.dd,.raw,.img,.001,.vhd,.vhdx,.vmdk,.vmem,.mem,.dmp,.dump,.lime,application/zip" />
                </div>
                <p class="small muted">Drop files here or choose them together. A new selection replaces the list.</p>
              </div>
              <details class="intake-formats small">
                <summary>Supported formats</summary>
                <p>Disk images (raw/DD, E01, VHD, VHDX or VMDK), AD1 logical images, KAPE ZIP collections and memory images for Volatility analysis. Disk readers support NTFS, FAT/exFAT and ext2/3/4. Tracefall checks the contents, not just the extension.</p>
              </details>
              <div id="upload-selected-files" class="upload-file-list"></div>
            </div>
            <div class="upload-options">
              <h3>After upload</h3>
              <label class="optin-checkbox" for="upload-auto-analyze"><input type="checkbox" id="upload-auto-analyze" checked />
                <span><strong>Automatic analysis</strong><span class="small muted">Import supported files, correlate evidence across the case and generate forensic report. Turn off to select sources manually.</span></span>
              </label>
              <label class="optin-checkbox" for="upload-allow-ai"><input type="checkbox" id="upload-allow-ai" />
                <span><strong>Allow AI narrative and review (optional)</strong><span class="small muted" id="upload-allow-ai-label">Hostnames, users, IPs, hashes and paths are pseudonymized before sending. AI text is not evidence.</span></span>
              </label>
              <p class="small" id="upload-mode-note" role="status"></p>
              <button type="button" id="upload-btn" aria-describedby="upload-mode-note" disabled>Upload Evidence</button>
            </div>
          </div>
        </fieldset>
        <div id="upload-error" role="alert"></div>
        <div id="upload-progress"></div>

        <details class="intake-local">
          <summary>Advanced: ingest from a local path instead</summary>
          <p class="muted small">For evidence already on the Tracefall server, enter an allowed directory or image path. VHD/VHDX and VMDK images with companion files should be imported from a directory containing all required files. The server must allow access to that location.</p>
          <div class="row">
            <div style="flex:1"><input id="ingest-path" aria-label="Local server evidence path" placeholder="/path/to/evidence or /path/to/image.vhdx" /></div>
            <button id="ingest-btn" class="secondary">Discover</button>
          </div>
          <div id="ingest-error"></div>
          <div id="ingest-progress"></div>
        </details>
        ${renderMemoryWatchForm(caseId)}
      </div>`;
}

function renderMemoryWatchForm(caseId) {
  return `
        <details id="memory-watch-panel" class="memory-watch-form" data-case-id="${esc(caseId)}" style="margin-top:16px">
          <summary class="muted small" style="cursor:pointer">Watch a memory image being acquired</summary>
          <p class="muted small">Register a server-side memory image path that is still being written or copied. Tracefall waits until the file stops changing for the stability window, verifies any expected hash, and optionally imports and analyses it automatically.</p>
          <form id="memory-watch-form">
            <div class="row" style="margin-top:8px">
              <div style="flex:1">
                <label class="small muted" for="memory-watch-path">Memory image path (on server)</label>
                <input id="memory-watch-path" name="path" type="text" placeholder="/path/to/host.raw or /path/to/host.7z.001" required />
              </div>
              <div style="width:160px">
                <label class="small muted" for="memory-watch-stable-minutes">Stable minutes</label>
                <input id="memory-watch-stable-minutes" name="stable_minutes" type="number" min="1" step="1" value="30" />
              </div>
            </div>
            <div class="row" style="margin-top:8px">
              <div style="flex:1">
                <label class="small muted" for="memory-watch-sha256">Expected SHA-256 (optional)</label>
                <input id="memory-watch-sha256" name="expected_sha256" type="text" placeholder="64 hex characters" />
              </div>
              <div style="flex:1">
                <label class="small muted" for="memory-watch-md5">Expected MD5 (optional)</label>
                <input id="memory-watch-md5" name="expected_md5" type="text" placeholder="32 hex characters" />
              </div>
              <div style="flex:1">
                <label class="small muted" for="memory-watch-sha1">Expected SHA-1 (optional)</label>
                <input id="memory-watch-sha1" name="expected_sha1" type="text" placeholder="40 hex characters" />
              </div>
            </div>
            <div class="row between" style="margin-top:10px; align-items:center">
              <label class="small" for="memory-watch-auto-analyze">
                <input type="checkbox" id="memory-watch-auto-analyze" name="auto_analyze" checked />
                Automatically import and analyse once stable and verified
              </label>
              <button type="submit" id="memory-watch-submit" class="secondary">Start Memory Watch</button>
            </div>
          </form>
          <div id="memory-watch-error"></div>
          <div id="memory-watch-status"></div>
        </details>`;
}

function buildMemoryWatchPayload(fields) {
  const path = String((fields && fields.path) || "").trim();
  if (!path) {
    return { error: "Memory image path is required." };
  }
  const rawStable = fields && fields.stable_minutes !== undefined && fields.stable_minutes !== ""
    ? String(fields.stable_minutes).trim()
    : "30";
  const stableMinutes = Number(rawStable);
  if (!Number.isInteger(stableMinutes) || stableMinutes < 1) {
    return { error: "Stable minutes must be a positive whole number." };
  }
  const payload = {
    path,
    stable_minutes: stableMinutes,
    auto_analyze: fields && fields.auto_analyze !== undefined ? Boolean(fields.auto_analyze) : true,
  };
  const sha256 = String((fields && fields.expected_sha256) || "").trim();
  const md5 = String((fields && fields.expected_md5) || "").trim();
  const sha1 = String((fields && fields.expected_sha1) || "").trim();
  if (sha256) payload.expected_sha256 = sha256;
  if (md5) payload.expected_md5 = md5;
  if (sha1) payload.expected_sha1 = sha1;
  return { payload };
}

async function submitMemoryWatch(caseId, payload) {
  return api(`/cases/${encodeURIComponent(caseId)}/memory-watch`, {
    method: "POST",
    headers: { "X-Tracefall-Client": "dashboard" },
    body: JSON.stringify(payload),
  });
}

function renderMemoryWatchCard(w) {
  const phase = w.phase || "pending";
  const cls = phase === "failed" || phase === "hash_mismatch" ? "critical"
    : phase === "done" ? "status analyzed" : "medium";
  const progress = (typeof w.bytes_total === "number" && w.bytes_total > 0)
    ? ` (${fmtBytes(w.bytes_read || 0)} of ${fmtBytes(w.bytes_total)} read)` : "";
  const stable = `stable window: ${w.stable_minutes} minute(s)`;
  const hash = memoryWatchHashLine(w);
  const mismatch = phase === "hash_mismatch" || w.hash_status === "mismatch";
  const cancelBtn = !memoryWatchIsTerminal(w)
    ? `<div style="margin-top:8px"><button type="button" class="secondary small memory-watch-cancel-btn" data-watch-cancel="${esc(w.id)}">Cancel watch</button></div>`
    : "";
  return `
      <div class="collection-card memory-watch" data-watch="${esc(w.id)}" data-watch-phase="${esc(phase)}" tabindex="0">
        <div class="row between">
          <strong>Memory image watch</strong>
          <span class="badge ${cls}">${esc(memoryWatchPhaseLabel(phase))}</span>
        </div>
        <div class="muted small">${esc(w.path || "")}</div>
        <div class="muted small">${esc(stable)}${w.collection_id ? ` &middot; collection ${esc(w.collection_id)}` : ""}</div>
        ${w.message ? `<p class="small" role="note">${esc(w.message)}${progress ? esc(progress) : ""}</p>` : ""}
        ${hash ? `<p class="mono small">${esc(hash)}</p>` : ""}
        ${mismatch ? `<p class="collection-coverage-warning small" role="note"><strong>Hash mismatch:</strong> the bytes do not match the expected evidence${w.analyze_on_mismatch ? "; results are labelled with the mismatch" : "; the image was not analysed"}.</p>` : ""}
        ${cancelBtn}
      </div>`;
}

// wireMemoryWatch renders the case's watches and keeps them live while any one
// of them is still working. When the last active watch finishes, the evidence
// list is refreshed once so the newly analysed collection appears.
function wireMemoryWatch(caseId, root) {
  if (!root) return;
  if (root.dataset.watchPoll === "1") {
    if (typeof root._refreshMemoryWatch === "function") root._refreshMemoryWatch();
    return;
  }
  root.dataset.watchPoll = "1";
  let hadActive = false;
  let timer = null;
  const refresh = async () => {
    if (!document.body.contains(root)) return;
    let watches = [];
    try {
      watches = await api(`/cases/${caseId}/memory-watch`);
    } catch (e) {
      return; // a transient read failure must not end the poll
    }
    if (!Array.isArray(watches)) watches = [];
    root.innerHTML = watches.map(renderMemoryWatchCard).join("");
    const active = watches.some((w) => !memoryWatchIsTerminal(w));
    if (hadActive && !active) {
      const list = document.getElementById("collections-list");
      if (list) {
        try {
          const collections = await api(`/cases/${caseId}/evidence`);
          list.innerHTML = renderCollectionsList(caseId, collections);
          wireCollectionIntegrity(caseId, list);
          wireMemoryNovelty(caseId, list);
          wirePendingScanRefresh(caseId, list);
        } catch (e) {
          // The next page load shows the collection; the watch itself is done.
        }
      }
    }
    hadActive = hadActive || active;
    if (!active && timer !== null) {
      window.clearInterval(timer);
      timer = null;
      delete root.dataset.watchPoll;
    }
  };
  root._refreshMemoryWatch = refresh;
  if (root.dataset.watchCancelWired !== "1") {
    root.dataset.watchCancelWired = "1";
    root.addEventListener("click", async (ev) => {
      const btn = ev.target && ev.target.closest ? ev.target.closest(".memory-watch-cancel-btn") : null;
      if (!btn) return;
      const watchId = btn.dataset.watchCancel;
      if (!watchId) return;
      btn.disabled = true;
      try {
        await api(`/cases/${encodeURIComponent(caseId)}/memory-watch/${encodeURIComponent(watchId)}`, {
          method: "DELETE",
          headers: { "X-Tracefall-Client": "dashboard" },
        });
        if (typeof root._refreshMemoryWatch === "function") root._refreshMemoryWatch();
      } catch (e) {
        btn.disabled = false;
      }
    });
  }
  timer = window.setInterval(refresh, 5000);
  refresh();
}

function wireMemoryWatchForm(caseId, panel, listRoot) {
  if (!panel || panel.dataset.watchFormWired === "1") return;
  panel.dataset.watchFormWired = "1";
  const form = panel.querySelector("#memory-watch-form");
  const submitBtn = panel.querySelector("#memory-watch-submit");
  const errBox = panel.querySelector("#memory-watch-error");
  const statusBox = panel.querySelector("#memory-watch-status");
  if (!form || !submitBtn) return;

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (errBox) errBox.innerHTML = "";
    if (statusBox) statusBox.innerHTML = "";

    const pathEl = panel.querySelector("#memory-watch-path");
    const stableEl = panel.querySelector("#memory-watch-stable-minutes");
    const sha256El = panel.querySelector("#memory-watch-sha256");
    const md5El = panel.querySelector("#memory-watch-md5");
    const sha1El = panel.querySelector("#memory-watch-sha1");
    const autoEl = panel.querySelector("#memory-watch-auto-analyze");

    const built = buildMemoryWatchPayload({
      path: pathEl ? pathEl.value : "",
      stable_minutes: stableEl ? stableEl.value : "30",
      expected_sha256: sha256El ? sha256El.value : "",
      expected_md5: md5El ? md5El.value : "",
      expected_sha1: sha1El ? sha1El.value : "",
      auto_analyze: autoEl ? autoEl.checked : true,
    });
    if (built.error) {
      if (errBox) errBox.innerHTML = errorBox(new Error(built.error));
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = "Starting...";
    try {
      const created = await submitMemoryWatch(caseId, built.payload);
      if (statusBox) {
        statusBox.innerHTML = `<p class="small" role="status">Memory watch active for <span class="mono">${esc((created && created.path) || built.payload.path)}</span> (${esc(memoryWatchPhaseLabel(created && created.phase))}).</p>`;
      }
      if (pathEl) pathEl.value = "";
      if (sha256El) sha256El.value = "";
      if (md5El) md5El.value = "";
      if (sha1El) sha1El.value = "";
      if (listRoot) {
        wireMemoryWatch(caseId, listRoot);
      }
    } catch (e) {
      if (errBox) errBox.innerHTML = errorBox(e);
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Start Memory Watch";
    }
  });
}

// ---------------- MEM-NOV: "memory-only" lens ----------------
//
// Separate from the memory progress card (FIX-2). This block renders the
// read-only /memory-novelty comparison for ONE memory collection: what the
// image held that the imported disk evidence of the same host did not record.
// It never renders on a disk collection and never modifies evidence.
const NOVELTY_STATUS_LABELS = {
  also_on_disk: "Also on disk",
  name_on_disk_other_time: "Name on disk at another time",
  memory_only: "Memory-only",
  uncomparable: "Not comparable"
};

function noveltyStatusLabel(status) {
  return NOVELTY_STATUS_LABELS[status] || status || "";
}

function noveltyStatusBadge(status) {
  if (!status) return "";
  const label = noveltyStatusLabel(status);
  return `<span class="badge novelty-${esc(status)}" title="memory/disk comparison: ${esc(label)}">${esc(label)}</span>`;
}

function noveltyMatchesFilter(item, filter) {
  if (!filter || filter === "all") return true;
  return !!item && item.status === filter;
}

function renderMemoryNoveltySummary(data, filter) {
  if (!data) return "";
  const all = Array.isArray(data.memory_only) ? data.memory_only : [];
  const items = all.filter((it) => noveltyMatchesFilter(it, filter));
  const counts = data.status_counts || {};
  const badges = Object.keys(NOVELTY_STATUS_LABELS)
    .map((s) => `${noveltyStatusBadge(s)} ${esc(String(counts[s] || 0))}`)
    .join(" &middot; ");
  const caveat = data.caveat ? `<p class="small" role="note">${esc(data.caveat)}</p>` : "";
  const rows = items.map((it) => `<tr>
      <td>${noveltyStatusBadge(it.status)}</td>
      <td class="small">${esc(it.kind || "")}</td>
      <td><strong>${esc(it.title || "")}</strong><div class="muted small">${esc(it.detail || "")}</div></td>
      <td class="mono small">${esc((it.event_ids || []).join(", "))}</td>
    </tr>`).join("");
  const table = items.length
    ? `<div class="table-wrap"><table><thead><tr><th>Status</th><th>Kind</th><th>Observation</th><th>Memory events</th></tr></thead><tbody>${rows}</tbody></table></div>`
    : `<p class="empty">No memory-only observations match this filter.</p>`;
  const options = ["all", "memory_only", "also_on_disk", "name_on_disk_other_time"]
    .map((v) => `<option value="${v}"${v === filter ? " selected" : ""}>${v === "all" ? "All statuses" : esc(noveltyStatusLabel(v))}</option>`)
    .join("");
  return `<div class="memory-novelty-summary">
      <div class="small">${badges}</div>
      <p class="small"><strong>Temuan baru dari memory (tidak ada di disk)</strong></p>
      ${caveat}
      <label class="small">Filter <select data-novelty-filter>${options}</select></label>
      ${table}
    </div>`;
}

function wireNoveltyFilter(body, data) {
  const select = body.querySelector("[data-novelty-filter]");
  if (!select) return;
  select.addEventListener("change", () => {
    body.innerHTML = renderMemoryNoveltySummary(data, select.value);
    wireNoveltyFilter(body, data);
  });
}

function memoryNoveltyPanel(col) {
  if (!col || col.source_type !== "memory_image") return "";
  return `<div class="memory-novelty" data-collection="${esc(col.collection_id)}">
      <button type="button" class="novelty-load">Memory-only findings (not on disk)</button>
      <div class="novelty-body"></div>
    </div>`;
}

function wireMemoryNovelty(caseId, root) {
  if (!root) return;
  root.querySelectorAll(".memory-novelty").forEach((panel) => {
    const button = panel.querySelector(".novelty-load");
    if (!button) return;
    button.addEventListener("click", async (event) => {
      event.stopPropagation();
      const body = panel.querySelector(".novelty-body");
      body.innerHTML = `<p class="empty">Comparing memory with imported disk evidence...</p>`;
      try {
        const data = await api(`/cases/${caseId}/memory-novelty?memory_collection=${encodeURIComponent(panel.dataset.collection)}`);
        body.innerHTML = renderMemoryNoveltySummary(data, "all");
        wireNoveltyFilter(body, data);
      } catch (e) {
        body.innerHTML = errorBox(e);
      }
    });
  });
}

function renderCollectionsList(caseId, collections) {
  if (collections.length === 0) {
    // Shown for a genuinely empty case AND after a failed discovery --
    // a failed discovery creates no collection (see
    // internal/store.Store.CreateCollectionWithSourceFiles), so the case
    // correctly remains empty rather than showing a phantom FAILED row.
    return `<p class="muted small">This case has no evidence collections.</p>`;
  }
  let collectionNumber = 0;
  return collections
    .map((col) => {
      // An active memory watch is served on the evidence list too, but the
      // dedicated watch strip above renders it (with its own live poll), so
      // it is not counted as a collection here or shown twice.
      if (col.memory_watch) return "";
      if (pendingMemoryScanInfo(col)) return renderPendingMemoryScanCard(col);
      collectionNumber += 1;
      const statusCls = col.ingestion_status === "failed" ? "critical" : col.ingestion_status === "pending" ? "medium" : "status analyzed";
      return `
      <div class="collection-card" data-collection="${esc(col.collection_id)}" tabindex="0">
        <div class="row between">
          <strong>Collection #${collectionNumber}</strong>
          <span class="badge ${statusCls}">${esc(col.ingestion_status)}</span>
        </div>
        <div class="muted small">${esc(SOURCE_TYPE_LABELS[col.source_type] || col.source_type)}${col.original_filename ? " &middot; " + esc(col.original_filename) : ""}</div>
        <div class="muted small">${esc(fmtDate(col.created_at))}</div>
        <div class="small" style="margin-top:4px">${col.file_count} file(s) discovered &middot; ${col.imported_file_count} imported &middot; ${col.parsed_event_count} event(s)${col.unsupported_file_count ? ` &middot; ${col.unsupported_file_count} unsupported` : ""}</div>
        ${renderCollectionCoverageWarning(col)}
        ${collectionMemorySummary(col)}
        ${memoryNoveltyPanel(col)}
        ${col.ingestion_status === "failed" ? FAILED_COLLECTION_NOTE : ""}
        <div class="muted small" style="margin-top:4px; cursor:pointer">Evidence integrity &amp; metadata &#9662;</div>
        <div class="collection-integrity-detail"></div>
      </div>`;
    })
    .join("");
}

// wirePendingScanRefresh keeps a pending memory-scan card live. The server
// reports measured bytes only; the card polls the same case's scans while one
// is running and re-renders only that card, so open collections beside it are
// not collapsed every tick. A terminal phase triggers one evidence fetch:
// a completed pass becomes its real collection, a failed/cancelled plan stays
// as a terminal card and polling stops.
function wirePendingScanRefresh(caseId, root) {
  if (!root || root.dataset.scanPoll === "1") return;
  if (!root.querySelector('[data-pending-scan="scanning"]')) return;
  root.dataset.scanPoll = "1";
  const timer = window.setInterval(async () => {
    if (!document.body.contains(root)) {
      window.clearInterval(timer);
      return;
    }
    try {
      const scans = await api(`/cases/${caseId}/memory-scans`);
      let scanning = false;
      let terminal = false;
      for (const scan of scans) {
        const card = root.querySelector(`.pending-scan[data-collection="${scan.collection_id}"]`);
        if (!card) continue;
        if (scan.phase === "scanning") {
          scanning = true;
          card.outerHTML = renderPendingMemoryScanCard({
            collection_id: scan.collection_id,
            original_filename: scan.path,
            pending_scan: scan,
          });
        } else {
          terminal = true;
        }
      }
      if (terminal) {
        const collections = await api(`/cases/${caseId}/evidence`);
        root.innerHTML = renderCollectionsList(caseId, collections);
        wireCollectionIntegrity(caseId, root);
        if (typeof overviewData === "object" && overviewData) overviewData.collections = collections;
        scanning = !!root.querySelector('[data-pending-scan="scanning"]');
      }
      if (!scanning) {
        window.clearInterval(timer);
        delete root.dataset.scanPoll;
      }
    } catch (e) {
      // A transient read failure must not end the poll; the next tick retries.
    }
  }, 3000);
}

// wireCollectionIntegrity makes each collection card's "Evidence
// integrity & metadata" line expand in place -- archive hash, hosts
// observed, time range, and parser coverage, all computed at read time
// by Service.CollectionDetail (Phase 6 section 4), never invented: a
// field that's genuinely unknown (e.g. no events imported yet) renders
// as "Unknown", never a guess.
function wireCollectionIntegrity(caseId, root) {
  root.querySelectorAll(".collection-card, .evidence-collection").forEach((card) => {
    card.addEventListener("click", async (event) => {
      const toggle = event.target.closest(".evidence-integrity-toggle");
      if (!toggle && card.classList.contains("evidence-collection")) return;
      // The whole card is the expand/collapse target, so any control
      // INSIDE it -- pager buttons, the page-size and status selects, the
      // integrity copy/expand controls -- would otherwise bubble up and
      // collapse the panel the analyst is working in. Paging the file
      // list closed the collection on every click.
      //
      // Ignoring clicks that originate from an interactive element covers
      // the controls added since as well as those present today, rather
      // than each new control having to remember to stop propagation.
      if (!toggle && event.target.closest("button, select, input, textarea, a, label, .pager")) return;
      // A pending memory scan has no collection row, so there is no
      // integrity detail to load; the card is progress only.
      if (card.dataset.pendingScan) return;

      const detail = card.querySelector(".collection-integrity-detail");
      const open = detail.classList.contains("open");
      if (toggle) toggle.setAttribute("aria-expanded", String(!open));
      if (open) {
        detail.classList.remove("open");
        return;
      }
      detail.classList.add("open");
      if (detail.dataset.loaded) return;
      detail.innerHTML = `<p class="empty">Loading...</p>`;
      try {
        const cd = await api(`/cases/${caseId}/evidence/${card.dataset.collection}`);
        detail.innerHTML = `
          <div class="integrity-grid">
            <div><span class="muted small">Collection ID</span><div class="mono small">${esc(cd.collection_id)}</div></div>
            <div><span class="muted small">Evidence package hash (SHA-256)</span><div class="mono small">${cd.archive_hash ? esc(cd.archive_hash) : "Unknown"}</div></div>
            <div><span class="muted small">Evidence integrity (SHA-512)</span>${integrityHashCell(cd.integrity_sha512)}</div>
            <div><span class="muted small">Hosts observed</span><div class="small">${cd.hosts_observed && cd.hosts_observed.length ? esc(cd.hosts_observed.join(", ")) : "Unknown"}</div></div>
            <div><span class="muted small">Event time range</span><div class="small">${cd.earliest_event ? esc(fmtTime(cd.earliest_event)) + " &rarr; " + esc(fmtTime(cd.latest_event)) : "Unknown"}${cd.undated_events ? `<div class="muted small" title="These events are real observations, but their artifact records no time, so they fall outside the range above rather than being placed on it.">+ ${cd.undated_events} event(s) with no timestamp</div>` : ""}</div></div>
          </div>
          ${renderIntegrityVerifyPanel(caseId, cd)}
          ${toggle ? "" : renderDeleteCollectionControl(cd)}
          <div class="muted small" style="margin-top:8px">Parser coverage</div>
          ${
            cd.parser_coverage && cd.parser_coverage.length
              ? `<div class="table-wrap"><table><thead><tr><th>Parser</th><th>Artifact type</th><th>Files</th><th>Events</th></tr></thead><tbody>
                  ${cd.parser_coverage.map((p) => `<tr><td class="mono small">${esc(p.parser)}</td><td class="small">${esc(artifactLabel(p.artifact_type))}</td><td class="small">${p.file_count}</td><td class="small">${p.event_count}</td></tr>`).join("")}
                 </tbody></table></div>`
              : `<p class="empty">Unknown -- no files imported from this collection yet.</p>`
          }
          <div class="muted small" style="margin-top:8px">Per-file integrity</div>
          <div id="${integrityTablePagerHost(cd.collection_id)}">${
            cd.file_count > 0
              ? ""
              : `<p class="empty">No files recorded in this collection.${
                  cd.ingestion_status === "failed"
                    ? " This collection was left behind by a discovery that failed before it finished cataloging (an older Tracefall version); it holds no evidence and cannot be imported."
                    : ""
                }</p>`
          }</div>
        `;
        detail.dataset.loaded = "1";
        wireIntegrityHash(detail);
        mountIntegrityTable(detail, caseId, cd.collection_id, cd.file_count);
        wireIntegrityVerify(caseId, card.dataset.collection, detail);
        wireDeleteCollection(caseId, cd, detail);
      } catch (e) {
        detail.innerHTML = errorBox(e);
      }
    });
  });
}

// ---------------- Phase 6: analyst workflow (case metadata, notes, tags, audit) ----------------
//
// Everything in this section is analyst-entered workflow state, never
// forensic evidence, and never able to alter a Finding/Investigation's
// own deterministic Severity/Confidence -- see docs/analyst-workflow.md.
// The dashboard keeps this visually distinct from engine output: these
// sections are always labeled "Analyst..." and never share a badge/color
// with severity/confidence badges.

function wireCaseMetadataControls(caseId) {
  const statusSel = document.getElementById("case-status-select");
  const prioritySel = document.getElementById("case-priority-select");
  const errBox = document.getElementById("case-metadata-error");
  const exportBtn = document.getElementById("export-case-btn");
  const exportMenu = document.getElementById("export-menu");
  const saveBar = document.getElementById("case-save-bar");

  // Phase 13: changing a dropdown no longer saves.
  //
  // Previously each 'change' fired a PATCH immediately, so a mis-click
  // closed a case -- and closing a case now freezes its evidence, which
  // makes an accidental save a real problem rather than a cosmetic one.
  // Changes accumulate as PENDING state until the analyst saves them.
  const baseline = { case_status: statusSel.value, priority: prioritySel.value };

  const pending = () => {
    const p = {};
    if (statusSel.value !== baseline.case_status) p.case_status = statusSel.value;
    if (prioritySel.value !== baseline.priority) p.priority = prioritySel.value;
    return p;
  };
  const hasPending = () => Object.keys(pending()).length > 0;

  // Registered so the router and the browser can both ask whether it is
  // safe to leave -- see caseGuard.
  caseGuard.check = hasPending;
  caseGuard.save = () => saveNow();
  caseGuard.discard = () => {
    statusSel.value = baseline.case_status;
    prioritySel.value = baseline.priority;
    render();
  };

  function render() {
    const p = pending();
    const dirty = Object.keys(p).length > 0;
    saveBar.hidden = !dirty;
    if (!dirty) {
      saveBar.innerHTML = "";
      return;
    }
    const parts = [];
    if (p.case_status) parts.push(`status \u2192 <strong>${esc(p.case_status)}</strong>`);
    if (p.priority) parts.push(`priority \u2192 <strong>${esc(p.priority)}</strong>`);
    saveBar.innerHTML = `
      <div class="save-bar" role="status">
        <span class="small">Unsaved changes: ${parts.join(" &middot; ")}</span>
        <span class="save-bar-actions">
          <button type="button" class="secondary small" id="case-discard-btn">Discard</button>
          <button type="button" class="small" id="case-save-btn">Save changes</button>
        </span>
      </div>`;
    document.getElementById("case-save-btn").addEventListener("click", () => saveNow());
    document.getElementById("case-discard-btn").addEventListener("click", () => caseGuard.discard());
  }

  // saveNow persists the whole pending update in ONE request, so status
  // and priority land together or not at all. Returns true on success so
  // the navigation guard can decide whether to proceed.
  async function saveNow() {
    const patch = pending();
    if (Object.keys(patch).length === 0) return true;
    errBox.innerHTML = "";
    const btn = document.getElementById("case-save-btn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Saving...";
    }
    try {
      await api(`/cases/${caseId}`, { method: "PATCH", body: JSON.stringify(patch) });
      // The saved values become the new baseline only on success.
      baseline.case_status = statusSel.value;
      baseline.priority = prioritySel.value;
      render();
      // The lifecycle locks may have just changed, so re-read the
      // server's authoritative view rather than inferring it here.
      await refreshLifecycleLocks(caseId);
      return true;
    } catch (e) {
      // On failure the pending values are KEPT: the analyst's unsaved
      // work is not discarded because the server said no.
      errBox.innerHTML = errorBox(e);
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Save changes";
      }
      return false;
    }
  }

  statusSel.addEventListener("change", render);
  prioritySel.addEventListener("change", render);
  render();

  // The menu is absolutely positioned (see .dropdown-menu), so opening it
  // overlays the page instead of growing it -- it previously sat in normal
  // flow and shoved everything below it down by its own height.
  const setExportOpen = (open) => {
    exportMenu.classList.toggle("hidden", !open);
    exportBtn.setAttribute("aria-expanded", String(open));
  };
  exportBtn.addEventListener("click", (e) => {
    e.stopPropagation(); // don't immediately re-close via the document handler below
    setExportOpen(exportMenu.classList.contains("hidden"));
  });
  // Clicking anywhere outside closes it; clicks on the menu's own links
  // are allowed to proceed (and close it, since navigation follows).
  document.addEventListener("click", (e) => {
    if (!exportMenu.classList.contains("hidden") && !exportMenu.contains(e.target)) setExportOpen(false);
  });
  exportMenu.addEventListener("click", () => setExportOpen(false));
  // Escape closes and returns focus to the trigger, so keyboard users
  // aren't stranded inside a dismissed menu.
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !exportMenu.classList.contains("hidden")) {
      setExportOpen(false);
      exportBtn.focus();
    }
  });
}

// Keep the form and its draft intact on a failed write. Don't steal focus
// if the analyst has already moved to another part of the investigation.
async function saveAnnotation(container, path, options, refresh) {
  if (container.hasAttribute("aria-busy")) return;
  container.setAttribute("aria-busy", "true");
  try {
    await api(path, options);
    const restore = container.contains(document.activeElement);
    await refresh();
    if (restore && document.activeElement === document.body) container.querySelector("input")?.focus();
  } catch (err) {
    container.querySelector('[role="alert"]').innerHTML = errorBox(err);
  } finally {
    container.removeAttribute("aria-busy");
  }
}

// renderNotesSection is reused for every target type Phase 6 supports
// (case, collection, source file, event, finding, investigation) --
// container gets a small add-note form plus the existing notes list,
// each with an inline delete control. Deleting a note here removes only
// the note itself; it never touches the target it's attached to (see
// model.Note's doc comment on why deleting a note's target does NOT
// delete the note, and vice versa here -- the two lifecycles are
// independent in both directions).
async function renderNotesSection(container, caseId, targetType, targetId) {
  if (!container) return;
  container.innerHTML = `<p class="empty small">Loading notes...</p>`;
  let notes;
  try {
    notes = await api(`/cases/${caseId}/notes?target_type=${encodeURIComponent(targetType)}&target_id=${encodeURIComponent(targetId)}`);
  } catch (e) {
    container.innerHTML = errorBox(e);
    return;
  }
  container.innerHTML = `
    <h3 class="small" style="margin:10px 0 4px">Notes (${notes.length})</h3>
    <div class="notes-list">
      ${notes
        .map(
          (n) => `<div class="note-row" data-id="${esc(n.id)}">
            <div class="small">${esc(n.note)}</div>
            <div class="muted small">${esc(fmtTime(n.updated_at))} <button type="button" class="secondary small delete-note-btn" data-id="${esc(n.id)}">Delete</button></div>
          </div>`
        )
        .join("") || `<p class="muted small">No notes yet.</p>`}
    </div>
    <div class="row" style="margin-top:6px">
      <input type="text" class="note-input" name="analyst-note" aria-label="Add analyst note" placeholder="Add a note..." style="flex:1" />
      <button type="button" class="secondary add-note-btn">Add Note</button>
    </div>
    <div class="note-error" role="alert"></div>
  `;
  const refresh = () => renderNotesSection(container, caseId, targetType, targetId);
  container.querySelectorAll(".delete-note-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      saveAnnotation(container, `/cases/${caseId}/notes/${btn.dataset.id}`, { method: "DELETE" }, refresh);
    })
  );
  const addBtn = container.querySelector(".add-note-btn");
  const input = container.querySelector(".note-input");
  addBtn.addEventListener("click", () => {
    const text = input.value.trim();
    if (!text) return;
    const body = JSON.stringify({ target_type: targetType, target_id: targetId, note: text });
    saveAnnotation(container, `/cases/${caseId}/notes`, { method: "POST", body }, refresh);
  });
}

// renderTagsSection: quick-add from model.CommonTags (mirrored here as
// COMMON_TAGS) or a free-text tag, plus removable chips for existing tags.
const COMMON_TAGS = ["phishing", "persistence", "credential-access", "lateral-movement", "suspicious", "false-positive", "requires-review"];

async function renderTagsSection(container, caseId, targetType, targetId) {
  if (!container) return;
  container.innerHTML = `<p class="empty small">Loading tags...</p>`;
  let tags;
  try {
    tags = await api(`/cases/${caseId}/tags?target_type=${encodeURIComponent(targetType)}&target_id=${encodeURIComponent(targetId)}`);
  } catch (e) {
    container.innerHTML = errorBox(e);
    return;
  }
  const existing = new Set(tags.map((t) => t.tag));
  container.innerHTML = `
    <h3 class="small" style="margin:10px 0 4px">Tags</h3>
    <div class="row" style="flex-wrap:wrap; gap:6px">
      ${tags.map((t) => `<button type="button" class="secondary small badge conf tag-chip" aria-label="Remove tag ${esc(t.tag)}" data-tag="${esc(t.tag)}">${esc(t.tag)} &times;</button>`).join("")}
    </div>
    <div class="row" style="margin-top:6px; flex-wrap:wrap; gap:6px">
      ${COMMON_TAGS.filter((t) => !existing.has(t))
        .map((t) => `<button type="button" class="secondary small add-common-tag-btn" data-tag="${esc(t)}">+ ${esc(t)}</button>`)
        .join("")}
    </div>
    <div class="row" style="margin-top:6px">
      <input type="text" class="tag-input" name="custom-tag" aria-label="Add custom tag" placeholder="custom tag..." style="flex:1" />
      <button type="button" class="secondary add-custom-tag-btn">Add Tag</button>
    </div>
    <div role="alert"></div>
  `;
  const saveTag = (tag, method = "POST") => {
    if (!tag) return;
    const body = JSON.stringify({ target_type: targetType, target_id: targetId, tag });
    saveAnnotation(container, `/cases/${caseId}/tags`, { method, body },
      () => renderTagsSection(container, caseId, targetType, targetId));
  };
  container.querySelectorAll(".tag-chip").forEach((chip) => chip.addEventListener("click", () => saveTag(chip.dataset.tag, "DELETE")));
  container.querySelectorAll(".add-common-tag-btn").forEach((btn) => btn.addEventListener("click", () => saveTag(btn.dataset.tag)));
  const customInput = container.querySelector(".tag-input");
  container.querySelector(".add-custom-tag-btn").addEventListener("click", () => saveTag(customInput.value.trim().toLowerCase()));
}

// renderStatusControl renders a small "Analyst Assessment" box (status
// select + note field) for one finding or investigation -- deliberately
// a visually separate box from the engine's severity/confidence badges
// it sits next to, per Phase 6's "make the distinction... visually
// obvious" requirement.
function renderStatusControl(caseId, kind, targetId, statusIdx) {
  if (!statusIdx) return h(`<div class="analyst-assessment" role="status">Analyst assessment unavailable. Reload to retry.</div>`);
  const current = statusIdx[targetId];
  // A filter redraw must not discard a pending edit or its error message.
  if (current?.draft) return current.draft;
  const statuses = kind === "finding" ? FINDING_STATUSES : INVESTIGATION_STATUSES;
  const statusId = `assessment-status-${esc(kind)}-${esc(targetId)}`;
  const noteId = `assessment-note-${esc(kind)}-${esc(targetId)}`;
  const box = h(`
    <div class="analyst-assessment">
      <label class="review-label" for="${statusId}">Analyst Assessment</label>
      <div class="analyst-assessment-row">
        <select id="${statusId}" name="assessment_status" aria-label="Analyst assessment status" class="filter-input status-select">
          ${statuses.map((s) => `<option value="${s}" ${current && current.status === s ? "selected" : ""}>${STATUS_LABELS[s] || s}</option>`).join("")}
        </select>
        <input id="${noteId}" name="assessment_note" aria-label="Assessment reason" type="text" class="analyst-note-input" placeholder="Reason (optional)" value="${esc((current && current.note) || "")}" />
      </div>
      <div class="analyst-status-saved small" role="status"></div>
    </div>
  `);
  const select = box.querySelector(".status-select");
  const noteInput = box.querySelector(".analyst-note-input");
  const saved = box.querySelector(".analyst-status-saved");
  const endpoint = kind === "finding" ? `/cases/${caseId}/findings/${targetId}/status` : `/cases/${caseId}/investigations/${targetId}/status`;
  // A reason edit and a status change can overlap. Submit each snapshot in order.
  let pending = Promise.resolve();
  const save = () => {
    const body = JSON.stringify({ status: select.value, note: noteInput.value });
    const edit = { draft: box };
    statusIdx[targetId] = edit;
    saved.textContent = "Saving…";
    pending = pending.then(async () => {
      try {
        const result = await api(endpoint, { method: "PATCH", body });
        if (statusIdx[targetId] !== edit) return;
        statusIdx[targetId] = result;
        saved.textContent = "Saved.";
      } catch (err) {
        if (statusIdx[targetId] === edit) saved.textContent = `Not saved. ${err.message}`;
      }
    });
  };
  select.addEventListener("change", save);
  noteInput.addEventListener("change", save);
  return box;
}
const FINDING_STATUSES = ["new", "reviewing", "confirmed", "dismissed", "false_positive"];
const INVESTIGATION_STATUSES = ["open", "investigating", "confirmed", "dismissed", "closed"];
const STATUS_LABELS = {
  new: "New",
  reviewing: "Reviewing",
  confirmed: "Confirmed",
  dismissed: "Dismissed",
  false_positive: "False Positive",
  open: "Open",
  investigating: "Investigating",
  closed: "Closed",
};

// ---------------------------------------------------------------------
// Outside services: how much of the case may leave the server, and the
// VirusTotal hash lookups that level allows.
//
// Nothing here is needed for analysis. The level starts at "none". The page
// sends nothing by itself: a lookup starts only from the button, and the
// server refuses it unless the case's level allows file hashes out.
// ---------------------------------------------------------------------
// The summary section of the Outside services tab. Plain strings in, HTML out;
// every value that came from the server or from a model is escaped.
function externalCitation(kind, id, context = {}) {
  if (kind === "enrichment") {
    if (!id || (!!context.reviewID === !!context.runID)) return `<span class="small">Stored VirusTotal source unavailable: frozen snapshot context not recorded.</span>`;
    const binding = context.reviewID ? `data-review-id="${esc(context.reviewID)}"` : `data-run-id="${esc(context.runID)}"`;
    return `<button type="button" class="source-link" data-source-kind="enrichment" data-source-id="${esc(id)}" ${binding} title="Open stored VirusTotal source: ${esc(id)}">stored VT ${esc(String(id).slice(0,12))}</button>`;
  }
  if (!["finding", "event", "correlation", "coverage"].includes(kind)) return `<span class="small">Unsupported source reference: ${esc(kind)} ${esc(id)}</span>`;
  return `<button type="button" class="source-link" data-source-kind="${kind}" data-source-id="${esc(id)}" title="Open ${kind}: ${esc(id)}">${kind} ${esc(String(id).slice(0, 12))}</button>`;
}

// Stored VT is secondary context, never primary event/success coverage.
function renderStoredVTCoverage(c) {
  const n = key => c?.vt_recorded === true && Number.isSafeInteger(c?.[key]) && c[key] >= 0 ? String(c[key]) : "not recorded";
  return `<p class="small stored-vt-coverage"><strong>Stored VirusTotal context:</strong> total ${n("vt_total")} · included ${n("vt_included")} · omitted ${n("vt_omitted")} · invalid ${n("vt_invalid")} · unlinked ${n("vt_unlinked")}. Packet context is separate from primary event coverage; do not sum repeated VT rows across packets. Older results without metadata are not recorded, not zero.</p>`;
}

function renderStoredVTSource(data) {
  const d = data && typeof data === "object" ? data : {};
  const n = key => Number.isSafeInteger(d[key]) && d[key] >= 0 ? String(d[key]) : "not recorded";
  const statuses = {found:"Found at lookup time",not_found:"Not known to VirusTotal at lookup time",error:"Stored lookup error; no usable opinion",unusable:"Stored result unusable; no usable opinion"};
  // Fixed labels only: no provider errors, JSON, names or free-text labels.
  const counts = ["malicious","suspicious","harmless","undetected","timeout","failure","type_unsupported","engines"];
  const events = Array.isArray(d.source_event_ids) ? d.source_event_ids.filter(id => typeof id === "string" && id) : [];
  return `<div class="stored-vt-source"><p><strong>Outside opinion at lookup time — not primary evidence.</strong> Stored results only; no VirusTotal call and no VT key required to inspect. Zero detections and not_found are not proof of safety.</p>
    <p>${Object.hasOwn(statuses,d.status) ? statuses[d.status] : "Status not recorded; no usable opinion"}. Recorded time: ${esc(typeof d.fetched_at === "string" && d.fetched_at.trim() ? d.fetched_at : "time not recorded")}.</p>
    <p>Frozen review/run snapshot. This is not the current live VT tab; later lookups never replace this citation.</p>
    <p>Local hash (${esc(d.indicator_type || "not recorded")}): <span class="mono">${esc(d.indicator || "not recorded")}</span></p>
    ${d.verdicts_recorded === true && d.status === "found" ? `<p>Recorded verdict counts: ${counts.map(key=>`${key}: ${n(key)}`).join(" · ")}</p>` : "<p>Verdicts not recorded; no counts inferred.</p>"}
    <h3>Verified same-snapshot source events</h3><div class="source-links">${events.map(id=>externalCitation("event",id)).join(" ") || "No verified source event references recorded."}</div>
    <p class="small">Lookup age and case-source freshness are different: a source change can stale a review even when a VT lookup is recent; an older lookup is still only the opinion recorded at that time. No age threshold or safety conclusion is inferred.</p></div>`;
}

// The dialog lives outside the refreshed status cards. Reading a source must
// not be interrupted by a background lookup finishing.
function wireExternalCitations(root, caseId) {
  root.querySelectorAll(".source-link").forEach((button) => {
    button.addEventListener("click", async () => {
      const kind = button.dataset.sourceKind;
      const id = button.dataset.sourceId;
      const dialog = document.createElement("dialog");
      dialog.className = "external-source-dialog";
      dialog.setAttribute("aria-label", `${kind} source`);
      dialog.innerHTML = `<div class="row between"><h2>${esc(kind)} source</h2><button type="button" class="btn-secondary" autofocus>Close</button></div>
        <p class="mono small source-id">${esc(id)}</p><div class="external-source-body" role="status">Loading source…</div>`;
      document.body.appendChild(dialog);
      dialog.querySelector("button").addEventListener("click", () => dialog.close());
      dialog.addEventListener("close", () => {
        dialog.remove();
        // A status refresh may have replaced the original citation button.
        const target = button.isConnected ? button : Array.from(document.querySelectorAll("#ext-root .source-link")).find((el) => el.dataset.sourceKind === kind && el.dataset.sourceId === id && el.dataset.reviewId === button.dataset.reviewId && el.dataset.runId === button.dataset.runId);
        if (target) target.focus({ preventScroll: true });
      }, { once: true });
      dialog.showModal();
      const body = dialog.querySelector(".external-source-body");
      if (kind === "enrichment") {
        // Resolve only the frozen snapshot named by the rendered citation.
        const reviewID = button.dataset.reviewId, runID = button.dataset.runId;
        if (!id || (!!reviewID === !!runID)) {
          body.textContent = "Frozen stored VirusTotal source unavailable: snapshot context not recorded.";
          return;
        }
        try {
          const snapshot = runID ? `batches/${encodeURIComponent(runID)}` : encodeURIComponent(reviewID);
          const data = await api(`/cases/${encodeURIComponent(caseId)}/enrich/case-review/${snapshot}/virustotal/${encodeURIComponent(id)}`);
          if (!dialog.isConnected) return;
          body.innerHTML = `<p class="small source-id">Case ${esc(caseId)} · frozen ${runID ? "batch run" : "single review"} ${esc(runID || reviewID)}</p>` + renderStoredVTSource(data);
          wireExternalCitations(body, caseId);
        } catch (_) {
          if (dialog.isConnected) body.textContent = "Frozen stored VirusTotal source unavailable. It may be missing from this snapshot or unusable. No current lookup was substituted; inspection makes no provider request.";
        }
      } else if (kind === "event") {
        await loadProvenanceInto(caseId, id, body);
      } else if (kind === "correlation" || kind === "coverage") {
        try {
          if (kind === "correlation") {
            const correlations = await api(`/cases/${caseId}/correlations`);
            if (!dialog.isConnected) return;
            const c = correlations.find(x => x.correlation_id === id);
            if (!c) throw Error("Correlation is missing from the current case results.");
            body.innerHTML = `<h3>${esc(c.title)}</h3><p>${esc(c.description || "")}</p><p class="small muted">Current deterministic correlation, not AI evidence. Citation order alone is not temporal order.</p><div class="source-links">${(c.event_ids || []).map(eid => externalCitation("event",eid)).join(" ") || "No supporting references recorded."}</div>`;
            wireExternalCitations(body,caseId);
          } else {
            const data = id === "selection" ? (await api(`/cases/${caseId}/enrich/case-review`)).latest?.coverage : await api(`/cases/${caseId}/sources/${encodeURIComponent(id)}/provenance`);
            if (!dialog.isConnected) return;
            if (!data) throw Error("Coverage record is unavailable.");
            body.innerHTML = `<p class="small">${id === "selection" ? "Recorded selection coverage for the latest bounded request." : "Current source provenance and parse coverage; it may have changed since the review."} Not raw-image coverage. Not recorded is not complete.</p><pre class="small" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre>`;
            body.querySelector("pre").textContent=JSON.stringify(data,null,2);
            if (id === "selection") body.querySelector("pre").insertAdjacentHTML("beforebegin",renderReviewPrivacyOmissions(data));
          }
        } catch(e) { body.textContent="Source unavailable: "+(e.message || String(e)); }
      } else {
        try {
          const finding = await api(`/cases/${caseId}/findings/${encodeURIComponent(id)}`);
          if (!dialog.isConnected) return;
          body.innerHTML = `<h3>${esc(finding.title)}</h3><p>${esc(finding.description || "")}</p>
            ${renderSeverityExplanation(finding.severity_explanation)}
            <h3>Supporting events</h3><div class="source-links">${(finding.supporting_event_ids || []).map((eid) => externalCitation("event", eid)).join(" ") || "No supporting event references recorded."}</div>`;
          wireExternalCitations(body, caseId);
          mountFindingProvenance(body, caseId, id);
        } catch (e) {
          body.textContent = "Source unavailable: " + (e.message || String(e));
        }
      }
    });
  });
}

// Parsed-case batches keep their own DOM and selected identity. Poll only that
// frozen run and one small metadata page, never reconstruct the whole case.
function mountBatchReview(card, caseId, provider) {
  const root = document.createElement("details");
  root.id = "batch-review";
  root.dataset.caseId = caseId;
  root.className = "external-details batch-review";
  const ranges = {requests:[8,1,8],input_bytes:[1280000,4096,1280000],output_bytes:[131072,1024,131072],per_request_seconds:[120,1,120],overall_seconds:[900,1,900],concurrency:[1,1,1],retries:[0,0,0]};
  root.innerHTML = `<summary>Parsed-case batch review · optional bounded snapshot</summary>
    <p>Build a local plan, inspect its packets, then deliberately start. No navigation, planning, inspection or polling calls a model. Provider login and privacy receipts are not case egress permission or run consent.</p>
    <p class="small">Stored VirusTotal results may be included as secondary context in packets and synthesis. Stored results only: opening, planning and review never call VirusTotal; no VT key required. Hash-only permission for VT does not authorize LLM transmission. Current model egress permission and per-run approval still apply. VT is an outside opinion at lookup time, not primary evidence; zero detections and not_found are not proof of safety. Plans are frozen; later lookups do not replace old citations.</p>
    <p class="small">Frozen parsed snapshot, not raw-image completeness or forensic correctness. Successful means structurally validated commentary, not that every included event was semantically examined. Repeated context is not extra coverage. GET does not certify freshness; Start rechecks source, provider and policy. No automatic retry or resume after restart.</p>
    <form id="br-budget"><fieldset><legend>Hard-bounded run budget</legend><div class="batch-budget">${Object.entries(ranges).map(([key,[value,min,max]])=>`<label>${key.replaceAll("_"," ")} (${min}–${max}) <input id="br-${key}" name="${key}" type="number" min="${min}" max="${max}" step="1" value="${value}" required ${min===max ? "readonly" : ""}></label>`).join("")}</div>
    <label><input type="checkbox" name="synthesis" id="br-synthesis" checked> Request separate synthesis (reserves one request and 160000 input bytes)</label></fieldset>
    <p class="small">Sequential concurrency 1; retries 0. Budgets limit local admission, retained output and deadlines, not provider billing or computation. Output can be truncated or withheld without successful coverage. No dollar/token estimate. Each local plan retains sensitive frozen records and consumes disk; backups are not securely erased.</p>
    <button id="br-build" class="secondary" type="submit">Build batch plan</button></form>
    <p id="br-message" role="status" class="small"></p>
    <details id="br-history"><summary>Prior-run history (10 per page)</summary><div id="br-history-list"></div><button id="br-history-prev" class="secondary" type="button">Previous runs</button> <button id="br-history-next" class="secondary" type="button">Next runs</button></details>
    <div id="br-plan"></div>`;
  card.appendChild(root);
  const base = `/cases/${caseId}/enrich/case-review/batches`;
  let plan = null, context = structuredClone(provider), busy = false, loaded = false, generation = 0, timer, after = -1, historyOffset = 0;
  const q = s => root.querySelector(s);
  const live = () => root.isConnected;
  const message = (text, bad=false) => { if(live()){q("#br-message").textContent=text; q("#br-message").classList.toggle("field-error-box",bad);} };
  const binding = p => JSON.stringify([p?.id,p?.plan_key,p?.provider_binding,p?.privacy_contract,p?.egress_level,p?.destination,p?.model,p?.local]);
  const allowed = () => plan && context.configured && (plan.local || (context.allowed && context.egress_level === "pseudonymized")) && context.destination === plan.destination && context.model === plan.model && context.local === plan.local && context.privacy_contract === plan.privacy_contract && context.egress_level === plan.egress_level;
  const invalidate = () => { const ack=q("#br-ack"); if(ack)ack.checked=false; sync(); };
  const sync = () => {
    q("#br-build").disabled=busy;
    const start=q("#br-start"), stop=q("#br-stop");
    if(start)start.disabled=busy || plan.state!=="planned" || !allowed() || (!plan.local && !q("#br-ack")?.checked);
    if(stop)stop.disabled=busy || plan.state!=="running";
  };
  root.updateProvider = next => {
    if(JSON.stringify([context.destination,context.model,context.local,context.egress_level,context.privacy_contract,context.configured,context.allowed]) !== JSON.stringify([next.destination,next.model,next.local,next.egress_level,next.privacy_contract,next.configured,next.allowed])) invalidate();
    context=structuredClone(next); sync(); schedule();
  };
  const showPlan = p => {
    const changed = binding(plan)!==binding(p);
    plan=p;
    if(changed) {
      generation++; after=-1;
      q("#br-plan").innerHTML=`<h4>Inspected run <span id="br-run-id" class="mono"></span></h4><div id="br-status" role="status"></div>
        <p class="small">Provider terms and data controls apply. <a href="#/settings/integrations">Provider setup</a> is independent of this case's policy. ${p.local ? "Local provider; no external acknowledgement required." : "External provider: current pseudonymized case permission and deliberate approval of this exact plan are required."}</p>
        ${p.local ? "" : '<label><input id="br-ack" type="checkbox"> I inspected this plan, its sanitized packets and provider terms and authorize this run only.</label>'}
        <p><button id="br-start" type="button">Start batch review</button> <button id="br-stop" type="button" class="secondary">Stop batch review</button> <button id="br-refresh" type="button" class="secondary">Refresh inspected run</button></p>
        <h4>Initial packets (10 per page)</h4><div id="br-packets"></div><p><button id="br-packets-first" class="secondary" type="button">First packets</button> <button id="br-packets-next" class="secondary" type="button">Next packets</button></p><h4>Separate synthesis — model prose, not new evidence</h4><div id="br-synthesis-result"></div>`;
      q("#br-run-id").textContent=p.id;
      q("#br-ack")?.addEventListener("change",sync);
      q("#br-refresh").onclick=()=>refresh().catch(e=>message(e.message,true));
      q("#br-start").onclick=()=>operation(async()=>{
        const result=await api(`${base}/${encodeURIComponent(plan.id)}/start`,{method:"POST",body:JSON.stringify({plan_key:plan.plan_key,acknowledge:!!q("#br-ack")?.checked})});
        if(!live())return; invalidate(); showPlan(result); await packets();
      });
      q("#br-stop").onclick=()=>operation(async()=>{await api(`${base}/${encodeURIComponent(plan.id)}/cancel`,{method:"POST",body:"{}"});if(live()){invalidate();await refresh();}});
      q("#br-packets-first").onclick=()=>{after=-1;packets().catch(e=>message(e.message,true));};
      q("#br-packets-next").onclick=()=>{after=Number(q("#br-packets-next").dataset.after);packets().catch(e=>message(e.message,true));};
    }
    const n=v=>esc(v??"not recorded"), c=p.snapshot?.coverage||{}, progress=p.progress||{};
    q("#br-status").innerHTML=`<p><strong>${n(p.state)}</strong> · ${n(p.reason||"No recorded reason")} ${p.input_incomplete ? " · Incomplete input / partial work" : ""}</p>
      <p class="small">${n(p.destination)} · ${n(p.model)} · privacy contract ${n(p.privacy_contract)}. Frozen ${n(p.created_at)}; GET is not a freshness check.</p>
      <p class="small">Frozen budget: requests ${n(p.budget?.requests)} · input bytes ${n(p.budget?.input_bytes)} · output bytes ${n(p.budget?.output_bytes)} · per-request seconds ${n(p.budget?.per_request_seconds)} · overall seconds ${n(p.budget?.overall_seconds)} · concurrency ${n(p.budget?.concurrency)} · retries ${n(p.budget?.retries)}. Editing the form above affects only the next Build plan, not this inspected run.</p>
      <p>Eligible ${n(p.eligible_events)} / planned primary events ${n(p.planned_events)}. Total initial batches ${n(p.total_batches)} / enabled ${n(p.enabled_batches)}.</p>
      <p>Successful ${n(progress.succeeded)} · failed ${n(progress.failed)} · cancelled ${n(progress.cancelled)} · interrupted ${n(progress.interrupted)} · unreviewed ${n(progress.unreviewed)} · ready (subset of unreviewed) ${n(progress.ready)} · sending ${n(progress.sending)}.</p>
      <p>Primary reviewed events ${n(progress.primary_reviewed_events)} · distinct successful events ${n(progress.distinct_successful_events)}. Neither count proves semantic examination; synthesis adds no event coverage.</p>
      <p class="small">Requests attempted ${n(progress.requests_attempted)} · input bytes admitted ${n(progress.input_bytes_admitted)} · output bytes retained ${n(progress.output_bytes_retained)}. Attempts are durable admission, not proof of delivery or billing.</p>
      <p class="small">Whole catalog: ${n(c.sources_imported)} imported, ${n(c.sources_failed)} failed, ${n(c.sources_unsupported)} unsupported, ${n(c.sources_not_imported)} not imported. Parse gaps ${n(p.snapshot?.source_parse_gaps)}; parse coverage not recorded ${n(c.parse_coverage_not_recorded)}; undated ${n(c.undated_total)}. These totals remain applicable when sampled source details are omitted.</p>
      <p class="small">Findings included ${n(p.findings_included)} / omitted ${n(p.findings_omitted)}; correlations included ${n(p.correlations_included)} / omitted ${n(p.correlations_omitted)}.</p>
      <p class="small">Distinct stored VT included ${p.vt_recorded === true ? n(p.vt_included) : "not recorded"} / omitted ${p.vt_recorded === true ? n(p.vt_omitted) : "not recorded"} across this plan. Not primary or successful event coverage.</p>${renderStoredVTCoverage({...c,vt_recorded:c.vt_recorded === true && p.vt_recorded === true,vt_included:p.vt_included,vt_omitted:p.vt_omitted})}
      <p class="small">Privacy omission counts are recorded separately in each packet's coverage, including synthesis; repeated context is not distinct evidence. Actual privacy omissions make input incomplete, not a provider failure.</p><p class="small">Synthesis ${n(p.synthesis_state||"not prepared")} · omitted sentences ${n(p.synthesis_omitted_sentences)} · unsynthesized successful batches ${n(p.unsynthesized_batches)}. Reservation: ${p.budget?.synthesis ? "one request + 160000 input bytes" : "disabled"}; output/time remaining and a newly prepared privacy namespace can still prevent synthesis. Omitted, failed or budget-exhausted work is not whole-case completion.</p>`;
    sync(); schedule();
  };
  const operation = async fn => {if(busy)return;busy=true;sync();message("Working locally or awaiting explicit operation…");try{await fn();if(live())message("Operation completed; inspect recorded state below.");}catch(e){if(live()){invalidate();message(e.message||String(e),true);}}finally{busy=false;if(live())sync();}};
  const schedule = () => {clearTimeout(timer);if(plan?.state==="running")timer=setTimeout(()=>{if(live())refresh().catch(e=>{message(e.message,true);schedule();});},2000);};
  const refresh = async () => {
    if(!plan)return;
    const id=plan.id, epoch=generation;
    const p=await api(`${base}/${encodeURIComponent(id)}`);
    if(!live()||generation!==epoch||plan.id!==id)return;
    showPlan(p); await packets();
  };
  // Packet rendering and exact payload inspection are independent of whole-case loads.
  const packets = async () => {
    const id=plan.id, epoch=generation, cursor=after;
    const page=await api(`${base}/${encodeURIComponent(id)}/packets?after=${cursor}&limit=10`);
    if(!live()||epoch!==generation||plan.id!==id||cursor!==after)return;
    const paint = (container, items) => {
      // Remove the empty-state text when a prepared packet becomes available.
      for(const node of [...container.childNodes])if(node.nodeType===Node.TEXT_NODE)node.remove();
      const wanted=new Set(items.map(p=>String(p.seq)));
      for(const node of [...container.children])if(!wanted.has(node.dataset.seq))node.remove();
      for(const packet of items){
        let node=[...container.children].find(n=>n.dataset.seq===String(packet.seq));
        if(!node){
          node=document.createElement("details");node.className="batch-packet";node.dataset.seq=packet.seq;
          node.innerHTML=`<summary></summary><p class="batch-packet-identity small"></p><div class="batch-packet-status small"></div>
            <button class="secondary batch-payload-button" type="button">Inspect exact sanitized payload / hash</button><pre class="batch-payload small" tabindex="0" hidden></pre>
            <details class="batch-coverage"><summary>This packet's coverage and primary / context references</summary><pre class="small"></pre><div class="batch-originals source-links"></div></details>
            <div class="batch-commentary"></div><details class="batch-raw"><summary>Untrusted raw provider answer — text only, not evidence</summary><pre class="small"></pre></details>`;
          container.appendChild(node);
          node.querySelector(".batch-payload-button").onclick=async()=>{
            const button=node.querySelector(".batch-payload-button");button.disabled=true;
            try{
              const data=await api(`${base}/${encodeURIComponent(id)}/packets/${packet.seq}/payload`);
              if(!live()||epoch!==generation||!node.isConnected)return;
              const box=node.querySelector(".batch-payload");
              box.textContent=`${data.attempted ? "Attempted: durable admission, not delivery proof" : "Frozen pre-send: NOT a transmission receipt"}\nState: ${data.state}\nPrivacy receipt: ${JSON.stringify(data.privacy)}\nA privacy check is not separate permission.\nDestination: ${data.payload.destination} · Model: ${data.payload.model}\nSHA-256 (system + NUL + user): ${data.payload.sha256}\n\nSYSTEM\n${data.payload.system}\n\nUSER\n${data.payload.user}`;
              box.hidden=false;
            }catch(e){message("Payload unavailable: "+(e.message||String(e)),true);}finally{if(node.isConnected)button.disabled=false;}
          };
        }
        if(node.dataset.record===JSON.stringify(packet))continue;
        node.dataset.record=JSON.stringify(packet);
        node.querySelector("summary").textContent=`Packet ${packet.seq} · ${packet.kind} · ${packet.state}`;
        node.querySelector(".batch-packet-identity").textContent=`Namespace: ${packet.namespace||"not prepared"}. Aliases and pseudonyms are local to this namespace, never merge equal-looking tokens. Offset ${packet.offset}; primary events ${packet.primary_events}; event/context references ${(packet.event_ids||[]).length}.`;
        node.querySelector(".batch-packet-status").textContent=`Privacy receipt: ${packet.privacy?.status||"not recorded"} · ${packet.privacy?.contract||"not recorded"}; ${packet.privacy?.payload_bytes||0} payload bytes. Not consent or anonymity. ${packet.error||""} Rejected lines ${packet.rejected||0}; rejection reasons ${JSON.stringify(packet.reasons||{})}. ${packet.actual_model ? "Reported model: "+packet.actual_model : ""} ${packet.prompt_tokens||packet.completion_tokens ? "Reported tokens in "+(packet.prompt_tokens??"unknown")+", out "+(packet.completion_tokens??"unknown") : "Usage not reported."} ${packet.omitted_source_batches?.length ? "Synthesis omitted source batches: "+packet.omitted_source_batches.join(", ") : ""}`;
        node.querySelector(".batch-coverage pre").textContent=JSON.stringify(packet.coverage ?? "not recorded",null,2);
        let vtCoverage=node.querySelector(".batch-vt-coverage");
        if(!vtCoverage){vtCoverage=document.createElement("div");vtCoverage.className="batch-vt-coverage";node.querySelector(".batch-coverage pre").before(vtCoverage);}
        vtCoverage.innerHTML=renderReviewPrivacyOmissions(packet.coverage)+renderStoredVTCoverage(packet.coverage);
        node.querySelector(".batch-originals").innerHTML=`<p>Original same-case references: ${packet.kind==="event" ? "event membership is primary" : "events are supporting context, not additional primary event coverage"}.</p>`+
          ["event","finding","correlation"].map(kind=>(packet[kind+"_ids"]||[]).map(ref=>externalCitation(kind,ref)).join(" ")).join(" ");
        wireExternalCitations(node.querySelector(".batch-originals"),caseId);
        const commentary=node.querySelector(".batch-commentary");
        commentary.innerHTML=`<p><strong>Validated commentary — not evidence; anchoring is not truth.</strong></p>`+(packet.sentences?.length ? renderReviewClaimGroups(packet.sentences, (kind,ref)=>kind==="coverage"&&ref==="selection" ? '<button type="button" class="source-link batch-selection">coverage selection (this packet)</button>' : externalCitation(kind,ref,{runID:id})) : `<p>No usable commentary recorded for this packet (${esc(packet.state)}).</p>`);
        commentary.querySelectorAll(".batch-selection").forEach(b=>{
          // Deliberately bypass legacy latest-review coverage resolution.
          b.classList.remove("source-link");b.onclick=()=>{
            const d=document.createElement("dialog");d.className="external-source-dialog";d.setAttribute("aria-label","Batch packet coverage");
            d.innerHTML='<h2>This packet’s frozen coverage</h2><p class="batch-coverage-id"></p><pre></pre><button type="button" class="secondary">Close</button>';
            d.querySelector(".batch-coverage-id").textContent=`Run ${id}; packet ${packet.seq}; namespace ${packet.namespace}. Not raw-image coverage; do not sum repeated context.`;
            d.querySelector("pre").insertAdjacentHTML("beforebegin",renderReviewPrivacyOmissions(packet.coverage));
            d.querySelector("pre").textContent=JSON.stringify(packet.coverage,null,2);d.querySelector("button").onclick=()=>d.close();d.addEventListener("close",()=>{d.remove();if(b.isConnected)b.focus({preventScroll:true});},{once:true});document.body.appendChild(d);d.showModal();
          };
        });
        wireExternalCitations(commentary,caseId);
        node.querySelector(".batch-raw pre").textContent=packet.raw_answer||"No raw provider answer recorded.";
      }
    };
    paint(q("#br-packets"),page.packets.filter(p=>p.kind!=="synthesis"));
    const synthesis=page.packets.filter(p=>p.kind==="synthesis");
    if(!synthesis.length && plan.synthesis_state && !["disabled","omitted"].includes(plan.synthesis_state)){
      const s=await api(`${base}/${encodeURIComponent(id)}/packets?after=${plan.total_batches-1}&limit=1`);
      if(!live()||epoch!==generation||cursor!==after)return;
      synthesis.push(...s.packets.filter(p=>p.kind==="synthesis"));
    }
    paint(q("#br-synthesis-result"),synthesis);
    if(!synthesis.length)q("#br-synthesis-result").textContent=`Synthesis ${plan.synthesis_state||"not prepared"}. No new evidence; only retained validated original citations may be used.`;
    q("#br-packets-next").disabled=page.packets.filter(p=>p.kind!=="synthesis").length<10;
    q("#br-packets-next").dataset.after=page.packets.at(-1)?.seq ?? cursor;
  };
  const history = async () => {
    const offset=historyOffset;
    const h=await api(`${base}/history?offset=${offset}&limit=10`);
    if(!live()||offset!==historyOffset)return;
    const list=q("#br-history-list"); list.innerHTML=`<p class="small">${h.total} retained plans; inspecting a history entry never resumes it.</p>`;
    for(const p of h.plans){const b=document.createElement("button");b.type="button";b.className="secondary";b.textContent=`${p.id} · ${p.state} · ${p.created_at}`;b.onclick=()=>operation(async()=>{invalidate();showPlan(p);await packets();});list.appendChild(b);}
    q("#br-history-prev").disabled=offset===0;q("#br-history-next").disabled=!h.has_more;
  };
  q("#br-history").ontoggle=()=>{if(q("#br-history").open)history().catch(e=>message(e.message,true));};
  q("#br-history-prev").onclick=()=>{historyOffset=Math.max(0,historyOffset-10);history().catch(e=>message(e.message,true));};
  q("#br-history-next").onclick=()=>{historyOffset+=10;history().catch(e=>message(e.message,true));};
  q("#br-budget").onsubmit=e=>{e.preventDefault();operation(async()=>{
    const budget={}; for(const key of Object.keys(ranges))budget[key]=Number(q(`[name="${key}"]`).value);budget.synthesis=q("#br-synthesis").checked;
    invalidate();const p=await api(`${base}/plan`,{method:"POST",body:JSON.stringify({budget})});if(!live())return;showPlan(p);await packets();message("Plan built locally; zero model requests. Inspect and approve before starting.");
  });};
  root.addEventListener("toggle",()=>{if(root.open&&!loaded){loaded=true;operation(async()=>{const p=await api(base);if(!live())return;if(p.id){showPlan(p);await packets();}else message("No plan yet. Build locally; nothing will be sent.");});}});
  return root;
}

// Case Review types are supplied by the backend, never inferred from prose.
// Summary deliberately does not use this renderer.
function renderReviewClaimGroups(sentences, citation = externalCitation) {
  const types = [
    ["observation", "Observations", "Check the cited records; an AI label is not a verified observation."],
    ["possible_conflict", "Possible conflicts", "Tentative conflict; compare the cited records before drawing a conclusion."],
    ["hypothesis", "Hypotheses", "Unconfirmed explanations, not detector findings."],
    ["gap", "Gaps", "Missing or limited information is not proof of absence."],
    ["next_check", "Suggested checks", "Recommendations only; no action has been executed."],
    ["unclassified", "Unclassified / not type-checked", "Missing or unknown type, including older results. Not retrospectively classified."]
  ];
  const groups = new Map(types.map(([kind]) => [kind, []]));
  for (const sentence of sentences || []) {
    const kind = groups.has(sentence.kind) ? sentence.kind : "unclassified";
    groups.get(kind).push(sentence);
  }
  return `<div class="review-claim-groups"><p class="small review-claim-legend"><strong>AI-labelled categories — not truth-validated.</strong> Observations need citation checks; possible conflicts are tentative; hypotheses are unconfirmed; gaps are not proof of absence; suggested checks are recommendations, not executed actions. Labels do not change findings, severity or evidence.</p>` + types.map(([kind, label, caution]) => {
    const items = groups.get(kind);
    if (!items.length) return "";
    return `<section class="review-claim-group" data-claim-kind="${kind}"><h5>${label} <span class="review-claim-count">(${items.length})</span></h5><p class="small muted">${caution}</p><ol>${items.map(s => `<li>${esc(s.text)} <span class="source-links">${(s.cites || []).map(c => citation(c.kind, c.id)).join(" ")}</span></li>`).join("")}</ol></section>`;
  }).join("") + `</div>`;
}

// Optional prose metrics remain unknown on historical rows; never coerce null
// or absent values to a measured zero. Only fixed reasons and counts are shown.
function renderReviewPrivacyOmissions(c) {
  const n = key => Number.isSafeInteger(c?.[key]) && c[key] >= 0 ? String(c[key]) : "not recorded";
  const incomplete = (Number.isSafeInteger(c?.command_lines_omitted) && c.command_lines_omitted > 0) || (Number.isSafeInteger(c?.prose_values_omitted) && c.prose_values_omitted > 0);
  return `<p class="small review-privacy-omissions">Command lines omitted by privacy guards: ${n("command_lines_omitted")}. Prose values omitted by privacy guards: ${n("prose_values_omitted")}. ${incomplete ? "<strong>Incomplete input:</strong> privacy-omitted context; not a provider failure. " : ""}Privacy guards may omit prohibited bodies or uncertain URL boundaries. Counts are separate, not distinct evidence totals; no omitted text is displayed. A missing metric means not recorded, not zero.</p>`;
}

function renderCaseReviewSection(rv) {
  const running = rv.run?.state === "running";
  const l = rv.latest;
  const coverage = (c) => { const n = key => Number.isSafeInteger(c?.[key]) && c[key] >= 0 ? String(c[key]) : "not recorded"; return c ? `<p class="small review-coverage"><strong>Bounded partial selection:</strong> ${n("events_included")} of ${n("events_total")} parsed events included; ${n("events_omitted")} omitted. ${n("findings_included")} of ${n("findings_total")} findings (${n("findings_omitted")} omitted); ${n("correlations_included")} of ${n("correlations_total")} correlations (${n("correlations_omitted")} omitted); ${n("sources_included")} of ${n("sources_total")} source coverage records (${n("sources_omitted")} omitted). ${n("undated_total")} undated events in the case. Missing supporting references: ${n("missing_supporting_refs")}; available supporting events omitted: ${n("supporting_refs_omitted")}; unflagged observations included: ${n("unflagged_included")}; source parse coverage not recorded: ${n("parse_coverage_not_recorded")}. Global source statuses: ${n("sources_imported")} imported, ${n("sources_failed")} parse failures, ${n("sources_unsupported")} unsupported, ${n("sources_not_imported")} supported but not imported.</p>` : ""; };
  const why = rv.unavailable_error ? "Reload to retry." : !rv.configured ? "Set up a provider in Settings → Integrations." : !rv.allowed ? "Choose pseudonymized egress for an external destination." : rv.events === 0 ? "No parsed events are available." : running ? "A bounded review is running." : "Inspect a preview before starting.";
  return `<h3>AI Case Review <span class="external-optional">Optional · bounded draft</span></h3>
    ${rv.unavailable_error ? `<p class="field-error-box" role="alert">Review status unavailable. ${esc(rv.unavailable_error)}</p>` : ""}
    <p class="small"><strong>Optional AI commentary, not a finding or evidence.</strong> A single request reviews selected parsed findings, correlations, supporting events, context and unflagged observations. It never changes findings or severity.</p>
    <p class="small muted">Not exhaustive case analysis; no raw-image coverage. Use the separate parsed-case batch section below to plan multiple bounded requests. Unknown or tied times do not establish order; unknown hosts are acquisition-scoped. Validation checks references, entities and numbers, not semantic truth.</p>
    <p class="small">Stored VirusTotal context is optional secondary context. Stored results only: opening, previewing, planning and review never call VirusTotal; no VT key required. VT is an outside opinion at lookup time, not primary evidence. Zero detections and not_found are not proof of safety. Lookup age differs from case-source freshness; no age threshold is inferred. Frozen citations never substitute a later live lookup.</p>
    <p class="small">Destination: ${rv.configured ? `${esc(rv.destination)} · ${esc(rv.model)} · ${rv.local ? "local model; nothing leaves this machine" : "another machine"}` : `<a href="#/settings/integrations">Settings → Integrations</a>`}.</p>
    <p id="rv-caps" class="small"><strong>1. Evidence selection — request caps:</strong> 25 findings · 25 correlations · 120 parsed events · 60 source coverage records · 160000 payload bytes. One request, always limited in scope.</p>
    <details id="rv-selection" class="external-details"><summary>How evidence is selected</summary>
      <p class="small">Half the event capacity is reserved for deterministic acquisition/source/type/identity/time-knownness strata beyond primary references. ID ordering is only a selection tie-break, never evidence of temporal order. Provenance identifies the primary observation, not every recollection.</p>
    </details>
    <p id="rv-privacy-status" class="small" role="status"><strong>2. Privacy preparation:</strong> Not checked for a current preview. A privacy check is not permission to transmit.</p>
    <details id="rv-privacy" class="external-details"><summary>Privacy contract and limitations</summary>
      <p class="small">Stored VT numeric verdicts, status, lookup time and linked references can be part of the sanitized model context; hashes remain tokenized for the model. Raw hashes in the source dialog are local only. No raw provider JSON, error text or free-text labels. Hash-only VT permission does not authorize LLM transmission: retain model egress permission, this exact preview and per-request acknowledgement (or per-run approval for batches).</p>
      <p class="small">Only allowlisted normalized fields and numeric parse coverage are used. Names, addresses and hashes become stable tokens; secrets are removed. Bounded normalized command lines are secret-redacted; recognizable SQL/cookie bodies are omitted and counted. Original partial/local time readings stay labelled, never treated as UTC. No raw file bodies, SQL statements, cookies, notes, case names, evidence names, server paths or raw parser errors. URL userinfo, query strings and fragments are removed before tokenization. Recognized request bodies and private-key blocks are excluded. These are pattern-based protections, not a guarantee that arbitrary text contains no sensitive information. Pseudonymized does not mean anonymous. Missing parse coverage means not recorded, not complete.</p>
    </details>
    <p id="rv-permission" class="small"><strong>3. Transmission permission:</strong> Provider login is not consent. ${!rv.configured ? "No provider is active." : rv.local ? "Local destination; explicitly starting is still required. No external acknowledgement is needed." : rv.allowed ? "Case policy permits pseudonymized facts, but each external request still requires the current preview and your acknowledgement." : "Case policy blocks external case facts. A successful privacy check cannot override it."} Choosing a policy or inspecting a preview never starts a request. Revocation cancels an in-flight external review where possible; bytes already delivered cannot be recalled.</p>
    ${rv.configured && !rv.local ? `<p class="external-notice small"><strong>Before sending:</strong> ${esc(rv.notice || "Check this provider's terms and data controls.")}</p><p class="small"><label><input type="checkbox" id="rv-ack"> I reviewed the preview and provider terms and authorize this one bounded request.</label></p>` : ""}
    <p><button type="button" class="secondary" id="rv-preview" ${running || rv.events === 0 || rv.unavailable_error ? "disabled" : ""}>Inspect pre-send preview</button>
    <button type="button" id="rv-start" disabled>Start bounded review</button>
    <button type="button" class="secondary" id="rv-cancel" ${running ? "" : "hidden"}>Stop review</button></p>
    <p id="rv-why" class="small muted">${esc(why)}</p><p id="rv-msg" class="small" role="status"></p>
    <div id="rv-plan" hidden></div><pre id="rv-preview-box" hidden tabindex="0" aria-label="Pre-send bounded review payload" class="small" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:24em;overflow:auto"></pre>
    ${rv.run ? `<p class="small">Last bounded request: <strong>${esc(rv.run.state)}</strong> ${esc(rv.run.reason || "")}</p>` : ""}
    ${l ? `<div class="review-commentary"><p><strong>Optional AI commentary — not evidence or a new finding.</strong></p>
      ${l.stale ? `<p class="field-error-box">Stale: relevant parsed events, correlations, findings, source coverage or stored VirusTotal context changed since this request. This does not measure the age or freshness of the outside opinion.</p>` : ""}
      <p class="small">Privacy preparation at this attempt: ${l.privacy ? `${esc(l.privacy.status)} · ${esc(l.privacy.contract)} · ${esc(l.privacy.payload_bytes)} payload bytes. A local check, not proof of anonymity.` : "not recorded (older result)."}</p>
      ${coverage(l.coverage)}${renderReviewPrivacyOmissions(l.coverage)}${renderStoredVTCoverage(l.coverage)}
      <p class="small">${esc(l.created_at)} · ${esc(l.destination)} · ${esc(l.model)}${l.prompt_tokens || l.completion_tokens ? ` · ${l.prompt_tokens} tokens in, ${l.completion_tokens} out` : ""}</p>
      ${l.status === "ok" ? renderReviewClaimGroups(l.sentences,(kind,id)=>externalCitation(kind,id,{reviewID:l.id})) : l.status === "no_additional_insight" ? `<p><strong>No additional insight:</strong> ${esc(l.error || "AI analysis had no additional insight beyond deterministic findings.")} The request payload is recorded separately.</p>` : `<p>No usable commentary: ${esc(l.error || "request failed or interrupted")}. The request payload is recorded separately.</p>`}
      <p class="small">${l.rejected || 0} line(s) rejected. Anchoring validation does not prove truth. Read every claim against its references.</p>
      <button type="button" class="secondary" id="rv-payload">Show exactly what was sent</button>
      <pre id="rv-payload-box" data-hash="${esc(l.payload_sha256)}" hidden tabindex="0" aria-label="Exact bounded review payload" class="small" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:24em;overflow:auto"></pre></div>` : `<p class="empty">${rv.unavailable_error ? "Stored review unavailable." : "No stored bounded case review."}</p>`}`;
}

function wireCaseReviewSection(content, caseId, rv, say) {
  const card = content.querySelector("#external-review");
  if (!card) return;
  const start = card.querySelector("#rv-start"), ack = card.querySelector("#rv-ack");
  const sync = () => { start.disabled = !rv.configured || !rv.allowed || rv.events === 0 || rv.run?.state === "running" || !card.dataset.previewHash || card.dataset.privacyContract !== rv.privacy_contract || (!rv.local && !ack?.checked); };
  if (ack) ack.addEventListener("change",sync);
  card.addEventListener("review-state-restored",sync);
  const invalidatePreview = () => {
    delete card.dataset.previewHash; delete card.dataset.privacyContract;
    if (ack) ack.checked = false;
    card.querySelector("#rv-preview-box").hidden = true;
    card.querySelector("#rv-plan").hidden = true;
    card.querySelector("#rv-privacy-status").textContent = "2. Privacy preparation: not checked for a current preview; no transmission permission granted.";
    sync();
  };
  card.querySelector("#rv-preview").addEventListener("click",async () => {
    invalidatePreview();
    try {
      const p = await api(`/cases/${caseId}/enrich/case-review/preview`);
      if (!card.isConnected) return;
      const bytes = new TextEncoder().encode(p.system + p.user).length;
      if (!p.privacy || p.privacy.status !== "checked" || p.privacy.contract !== rv.privacy_contract || p.privacy.requires_separate_permission !== true || p.privacy.payload_bytes !== bytes || !p.preview_key) throw Error("A current privacy-preparation receipt is required; refresh and inspect again.");
      if (p.destination !== rv.destination || p.model !== rv.model || p.local !== rv.local || p.egress_level !== rv.egress_level || p.source_fingerprint !== rv.source_fingerprint) throw Error("The preview privacy/provider/policy/input context changed; refresh before authorizing.");
      card.dataset.privacyContract = p.privacy.contract;
      card.querySelector("#rv-privacy-status").textContent = `2. Privacy preparation: checked locally (${p.privacy.contract}, ${bytes} payload bytes). Pattern-based checks, not anonymity or permission to transmit.`;
      card.dataset.previewHash = p.preview_key;
      card.dataset.fingerprint = p.source_fingerprint;
      const box = card.querySelector("#rv-preview-box");
      box.textContent = `Destination: ${p.destination} · Model: ${p.model}\nPayload SHA-256: ${p.sha256}\n\n${p.system}\n\n${p.user}`; box.hidden = false;
      const plan = card.querySelector("#rv-plan"); plan.innerHTML = '<p>Actual selection and coverage (not exhaustive); stored VT only, no lookup or model call on preview.</p>' + renderReviewPrivacyOmissions(p.coverage) + renderStoredVTCoverage(p.coverage) + '<pre class="small"></pre>'; plan.querySelector("pre").textContent = JSON.stringify(p.coverage ?? "not recorded"); plan.hidden = false;
      if (ack) ack.checked = false;
      card.querySelector("#rv-why").textContent = "Preview built locally; nothing sent. Starting recomputes and refuses a changed payload.";
      sync();
    } catch(e) { if (!card.isConnected) return; invalidatePreview(); say("rv-msg",e.message || String(e),true); }
  });
  start.addEventListener("click",async () => {
    start.disabled = true;
    try {
      await api(`/cases/${caseId}/enrich/case-review`,{method:"POST",body:JSON.stringify({acknowledge:!!ack?.checked,preview_key:card.dataset.previewHash})});
      if (card.isConnected) await renderExternalTab(content,caseId);
    } catch(e) { if (!card.isConnected) return; invalidatePreview(); say("rv-msg",e.message || String(e),true); }
  });
  card.querySelector("#rv-cancel").addEventListener("click",async () => {
    try { await api(`/cases/${caseId}/enrich/case-review/cancel`,{method:"POST",body:"{}"}); if(card.isConnected)await renderExternalTab(content,caseId); }
    catch(e) { say("rv-msg",e.message || String(e),true); }
  });
  card.querySelector("#rv-payload")?.addEventListener("click",async () => {
    try { const p=await api(`/cases/${caseId}/enrich/case-review/payload`); if(!card.isConnected)return; const box=card.querySelector("#rv-payload-box"); if(box.dataset.hash!==p.sha256)throw Error("Latest review changed; refresh before inspecting it.");box.textContent=`Destination: ${p.destination} · Model: ${p.model}\nSHA-256: ${p.sha256}\n\n${p.system}\n\n${p.user}`;box.hidden=false; }
    catch(e) { say("rv-msg",e.message || String(e),true); }
  });
  sync();
}

function renderNarrativeSection(nv) {
  const run = nv.run;
  const running = run && run.state === "running";
  let why = "";
  if (!nv.configured) why = "No language model is configured. Open Settings → Integrations to configure an LLM API key and model, or set server environment variables.";
  else if (!nv.allowed) why = "This case's level does not allow facts to be sent to another machine. Choose \"pseudonymized\" above.";
  else if (nv.findings === 0) why = "The case has no findings yet: run the analysis first.";
  else if (running) why = "A summary is being drafted.";
  const where = nv.configured
    ? nv.local
      ? `a model on this machine (<span class="mono">${esc(nv.destination)}</span>, ${esc(nv.model)}): nothing leaves it`
      : `<span class="mono">${esc(nv.destination)}</span>, model ${esc(nv.model)}: another machine`
    : "not configured";
  const l = nv.latest;
  let latest = `<p class="empty">No summary has been requested for this case.</p>`;
  if (l) {
    const items = (l.sentences || [])
      .map((x) => {
        const cites = (x.cites || []).map((c) => externalCitation(c.kind, c.id)).join(" ");
        return `<li>${esc(x.text)} <span class="source-links">${cites}</span></li>`;
      })
      .join("");
    const reasons = l.reasons ? Object.entries(l.reasons).map(([k, v]) => `${esc(k)} (${v})`).join("; ") : "";
    latest = `
      <div class="narrative-draft" style="border:1px solid var(--border, #334);padding:var(--space-3);border-radius:6px">
        <p class="small"><strong>Draft written by a language model: not a finding, not evidence.</strong>
          ${esc(fmtTime(l.created_at))} &middot; ${l.local ? "ran on this machine" : "sent to " + esc(l.destination)} &middot; ${esc(l.model)}
          ${l.prompt_tokens || l.completion_tokens ? ` &middot; ${l.prompt_tokens} tokens in, ${l.completion_tokens} out` : ""}</p>
        ${l.stale ? `<p><strong>The findings changed after this draft was written.</strong> Draft it again.</p>` : ""}
        ${
          l.status === "ok"
            ? `<p class="small muted">Each sentence cites what it relies on. That, the names and the numbers were checked by program;
                <strong>whether it is true was not</strong>. Read it against the cited findings and events.</p>
               <ol>${items}</ol>
               ${l.rejected ? `<p class="small muted">${l.rejected} line(s) of the answer were dropped by validation: ${reasons}.</p>` : ""}`
            : l.status === "no_additional_insight"
              ? `<p><strong>No additional insight:</strong> ${esc(l.error || "AI analysis had no additional insight beyond deterministic findings.")} No AI narrative prose will be included in the forensic report.</p>`
              : `<p>The request produced no usable draft${l.error ? ` (${esc(l.error)})` : ""}. Case facts were still sent; see exactly what below.</p>`
        }
        <p class="small mono muted" style="word-break:break-all">SHA-256 of what was sent: ${esc(l.payload_sha256)}</p>
        <p><button type="button" class="btn-secondary" id="nv-payload">Show exactly what was sent</button></p>
        <pre id="nv-payload-box" data-hash="${esc(l.payload_sha256)}" tabindex="0" aria-label="Exact payload sent to the model" class="small" hidden style="white-space:pre-wrap;max-height:24em;overflow:auto"></pre>
      </div>`;
  }
  return `
    <h3>AI summary <span class="external-optional">Optional · draft, not evidence</span></h3>
    <p class="service-status small"><strong>${nv.configured ? "Configured" : "Not configured"}</strong> · ${nv.local ? "Local model" : nv.allowed ? "Policy permits pseudonymized facts" : "External facts blocked by case policy"}</p>
    <p class="small muted">Optional. A model drafts a short summary of the findings; the findings themselves never come from it.
      Where it goes: ${where}.</p>
    ${!nv.configured ? `<details id="nv-setup" class="external-details"><summary>Set up a language model</summary>
      <p><strong>Settings UI:</strong> <a href="#/settings/integrations">Open Settings → Integrations</a> to configure an OpenAI-compatible LLM API endpoint (Base URL, Model, and API Key).</p>
      <p><strong>Server environment:</strong> set <code>TRACEFALL_LLM_API_KEY</code> and <code>TRACEFALL_LLM_MODEL</code> (optionally <code>TRACEFALL_LLM_BASE_URL</code> and <code>TRACEFALL_LLM_PROVIDER</code>). Environment settings take precedence over saved UI settings. All case data is pseudonymized before sending, and external requests still require case egress level <code>pseudonymized</code> and per-request acknowledgement.</p>
      </details>` : ""}
    <details id="nv-privacy" class="external-details"><summary>What leaves this server?</summary>
    <p class="small"><strong>What is sent:</strong> finding titles, rules, severities, ATT&amp;CK ids, times, and for the events they cite:
      type, process names, command lines, paths and addresses, with every name, address, identifier and hash replaced by a token
      only this server can reverse, and secrets removed. <strong>Never sent:</strong> file contents, SQL statements, cookies, the case name or
      description, notes, evidence file names. Times, process names and the shape of the activity are sent as they are. Pseudonymized does not mean anonymous.</p>
    </details>
    ${
      nv.configured && !nv.local
        ? `${nv.notice ? `<p class="external-notice small"><strong>Before sending:</strong> ${esc(nv.notice)}</p>` : ""}
           <p class="small"><label><input type="checkbox" id="nv-ack"> I have reviewed what will be sent and this provider's terms, and authorize this request
             (some providers may use it to train models).</label></p>`
        : ""
    }
    <p>
      <button type="button" class="btn-primary" id="nv-start" disabled>Draft summary</button>
      <button type="button" class="btn-secondary" id="nv-cancel" ${running ? "" : "hidden"}>Stop</button>
      ${why ? `<span class="muted small" style="margin-left:var(--space-2)">${esc(why)}</span>` : ""}
    </p>
    <p id="nv-msg" class="small" role="status"></p>
    ${run ? `<p class="small">Last request: <strong>${esc(run.state)}</strong>${run.reason ? " &middot; " + esc(run.reason) : ""}</p>` : ""}
    ${latest}`;
}

function wireNarrativeSection(content, caseId, nv, say) {
  const start = document.getElementById("nv-start");
  if (!start) return;
  const ack = document.getElementById("nv-ack");
  const running = nv.run && nv.run.state === "running";
  const ready = () => nv.configured && nv.allowed && nv.findings > 0 && !running && (nv.local || (ack && ack.checked));
  const sync = () => (start.disabled = !ready());
  sync();
  if (ack) ack.addEventListener("change", sync);
  start.addEventListener("click", async () => {
    start.disabled = true;
    try {
      await api(`/cases/${caseId}/enrich/narrative`, { method: "POST", body: JSON.stringify({ acknowledge: !!(ack && ack.checked) }) });
      await renderExternalTab(content, caseId);
    } catch (e) {
      say("nv-msg", e.message || String(e), true);
      sync();
    }
  });
  const cancel = document.getElementById("nv-cancel");
  if (cancel)
    cancel.addEventListener("click", async () => {
      try {
        await api(`/cases/${caseId}/enrich/narrative/cancel`, { method: "POST", body: "{}" });
        await renderExternalTab(content, caseId);
      } catch (e) {
        say("nv-msg", e.message || String(e), true);
      }
    });
  const show = document.getElementById("nv-payload");
  if (show)
    show.addEventListener("click", async () => {
      const box = document.getElementById("nv-payload-box");
      try {
        const p = await api(`/cases/${caseId}/enrich/narrative/payload`);
        box.textContent = `To: ${p.destination}   Model: ${p.model}   Sent: ${p.sent_at}\nSHA-256: ${p.sha256}\n\n--- instructions ---\n${p.system}\n\n--- facts ---\n${p.user}`;
        box.hidden = false;
      } catch (e) {
        say("nv-msg", e.message || String(e), true);
      }
    });
}

const ASK_AI_QUICK_PROMPTS = [
  {
    label: "Attack Chain & Root Cause",
    prompt: "Synthesize the end-to-end attack chain, likely initial access vector, and pivot timeline across the cited findings and events.",
  },
  {
    label: "False Positive Triage",
    prompt: "Which findings could plausibly be benign or authorized administrative activity, and what additional evidence would disambiguate them?",
  },
  {
    label: "Containment & Next Steps",
    prompt: "What are the highest-priority containment actions and next forensic checks based on these findings?",
  },
  {
    label: "Ringkasan Eksekutif (ID)",
    prompt: "Berikan ringkasan eksekutif insiden ini dalam Bahasa Indonesia: kronologi singkat, dampak utama, titik buta bukti, dan langkah mitigasi prioritas.",
  },
];

const askAIHistory = {};

function renderAskAIExchange(item) {
  const sentences = (item.sentences || [])
    .map((x) => {
      const cites = (x.cites || []).map((c) => externalCitation(c.kind, c.id)).join(" ");
      return `<li>${x.kind ? `<span class="badge">${esc(x.kind)}</span> ` : ""}${esc(x.text)} <span class="source-links">${cites}</span></li>`;
    })
    .join("");
  const dur = item.duration_ms ? `${(item.duration_ms / 1000).toFixed(1)}s` : "";
  const tokens = item.prompt_tokens || item.completion_tokens ? `${item.prompt_tokens} in / ${item.completion_tokens} out tokens` : "";
  const meta = [item.model, item.local ? "local" : item.destination, tokens, dur].filter(Boolean).join(" · ");
  const dropped = item.rejected ? ` · ${item.rejected} line(s) dropped by citation check` : "";
  return `
    <div class="ask-ai-exchange">
      <p class="small"><strong>Q:</strong> ${esc(item.question)}</p>
      <p class="small muted">${esc(meta)}${esc(dropped)}</p>
      <ol>${sentences}</ol>
      <p class="small mono muted" style="word-break:break-all">SHA-256: ${esc(item.payload_sha256 || "")}</p>
    </div>`;
}

function renderAskAISection(caseId, rv) {
  let why = "";
  if (rv.unavailable_error) why = "Case review status unavailable. Reload to retry.";
  else if (!rv.configured) why = "No language model is configured. Open Settings → Integrations or set server environment variables.";
  else if (!rv.allowed) why = "This case's level does not allow facts to be sent to another machine. Choose \"pseudonymized\" above.";
  else if (!rv.events) why = "No parsed events are available in this case yet.";

  const chips = ASK_AI_QUICK_PROMPTS.map(
    (p, idx) => `<button type="button" class="ask-ai-chip" data-ask-preset="${idx}">${esc(p.label)}</button>`
  ).join("");
  const history = (askAIHistory[caseId] || []).map(renderAskAIExchange).join("");
  return `
    <h3>Ask Tracefall AI <span class="external-optional">Optional &middot; Interactive Evidence-Cited Q&amp;A</span></h3>
    <p class="small muted">Ask targeted DFIR questions (English or Bahasa Indonesia) against this case's bounded pseudonymized facts.
      Your question is pseudonymized with the case dictionary before leaving this server, every answer line must cite real findings/events/correlations, and every request is written to the audit log. Draft commentary only &mdash; never evidence.</p>
    <div class="ask-ai-presets" aria-label="Quick DFIR prompts">${chips}</div>
    <div class="ask-ai-input-row">
      <textarea id="ask-question" aria-label="Question about this case" maxlength="1200" placeholder="Ask a question about attack chain, root cause, false positives, evidence gaps, or containment (EN / ID)..."></textarea>
    </div>
    ${
      rv.configured && !rv.local
        ? `<p class="small"><label><input type="checkbox" id="ask-ack"> I authorize sending this pseudonymized question and bounded case facts to <span class="mono">${esc(rv.destination || "")}</span> (${esc(rv.model || "")}).</label></p>`
        : ""
    }
    <p>
      <button type="button" class="btn-primary" id="ask-submit" disabled>Ask AI</button>
      ${why ? `<span class="muted small" style="margin-left:var(--space-2)">${esc(why)}</span>` : ""}
    </p>
    <p id="ask-msg" class="small" role="status"></p>
    <div id="ask-results">${history || `<p class="empty">No questions asked in this session yet. Pick a quick prompt above or type your own question.</p>`}</div>`;
}

function wireAskAISection(root, caseId, rv, say) {
  const card = root.querySelector("#external-ask-ai");
  if (!card) return;
  const input = card.querySelector("#ask-question");
  const ack = card.querySelector("#ask-ack");
  const btn = card.querySelector("#ask-submit");
  const results = card.querySelector("#ask-results");
  let busy = false;
  const ready = () =>
    !busy &&
    rv.configured &&
    rv.allowed &&
    rv.events > 0 &&
    (rv.local || (ack && ack.checked)) &&
    input &&
    input.value.trim().length > 0;
  const sync = () => {
    if (btn) btn.disabled = !ready();
  };
  sync();
  if (input) input.addEventListener("input", sync);
  if (ack) ack.addEventListener("change", sync);
  card.querySelectorAll("[data-ask-preset]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const idx = Number(chip.dataset.askPreset);
      const preset = ASK_AI_QUICK_PROMPTS[idx];
      if (preset && input) {
        input.value = preset.prompt;
        input.focus();
        sync();
      }
    });
  });
  if (btn) {
    btn.addEventListener("click", async () => {
      if (!ready()) return;
      busy = true;
      sync();
      const q = input.value.trim();
      say("ask-msg", `Querying ${rv.model || "LLM"} with pseudonymized case facts...`, false);
      try {
        const resp = await api(`/cases/${caseId}/enrich/ask`, {
          method: "POST",
          body: JSON.stringify({ question: q, acknowledge: !!(ack && ack.checked) }),
        });
        if (!card.isConnected) return;
        askAIHistory[caseId] = [resp, ...(askAIHistory[caseId] || [])].slice(0, 10);
        results.innerHTML = askAIHistory[caseId].map(renderAskAIExchange).join("");
        wireExternalCitations(results, caseId);
        say("ask-msg", `Answered in ${(resp.duration_ms / 1000).toFixed(1)}s with ${resp.sentences.length} cited point(s).`, false);
      } catch (e) {
        if (card.isConnected) say("ask-msg", e.message || String(e), true);
      } finally {
        busy = false;
        sync();
      }
    });
  }
}

// Capture at response time, not request time: the analyst may interact while
// status is loading. Consent never follows a different provider or policy.
function captureExternalState(root, consentKey) {
  if (!root || root.dataset.consentKey !== consentKey) return null;
  const box = root.querySelector("#nv-payload-box");
  const active = document.activeElement;
  const review = root.querySelector("#external-review");
  const reviewPreview = root.querySelector("#rv-preview-box");
  const reviewPayload = root.querySelector("#rv-payload-box");
  return {
    review: review ? { privacyContract: review.dataset.privacyContract, privacyText: review.querySelector("#rv-privacy-status")?.textContent, ack: !!root.querySelector("#rv-ack")?.checked, hash: review.dataset.previewHash, fingerprint: review.dataset.fingerprint, preview: reviewPreview && !reviewPreview.hidden ? reviewPreview.textContent : null, plan: root.querySelector("#rv-plan")?.textContent, payload: reviewPayload && !reviewPayload.hidden ? {hash:reviewPayload.dataset.hash,text:reviewPayload.textContent,scrollTop:reviewPayload.scrollTop} : null, scrollTop:reviewPreview?.scrollTop } : null,
    ack: !!root.querySelector("#nv-ack")?.checked,
    askAck: !!root.querySelector("#ask-ack")?.checked,
    askQuestion: root.querySelector("#ask-question")?.value || "",
    openDetails: Array.from(root.querySelectorAll("details[id]")).filter((d) => d.open).map((d) => d.id),
    payload: box && !box.hidden ? { hash: box.dataset.hash, text: box.textContent, scrollTop: box.scrollTop } : null,
    focusId: root.contains(active) ? active.id : "",
    focusSource: root.contains(active) && active.dataset?.sourceId ? { kind: active.dataset.sourceKind, id: active.dataset.sourceId } : null,
  };
}

function restoreExternalState(root, state) {
  if (!state) return;
  const ack = root.querySelector("#nv-ack");
  if (ack) { ack.checked = state.ack; ack.dispatchEvent(new Event("change")); }
  const askQ = root.querySelector("#ask-question");
  if (askQ && state.askQuestion) { askQ.value = state.askQuestion; askQ.dispatchEvent(new Event("input")); }
  const askAck = root.querySelector("#ask-ack");
  if (askAck) { askAck.checked = !!state.askAck; askAck.dispatchEvent(new Event("change")); }
  root.querySelectorAll("details[id]").forEach((d) => { d.open = state.openDetails.includes(d.id); });
  const box = root.querySelector("#nv-payload-box");
  if (box && state.payload && box.dataset.hash === state.payload.hash) {
    box.textContent = state.payload.text;
    box.hidden = false;
    box.scrollTop = state.payload.scrollTop;
  }
  const review = root.querySelector("#external-review");
  const rv = state.review;
  if (review && rv) {
    if (rv.hash && rv.privacyContract && rv.privacyContract === root.dataset.reviewPrivacyContract && rv.fingerprint === root.dataset.reviewFingerprint && rv.preview) {
      review.dataset.previewHash=rv.hash; review.dataset.fingerprint=rv.fingerprint; review.dataset.privacyContract=rv.privacyContract;
      review.querySelector("#rv-privacy-status").textContent=rv.privacyText;
      const preview=review.querySelector("#rv-preview-box");preview.textContent=rv.preview;preview.hidden=false;preview.scrollTop=rv.scrollTop || 0;
      const plan=review.querySelector("#rv-plan");plan.textContent=rv.plan;plan.hidden=false;
      const reviewAck=review.querySelector("#rv-ack");if(reviewAck){reviewAck.checked=rv.ack;reviewAck.dispatchEvent(new Event("change"));}
      review.dispatchEvent(new Event("review-state-restored"));
      review.querySelector("#rv-why").textContent="Preview built locally; nothing sent. Starting recomputes and refuses a changed payload.";
    }
    const sent=review.querySelector("#rv-payload-box");
    if (sent && rv.payload && sent.dataset.hash===rv.payload.hash) {sent.textContent=rv.payload.text;sent.hidden=false;sent.scrollTop=rv.payload.scrollTop;}
  }
  let focused = state.focusId ? Array.from(root.querySelectorAll("[id]")).find((el) => el.id === state.focusId) : null;
  if (!focused && state.focusSource) focused = Array.from(root.querySelectorAll(".source-link")).find((el) => el.dataset.sourceKind === state.focusSource.kind && el.dataset.sourceId === state.focusSource.id);
  if (focused && !focused.disabled) focused.focus({ preventScroll: true });
}

async function renderExternalTab(content, caseId, refresh) {
  // A refresh while a run is going keeps the page as it is until the new one
  // is ready: no "Loading..." flash, and the scroll position stays.
  const previousRoot = document.getElementById("ext-root");
  const previousBatch = previousRoot?.querySelector("#batch-review");
  const batchRoot = previousBatch?.dataset.caseId === String(caseId) ? previousBatch : null;
  const initialPlaceholder = refresh ? null : document.createElement("p");
  if (initialPlaceholder) { initialPlaceholder.className="empty"; initialPlaceholder.textContent="Loading..."; content.replaceChildren(initialPlaceholder); }
  let rvErr = null;
  const [eg, vt, nv, rvRaw] = await Promise.all([
    api(`/cases/${caseId}/egress`),
    api(`/cases/${caseId}/enrich/virustotal`),
    api(`/cases/${caseId}/enrich/narrative`),
    api(`/cases/${caseId}/enrich/case-review`).catch((e) => {
      rvErr = e;
      return null;
    }),
  ]);
  const rv = rvRaw || {
    configured: !!nv?.configured,
    allowed: !!nv?.allowed,
    local: !!nv?.local,
    destination: nv?.destination || "",
    model: nv?.model || "",
    egress_level: eg?.level || "none",
    events: 0,
    unavailable_error: rvErr ? (rvErr.message || String(rvErr)) : "Bounded case review status unavailable.",
  };
  // A response from a page we left must not repaint the next tab.
  if (!content.isConnected || (refresh ? document.getElementById("ext-root") !== previousRoot : content.firstElementChild !== initialPlaceholder)) return;
  const batchFocus = batchRoot?.contains(document.activeElement) ? document.activeElement : null;
  const consentKey = JSON.stringify([caseId, eg.level, nv.destination, nv.model, nv.local, rv.destination, rv.model, rv.local, rv.egress_level, rv.privacy_contract]);
  const state = refresh ? captureExternalState(previousRoot, consentKey) : null;
  const st = vt.status;
  const run = st.run;
  const running = run && run.state === "running";
  const nrun = nv.run;
  const nRunning = nrun && nrun.state === "running";
  const canStart = st.allowed && st.configured && !running && st.pending > 0 && st.remaining > 0;

  const options = eg.options.map((o, i) => `
    <div class="egress-option">
      <label><input type="radio" name="egress-level" id="egress-${i}" value="${esc(o.level)}"
        aria-describedby="egress-info-${i}" ${o.level === eg.level ? "checked" : ""} ${o.selectable ? "" : "disabled"}>
        <strong>${esc(o.level)}</strong>${o.selectable ? "" : " (reserved, not available)"}</label>
      <div class="small muted" id="egress-info-${i}">${esc(o.description)}</div>
    </div>`).join("");

  let why = "";
  if (!st.configured) why = "VirusTotal is not configured. Open Settings → Integrations to save an API key (administrator access).";
  else if (!st.allowed) why = "This case's level does not allow file hashes to leave the server.";
  else if (running) why = "A lookup is running.";
  else if (st.candidates === 0) why = "No file hashes were found in this case's events.";
  else if (st.pending === 0) why = "Every hash has already been answered.";
  else if (st.remaining <= 0)
    why = st.monthly_limit - st.monthly_used <= st.daily_limit - st.daily_used
      ? "The monthly request allowance is used up."
      : "The daily request allowance is used up.";

  const runLine = run
    ? `<p class="small">Last run: <strong>${esc(run.state)}</strong> &middot; ${run.done} of ${run.total} done
         (${run.found} known, ${run.not_found} not known, ${run.errors} errors)${run.reason ? " &middot; " + esc(run.reason) : ""}</p>`
    : "";

  const rows = (vt.results || [])
    .slice()
    .sort((a, b) => {
      const sc = (r) => (r.status === "error" ? -2 : r.result && r.result.found ? r.result.malicious + r.result.suspicious : -1);
      return sc(b) - sc(a) || a.indicator.localeCompare(b.indicator);
    })
    .map((r) => {
      let verdict;
      if (r.status === "error") verdict = `no answer (${esc(r.error)})`;
      else if (!r.result || !r.result.found) verdict = "not known to VirusTotal";
      else {
        const x = r.result;
        const engines = x.malicious + x.suspicious + x.harmless + x.undetected;
        verdict = `${x.malicious + x.suspicious} of ${engines} engines flagged it`;
        if (x.threat_label) verdict += `<div class="muted small">${esc(x.threat_label)}</div>`;
      }
      return `<tr>
        <td data-label="Hash" class="mono small" style="word-break:break-all">${esc(r.indicator_type)}<br>${esc(r.indicator)}</td>
        <td data-label="VirusTotal answer" class="small">${verdict}</td>
        <td data-label="Seen in events" class="small source-links">${(r.source_event_ids || []).slice(0, 3).map((id) => externalCitation("event", id)).join(" ")}
          ${(r.source_event_ids || []).length > 3 ? `<details id="vt-sources-${esc(r.indicator_type)}-${esc(r.indicator)}"><summary>${r.source_event_ids.length - 3} more supporting events</summary>${r.source_event_ids.slice(3).map((id) => externalCitation("event", id)).join(" ")}</details>` : ""}</td>
        <td data-label="Checked" class="mono small">${esc(fmtTime(r.fetched_at))}</td>
      </tr>`;
    })
    .join("");

  const scrollY = window.scrollY;
  content.innerHTML = `
    <div id="ext-root">
      <h2>Outside services</h2>
      <p class="muted small">Analysis and reports work without these services. Audit History records policy changes and transmissions.</p>
      <div class="external-grid">
      <section class="panel external-card" id="external-policy" aria-labelledby="external-policy-title">
      <h3 id="external-policy-title">Data policy <span class="policy-level">Last confirmed: ${esc(eg.level)}</span></h3>
      <p class="small" id="egress-note">Applies immediately to this case. Selecting a level sends no case data.</p>
      <div id="egress-options" role="radiogroup" aria-labelledby="external-policy-title" aria-describedby="egress-note">${options}</div>
      <p id="egress-msg" class="small" role="status"></p>
      </section>
      <section class="panel external-card" id="external-vt" aria-labelledby="external-vt-title">
      <h3 id="external-vt-title">VirusTotal <span class="external-optional">Optional · hashes only</span></h3>
      <p class="service-status small"><strong>${st.configured ? "Configured" : "Not configured"}</strong> · ${st.allowed ? "Hash sharing permitted" : "Hash sharing blocked by case policy"}</p>
      <p class="small">${integrationSettingsLink("", "Configure VirusTotal in Settings → Integrations")}</p>
      <p class="small">${st.candidates} file hash(es) in this case's events &middot; ${st.already_answered} answered &middot; ${st.pending} waiting.
        </p><details id="vt-allowance" class="external-details"><summary>Quota and estimated duration</summary><p class="small">Free-key allowance: ${st.daily_used} of ${st.daily_limit} used in the last 24 hours, ${st.monthly_used} of ${st.monthly_limit} this calendar month (UTC). Lookups are spaced to stay under
        4 per minute, so ${st.pending} hash(es) take about ${Math.ceil((st.pending * 15.5) / 60)} minute(s).</p></details>
      <p class="small muted"><strong>What is sent:</strong> File hashes only. No file, file name, path, host, user or case detail. VirusTotal's answer is an
        outside opinion, not evidence: it is kept apart from the findings and never changes one.
        &ldquo;Not known&rdquo; means VirusTotal has not been given that file, not that it is safe.</p>
      <p>
        <button type="button" class="btn-primary" id="vt-start" ${canStart ? "" : "disabled"}>Look up hashes</button>
        <button type="button" class="btn-secondary" id="vt-cancel" ${running ? "" : "hidden"}>Stop</button>
        ${canStart ? "" : `<span class="muted small" style="margin-left:var(--space-2)">${esc(why)}</span>`}
      </p>
      <p id="vt-msg" class="small" role="status"></p>
      <h4>Stored answers</h4>
      ${runLine}
      ${
        rows
          ? `<div class="table-wrap"><table class="data-table">
              <thead><tr><th>Hash</th><th>VirusTotal answer</th><th>Seen in events</th><th>Checked (${esc(tzLabel())})</th></tr></thead>
              <tbody>${rows}</tbody></table></div>`
          : `<p class="empty">No VirusTotal answers stored for this case.</p>`
      }
      </section>
      <section class="panel external-card" id="external-llm" aria-label="AI summary">
      ${renderNarrativeSection(nv)}
      </section>
      <section class="panel external-card" id="external-review" aria-label="AI Case Review">
      ${renderCaseReviewSection(rv)}
      </section>
      <section class="panel external-card" id="external-ask-ai" aria-label="Ask Tracefall AI">
      ${renderAskAISection(caseId, rv)}
      </section>
      </div>
    </div>`;

  if (refresh) window.scrollTo(0, scrollY);
  const root = document.getElementById("ext-root");
  root.dataset.consentKey = consentKey;
  root.dataset.reviewFingerprint = rv.source_fingerprint || "";
  root.dataset.reviewPrivacyContract = rv.privacy_contract || "";
  const say = (id, text, bad) => {
    const el = content.querySelector(`#${id}`);
    if (!el) return;
    if (bad) el.innerHTML = `<span class="field-error-box">${esc(text)}</span>`;
    else el.textContent = text;
  };

  const levels = root.querySelectorAll('input[name="egress-level"]');
  levels.forEach((r) => r.addEventListener("change", async () => {
    const group = root.querySelector("#egress-options");
    group.inert = true;
    say("egress-msg", "Saving policy…");
    let saved;
    try {
      saved = await api(`/cases/${caseId}/egress`, { method: "PUT", body: JSON.stringify({ level: r.value }) });
    } catch (e) {
      if (!root.isConnected) return;
      group.inert = false;
      levels.forEach(input => { input.checked = input.value === eg.level; });
      say("egress-msg", `Change not confirmed. Showing the last known policy. Reload to check. ${e.message || e}`, true);
      if (document.activeElement === document.body) group.querySelector(":checked")?.focus({ preventScroll: true });
      return;
    }
    if (!content.isConnected) return;
    try {
      await renderExternalTab(content, caseId);
    } catch (e) {
      if (content.isConnected) content.innerHTML = `<p role="alert" class="field-error-box">Policy saved. Reload to check service permissions. ${esc(e.message || e)}</p>`;
      return;
    }
    const current = content.querySelector("#egress-options input:checked");
    if (!current || !content.isConnected) return;
    if (current.value === saved?.level) say("egress-msg", `Policy saved: ${current.value}.`);
    else say("egress-msg", "Policy changed during refresh. Check the current level.", true);
    if (document.activeElement === document.body) current.focus({ preventScroll: true });
  }));
  const start = document.getElementById("vt-start");
  if (start)
    start.addEventListener("click", async () => {
      start.disabled = true;
      try {
        await api(`/cases/${caseId}/enrich/virustotal`, { method: "POST", body: "{}" });
        await renderExternalTab(content, caseId);
      } catch (e) {
        say("vt-msg", e.message || String(e), true);
        start.disabled = false;
      }
    });
  const cancel = document.getElementById("vt-cancel");
  if (cancel)
    cancel.addEventListener("click", async () => {
      try {
        await api(`/cases/${caseId}/enrich/virustotal/cancel`, { method: "POST", body: "{}" });
        await renderExternalTab(content, caseId);
      } catch (e) {
        say("vt-msg", e.message || String(e), true);
      }
    });

  wireNarrativeSection(content, caseId, nv, say);
  wireCaseReviewSection(content, caseId, rv, say);
  wireAskAISection(root, caseId, rv, say);
  wireExternalCitations(root, caseId);
  restoreExternalState(root, state);
  const batchCard = root.querySelector("#external-review");
  if (batchRoot) {
    batchCard.appendChild(batchRoot);
    batchRoot.updateProvider(rv);
    if(batchFocus && !batchFocus.disabled)batchFocus.focus({preventScroll:true});
  } else mountBatchReview(batchCard, caseId, rv);

  // While a run is going, refresh. Stop as soon as the analyst leaves the
  // page: the root this render created is no longer the one on screen.
  if (running || nRunning || rv.run?.state === "running") {
    setTimeout(() => {
      if (document.getElementById("ext-root") === root) renderExternalTab(content, caseId, true).catch(() => {});
    }, 3000);
  }
}

async function renderAuditTab(content, caseId) {
  content.innerHTML = `<p class="empty">Loading audit history...</p>`;
  const events = await api(`/cases/${caseId}/audit`);
  if (!content.isConnected) return;
  if (events.length === 0) {
    content.innerHTML = `<p class="empty">No audit events yet.</p>`;
    return;
  }
  const actorNote = authState.enabled
    ? "Actor shows the identity recorded for each action, not necessarily the current operator."
    : 'Single-operator mode: “local-user” is not an authenticated identity. Enable -auth for individual attribution.';
  content.classList.add("case-audit");
  content.innerHTML = `
    <div class="audit-heading">
      <h2>Audit History (${events.length})</h2>
      <button type="button" class="secondary small" id="audit-verify-btn">Verify Audit Chain</button>
    </div>
    <div id="audit-verify-status" class="small" role="status" aria-atomic="true">SHA-256 chain · Not checked</div>
    <p class="muted small">${actorNote}</p>
    <div class="table-wrap"><table class="data-table audit-table" aria-label="Audit history">
      <thead><tr><th>Time (${esc(tzLabel())})</th><th>Action</th><th>Actor</th><th>Target / IDs</th><th>Summary</th></tr></thead>
      <tbody>${events.map((e) => `<tr>
        <td class="mono small" data-label="Time">${esc(fmtTime(e.timestamp))}</td>
        <td data-label="Action"><strong>${esc(e.action)}</strong></td>
        <td class="mono small" data-label="Actor">${esc(e.actor || "Not recorded")}</td>
        <td class="small" data-label="Target / IDs"><details>
          <summary>${esc(e.target_type || "Record IDs")}</summary>
          Entry ID: <code>${esc(e.id)}</code>
          ${e.target_id ? `<br>Target ID: <code>${esc(e.target_id)}</code>` : ""}
          <br>Recorded time: <code>${esc(e.timestamp || "Not recorded")}</code>
        </details></td>
        <td data-label="Summary">${esc(e.summary)}</td>
      </tr>`).join("")}</tbody>
    </table></div>`;
  const verifyBtn = content.querySelector("#audit-verify-btn");
  const status = content.querySelector("#audit-verify-status");
  verifyBtn.addEventListener("click", async () => {
    if (verifyBtn.ariaDisabled === "true") return;
    verifyBtn.ariaDisabled = "true";
    status.dataset.state = "pending";
    status.textContent = "Checking SHA-256 chain…";
    try {
      const { valid, rows, chained, unchained, reason, broken_at, head } = await api(`/cases/${caseId}/audit/verify`);
      if (typeof valid !== "boolean" || ![rows, chained, unchained].every(n => Number.isSafeInteger(n) && n >= 0) ||
          (valid && (rows !== chained + unchained || (chained && !head)))) {
        throw new Error("Incomplete audit result.");
      }
      const counts = `${rows} examined${chained ? ` · ${chained} verified` : ""} · ${unchained} unchained${unchained ? " (not verified)" : ""}`;
      status.dataset.state = !valid ? "error" : unchained || !chained ? "limited" : "verified";
      const title = !valid ? `Chain verification failed${broken_at ? ` at ${broken_at}` : ""}: ${reason || "No reason supplied"}`
        : !chained ? "No chained entries to check" : unchained ? "Only chained entries verified" : "SHA-256 chain verified";
      status.textContent = `${title} · ${counts}`;
      if (head) {
        const hash = document.createElement("code");
        hash.textContent = `Last verified hash: ${head}`;
        status.append(hash);
      }
    } catch (err) {
      status.dataset.state = "error";
      status.textContent = `Verification error: ${err.message || err}`;
    } finally {
      verifyBtn.removeAttribute("aria-disabled");
    }
  });
}

function syncEvidenceToggle(addBtn, form) {
  const expanded = !form.classList.contains("hidden");
  addBtn.textContent = expanded ? "Cancel" : "+ Add Evidence";
  addBtn.classList.toggle("secondary", expanded);
  addBtn.setAttribute("aria-controls", form.id);
  addBtn.setAttribute("aria-expanded", String(expanded));
}

function wireEvidenceHeader(caseId) {
  const addBtn = document.getElementById("add-evidence-btn");
  const form = document.getElementById("add-evidence-form");
  if (addBtn && form) {
    syncEvidenceToggle(addBtn, form);
    addBtn.addEventListener("click", () => {
      form.classList.toggle("hidden");
      syncEvidenceToggle(addBtn, form);
    });
  }

  const fileInput = document.getElementById("upload-file");
  const dropzone = document.getElementById("upload-dropzone");
  const selectedBox = document.getElementById("upload-selected-files");
  const automatic = document.getElementById("upload-auto-analyze");
  const allowAICheckbox = document.getElementById("upload-allow-ai");
  const allowAILabel = document.getElementById("upload-allow-ai-label");
  const controls = document.getElementById("upload-controls");
  const uploadBtn = document.getElementById("upload-btn");
  const modeNote = document.getElementById("upload-mode-note");
  const errBox = document.getElementById("upload-error");
  const progress = document.getElementById("upload-progress");
  let egressEnabled = false;

  if (allowAICheckbox) {
    api(`/cases/${caseId}/egress`)
      .then((eg) => {
        if (!allowAICheckbox.isConnected) return;
        if (eg && (eg.level === "pseudonymized" || eg.level === "full")) {
          egressEnabled = true;
          allowAICheckbox.checked = true;
          allowAICheckbox.disabled = true;
          if (allowAILabel) {
            allowAILabel.textContent = "Pseudonymized AI egress is already enabled for this case (hostnames, users, IPs, hashes, and paths are pseudonymized before sending).";
          }
        }
      })
      .catch(() => {});
  }

  // Manual discovery accepts one package. Never silently send just files[0].
  function syncUploadMode() {
    const manual = !automatic.checked;
    const count = fileInput.files.length;
    const tooMany = manual && count > 1;
    allowAICheckbox.disabled = manual || egressEnabled;
    uploadBtn.disabled = !count || tooMany;
    uploadBtn.textContent = manual ? "Upload and select sources" : "Upload Evidence";
    modeNote.classList.toggle("intake-warning", tooMany);
    modeNote.textContent = tooMany
      ? "Manual mode accepts one file. Remove the others or turn on automatic analysis."
      : manual ? "Upload one file, then choose which sources to import. No automatic analysis or AI review."
      : "Upload alone does not mean every source was imported.";
  }
  automatic.addEventListener("change", syncUploadMode);
  syncUploadMode();

  // Keep the native FileList as the single source of truth, including drops.
  function renderSelectedFiles() {
    const files = Array.from(fileInput.files);
    errBox.replaceChildren();
    syncUploadMode();
    selectedBox.innerHTML = files.length ? `
      <strong class="small">${fmtCount(files.length)} selected &middot; ${fmtBytes(files.reduce((n, f) => n + f.size, 0))}</strong>
      <ul>${files.map((f, i) => `<li class="small">
        <bdi>${esc(f.name)}</bdi><span class="muted">${fmtBytes(f.size)}</span>
        <button type="button" class="secondary small" data-remove="${i}" aria-label="Remove ${esc(f.name)} from selection">Remove</button>
      </li>`).join("")}</ul>` : "";
  }
  fileInput.addEventListener("change", renderSelectedFiles);
  selectedBox.addEventListener("click", (ev) => {
    const button = ev.target.closest("button[data-remove]");
    if (!button || controls.disabled) return;
    const index = Number(button.dataset.remove);
    const next = new DataTransfer();
    Array.from(fileInput.files).forEach((file, i) => { if (i !== index) next.items.add(file); });
    fileInput.files = next.files;
    renderSelectedFiles();
    const buttons = selectedBox.querySelectorAll("button");
    (buttons[index] || buttons[index - 1] || fileInput).focus();
  });
  dropzone.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    if (!controls.disabled) dropzone.classList.add("upload-dropzone-active");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("upload-dropzone-active"));
  dropzone.addEventListener("drop", (ev) => {
    ev.preventDefault();
    dropzone.classList.remove("upload-dropzone-active");
    if (!controls.disabled && ev.dataTransfer?.files.length) {
      fileInput.files = ev.dataTransfer.files;
      renderSelectedFiles();
    }
  });

  // A reload attaches to the existing server job, never a new submission.
  resumePipelineIfActive(caseId, progress).catch((e) => { errBox.innerHTML = errorBox(e); });

  uploadBtn.addEventListener("click", async () => {
    const files = Array.from(fileInput.files);
    if (controls.disabled || !files.length || (!automatic.checked && files.length !== 1)) return;
    errBox.innerHTML = "";
    progress.innerHTML = "";
    controls.disabled = true;
    uploadBtn.textContent = "Uploading...";
    const totalBytes = files.reduce((acc, f) => acc + (f.size || 0), 0);
    let stage = { phase: "uploading", loaded: 0, total: totalBytes, lengthComputable: totalBytes > 0, fileLabel: files.length > 1 ? `1 / ${files.length}: ${files[0].name}` : files[0].name };
    const paint = () => (progress.innerHTML = renderUploadProgress(stage));
    paint();

    try {
      if (automatic.checked) {
        // Automatic mode runs on the SERVER: every file is sent in
        // resumable chunks, then one persisted pipeline job discovers,
        // imports, correlates across all evidence in this case, analyses,
        // optionally runs pseudonymized AI narrative synthesis, and
        // generates the forensic report bundle.
        const uploadIds = [];
        let bytesPrior = 0;
        for (let i = 0; i < files.length; i++) {
          const f = files[i];
          const label = files.length > 1 ? `${i + 1} / ${files.length}: ${f.name}` : f.name;
          const uploadId = await uploadResumable(caseId, f, (p) => {
            stage = {
              phase: "uploading",
              loaded: bytesPrior + p.loaded,
              total: totalBytes || p.total,
              lengthComputable: true,
              fileLabel: label,
            };
            paint();
          });
          bytesPrior += f.size || 0;
          uploadIds.push(uploadId);
        }
        const allowAI = allowAICheckbox.checked;
        const jobParams = uploadIds.length === 1 ? { upload_id: uploadIds[0], analyze: true } : { upload_ids: uploadIds, analyze: true };
        if (allowAI) jobParams.allow_pseudonymized_ai = true;
        uploadBtn.textContent = "Upload complete";
        progress.innerHTML = renderUploadProgress({ phase: "submitted" });
        await runServerPipeline(caseId, progress, jobParams);
        return;
      }
      const file = files[0];
      const disc = await apiUpload(`/cases/${caseId}/evidence`, file, (p) => {
        if (p.uploadComplete) {
          // Every byte is on the server; it is now hashing and
          // identifying the evidence. Staying at "100% uploading" here
          // would tell the investigator the operation had finished when
          // the slowest part may just have started.
          uploadBtn.textContent = "Upload complete";
          stage = { phase: "inspecting", fileLabel: file.name };
        } else {
          stage = { phase: "uploading", loaded: p.loaded, total: p.total, lengthComputable: p.lengthComputable, fileLabel: file.name };
        }
        paint();
      });
      progress.innerHTML = renderDiscoveryResults(disc, true);
      wireDiscoverySelection(progress, caseId, disc.collection.collection_id, disc);
    } catch (e) {
      errBox.innerHTML = errorBox(e);
      progress.innerHTML = "";
    } finally {
      controls.disabled = false;
      syncUploadMode();
    }
  });

  const ingestBtn = document.getElementById("ingest-btn");
  ingestBtn.addEventListener("click", async () => {
    const path = document.getElementById("ingest-path").value.trim();
    const errBox = document.getElementById("ingest-error");
    const progress = document.getElementById("ingest-progress");
    errBox.innerHTML = "";
    progress.innerHTML = "";
    ingestBtn.disabled = true;
    ingestBtn.textContent = "Discovering...";
    try {
      const disc = await api(`/cases/${caseId}/ingest`, { method: "POST", body: JSON.stringify({ path }) });
      progress.innerHTML = renderDiscoveryResults(disc);
      wireDiscoverySelection(progress, caseId, disc.collection.collection_id, disc);
    } catch (e) {
      errBox.innerHTML = errorBox(e);
    } finally {
      ingestBtn.disabled = false;
      ingestBtn.textContent = "Discover";
    }
  });
}

// Browser transfer is not server-side import, analysis or report progress.
function renderUploadProgress(stage) {
  const known = stage.lengthComputable && Number.isFinite(stage.loaded) && stage.total > 0;
  const sent = known && stage.loaded >= stage.total;
  const measured = stage.phase === "uploading" && known && !sent;
  const title = stage.phase === "inspecting" ? "Upload complete · Waiting for discovery"
    : stage.phase === "submitted" ? "Upload complete · Starting server job"
    : sent ? "Transfer sent · Waiting for the server" : "Uploading evidence";
  return `
    <div class="panel import-progress">
      <h3>${title}</h3>
      ${stage.fileLabel ? `<p class="small mono muted">${esc(stage.fileLabel)}</p>` : ""}
      <div class="progress-track${measured ? "" : " indeterminate"}" role="progressbar" aria-label="${title}"
           ${measured ? `aria-valuenow="${stage.loaded}" aria-valuemin="0" aria-valuemax="${stage.total}"` : 'aria-valuetext="in progress"'}>
        <div class="progress-fill" style="${measured ? `width:${stage.loaded / stage.total * 100}%` : ""}"></div>
      </div>
      <p class="small muted">${known ? `${fmtBytes(stage.loaded)} / ${fmtBytes(stage.total)} transferred. ` : ""}Import and analysis are separate steps.</p>
    </div>`;
}

// uploadStep renders one line of the upload progress list. done=true
// shows a check mark instead of a spinner glyph.
function uploadStep(label, done) {
  return `<div class="row small" style="margin:4px 0"><span>${done ? "&check;" : "&hellip;"}</span><span>${esc(label)}</span></div>`;
}

// SOURCE_FILE_STATUS_LABELS maps internal/model.SourceFile* import
// status constants to the short badge text shown next to a discovered
// (not-yet-selectable) file -- see rowForDiscoveredFile.
const SOURCE_FILE_STATUS_LABELS = {
  unsupported: "unsupported",
  duplicate: "duplicate in this batch",
  imported: "imported",
  importing: "importing (not evidence until verified)",
  failed: "failed to parse",
};

// ---------------- Phase 9A: evidence triage & selection ----------------
//
// The selection screen used to be one table of every discovered file. On
// a KAPE ZIP or an AD1 image that is thousands of rows, of which a
// handful matter, with nothing to say which -- an investigator had no
// way to find the six registry hives inside seven thousand files, and no
// way to know that the eighty-four Prefetch files were being ignored.
//
// This replaces it with a triage view: a coverage summary of what the
// collection actually holds, a compact search/filter toolbar, and a
// table that renders only what the current filter matches.
//
// Two behaviors are load-bearing and easy to get wrong:
//
//   - SELECTION IS NOT THE DOM. Which files are selected lives in a Set
//     of IDs (evidenceSelection), so filtering, searching and re-rendering
//     never lose a selection. A file selected then filtered out stays
//     selected -- and the count says so -- because the investigator chose
//     it and nothing since has unchosen it.
//   - SELECT ALL MEANS THE FILTERED VIEW. Acting on hidden rows would be
//     the single most dangerous thing this screen could do: an
//     investigator who filtered to "Registry" and pressed Select All
//     must not silently queue seven thousand files for import.

// evidenceCatalogs holds the live SELECTION for the collection being
// triaged, keyed by collection ID so the upload and local-path screens
// never read each other's state.
//
// It no longer holds the catalog itself (Phase 10B): the catalog lives
// on the server and arrives one page at a time. What has to persist
// across pages is the selection, and only the selection.
const evidenceCatalogs = new Map();

const PRIORITY_LABELS = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unknown" };

// ---------------- resumable upload and server pipeline ----------------

// UPLOAD_CHUNK_BYTES is how much of a file travels in one request. Small
// enough that a failed chunk costs little to resend, large enough that
// per-request overhead is negligible on a multi-gigabyte image. The server
// accepts up to 64 MiB per chunk.
const UPLOAD_CHUNK_BYTES = 8 * 1024 * 1024;
const UPLOAD_MAX_RETRIES = 6;

function uploadStorageKey(caseId, file) {
  return `tracefall.upload.${caseId}.${file.name}.${file.size}.${file.lastModified}`;
}

const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));

// uploadResumable sends file to the server in chunks and returns the
// upload id once every byte is confirmed.
//
// It never reads the whole file: each chunk is a Blob slice. The server's
// "received" count is the only source of truth for where to continue, so
// after a dropped connection, a 409, a server restart or even a page
// reload followed by choosing the SAME file again (same name, size and
// modification time), the upload carries on from the bytes the server
// really holds rather than from what this page believes it sent.
async function uploadResumable(caseId, file, onProgress) {
  const key = uploadStorageKey(caseId, file);
  const base = `/cases/${caseId}/uploads`;
  let session = null;

  const saved = localStorage.getItem(key);
  if (saved) {
    try {
      const s = await api(`${base}/${saved}`);
      if (s.status === "open" && s.size === file.size) session = s;
    } catch (_) {
      /* stale or unknown: start over */
    }
    if (!session) localStorage.removeItem(key);
  }
  if (!session) {
    session = await api(base, { method: "POST", body: JSON.stringify({ filename: file.name, size: file.size }) });
    localStorage.setItem(key, session.upload_id);
  }

  const id = session.upload_id;
  let offset = session.received || 0;
  if (onProgress) onProgress({ loaded: offset, total: file.size });

  let failures = 0;
  while (offset < file.size) {
    const end = Math.min(offset + UPLOAD_CHUNK_BYTES, file.size);
    try {
      const headers = { "Content-Type": "application/octet-stream", "Upload-Offset": String(offset), "X-Tracefall-Client": "dashboard" };
      const t = csrfToken();
      if (t) headers["X-Tracefall-CSRF"] = t;
      const res = await fetch(`/api${base}/${id}`, { method: "PUT", headers, body: file.slice(offset, end) });
      const body = await res.json().catch(() => null);
      if (res.status === 409 && body && typeof body.received === "number") {
        // Our idea of the offset was wrong (a retry that actually landed,
        // or a restart). Adopt the server's.
        offset = body.received;
        if (++failures > UPLOAD_MAX_RETRIES) throw new Error("The server and browser could not agree on the upload offset");
        continue;
      }
      if (!res.ok) {
        if (res.status >= 400 && res.status < 500) throw apiError(res, body);
        throw new Error((body && body.error) || `server error ${res.status}`);
      }
      offset = body.received;
      failures = 0;
      if (onProgress) onProgress({ loaded: offset, total: file.size });
    } catch (e) {
      // A 4xx other than 409 is a refusal, not a glitch: retrying cannot help.
      if (e && e.status >= 400 && e.status < 500) throw e;
      if (++failures > UPLOAD_MAX_RETRIES) throw new Error(`Upload failed after ${UPLOAD_MAX_RETRIES} retries: ${e.message || e}`);
      await sleepMs(Math.min(1000 * 2 ** (failures - 1), 15000)); // retry with backoff
      try {
        // Resynchronize before sending anything again.
        offset = (await api(`${base}/${id}`)).received;
      } catch (_) {
        /* still unreachable: the next loop iteration retries */
      }
    }
  }

  await api(`${base}/${id}/complete`, { method: "POST" });
  localStorage.removeItem(key);
  return id;
}

const PIPELINE_STAGE_LABELS = {
  queued: "Waiting in the queue",
  discover: "Inspecting the upload and cataloging its contents",
  import: "Importing supported files",
  analyze: "Running deterministic detection and correlation",
  enrich: "Drafting optional pseudonymized AI narrative summary",
  report: "Generating forensic report bundle",
};

const PIPELINE_STAGE_ORDER = [
  { key: "discover", label: "Discover" },
  { key: "import", label: "Import" },
  { key: "analyze", label: "Analyze" },
  { key: "enrich", label: "AI Summary" },
  { key: "report", label: "Report" },
];

function pipelineJobKey(caseId) {
  return `tracefall.job.${caseId}`;
}

function safeReportPath(path, fallback) {
  const candidate = typeof path === "string" ? path.trim() : "";
  if (candidate.startsWith("/api/cases/")) return candidate;
  const fb = typeof fallback === "string" ? fallback.trim() : "";
  return fb.startsWith("/api/cases/") ? fb : "";
}

function renderPipelineAIStatus(aiStatus, aiInsightAdded, caseId) {
  if (!aiStatus) return "";
  const map = {
    added: { badge: "AI summary included", cls: "ok-badge", note: "Optional interpretation, not evidence." },
    no_additional_insight: { badge: "AI: no additional insight", cls: "", note: "No AI narrative was added." },
    skipped_unconfigured: { badge: "AI skipped (not configured)", cls: "", note: "No LLM provider is configured." },
    skipped_egress: { badge: "AI skipped (egress policy)", cls: "", note: "Case egress policy blocked remote LLM access." },
    skipped_no_findings: { badge: "AI skipped (no findings)", cls: "", note: "No findings were produced to summarize." },
    skipped_disabled: { badge: "AI skipped (disabled)", cls: "", note: "AI enrichment was disabled." },
    failed_nonfatal: { badge: "AI unavailable (non-fatal)", cls: "", note: "AI synthesis failed or timed out." },
  };
  const info = map[aiStatus] || { badge: `AI: ${aiStatus}`, cls: "", note: "" };
  const addedFlag = aiInsightAdded ? " ok-badge" : info.cls ? " " + info.cls : "";
  const egressAction =
    aiStatus === "skipped_egress" && caseId
      ? `<a class="pipeline-egress-link" href="#/cases/${esc(caseId)}/external">Enable pseudonymized AI &rarr;</a>`
      : "";
  return `<div class="pipeline-ai-row small">
    <span class="badge status${addedFlag}">${esc(info.badge)}</span>
    ${info.note ? `<span class="muted">${esc(info.note)}</span>` : ""}
    ${egressAction}
  </div>`;
}

function renderPipelinePanel(job, note) {
  const prog = job.progress || {};
  const stage = job.stage || prog.stage || job.status;
  const label = PIPELINE_STAGE_LABELS[stage] || stage || "Waiting for server status";
  const counts = [
    [prog.items_total, prog.items_total === 1 ? "package" : "packages"], [prog.files_imported, "imported"],
    [prog.files_skipped, "skipped"], [prog.files_failed, "failed"],
  ].filter(([value]) => Number.isFinite(value)).map(([value, name]) => `${fmtCount(value)} ${name}`);
  if (Number.isFinite(prog.items_done)) counts.push(`${fmtCount(prog.items_done)} packages processed`);
  // Stages can repeat across packages. Highlight only the reported stage.
  const steps = PIPELINE_STAGE_ORDER.filter((s) => s.key !== "enrich" || stage === "enrich");
  return `<div class="panel import-progress">
    <div class="small evidence-stage">Server job${job.attempts > 1 ? " · Resumed after interruption" : ""}</div>
    <h3>${esc(label)}</h3>
    <div class="upload-stages small">${steps.map((s) => `<span class="upload-stage"${s.key === stage ? ' aria-current="step"' : ""}>${esc(s.label)}</span>`).join("")}</div>
    <div class="progress-track indeterminate" role="progressbar" aria-label="${esc(label)}" aria-valuetext="in progress"><div class="progress-fill"></div></div>
    ${counts.length ? `<p class="small">${counts.join(" &middot; ")}</p>` : ""}
    <p class="small muted">You can close this page. Return to this case to follow the running job.</p>
    ${note ? `<p class="small muted">${esc(note)}</p>` : ""}
    <button type="button" class="secondary small" id="pipeline-cancel-btn" ${job.cancel_requested ? "disabled" : ""}>${job.cancel_requested ? "Cancelling..." : "Cancel job"}</button>
  </div>`;
}

function renderPipelineOutcome(job) {
  const r = job.result || {};
  const succeeded = job.status === "succeeded";
  const stopped = job.status === "cancelled";
  const issues = r.files_skipped > 0 || r.files_failed > 0;
  const count = (v) => Number.isFinite(v) ? fmtCount(v) : "N/A";
  const heading = stopped ? "Pipeline cancelled" : !succeeded ? "Pipeline failed"
    : issues ? (r.files_imported > 0 ? "Partial import" : "Import needs review")
    : r.files_imported === 0 ? "No files imported" : "Server job finished";
  const categories = Object.entries(r.files_failed_by_category || {})
    .map(([key, value]) => `${count(value)} × ${esc(key.replaceAll("_", " "))}`);
  const batchCount = Array.isArray(r.collection_ids) ? r.collection_ids.length : 0;
  const caseId = job.case_id || "";
  const reportLink = (path, ext) => path ? safeReportPath(path, r.report_file && caseId ? `/api/cases/${caseId}/report.${ext}` : "") : "";
  const htmlPath = reportLink(r.report_html_path, "html");
  const zipPath = reportLink(r.report_zip_path, "zip");
  const pdfPath = reportLink(r.report_pdf_path, "pdf");
  const reportReady = succeeded && (r.report_file || htmlPath || zipPath || pdfPath)
      ? `<div class="pipeline-report-ready">
          <div class="small"><strong>Forensic Report Ready</strong>${r.report_file ? ` &mdash; <span class="mono">${esc(r.report_file)}</span>` : ""}</div>
          ${r.report_sha256 ? `<div class="small muted mono" style="word-break:break-all; margin-top:4px">Bundle SHA-256: ${esc(r.report_sha256)}</div>` : ""}
          <div class="pipeline-report-actions">
            ${htmlPath ? `<a class="btn-link primary" href="${esc(htmlPath)}" target="_blank" rel="noopener">View HTML</a>` : ""}
            ${zipPath ? `<a class="btn-link" href="${esc(zipPath)}">Download ZIP bundle</a>` : ""}
            ${pdfPath ? `<a class="btn-link" href="${esc(pdfPath)}" target="_blank" rel="noopener">Download PDF</a>` : ""}
          </div>
        </div>`
      : `<p class="small muted">No report was provided for this job.</p>`;
  return `<div class="panel evidence-outcome${issues || !succeeded ? " needs-review" : ""}">
    <h3>${heading}</h3>
    ${stopped ? `<p>Stopped at the analyst's request. Files already imported remain in the case.</p>`
      : !succeeded ? `<div class="error-box">${esc(job.error || "The pipeline failed.")}</div>` : ""}
    ${batchCount > 1 ? `<p class="small">${fmtCount(batchCount)} evidence collection(s) discovered</p>` : ""}
    ${job.result ? `<div class="evidence-totals small">
      <span><strong>${count(r.files_imported)}</strong> imported</span>
      <span><strong>${count(r.files_skipped)}</strong> skipped</span>
      <span><strong>${count(r.files_failed)}</strong> failed</span>
      ${succeeded ? `<span><strong>${count(r.events)}</strong> events in case</span>` : ""}
    </div>` : `<p class="muted small">No import totals reported.</p>`}
    ${issues ? `<p class="small">Review skipped or failed sources in Evidence. Analysis covers only the evidence imported into the case.</p>` : ""}
    ${categories.length ? `<p class="small">Failure categories: ${categories.join(" &middot; ")}</p>` : ""}
    ${r.analyzed === true ? `<p class="small"><strong>Analysis completed</strong> across the case: ${count(r.findings)} findings &middot; ${count(r.correlations)} correlations.</p>`
      : `<p class="small muted">No completed analysis reported for this job.</p>`}
    ${reportReady}
    ${renderPipelineAIStatus(r.ai_status, !!r.ai_insight_added, caseId)}
    ${r.ai_review_status ? `<p class="small muted">Optional AI review: ${esc(r.ai_review_status.replaceAll("_", " "))}. AI output is not evidence.</p>` : ""}
    ${job.attempts > 1 || r.resumed ? `<p class="small muted">Resumed from a server checkpoint.</p>` : ""}
    ${!succeeded ? `<p class="small muted">To retry an upload, choose the file again.</p>` : ""}
    <button id="import-continue-btn" class="secondary">${succeeded ? "Dismiss" : "Refresh dashboard"}</button>
  </div>`;
}

// runServerPipeline starts (or, given an existing job, re-attaches to) a
// server-side ingest job and follows it until it ends.
//
// The job id is kept in localStorage so a reloaded page can find it, but
// the SERVER is the source of truth: resumePipelineIfActive asks it. Poll
// failures are tolerated for a minute, because a restarting server is
// exactly the situation this exists to survive.
async function runServerPipeline(caseId, container, params, existingJob) {
  let job = existingJob || (await api(`/cases/${caseId}/pipeline/jobs`, { method: "POST", body: JSON.stringify(params) }));
  localStorage.setItem(pipelineJobKey(caseId), job.job_id);
  const path = `/cases/${caseId}/pipeline/jobs/${job.job_id}`;

  let note = "";
  let misses = 0;
  for (;;) {
    if (job.status === "succeeded" || job.status === "failed" || job.status === "cancelled") break;
    const restoreCancel = document.activeElement === container.querySelector("#pipeline-cancel-btn");
    container.innerHTML = renderPipelinePanel(job, note);
    const cancel = container.querySelector("#pipeline-cancel-btn");
    if (cancel) {
      if (restoreCancel) cancel.focus({ preventScroll: true });
      cancel.addEventListener("click", async () => {
        cancel.disabled = true;
        cancel.textContent = "Cancelling...";
        try {
          await api(`${path}/cancel`, { method: "POST" });
        } catch (e) {
          note = e.message || String(e);
        }
      });
    }
    await sleepMs(1000);
    try {
      job = await api(path);
      misses = 0;
      note = "";
    } catch (e) {
      if (e && e.status >= 400 && e.status < 500 && e.status !== 401) throw e;
      if (++misses > 60) throw new Error("Lost contact with the server while the job was running. The job is kept; reload this page to check on it.");
      note = "Waiting for the server to respond...";
    }
  }

  localStorage.removeItem(pipelineJobKey(caseId));
  container.innerHTML = renderPipelineOutcome(job);
  const cont = container.querySelector("#import-continue-btn");
  if (cont) cont.addEventListener("click", () => window.location.reload());
  if (job.status === "succeeded") {
    latestCompletedPipelineJob = { caseId, job };
    if (typeof renderCaseDetail === "function") {
      try {
        await renderCaseDetail(caseId, "overview");
      } catch (_) {
        /* keep the rendered outcome visible if dashboard refresh transiently fails */
      }
    }
  }
  return job;
}

// resumePipelineIfActive re-attaches the evidence tab to a job that is
// still queued or running, e.g. after the page was reloaded.
async function resumePipelineIfActive(caseId, host = document.getElementById("upload-progress")) {
  const jobs = await api(`/cases/${caseId}/pipeline/jobs`);
  if (!host?.isConnected || caseId !== renderedCaseId) return;
  const active = (jobs || []).find((j) => j.status === "queued" || j.status === "running");
  if (!active) {
    localStorage.removeItem(pipelineJobKey(caseId));
    return;
  }
  const form = document.getElementById("add-evidence-form");
  const addBtn = document.getElementById("add-evidence-btn");
  const controls = form.querySelector("#upload-controls");
  if (controls.disabled) return;
  if (form && lifecycleState.evidenceMutable) {
    form.classList.remove("hidden");
    if (addBtn) syncEvidenceToggle(addBtn, form);
  }
  controls.disabled = true;
  try {
    await runServerPipeline(caseId, host, null, active);
  } finally {
    controls.disabled = false;
  }
}

// renderDiscoveryResults is the FILE SELECTION SCREEN.
//
// Phase 10B made it server-paginated. The screen no longer holds the
// catalog: it holds a page of it, plus a SELECTION of stable IDs. That
// split is what lets a 7,000-file image be triaged without the browser
// ever receiving 7,000 rows.
function renderDiscoveryResults(disc, uploaded = false) {
  const coverage = disc.coverage || {};
  return `
    <div class="panel evidence-discovery">
      <div class="small evidence-stage">${uploaded ? "Upload complete · " : ""}Discovery complete</div>
      <h3>Select evidence to import</h3>
      ${renderEvidenceCoverage(coverage)}
      <p class="small muted">Only selected files will be imported. Unsupported files may need another reader.</p>
      <div class="evidence-toolbar">
        <input type="search" id="ev-search" class="evidence-search" placeholder="Search evidence..."
               aria-label="Search evidence by filename, path, artifact type or source" autocomplete="off" />
        <div id="ev-filters"></div>
      </div>

      <div class="row evidence-actions">
        <button type="button" class="secondary small" id="ev-select-recommended">Select recommended (<span id="ev-recommended-count">${fmtCount(coverage.recommended || 0)}</span>)</button>
        <button type="button" class="secondary small" id="ev-select-page">Select page</button>
        <button type="button" class="secondary small" id="ev-select-all">Select all matching</button>
        <button type="button" class="secondary small" id="ev-clear">Clear selection</button>
      </div>
      <div id="ev-selection-note" aria-live="polite"></div>

      <div id="ev-list" class="evidence-list"><p class="empty">Loading evidence...</p></div>
      <div id="ev-pager"></div>

      <div class="row" style="margin-top:var(--space-3); align-items:center; gap:var(--space-3)">
        <button id="import-selected-btn" disabled>Import Selected (<span id="import-selected-count">0</span>)</button>
        <span class="small muted" id="ev-import-scope"></span>
      </div>
      <div id="import-error"></div>
      <div id="import-progress-panel"></div>
      <div id="import-result"></div>
    </div>`;
}

// rowForDiscoveredFile renders one file as a table row.
//
// The Path column is gone. It was the widest column by far and forced
// the whole table into horizontal scrolling, while being the one field
// nobody reads in full at a glance. The path is still present three
// ways -- truncated under the filename, in the title attribute, and in
// full in the details row -- so nothing forensic was traded away to
// make the table fit.
function rowForDiscoveredFile(f, selected) {
  const canSelect = f.import_status === "discovered" && f.supported;
  const detailsId = `evd-${++cellIdCounter}`;
  return `<tr class="evidence-row${canSelect ? "" : " muted"}" data-id="${esc(f.id)}">
    <td class="ev-check"><input type="checkbox" class="discover-file-checkbox" data-id="${esc(f.id)}"
        aria-label="Select ${esc(f.original_filename)}"
        ${selected ? "checked" : ""} ${canSelect ? "" : "disabled"} /></td>
    <td class="ev-name">
      <div class="mono small ev-filename">${esc(f.original_filename)}</div>
      <div class="muted ev-path" title="${esc(f.path)}">${esc(f.path)}</div>
    </td>
    <td class="small ev-type">${esc(f.type_label || artifactLabel(f.artifact_type))}</td>
    <td class="ev-priority">${priorityBadge(f.priority, f.priority_reason)}</td>
    <td class="small nowrap num ev-size">${fmtBytes(f.size_bytes)}</td>
    <td class="ev-status">${evidenceStatusBadge(f)}</td>
    <td class="ev-actions">
      <button type="button" class="secondary small ev-details-btn" aria-expanded="false"
              aria-controls="${detailsId}" data-details="${detailsId}">Details</button>
    </td>
  </tr>
  <tr class="evidence-details-row" id="${detailsId}" hidden>
    <td colspan="7">${evidenceDetails(f)}</td>
  </tr>`;
}

// cardForDiscoveredFile is the same record below the 900px breakpoint,
// where a seven-column table cannot fit without either horizontal
// scrolling or unreadable type.
function cardForDiscoveredFile(f, selected) {
  const canSelect = f.import_status === "discovered" && f.supported;
  const detailsId = `evdc-${++cellIdCounter}`;
  return `<article class="evidence-card${canSelect ? "" : " muted"}" data-id="${esc(f.id)}">
    <div class="evidence-card-head">
      <input type="checkbox" class="discover-file-checkbox" data-id="${esc(f.id)}"
             aria-label="Select ${esc(f.original_filename)}"
             ${selected ? "checked" : ""} ${canSelect ? "" : "disabled"} />
      <div class="evidence-card-title">
        <div class="mono small ev-filename">${esc(f.original_filename)}</div>
        <div class="muted ev-path" title="${esc(f.path)}">${esc(f.path)}</div>
      </div>
    </div>
    <div class="evidence-card-meta">
      <span class="small">${esc(f.type_label || artifactLabel(f.artifact_type))}</span>
      ${priorityBadge(f.priority, f.priority_reason)}
      ${evidenceStatusBadge(f)}
      <span class="small muted nowrap">${fmtBytes(f.size_bytes)}</span>
    </div>
    <button type="button" class="secondary small ev-details-btn" aria-expanded="false"
            aria-controls="${detailsId}" data-details="${detailsId}">Details</button>
    <div class="evidence-card-details" id="${detailsId}" hidden>${evidenceDetails(f)}</div>
  </article>`;
}

function evidenceStatusBadge(f) {
  const canSelect = f.import_status === "discovered" && f.supported;
  const partial = partialSourceBadge(f.parse_coverage);
  if (canSelect) return `<span class="badge status ok-badge">supported</span>${partial}`;
  const status = evidenceStatusValue(f);
  const tip = f.unsupported_reason || f.note;
  return `<span class="badge status${status === "failed" ? " critical" : ""}"${
    tip ? ` title="${esc(tip)}"` : ""
  }>${esc(EVIDENCE_STATUS_LABELS[status] || status)}</span>${partial}`;
}

// evidenceDetails is where everything the narrower table no longer shows
// as a column still lives, in full and untruncated.
function evidenceDetails(f) {
  const row = (label, value) =>
    value ? `<div class="ev-detail"><span class="muted small">${label}</span><div class="small mono ev-detail-value">${esc(value)}</div></div>` : "";
  // rowHTML is row() for a value that is already escaped markup -- the
  // partial badge must ride beside the status, not be escaped into text.
  const rowHTML = (label, value) =>
    value ? `<div class="ev-detail"><span class="muted small">${label}</span><div class="small mono ev-detail-value">${value}</div></div>` : "";
  return `
    <div class="ev-detail-grid">
      ${row("Full path", f.path)}
      ${row("Artifact type", f.type_label || artifactLabel(f.artifact_type))}
      ${row("Artifact family", f.family_label)}
      ${row("Parser", f.parser)}
      ${row("Forensic priority", PRIORITY_LABELS[f.priority] || f.priority)}
      ${row("Why this priority", f.priority_reason)}
      ${rowHTML("Status", `${esc(EVIDENCE_STATUS_LABELS[evidenceStatusValue(f)] || f.import_status)} ${partialSourceBadge(f.parse_coverage)}`)}
      ${row("Classification", capabilityClassification(f))}
      ${row("Note", f.note)}
      ${row("Size", fmtBytes(f.size_bytes))}
      ${row("SHA-256", f.sha256)}
      ${row("Embedded hash (from container)", f.embedded_hash)}
      ${row("Source collection", collectionLabel(f.collection_id))}
      ${row("Events imported", f.event_count ? String(f.event_count) : "")}
      ${rowHTML("Parser coverage", esc(parseCoverageText(f.parse_coverage) + (["ntfs_mft", "ntfs_usnjrnl", "ntfs_logfile"].includes(f.artifact_type) && !f.parse_coverage?.ntfs ? "; NTFS coverage detail: not recorded" + (f.import_status === "failed" ? "; this source produced no events, which is not evidence of no activity" : "") : "")))}
    </div>
    ${renderCapabilityBoundary(f)}`;
}

// capabilityClassification names WHICH kind of "not supported" this is.
//
// "Known artifact, parser unavailable" and "unrecognized" are different
// investigative facts: the first tells an analyst to reach for another
// tool on a file they now have identified, the second tells them
// Tracefall could not identify it at all. NTFS $MFT is the case that
// matters -- it is recognized, high priority, and unparsed.
function capabilityClassification(f) {
  if (f.supported) return "Supported \u2014 a parser exists for this artifact";
  if (f.recognized) return "Known artifact, parser unavailable";
  return "Unrecognized \u2014 not identified as a known forensic artifact";
}

// renderCapabilityBoundary shows exactly what Tracefall can and cannot
// read for this file's artifact family.
//
// A one-line reason ("Tracefall parses Chromium History and Firefox
// places.sqlite only. Internet Explorer/Edge Legacy WebCacheV01.dat is
// an ESE database, and cookie/cache stores are not parsed.") was
// technically accurate and still left an analyst to work out, from a
// sentence, whether their Chrome history was covered. The support
// boundary is a boundary; showing it as two lists makes it readable at
// a glance instead of parseable on a second reading.
//
// Nothing here asserts support -- both lists come from the capability
// registry, which derives support from the live parser registry.
function renderCapabilityBoundary(f) {
  if (!f.unsupported_reason && !(f.not_parsed || []).length && !(f.parsed_instead || []).length) return "";
  const list = (items) => `<ul class="capability-list">${items.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`;
  const notParsed = f.not_parsed || [];
  const parsed = f.parsed_instead || [];
  return `
    <div class="capability-boundary">
      ${f.unsupported_reason ? `<p class="muted small ev-detail-reason">${esc(f.unsupported_reason)}</p>` : ""}
      ${
        notParsed.length
          ? `<div class="capability-group">
               <div class="capability-heading not-supported">Not currently supported</div>
               ${list(notParsed)}
             </div>`
          : ""
      }
      ${
        parsed.length
          ? `<div class="capability-group">
               <div class="capability-heading supported">Supported in this family</div>
               ${list(parsed)}
             </div>`
          : ""
      }
    </div>`;
}

// EVIDENCE_STATUS_LABELS maps the status vocabulary the toolbar filters
// on. "Supported"/"Unsupported" is a capability fact; the rest are
// import states -- deliberately in one list because that is the single
// question an investigator asks ("what is the state of this file?").
const EVIDENCE_STATUS_LABELS = {
  supported: "Supported (not imported)",
  unsupported: "Unsupported",
  imported: "Imported",
  importing: "Importing",
  duplicate: "Duplicate",
  failed: "Parse error",
};

// evidenceStatusValue collapses a file's capability and import state into
// the one status value the filter offers.
function evidenceStatusValue(f) {
  if (f.import_status === "imported") return "imported";
  if (f.import_status === "duplicate") return "duplicate";
  if (f.import_status === "failed") return "failed";
  if (f.import_status === "importing") return "importing";
  return f.supported ? "supported" : "unsupported";
}

// renderEvidenceCoverage summarizes what the collection holds. Every
// number comes from the catalog the server actually built.
function renderEvidenceCoverage(cov) {
  if (!Number.isFinite(cov?.discovered)) return `<p class="small muted">Coverage unavailable.</p>`;
  const buckets = cov.by_type || [];
  return `
    <div class="coverage">
      <p class="muted small coverage-note">
        <strong>Supported + Unsupported = ${fmtCount(cov.discovered)} discovered.</strong>
        Import status covers <em>supported</em> files only. Do not add the two groups together.
      </p>
      <div class="coverage-totals">
        <div class="coverage-stat coverage-total" title="Every file found inside this source or image. Both breakdowns beside it account for all of them, separately.">
          <div class="n">${fmtCount(cov.discovered)}</div><div class="l">Discovered</div></div>

        <div class="coverage-axis" role="group" aria-label="By capability">
          <div class="coverage-axis-label">Can Tracefall parse it?</div>
          <div class="coverage-axis-stats">
            <div class="coverage-stat" title="Files whose format Tracefall has a parser for. Supported is NOT the same as imported -- a supported file still has to be selected and parsed.">
              <div class="n ok">${fmtCount(cov.supported)}</div><div class="l">Supported</div></div>
            <div class="coverage-stat" title="Files Tracefall has no parser for. They stay in the collection's inventory: evidence you may need to examine another way, not broken files.">
              <div class="n muted">${fmtCount(cov.unsupported)}</div><div class="l">Unsupported</div></div>
          </div>
        </div>

        <div class="coverage-axis" role="group" aria-label="By import state">
          <div class="coverage-axis-label">What happened to the supported files?</div>
          <div class="coverage-axis-stats">
            <div class="coverage-stat" title="Supported files selected and successfully parsed into this case. Only these contribute events to the analysis.">
              <div class="n ok">${fmtCount(cov.imported)}</div><div class="l">Imported</div></div>
            <div class="coverage-stat" title="Supported files not yet selected for import. Unsupported files are not counted here -- they cannot be imported at all.">
              <div class="n muted">${fmtCount(cov.not_imported)}</div><div class="l">Not imported</div></div>
            <div class="coverage-stat" title="Files identical by SHA-256 to another file already in this collection, so they were not imported twice.">
              <div class="n muted">${fmtCount(cov.duplicates)}</div><div class="l">Duplicates</div></div>
            <div class="coverage-stat" title="Supported files that WERE selected for import but whose parser failed. Not the same as unsupported: Tracefall recognized the artifact and could not read this particular file.">
              <div class="n ${cov.parse_failed ? "bad" : "muted"}">${fmtCount(cov.parse_failed)}</div><div class="l">Parse failed</div></div>
          </div>
        </div>
      </div>
      ${
        buckets.length
          ? `<details class="coverage-detail">
               <summary class="muted small" style="cursor:pointer">Coverage by artifact type</summary>
               <div class="table-wrap" style="margin-top:var(--space-2)"><table class="data-table">
                 <thead><tr><th>Artifact type</th><th>Priority</th><th class="num">Files</th><th class="num">Supported</th><th>Notes</th></tr></thead>
                 <tbody>${buckets.map(coverageRow).join("")}</tbody>
               </table></div>
             </details>`
          : ""
      }
    </div>`;
}

function coverageRow(b) {
  return `<tr>
    <td class="small">${esc(b.type_label)}</td>
    <td class="small">${priorityBadge(b.priority, b.priority_reason)}</td>
    <td class="small num">${fmtCount(b.files)}</td>
    <td class="small num">${b.supported ? fmtCount(b.supported_files) : "0"}</td>
    <td class="small muted ev-note">${esc(b.reason || b.note || "")}${
      b.priority_reason
        ? `<div class="ev-note-why">${esc(PRIORITY_LABELS[b.priority] || b.priority || "Unknown")}: ${esc(b.priority_reason)}</div>`
        : ""
    }</td>
  </tr>`;
}

// priorityBadge renders forensic triage priority. Deliberately styled
// apart from finding severity: they are different judgements and must
// never be read as the same thing. A HIGH-priority artifact Tracefall
// cannot parse is normal and worth saying out loud.
// A row without a priority still gets a badge. An empty cell reads as
// "no opinion", which is indistinguishable from "nobody looked" -- and
// the point of the priority column is that every artifact carries a
// forensic judgement, whether or not Tracefall can parse it.
//
// why, when present, becomes the badge's tooltip: the rationale behind
// the level, available wherever the badge appears.
function priorityBadge(p, why) {
  const level = p || "unknown";
  const tip = why ? ` title="${esc(why)}"` : "";
  return `<span class="badge prio prio-${esc(level)}"${tip}>${esc(PRIORITY_LABELS[level] || level)}</span>`;
}

function fmtCount(n) {
  return typeof n === "number" ? n.toLocaleString() : "0";
}

// wireDiscoverySelection powers the triage screen: search, filters,
// pagination, selection, and the import action.
//
// # The selection model (Phase 10B section 4)
//
// Selection is an explicit set of STABLE SOURCE-FILE IDs, held here and
// never in the DOM. That is the whole design, and it is what makes
// paginated selection safe:
//
//   * A checkbox is a view of the set, not the set itself, so a file
//     stays selected when its page is left, when the page size changes,
//     and when a filter hides it.
//   * "Select all matching" asks the SERVER to resolve the current
//     filter to IDs (GET .../files/ids) and adds every one of them. It
//     can never quietly mean "the first 100": the server returns the
//     whole match set, and the count shown is the length of what was
//     actually added.
//   * The alternative -- storing the filter and re-evaluating it at
//     import time -- was rejected. It would let the imported set differ
//     from the set the investigator was looking at when they chose it.
//
// Because a selection can outlive the filter that produced it, a bulk
// selection records the filter it was made under. When the filter later
// changes, the mismatch is stated in plain language with an explicit
// recompute, rather than silently importing files outside the filter on
// screen.
function wireDiscoverySelection(container, caseId, collectionId, disc) {
  const prefix = "ev";
  const selected = new Set();
  // Keep the original filter even if the analyst refines a bulk selection.
  let bulk = null;
  let currentPage = null;
  let inFlight = 0;

  evidenceCatalogs.set(collectionId, { selected });

  const searchInput = container.querySelector("#ev-search");
  const filtersHost = container.querySelector("#ev-filters");
  const listHost = container.querySelector("#ev-list");
  const pagerHost = container.querySelector("#ev-pager");
  const noteHost = container.querySelector("#ev-selection-note");
  const importBtn = container.querySelector("#import-selected-btn");

  pagerFor(prefix, { scope: collectionId, sizes: [10, 25, 50, 100, 250], defaultSize: 10 });

  // filterSignature is the identity of "the current filter". Two
  // selections made under the same signature are comparable; a change
  // means a bulk selection no longer describes what is on screen.
  //
  // .toString(), NOT JSON.stringify: URLSearchParams has no own
  // enumerable properties, so JSON.stringify returns "{}" for every
  // filter alike. That made every signature compare equal, and a bulk
  // selection made under one filter silently kept claiming to be
  // "every file matching the current search and filters" after the
  // filter changed -- the precise unsafe state this check exists to
  // prevent.
  const filterSignature = () => queryParams().toString();

  function queryParams() {
    const f = filtersHost.dataset.ready ? readFilterBar(prefix) : {};
    const q = new URLSearchParams();
    const term = (searchInput.value || "").trim();
    if (term) q.set("q", term);
    (f.family || []).forEach((v) => q.append("family", v));
    (f.priority || []).forEach((v) => q.append("priority", v));
    (f.status || []).forEach((v) => q.append("status", v));
    return q;
  }

  function pageQuery() {
    const q = queryParams();
    const st = pagerStates.get(prefix);
    q.set("page", String(st.page));
    q.set("page_size", String(st.pageSize));
    return q;
  }

  async function load() {
    const token = ++inFlight;
    listHost.setAttribute("aria-busy", "true");
    let page;
    try {
      page = await api(`/cases/${caseId}/evidence/${collectionId}/files?${pageQuery()}`);
    } catch (e) {
      if (token !== inFlight) return;
      listHost.innerHTML = errorBox(e);
      listHost.removeAttribute("aria-busy");
      return;
    }
    // A slower earlier request must never overwrite a newer page.
    if (token !== inFlight) return;
    currentPage = page;
    listHost.removeAttribute("aria-busy");
    renderFiltersOnce(page);
    renderList(page);
    updateRecommendedCount(page);
    renderSelectionNote(page);
    pagerHost.innerHTML = renderPager(prefix, {
      page: page.page, pageSize: page.page_size, total: page.total,
      totalPages: page.total_pages,
      from: page.total === 0 ? 0 : (page.page - 1) * page.page_size + 1,
      to: (page.page - 1) * page.page_size + page.items.length,
    }, { noun: "files", label: "Evidence pagination" });
    updateImportButton();
  }

  // The filter dropdowns are built from vocabularies the SERVER derives
  // from the whole collection, so they describe every value present --
  // not merely the values on the page being viewed. They are rendered
  // once: rebuilding them on each page would close any open dropdown.
  function renderFiltersOnce(page) {
    if (filtersHost.dataset.ready) return;
    const opts = (list) => list.map((v) => ({ value: v.value, label: `${v.label} (${fmtCount(v.count)})` }));
    filtersHost.innerHTML = renderFilterBar(prefix, {
      scope: collectionId,
      family: opts(page.families || []),
      priority: opts(page.priorities || []),
      status: opts(page.statuses || []),
    });
    filtersHost.dataset.ready = "1";
    wireFilterBar(prefix, onFilterChanged);
  }

  function renderList(page) {
    if (page.total === 0) {
      listHost.innerHTML = `<p class="empty">No files match the current search and filters.</p>`;
      return;
    }
    // Both presentations are always emitted; CSS shows exactly one, so
    // resizing the window never needs a re-render or a JS media query.
    listHost.innerHTML = `
      <div class="table-wrap evidence-table-wrap"><table class="data-table evidence-table">
        <thead><tr>
          <th class="ev-check"><span class="sr-only">Select</span></th>
          <th>Filename</th><th>Artifact type</th><th>Priority</th><th class="num">Size</th><th>Status</th><th>Details</th>
        </tr></thead>
        <tbody>${page.items.map((f) => rowForDiscoveredFile(f, selected.has(f.id))).join("")}</tbody>
      </table></div>
      <div class="evidence-cards">${page.items.map((f) => cardForDiscoveredFile(f, selected.has(f.id))).join("")}</div>`;
  }

  // updateRecommendedCount keeps the button's number equal to the set it
  // would actually select, as the filter changes.
  function updateRecommendedCount(page) {
    const el = container.querySelector("#ev-recommended-count");
    if (el) el.textContent = fmtCount(page.recommended_total || 0);
    const btn = container.querySelector("#ev-select-recommended");
    // With nothing recommended under this filter the button could only
    // clear the selection, which is not what it says it does.
    if (btn) btn.disabled = (page.recommended_total || 0) === 0;
  }

  // renderSelectionNote is where the two selection modes are told apart
  // in words, because "100 selected" and "7,074 selected" must never
  // look the same to someone about to press Import.
  function renderSelectionNote(page) {
    const onPage = page.items.filter((f) => selected.has(f.id)).length;
    const stale = bulk && bulk.signature !== filterSignature();

    const outside = selected.size - onPage;
    const source = bulk?.mode === "recommended" ? "Select recommended" : "Select all matching";
    const scope = outside ? `${fmtCount(outside)} selected outside this page` : "";
    container.querySelector("#ev-import-scope").textContent = scope;
    let html = `<div class="ev-counts small">`;
    if (selected.size === 0) {
      html += `<span class="muted">Nothing selected. ${fmtCount(page.selectable_total)} of ${fmtCount(page.total)} matching files can be imported.</span>`;
    } else {
      html += `<strong>${fmtCount(selected.size)} selected</strong> &middot; ${fmtCount(onPage)} on this page`;
      if (outside) html += ` &middot; ${scope}`;
      if (bulk && !stale && !bulk.edited) html += ` &middot; ${bulk.mode === "recommended" ? "Recommended matches" : "All eligible matches"}`;
    }
    html += `</div>`;

    if (stale && selected.size) {
      html += `<div class="ev-selection-warning">
        <strong>Filters changed since "${source}"</strong>
        <div class="small">Import includes the entire selection, even files hidden by the current filter.</div>
        <div class="row" style="margin-top:var(--space-2)">
          <button type="button" class="secondary small" id="ev-reselect">Re-select all matching (${fmtCount(page.selectable_total)})</button>
          <button type="button" class="secondary small" id="ev-clear-stale">Clear selection</button>
        </div>
      </div>`;
    }
    noteHost.innerHTML = html;

    noteHost.querySelector("#ev-reselect")?.addEventListener("click", selectAllMatching);
    noteHost.querySelector("#ev-clear-stale")?.addEventListener("click", clearSelection);
  }

  function updateImportButton() {
    if (importInFlight) return;
    importBtn.querySelector("#import-selected-count").textContent = fmtCount(selected.size);
    importBtn.disabled = selected.size === 0;
  }

  function refreshSelectionUI() {
    if (currentPage) renderSelectionNote(currentPage);
    updateImportButton();
  }

  // Any change to the RESULT SET returns to page 1: staying on page 40
  // of a result that now has three pages shows an empty screen and reads
  // as "no matches".
  function onFilterChanged() {
    resetPage(prefix);
    load();
  }

  async function selectAllMatching() {
    const btn = container.querySelector("#ev-select-all");
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Selecting...";
    try {
      const signature = filterSignature();
      const res = await api(`/cases/${caseId}/evidence/${collectionId}/files/ids?${signature}`);
      selected.clear();
      (res.ids || []).forEach((id) => selected.add(id));
      bulk = { signature };
      await load();
    } catch (e) {
      container.querySelector("#import-error").innerHTML = errorBox(e);
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
  }

  function clearSelection() {
    // Clears the ENTIRE selection, not just what is on screen.
    selected.clear();
    bulk = null;
    listHost.querySelectorAll(".discover-file-checkbox").forEach((cb) => (cb.checked = false));
    refreshSelectionUI();
  }

  // Individual ticks refine a bulk selection rather than invalidating
  // it; the count shown updates, which is what the investigator is
  // actually watching.
  listHost.addEventListener("change", (e) => {
    const cb = e.target.closest(".discover-file-checkbox");
    if (!cb) return;
    if (cb.checked) selected.add(cb.dataset.id);
    else selected.delete(cb.dataset.id);
    if (bulk) bulk.edited = true;
    // Both presentations render the same record, so keep them in step.
    listHost.querySelectorAll(`.discover-file-checkbox[data-id="${cb.dataset.id}"]`)
      .forEach((other) => (other.checked = cb.checked));
    refreshSelectionUI();
  });

  listHost.addEventListener("click", (e) => {
    const btn = e.target.closest(".ev-details-btn");
    if (!btn) return;
    const target = document.getElementById(btn.dataset.details);
    if (!target) return;
    const open = !target.hidden;
    target.hidden = open;
    btn.setAttribute("aria-expanded", String(!open));
    btn.textContent = open ? "Details" : "Hide";
  });

  searchInput.addEventListener("input", debounceRender(onFilterChanged));
  wirePager(prefix, container, load);

  container.querySelector("#ev-select-page").addEventListener("click", () => {
    if (bulk) bulk.edited = true;
    (currentPage?.items || []).forEach((f) => {
      if (f.supported && f.import_status === "discovered") selected.add(f.id);
    });
    listHost.querySelectorAll(".discover-file-checkbox:not(:disabled)").forEach((cb) => (cb.checked = true));
    refreshSelectionUI();
  });
  container.querySelector("#ev-select-all").addEventListener("click", selectAllMatching);
  container.querySelector("#ev-clear").addEventListener("click", clearSelection);

  // Recommended and all matching replace the selection across pages.
  container.querySelector("#ev-select-recommended").addEventListener("click", async () => {
    const btn = container.querySelector("#ev-select-recommended");
    const original = btn.innerHTML;
    btn.disabled = true;
    btn.textContent = "Selecting...";
    try {
      // Scoped to the CURRENT filter, and REPLACING the selection.
      //
      // It previously added to whatever was already selected, using an
      // unfiltered query: with 242 files already selected, "Select
      // recommended (240)" added 240 mostly-overlapping ids and left 242
      // selected -- a number describing neither the action nor its
      // result. "Recommended" is the recommended subset of the MATCHING
      // files, so selecting it must yield exactly that set.
      const q = queryParams();
      const signature = q.toString();
      q.set("recommended", "true");
      const res = await api(`/cases/${caseId}/evidence/${collectionId}/files/ids?${q}`);
      selected.clear();
      (res.ids || []).forEach((id) => selected.add(id));
      bulk = { signature, mode: "recommended" };
      await load();
    } catch (e) {
      container.querySelector("#import-error").innerHTML = errorBox(e);
    } finally {
      btn.disabled = false;
      btn.innerHTML = original;
    }
  });

  let importInFlight = false;
  importBtn.addEventListener("click", async () => {
    if (importInFlight) return; // belt and braces; the button is disabled too
    importInFlight = true;
    importBtn.disabled = true;
    const label = importBtn.innerHTML;
    importBtn.textContent = "Importing...";

    const errBox = container.querySelector("#import-error");
    const progressHost = container.querySelector("#import-progress-panel");
    errBox.innerHTML = "";

    try {
      await runImportWithProgress(caseId, collectionId, [...selected], progressHost, container);
      importBtn.hidden = true;
      container.querySelector("#ev-import-scope").hidden = true;
    } catch (e) {
      errBox.innerHTML = errorBox(e);
      progressHost.innerHTML = "";
      importInFlight = false;
      importBtn.innerHTML = label;
      updateImportButton();
    }
  });

  load();
}

// debounceRender keeps typing responsive on a large catalog: filtering
// 7,000 objects is fast, but rebuilding the table on every keystroke is
// not, so renders coalesce.
function debounceRender(fn) {
  let timer = null;
  return () => {
    clearTimeout(timer);
    timer = setTimeout(fn, 120);
  };
}

// ---------------- import progress ----------------

// runImportWithProgress starts a background import and polls it. The
// progress shown is entirely server-reported: percentages come from work
// units the server actually completed, and when the total is unknown the
// bar is indeterminate rather than guessing (see internal/api/importjob.go).
async function runImportWithProgress(caseId, collectionId, ids, progressHost, container) {
  const started = await api(`/cases/${caseId}/evidence/${collectionId}/import/start`, {
    method: "POST",
    body: JSON.stringify({ source_file_ids: ids }),
  });

  const jobId = started.job_id;

  // Cancellation is requested at most once per click but is safe to
  // request repeatedly -- the server treats a second cancel as a no-op
  // (see Service.CancelImport). The local flag exists only to flip the
  // button into "Cancelling..." immediately, so the analyst gets
  // feedback in the same frame rather than waiting for the next poll.
  let cancelRequested = false;
  async function requestCancel(btn) {
    cancelRequested = true;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Cancelling...";
    }
    try {
      await api(`/cases/${caseId}/import-jobs/${jobId}/cancel`, { method: "POST" });
    } catch (e) {
      // A failed cancel must not leave the UI claiming it worked. The
      // import is still running, so re-enable the button and say so.
      cancelRequested = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Cancel import";
      }
      const err = progressHost.querySelector(".import-cancel-error");
      if (err) err.textContent = "Could not cancel the import: " + (e.message || e);
    }
  }

  // paint re-renders progress and re-attaches the Cancel handler, since
  // the panel's markup is replaced on every poll.
  function paint(p) {
    const restoreCancel = document.activeElement === progressHost.querySelector("#import-cancel-btn");
    progressHost.innerHTML = renderImportProgress(p, cancelRequested);
    const btn = progressHost.querySelector("#import-cancel-btn");
    if (restoreCancel) btn?.focus({ preventScroll: true });
    if (btn) btn.addEventListener("click", () => requestCancel(btn));
  }

  paint({ files_total: ids.length });

  // Poll at a human cadence: fast enough to feel live, slow enough not to
  // spend the browser's time on requests instead of rendering.
  for (;;) {
    await sleep(400);
    const p = await api(`/cases/${caseId}/import-jobs/${jobId}`);
    paint(p);
    if (!p.done) continue;

    if (p.phase === "failed") {
      throw new Error(p.error || "the import failed");
    }
    // Cancelled is a normal terminal state, not a failure: the files
    // that were imported are valid evidence and the result describes
    // exactly what happened.
    progressHost.innerHTML = "";
    container.querySelector("#import-result").innerHTML = renderImportResults(p.result || {}, p.phase === "cancelled");
    const cont = container.querySelector("#import-continue-btn");
    if (cont) cont.addEventListener("click", () => window.location.reload());
    wireParseFailureToggle(container, (p.result || {}).parse_failures);
    return p;
  }
}

const IMPORT_PHASE_LABELS = {
  queued: "Waiting for another import to finish",
  preparing: "Preparing",
  parsing: "Parsing files",
  enriching: "Resolving hosts",
  persisting: "Saving evidence",
  analyzing: "Analyzing memory evidence",
  finalizing: "Finalizing",
  complete: "Complete",
  failed: "Failed",
  cancelled: "Cancelled",
};

function renderImportProgress(p, cancelRequested) {
  const pct = p.percent;
  const indeterminate = !Number.isFinite(pct) || pct < 0 || pct > 100;
  const counters = [[p.events_parsed, "events parsed"], [p.events_skipped, "already known"], [p.parse_errors, "parse errors"]]
    .filter(([value]) => Number.isFinite(value)).map(([value, label]) => `${fmtCount(value)} ${label}`);
  if (Number.isFinite(p.elapsed_seconds)) counters.push(`elapsed ${fmtElapsed(p.elapsed_seconds)}`);
  return `
    <div class="panel import-progress" style="background:var(--bg-panel); margin-top:var(--space-3); margin-bottom:0">
      <div class="row between">
        <h3>Importing evidence</h3>
        ${
          p.done
            ? ""
            : `<button type="button" class="danger small" id="import-cancel-btn"
                       ${cancelRequested || p.cancel_requested ? "disabled" : ""}>${
                cancelRequested || p.cancel_requested ? "Cancelling..." : "Cancel import"
              }</button>`
        }
      </div>
      <div class="small">${esc(IMPORT_PHASE_LABELS[p.phase] || p.phase || "Working")}</div>
      ${
        cancelRequested || p.cancel_requested
          ? `<div class="small muted">Stopping at the next safe point. Files already imported stay imported; files not yet processed are left untouched.</div>`
          : ""
      }
      <div class="small critical import-cancel-error"></div>
      <div class="progress-track${indeterminate ? " indeterminate" : ""}" role="progressbar" aria-label="Evidence import"
           ${indeterminate ? 'aria-valuetext="in progress"' : `aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100"`}>
        <div class="progress-fill" style="${indeterminate ? "" : `width:${pct}%`}"></div>
      </div>
      <div class="row between small" style="margin-top:var(--space-2)">
        <span>${indeterminate ? "Working..." : `${pct}%`}</span>
        ${Number.isFinite(p.files_total) ? `<span class="muted">${Number.isFinite(p.files_parsed) ? `${fmtCount(p.files_parsed)} / ${fmtCount(p.files_total)} selected files parsed` : `${fmtCount(p.files_total)} selected files`}</span>` : ""}
      </div>
      ${
        p.current_file
          ? `<div class="muted small mono import-current" title="${esc(p.current_file)}">${esc(p.current_file)}</div>`
          : ""
      }
      ${counters.length ? `<p class="small muted">${counters.join(" &middot; ")}</p>` : ""}
    </div>`;
}

function fmtElapsed(seconds) {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// wireParseFailureToggle makes the parse-error list expandable, and
// pages it.
//
// A large import can fail on hundreds of files (233 in the case that
// prompted this). Rendering all of them put hundreds of rows into the
// DOM at once and made the panel unreadable -- every one still has to be
// INSPECTABLE, which is why they are paged rather than truncated.
//
// The rows are built on demand from the failures already in memory: the
// import response carried them, so paging costs no request.
function wireParseFailureToggle(container, failures) {
  const btn = container.querySelector("#view-parse-errors-btn");
  const panel = container.querySelector("#parse-errors-panel");
  if (!btn || !panel) return;

  const all = failures || [];
  pagerFor(PARSE_ERROR_PAGER, { scope: "parse-errors", sizes: [10, 25, 50, 100], defaultSize: 10 });

  // Identical failures are summarized rather than repeated.
  //
  // A single unsupported format produces one row per file: 233
  // MAM-compressed Prefetch files yield 233 rows of the same sentence,
  // which buries the fact that there is really only ONE problem. The
  // groups say what went wrong and how many files it affected; the
  // per-file list stays available inside each group, so nothing is lost.
  const groups = groupParseFailures(all);

  const render = () => {
    const page = paginate(PARSE_ERROR_PAGER, all);
    panel.innerHTML = `
      ${renderParseFailureGroups(groups)}
      <div class="muted small" style="margin-top:var(--space-3)">Every affected file</div>
      <div class="table-wrap"><table class="data-table">
        <thead><tr><th>File</th><th>Artifact type</th><th>State</th><th>Stage</th><th>Problem</th><th>Events kept</th></tr></thead>
        <tbody>${page.items.map(parseFailureRow).join("")}</tbody>
      </table></div>
      ${renderPager(PARSE_ERROR_PAGER, page, { noun: "parse errors", label: "Parse error pagination" })}`;
  };

  wirePager(PARSE_ERROR_PAGER, panel, render);
  btn.addEventListener("click", () => {
    panel.hidden = !panel.hidden;
    btn.textContent = panel.hidden ? "View parse errors" : "Hide parse errors";
    // Rendered on first open rather than up front, so an import whose
    // errors are never inspected never builds the rows at all.
    if (!panel.hidden && !panel.dataset.rendered) {
      panel.dataset.rendered = "1";
      render();
    }
  });
}

// PARSE_CATEGORY_LABELS name the STATE a file ended in, so the six that
// matter are never rendered alike.
//
// The distinction is the point. "This artifact is not one Tracefall
// reads", "this artifact is fine and its compression is not implemented",
// "this file was catalogued as the wrong thing", "this file is damaged"
// and "this file is empty" lead to four different next steps and one
// non-step, and reporting them all as "parse error" told an analyst
// nothing about which they were looking at.
const PARSE_CATEGORY_LABELS = {
  unsupported_format: "Unsupported artifact",
  unsupported_compression: "Unsupported compression",
  misclassified: "Misclassified",
  corrupt_or_truncated: "Corrupt or truncated",
  empty: "Empty file",
  limit_exceeded: "Safety limit reached",
  unreadable: "Could not be read",
  optional_reader_unavailable: "Optional reader not available",
  internal_error: "Internal error",
};

// PARSE_CATEGORY_NOTE says, in one line, what the state means for the
// EVIDENCE -- which is the question an analyst is actually asking.
const PARSE_CATEGORY_NOTE = {
  unsupported_format: "The file is intact. Tracefall does not read this artifact.",
  unsupported_compression: "The artifact is present and supported; its container's compression is not implemented.",
  misclassified: "The file is intact. It is not the artifact it was cataloged as.",
  corrupt_or_truncated: "The evidence itself is damaged.",
  empty: "The file has no content. Nothing to parse, and nothing is wrong with it.",
  limit_exceeded: "The file exceeded a safety ceiling and was not parsed.",
  unreadable: "The file could not be read from storage.",
  optional_reader_unavailable: "The file is intact but was NOT analyzed: an optional reader is not set up on this server. Treat it as not examined, not as empty.",
  internal_error: "Tracefall failed unexpectedly on this file.",
};

function parseCategoryLabel(c) {
  return PARSE_CATEGORY_LABELS[c] || c || "Unknown";
}

// groupParseFailures collapses identical failures into one entry each.
//
// Keyed on (artifact type, stage, message): two files that failed the
// same way for the same reason are one problem reported twice, and an
// analyst deciding what to do needs the problem, not the repetition.
// Ordered most-affected-first so the biggest gap reads first.
function groupParseFailures(failures) {
  const byKey = new Map();
  for (const f of failures) {
    const key = `${f.artifact_type}\u0000${f.stage}\u0000${f.message}`;
    const g = byKey.get(key);
    if (g) {
      g.count++;
      g.files.push(f.filename || f.path);
      continue;
    }
    byKey.set(key, {
      artifactType: f.artifact_type,
      stage: f.stage,
      message: f.message,
      category: f.category,
      count: 1,
      files: [f.filename || f.path],
    });
  }
  return [...byKey.values()].sort((a, b) => b.count - a.count);
}

function renderParseFailureGroups(groups) {
  if (!groups.length) return "";
  // One group is not a summary of anything -- it would just restate the
  // table below it.
  if (groups.length === 1 && groups[0].count === 1) return "";

  return `
    <div class="muted small">What went wrong</div>
    <div class="parse-error-groups">
      ${groups
        .map(
          (g) => `<details class="parse-error-group">
            <summary>
              <strong>${fmtCount(g.count)} file(s)</strong>
              <span class="small">${esc(artifactLabel(g.artifactType))}</span>
              <span class="parse-category parse-category-${esc(g.category || "unknown")}">${esc(parseCategoryLabel(g.category))}</span>
              <span class="muted small">&middot; ${esc(PARSE_STAGE_LABELS[g.stage] || g.stage)}</span>
            </summary>
            <p class="small parse-error-note">${esc(PARSE_CATEGORY_NOTE[g.category] || "")}</p>
            <p class="small parse-error-message">${esc(g.message)}</p>
            <div class="muted small parse-error-files">${g.files.slice(0, 200).map(esc).join(", ")}${
              g.files.length > 200 ? ` and ${fmtCount(g.files.length - 200)} more` : ""
            }</div>
          </details>`
        )
        .join("")}
    </div>`;
}

// PARSE_ERROR_PAGER is scoped to the parse-error panel, so paging it
// never disturbs the evidence pager on the same screen.
const PARSE_ERROR_PAGER = "pe";

function parseFailureRow(f) {
  return `<tr>
    <td class="mono small" title="${esc(f.path)}">${esc(f.filename || f.path)}</td>
    <td class="small">${esc(artifactLabel(f.artifact_type))}</td>
    <td class="small"><span class="parse-category parse-category-${esc(f.category || "unknown")}">${esc(parseCategoryLabel(f.category))}</span></td>
    <td class="small">${esc(PARSE_STAGE_LABELS[f.stage] || f.stage)}</td>
    <td class="small">${esc(f.message)}</td>
    <td class="small">${f.partial_events ? "partial" : "none"}</td>
  </tr>`;
}

// renderParseFailures lists the files that were selected and supported
// but could not be parsed. This is deliberately separate from
// "unsupported": an unsupported file is one Tracefall was never able to
// read, while a parse failure is evidence that SHOULD have been readable
// and was not -- which is a finding about the evidence itself.
function renderParseFailures(failures) {
  if (!failures || !failures.length) return "";
  // The panel starts EMPTY: its rows are built by wireParseFailureToggle
  // when it is first opened, one page at a time. The count is stated up
  // front so the scale of the problem is visible without expanding.
  return `
    <div style="margin-top:var(--space-3)">
      <button type="button" class="secondary small" id="view-parse-errors-btn"
              aria-expanded="false" aria-controls="parse-errors-panel">View parse errors</button>
      <div id="parse-errors-panel" hidden style="margin-top:var(--space-2)"></div>
    </div>`;
}

const PARSE_STAGE_LABELS = {
  extract: "Extracting from container",
  parse: "Parsing",
};

// renderImportSkips breaks the skipped files down BY REASON.
//
// "N file(s) skipped (already imported/unsupported/duplicate)" told the
// analyst a number and then three possible explanations for it, leaving
// them to guess which applied. The reasons are genuinely different --
// "no parser available" is a capability gap, "duplicate content" is a
// deduplication decision, "already imported" is a no-op -- and the
// server already reports which one applied per file, so there is no
// reason to collapse them.
function renderImportSkips(skips) {
  const byReason = new Map();
  for (const s of skips) {
    const reason = s.reason || "skipped";
    byReason.set(reason, (byReason.get(reason) || 0) + 1);
  }
  const rows = Array.from(byReason.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([reason, n]) => `<li>${fmtCount(n)} &times; ${esc(reason)}</li>`)
    .join("");
  return `
    <div class="small muted">
      ${fmtCount(skips.length)} file(s) skipped &mdash; not imported, and not a parse failure:
      <ul class="import-skip-reasons">${rows}</ul>
    </div>`;
}

// renderImportResults shows what the import endpoint actually parsed --
// how many files were imported, how many events (new vs. already known
// from another collection), plus a button to continue into the case
// dashboard.
function renderImportResults(res, cancelled, analysisOutcome = null) {
  const wasCancelled = cancelled || res.cancelled;
  const imported = res.imported || [];
  const count = (n) => Number.isFinite(n) ? fmtCount(n) : "N/A";
  const partial = imported.filter((f) => truncatedTail(f.parse_coverage)).length;
  const failed = res.parse_failures?.length || res.errors?.length;
  const issues = partial || failed || res.skipped?.length;
  const heading = wasCancelled ? "Import cancelled"
    : issues ? (imported.length ? "Partial import" : "Import needs review")
    : imported.length ? "Import complete" : "No files reported as imported";
  return `
    <div class="panel evidence-outcome${issues || wasCancelled ? " needs-review" : ""}">
      <h3>${heading}</h3>
      ${res.imported !== undefined ? uploadStep(`${fmtCount(imported.length)} file(s) imported`, true) : ""}
      ${wasCancelled ? `<p class="small import-cancel-note">Files already imported remain in the case.
        ${Number.isFinite(res.unprocessed) ? `${count(res.unprocessed)} file(s) not imported. ` : ""}A cancelled file is still available for import, not a parse failure.</p>` : ""}
      ${partial ? `<p class="small">${fmtCount(partial)} imported source(s) have unread bytes. Review partial coverage in Evidence.</p>` : ""}
      <p class="small">${count(res.event_count)} events parsed &middot; ${count(res.new_event_count)} new &middot; ${count(res.duplicate_event_count)} already known</p>
      ${res.native_event_count > 0 ? `<p class="small">${count(res.native_event_count)} native memory events, separate from parser output.</p>` : ""}
      ${res.skipped?.length ? renderImportSkips(res.skipped) : ""}
      ${failed ? `<p class="small critical">${fmtCount(failed)} supported file(s) failed to parse. This is not the same as unsupported evidence.</p>
        ${res.parse_failures?.length ? renderParseFailures(res.parse_failures) : ""}` : ""}
      ${analysisOutcome?.error ? `<p class="small critical">Analysis failed: ${esc(analysisOutcome.error)}. Imported evidence is retained.</p>`
        : analysisOutcome ? `<p class="small">Analysis completed across the case: ${count(analysisOutcome.findings)} findings and ${count(analysisOutcome.correlations)} correlations.</p>` : ""}
      <button id="import-continue-btn">Continue to case dashboard</button>
    </div>`;
}

// sha256Cell renders a source file's hash cell: Tracefall's own SHA-256
// once known (after import), else the hash the source container itself
// reported (sf.embedded_hash, format "algo:hexdigest" -- currently only
// ever populated for an AD1-sourced file, see
// internal/model.SourceFile.EmbeddedHash's doc comment), clearly labeled
// as such so it's never mistaken for one Tracefall verified itself, else
// emptyLabel ("Unknown" or "-" depending on context -- never invented).
function sha256Cell(sf, emptyLabel) {
  if (sf.sha256) return esc(sf.sha256);
  if (sf.embedded_hash) return esc(sf.embedded_hash) + ' <span class="muted small">(as reported by AD1, not yet independently verified)</span>';
  return emptyLabel;
}

function fmtBytes(n) {
  if (!n && n !== 0) return "-";
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}

// ---------------- Analysis action ----------------

function renderAnalysisAction(c, summary, staleAnalysis) {
  if (summary.collections === 0) return "";
  if (!Number.isFinite(summary.collections)) return `<p class="muted small">Collection count unavailable.</p>`;
  if (c.status === "analyzed" && !summary.analysis_invalidated) {
    const cid = encodeURIComponent(c.id || "");
    return `
      <h2>Analysis reports</h2>
      <p class="muted small">Adding or removing evidence will make these results out of date.</p>
      <div class="analysis-action-bar">
        <div class="pipeline-report-actions">
          <a class="btn-link primary" href="/api/cases/${cid}/report.html" target="_blank" rel="noopener">View / Download HTML</a>
          <a class="btn-link" href="/api/cases/${cid}/report.zip">Download Verified ZIP Bundle</a>
          <a class="btn-link" href="/api/cases/${cid}/report.pdf" target="_blank" rel="noopener">Download PDF</a>
        </div>
        <button id="analyze-btn" class="secondary">Re-run analysis</button>
      </div>
      <div id="analyze-error"></div>`;
  }
  return `
    <div class="row between">
      <h2>${staleAnalysis || summary.analysis_invalidated ? "Update analysis" : "Analyze evidence"}</h2>
      <button type="button" id="analyze-btn">${staleAnalysis ? "Re-run analysis" : "Run analysis"}</button>
    </div>
    <p class="muted small">Run detection and correlation on the evidence imported into this case.</p>
    <div id="analyze-error"></div>`;
}

function wireAnalysisAction(caseId) {
  const analyzeBtn = document.getElementById("analyze-btn");
  if (!analyzeBtn) return;
  analyzeBtn.addEventListener("click", async () => {
    const errBox = document.getElementById("analyze-error");
    errBox.innerHTML = "";
    analyzeBtn.disabled = true;
    const original = analyzeBtn.textContent;
    analyzeBtn.textContent = "Analyzing...";
    try {
      await api(`/cases/${caseId}/analyze`, { method: "POST" });
      window.location.reload();
    } catch (e) {
      errBox.innerHTML = errorBox(e);
      analyzeBtn.disabled = false;
      analyzeBtn.textContent = original;
    }
  });
}

// ---------------- Forensic timeline tab (Phase 14) ----------------
//
// The analyst-facing view of NORMALIZED EVENTS -- the layer between the
// evidence that was collected and the findings a detection drew from it.
// It is deliberately not the Findings page: most events here will never
// be cited by any detection, and being able to search those is the whole
// point. An event with no finding is an ordinary observation, not a
// negative result.
//
// # Why this queries the server
//
// It previously fetched the entire timeline, plus every finding and
// every correlation, and filtered the lot in JavaScript. That is
// workable for a few thousand events and untenable for the evidence
// Tracefall now parses: one $MFT alone can contribute hundreds of
// thousands. The browser held the whole case in memory and re-scanned it
// on every keystroke.
//
// So filtering, searching, ordering and paging all happen in the
// database (see store/eventquery.go), and the browser receives one page.
// The filter vocabularies come from the server too, derived from the
// events the case actually holds -- so a dropdown never offers a choice
// that cannot return anything.
//
// # Timezone
//
// Date bounds are entered as wall-clock readings in the DISPLAY
// timezone (readDateTime / wallTimeToInstant) and sent as absolute
// instants. The server never has to guess what the analyst meant, and
// the window queried is the same window they are reading on screen.

// TIMELINE_SEARCH_FIELDS are the forensic fields a search term can be
// aimed at. The empty value is "any field": the documented free-text
// surface (see docs/forensic-search.md), which is what an analyst who
// does not yet know where a string lives should be using.
//
// Each named option maps to the API's own parameter of the same name, so
// what the analyst picks is exactly what the server searches.
const TIMELINE_SEARCH_FIELDS = [
  { value: "", label: "Any field" },
  { value: "filename", label: "Filename" },
  { value: "path", label: "Path" },
  { value: "url", label: "URL" },
  { value: "domain", label: "Domain / host" },
  { value: "ip", label: "IP address" },
  { value: "command_line", label: "Command line" },
  { value: "original_path", label: "Deleted original path" },
];

async function renderTimelineTab(content, caseId, collections) {
  content.classList.add("case-timeline");
  content.innerHTML = `<p class="empty">Loading timeline...</p>`;

  let facets;
  try {
    facets = await api(`/cases/${caseId}/events/facets`);
  } catch (e) {
    if (content.isConnected) content.innerHTML = errorBox(e);
    return;
  }
  if (!content.isConnected) return;

  if (!facets.total_events) {
    content.innerHTML = `<h2>Forensic timeline</h2>
      <p>No events yet. <a href="#/cases/${esc(caseId)}/evidence">Review evidence and import status</a></p>
      <p class="muted small">Some artifacts are evidence without being timeline events -- an NTFS $LogFile
      records no timestamps, and a browser cache index is a container rather than a cached response. Those
      appear under Evidence with what was read from them.</p>`;
    return;
  }

  // ATT&CK options come from the findings this case has, which is a
  // small bounded list -- unlike events, it is safe to fetch whole.
  let techniqueIds = [];
  try {
    const findings = await api(`/cases/${caseId}/findings`);
    techniqueIds = Array.from(new Set((findings || []).flatMap((f) => f.attack_techniques || []))).sort();
  } catch {
    techniqueIds = [];
  }
  if (!content.isConnected) return;

  content.innerHTML = `
    <div class="row tl-head">
      <h2 id="timeline-heading">Forensic timeline</h2>
      <span id="tl-count" role="status"></span>
      <div class="tl-meta small muted" id="tl-meta"></div>
    </div>
    <p class="muted small tl-explain">Events are observations, not detections. Select a row to inspect its source and raw record.</p>
    <div id="tl-filters"></div>
    <div id="tl-body" aria-live="polite"></div>
    <div id="tl-pager"></div>`;

  const prefix = "tl";
  const previousZone = filterStates.get(prefix)?.zone;
  pagerFor(prefix, { scope: caseId, sizes: [10, 25, 50, 100], defaultSize: 10 });

  document.getElementById("tl-filters").innerHTML = renderFilterBar(prefix, {
    scope: caseId,
    search: "Search events...",
    searchFields: TIMELINE_SEARCH_FIELDS,
    // A request per keystroke is not free here, unlike the old in-memory
    // filtering this replaced.
    searchDebounceMs: 300,
    severity: true,
    artifact: (facets.artifact_types || []).map((o) => ({ value: o.value, label: o.label })),
    eventType: (facets.event_types || []).map((o) => ({ value: o.value, label: o.label })),
    host: filterOptions(facets.hosts || []),
    user: filterOptions(facets.users || []),
    process: filterOptions(facets.processes || []),
    technique: filterOptions(techniqueIds),
    collection: filterOptions(facets.collections || [], (id) => collectionLabel(id)),
    timeRange: true,
  });

  let inFlight = 0;

  // The filter retains absolute bounds across display-zone changes. Refresh
  // the editable values too, including the date on a midnight crossing.
  const filters = filterStates.get(prefix);
  if (previousZone && previousZone !== displayTimezone) {
    for (const side of ["from", "to"]) {
      if (!filters[side]) continue;
      const part = tzParts(filters[side], TZ_WALL_OPTS);
      filters.raw[`${side}-d`] = `${part("year")}-${part("month")}-${part("day")}`;
      filters.raw[`${side}-t`] = `${part("hour")}:${part("minute")}:${part("second")}`;
    }
  }
  filters.zone = displayTimezone;

  const more = content.querySelector("#tl-more");
  const facetsBar = content.querySelector("#tl-facets");
  more.addEventListener("click", () => {
    facetsBar.hidden = !facetsBar.hidden;
    more.setAttribute("aria-expanded", String(!facetsBar.hidden));
  });

  // timelineQuery translates the filter bar into the API's parameters.
  // Every value is sent as a separate parameter so each is individually
  // escaped, and repeated parameters form the OR-set the server expects.
  function timelineQuery() {
    const f = readFilterBar(prefix);
    const st = pagerStates.get(prefix);
    const q = new URLSearchParams();

    const term = (f.qRaw || "").trim();
    if (term) q.set(f.qField || "q", term);

    const addAll = (param, set) => {
      if (!set) return;
      set.forEach((v) => q.append(param, v));
    };
    addAll("artifact_type", f.artifact);
    addAll("event_type", f.eventType);
    addAll("host", f.host);
    addAll("user", f.user);
    addAll("process", f.process);
    addAll("collection", f.collection);
    addAll("severity", f.severity);
    addAll("technique", f.technique);

    // Absolute instants, already resolved out of the display timezone.
    if (f.from) q.set("from", f.from.toISOString());
    if (f.to) q.set("to", f.to.toISOString());

    q.set("page", String(st.page));
    q.set("page_size", String(st.pageSize));
    return q;
  }

  async function load() {
    const token = ++inFlight;
    if (!content.isConnected) return;
    const body = content.querySelector("#tl-body");
    if (!body || !body.isConnected) return;
    body.setAttribute("aria-busy", "true");
    let page;
    try {
      page = await api(`/cases/${caseId}/events?${timelineQuery()}`);
    } catch (e) {
      // A slower earlier request must never overwrite a newer answer.
      if (token !== inFlight || !content.isConnected || !body.isConnected) return;
      body.removeAttribute("aria-busy");
      content.querySelector("#tl-count").textContent = "";
      content.querySelector("#tl-meta").textContent = "";
      content.querySelector("#tl-pager").replaceChildren();
      body.innerHTML = errorBox(e);
      return;
    }
    if (token !== inFlight || !content.isConnected || !body.isConnected) return;
    body.removeAttribute("aria-busy");
    renderTimelinePage(caseId, page);
  }

  wireFilterBar(prefix, () => {
    // Any change to the result set returns to page 1: staying on page 7
    // of a two-page result shows an empty screen that reads as "nothing
    // matched".
    resetPage(prefix);
    load();
  });
  wirePager(prefix, content, load);
  // Restore the tab's scroll position only after the first page has height.
  await load();
}

// renderTimelinePage draws one server page of the forensic timeline.
function renderTimelinePage(caseId, page) {
  const body = document.getElementById("tl-body");
  const pagerHost = document.getElementById("tl-pager");
  const meta = document.getElementById("tl-meta");
  if (!body || !pagerHost || !body.isConnected) return;

  const count = document.getElementById("tl-count");
  const total = page.filtered ? ` of ${fmtCount(page.total_in_case)}` : "";
  count.innerHTML = `<strong>${fmtCount(page.total)}</strong>${total} ${page.total_in_case === 1 ? "event" : "events"}`;
  if (meta) {
    // The zone every timestamp below is rendered in, stated on the view
    // itself. A timeline whose zone the reader has to remember is a
    // timeline that gets misread.
    const range = page.range && (page.range.from || page.range.to)
      ? ` &middot; ${esc(fmtRangeSummary(page.range))}`
      : "";
    meta.innerHTML = `Times shown in <strong>${esc(tzLabel())}</strong>${range}`;
  }

  // The note goes ABOVE the results, whether or not there are any: the
  // case an analyst most needs it in is the one where a partial date
  // returned nothing and looked like a bug.
  const scopeNote = renderSearchScopeNote((readFilterBar("tl") || {}).qRaw);

  if (!page.items.length) {
    // Two different situations, two different sentences. "No events
    // match" and "this case has no events" send an analyst to entirely
    // different next steps, and a bare empty table says neither.
    body.innerHTML = scopeNote + (page.filtered
      ? `<p class="empty">No events match the current filters. Change the search or use Clear all to show all events.</p>`
      : `<p class="empty">No events in this case yet.</p>`);
    pagerHost.innerHTML = "";
    applyPendingTimelineJump(caseId, body);
    return;
  }

  body.innerHTML = scopeNote + `
    <div class="table-wrap" role="region" aria-label="Timeline events" tabindex="0"><table class="data-table wide" aria-labelledby="timeline-heading">
      <thead><tr>
        <th>Time (${esc(tzLabel())})</th><th>Artifact</th><th>Event type</th><th>Host</th><th>User</th>
        <th>Process</th><th>Detail</th><th>Finding</th><th>ATT&amp;CK</th><th>Collection</th>
      </tr></thead>
      <tbody>
        ${page.items.map((e) => timelineRow(e)).join("")}
      </tbody>
    </table></div>`;

  const pagerFocus = pagerHost.contains(document.activeElement) ? document.activeElement : null;
  pagerHost.innerHTML = renderPager("tl", {
    page: page.page,
    pageSize: page.page_size,
    total: page.total,
    totalPages: page.total_pages,
    from: page.total === 0 ? 0 : (page.page - 1) * page.page_size + 1,
    to: (page.page - 1) * page.page_size + page.items.length,
  }, { noun: "events", label: "Timeline pagination" });
  if (pagerFocus) {
    const action = pagerFocus.dataset.pageAction;
    const selector = action ? `[data-page-action="${action}"]:enabled` : "select";
    (pagerHost.querySelector(selector) || pagerHost.querySelector("button:enabled") || pagerHost.querySelector("select")).focus();
  }

  wireDetailCells(body);
  wireTimelineRowClicks(caseId, body);
  applyPendingTimelineJump(caseId, body);
}

// partialDateTerm reports when a search term looks like a DATE but is
// not a complete one, so the timeline can say what it actually did.
//
// This exists because of a specific, repeated confusion. Typing "2021"
// into the search box returns results -- on one real case, 43 of them --
// and they look like time filtering. They are not: the term matched the
// literal string "2021" inside file paths, URLs and page titles. Typing
// the more precise "2021-04" then returns NOTHING, because no field
// happens to contain that string, which reads as the search being
// broken when it is doing exactly what a text search does.
//
// A COMPLETE date or timestamp is handled as a moment (see the server's
// searchTermMoment) and needs no warning. Only the partial forms do.
function partialDateTerm(term) {
  const t = (term || "").trim();
  if (!t) return "";
  // Complete forms are resolved as moments; nothing to explain.
  if (/^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?$/.test(t)) return "";
  // A bare year, a year-month, or a truncated date.
  if (/^\d{4}$/.test(t) || /^\d{4}-\d{1,2}$/.test(t) || /^\d{4}-\d{1,2}-\d{1}$/.test(t)) return t;
  return "";
}

// renderSearchScopeNote explains a text-only date-ish search, and points
// at the control that does filter by time.
function renderSearchScopeNote(term) {
  const partial = partialDateTerm(term);
  if (!partial) return "";
  return `<p class="tl-hint" role="note">
    <strong>${esc(partial)}</strong> is being searched as <strong>text</strong>, not as a time.
    Any results below contain that string in a path, URL, title or other field &mdash; they are
    not selected by when the event happened. To filter by time, use
    <strong>Date range</strong>, which supports a full date and time down to the second.
  </p>`;
}

// fmtRangeSummary states the window actually queried, in the display
// zone, so the analyst can check the conversion rather than trust it.
function fmtRangeSummary(range) {
  const from = range.from ? fmtTime(range.from) : "";
  const to = range.to ? fmtTime(range.to) : "";
  if (from && to) return `${from} to ${to}`;
  return from ? `from ${from}` : `to ${to}`;
}

// timelineRow renders one server-supplied event.
//
// The finding, ATT&CK and chain columns are driven by the REFERENCES the
// server attached (e.findings / e.correlations), not by a client-side
// join against every finding in the case. An empty findings list renders
// as an empty cell, never as a dash or a zero -- there is nothing absent
// to report.
function timelineRow(e) {
  const findings = e.findings || [];
  const sev = maxSeverity(findings.map((f) => f.severity));
  const techniques = Array.from(new Set(findings.flatMap((f) => f.attack_techniques || []))).sort();
  const hasChain = (e.correlations || []).some((c) => c.correlation_type === "activity_chain");
  return `<tr class="timeline-row" data-event="${esc(e.id)}" tabindex="0" aria-expanded="false">
    <td class="mono small nowrap">${eventTimeCell(e)}</td>
    <td class="small artifact-td">${esc(e.artifact_label || e.artifact_type)}</td>
    <td class="small event-type-td">${esc(eventTypeLabel(e.event_type))}${memoryProvenanceBadges(e)}${hasChain ? ' <span class="badge conf chain-badge" title="Part of a reconstructed activity chain">chain</span>' : ""}</td>
    <td class="mono small nowrap">${esc(e.host)}</td>
    <td class="mono small nowrap">${esc(e.user)}</td>
    <td class="mono small nowrap">${esc(e.process_name)}</td>
    <td class="mono small detail-td">${detailCell(eventDetailValue(e))}</td>
    <td class="small nowrap">${sev ? severityBadge(sev) : ""}</td>
    <td class="small">${techChips(techniques)}</td>
    <td class="small nowrap">${collectionBadge(e.collection_id)}</td>
  </tr>
  <tr class="raw-row" data-for="${esc(e.id)}" style="display:none">
    <td colspan="10"><div class="evidence-box"></div></td>
  </tr>`;
}

function renderTimelineRows(caseId, events, eventFindingIdx, eventCorrIdx, filters) {
  const body = document.getElementById("timeline-body");
  const heading = document.getElementById("timeline-heading");
  const filtered = events.filter((e) => eventMatchesFilters(e, filters, eventFindingIdx));
  heading.textContent = `Unified timeline (${filtered.length} of ${events.length} events)`;

  if (filtered.length === 0) {
    body.innerHTML = `<p class="empty">No events match the current filters.</p>`;
    return;
  }
  // Only the current page is built into the DOM. The filtered set is
  // still counted in full above, and the ORDER is untouched -- paging
  // slices an already-ordered array, so a page boundary never changes
  // which event comes before which.
  const page = paginate("inv-events", filtered);
  body.innerHTML = `
    <div class="table-wrap" role="region" aria-labelledby="timeline-heading" tabindex="0"><table class="data-table wide">
      <thead><tr>
        <th>Time (${esc(tzLabel())})</th><th>Category</th><th>Type</th><th>Host</th><th>User</th>
        <th>Process</th><th>Parent</th><th>PID</th><th>PPID</th><th>Detail</th>
        <th>Finding</th><th>ATT&amp;CK</th><th>Source</th><th>Collection</th>
      </tr></thead>
      <tbody>
        ${page.items.map((e) => rowForEvent(e, eventFindingIdx[e.id], eventCorrIdx[e.id])).join("")}
      </tbody>
    </table></div>
    ${renderPager("inv-events", page, { noun: "events", label: "Timeline pagination" })}
  `;
  wireDetailCells(body);
  wireTimelineRowClicks(caseId, body);
  applyPendingTimelineJump(caseId, body);
}

// eventMatchesFilters is shared predicate logic: severity/technique are
// resolved through the event's associated findings (an event has no
// severity of its own -- see model.Event's doc comment -- a detection
// verdict belongs to the Finding it supports), everything else is a
// direct field on the event.
function eventMatchesFilters(e, f, eventFindingIdx) {
  if (!selMatches(f.collection, e.collection_id)) return false;
  if (!selMatches(f.category, eventCategory(e))) return false;
  if (!selMatches(f.host, e.host)) return false;
  if (!selMatches(f.user, e.user)) return false;
  if (!selMatches(f.process, e.process_name)) return false;
  // Date bounds are INCLUSIVE at both ends: an event exactly on the
  // boundary is inside the range. See docs/investigation-filtering.md.
  if (f.from && new Date(e.timestamp) < f.from) return false;
  if (f.to && new Date(e.timestamp) > f.to) return false;
  if (f.q && !eventSearchHaystack(e, eventFindingIdx).includes(f.q)) return false;

  if (hasSel(f.severity) || hasSel(f.technique)) {
    const relatedFindings = eventFindingIdx[e.id] || [];
    if (hasSel(f.severity) && !relatedFindings.some((rf) => f.severity.has(rf.severity))) return false;
    if (hasSel(f.technique) && !relatedFindings.some((rf) => selMatchesAny(f.technique, rf.attack_techniques))) return false;
  }
  return true;
}

// rowForEvent renders one timeline row. relatedFindings/relatedCorrs (may
// be undefined) are this event's cross-referenced Finding/Correlation
// rows, resolved once for the whole tab via buildEventFindingIndex /
// buildEventCorrelationIndex -- their presence is what visually
// distinguishes a plain observed event from one that's part of a
// detection or a reconstructed activity chain.
// eventTimeCell renders an event's time, or -- for artifacts that record
// none -- says so plainly and explains why, quoting the parser's own
// stated basis rather than inventing wording in the UI. A timestamp-less
// event is still a real observation; what it is not is a point on a
// clock, and the cell has to make that difference obvious at a glance.
function eventTimeCell(e) {
  if (!isNoTimestamp(e.timestamp)) return esc(fmtTime(e.timestamp));
  const basis = (e.extra && e.extra.timestamp_basis) || "This artifact does not record a timestamp.";
  return `<span class="no-timestamp" title="${esc(basis)}">${esc(NO_TIMESTAMP_LABEL)}</span>`;
}

function rowForEvent(e, relatedFindings, relatedCorrs) {
  const sev = maxSeverity((relatedFindings || []).map((f) => f.severity));
  const techniques = techniquesForFindings(relatedFindings || []);
  const hasChain = (relatedCorrs || []).some((c) => c.correlation_type === "activity_chain");
  return `<tr class="timeline-row" data-event="${esc(e.id)}" tabindex="0" aria-expanded="false">
    <td class="mono small nowrap">${eventTimeCell(e)}</td>
    <td class="small nowrap">${categoryBadge(eventCategory(e))}</td>
    <td class="small event-type-td">${esc(eventTypeLabel(e.event_type))}${memoryProvenanceBadges(e)}${hasChain ? ' <span class="badge conf chain-badge" title="Part of a reconstructed activity chain">chain</span>' : ""}</td>
    <td class="mono small nowrap">${esc(e.host)}</td>
    <td class="mono small nowrap">${esc(e.user)}</td>
    <td class="mono small nowrap">${esc(e.process_name)}</td>
    <td class="mono small nowrap">${esc(e.parent_process)}</td>
    <td class="mono small num">${e.pid || ""}</td>
    <td class="mono small num">${e.ppid || ""}</td>
    <td class="mono small detail-td">${detailCell(eventDetailValue(e))}</td>
    <td class="small nowrap">${sev ? severityBadge(sev) : ""}</td>
    <td class="small">${techChips(techniques)}</td>
    <td class="small nowrap">${esc(artifactLabel(e.artifact_type))}</td>
    <td class="small nowrap">${collectionBadge(e.collection_id)}</td>
  </tr>
  <tr class="raw-row" data-for="${esc(e.id)}" style="display:none"><td colspan="14"><div class="evidence-box"></div></td></tr>`;
}

// wireTimelineRowClicks makes every timeline row open its own
// detail/provenance inline (Timeline event -> normalized event ->
// source file -> original raw record) -- the trace-back this phase's
// spec requires, reusing the exact same drill-down component the
// Findings tab uses (see loadProvenanceInto).
function wireTimelineRowClicks(caseId, root) {
  root.querySelectorAll(".timeline-row").forEach((row) => {
    row.addEventListener("click", (ev) => {
      if (ev.target.closest(".detail-toggle-btn") || ev.target.closest(".detail-copy-btn")) return;
      const eventId = row.dataset.event;
      const raw = root.querySelector(`.raw-row[data-for="${eventId}"]`);
      const box = raw.querySelector(".evidence-box");
      const showing = raw.style.display !== "none";
      raw.style.display = showing ? "none" : "table-row";
      row.classList.toggle("selected", !showing);
      if (row.hasAttribute("aria-expanded")) row.setAttribute("aria-expanded", String(!showing));
      if (!showing) loadProvenanceInto(caseId, eventId, box);
    });
    row.addEventListener("keydown", (ev) => {
      if (ev.target !== row) return;
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        row.click();
      }
    });
  });
}

// loadProvenanceInto fetches an event's full provenance (Event ->
// RawEvidence -> SourceFile -> every collection that observed it) and
// renders it into box, the shared drill-down box used by the Timeline,
// Findings, and Activity Chain views alike. Cached on the element so
// repeat toggles don't refetch.
async function loadProvenanceInto(caseId, eventId, box) {
  if (box.dataset.loaded) return;
  box.textContent = "Loading...";
  try {
    const prov = await api(`/cases/${caseId}/events/${eventId}`);
    // An account/credential record gets a labelled panel above the raw
    // record: it is the ONE place the NTLM hash is shown, and the place
    // it can be copied from exactly.
    const panel =
      credentialPanel(prov.event) ||
      cachedCredentialPanel(prov.event) ||
      shellBagPanel(prov.event) ||
      filezillaPanel(prov.event) ||
      imageGeoPanel(prov.event);
    if (panel) {
      box.innerHTML = panel + `<pre class="provenance-text"></pre>`;
      box.querySelector(".provenance-text").textContent = renderProvenanceText(prov);
      wireDetailCells(box);
    } else {
      box.textContent = renderProvenanceText(prov);
    }
    box.dataset.loaded = "1";
  } catch (e) {
    box.textContent = "Error loading evidence: " + (e.message || e);
  }
}

// credentialPanel renders the account/credential fields of a Windows SAM
// event, and returns "" for every other event.
//
// This is the ONLY view that shows an NTLM hash. It is not in the
// timeline row, not in the Detail column, and not in any search index --
// see internal/store/eventquery.go's named-key allowlist. It is shown
// truncated with a reveal control, and Copy always carries the complete
// 32 characters whatever the display is showing.
//
// The wording is as deliberate as the placement. An NTLM hash is a
// PASSWORD HASH: not a password, not reversible into one, and not
// something Tracefall attempts to crack. An analyst reading this panel
// under time pressure must not be able to come away with the wrong idea
// about what they are looking at.
// hashStateLabel turns a non-decoded hash status into what the analyst
// should read, and says whether the underlying material exists.
//
// The distinction the whole function exists for: "no hash is stored"
// and "the hash is stored and encrypted" must never render the same.
function hashStateLabel(x) {
  switch (x.ntlm_hash_status) {
    case "encrypted_system_hive_missing":
      return { value: "Encrypted \u2014 SYSTEM hive required", encrypted: true };
    case "encrypted_system_hive_unusable":
      return { value: "Encrypted \u2014 SYSTEM hive could not be used", encrypted: true };
    case "encrypted_data_unavailable":
      return { value: "Encrypted \u2014 hash material could not be read", encrypted: true };
    case "unsupported":
      return { value: "Encrypted \u2014 unsupported format", encrypted: true };
    case "not_stored":
      return { value: "No hash stored for this account", encrypted: false };
    default:
      return { value: "Not available (" + (x.ntlm_hash_status || "unknown") + ")", encrypted: false };
  }
}

// shellBagPanel shows the reconstructed navigation chain for a ShellBags
// event, and returns "" for every other event.
//
// A ShellBags entry means little on its own: what it establishes is
// where a folder SAT, which is a statement about its ancestors. The
// Detail column shows the reconstructed path; this panel shows the chain
// that produced it, level by level, so an analyst can see which levels
// are recorded names and which are gaps -- and read a source folder off
// the evidence instead of inferring it from a leaf.
function shellBagPanel(ev) {
  const x = (ev && ev.extra) || {};
  if (!ev || ev.event_type !== "shellbag_navigation") return "";

  const path = x.reconstructed_path || "";
  const levels = path ? path.split("\\") : [];
  const complete = x.path_complete !== "false";

  const chain = levels
    .map((seg, i) => {
      const undecoded = seg === "(undecoded)";
      const last = i === levels.length - 1;
      return `<li class="sb-level${undecoded ? " sb-undecoded" : ""}${last ? " sb-leaf" : ""}">
        <span class="sb-depth">${i}</span>
        <span class="sb-name">${esc(undecoded ? "not decoded" : seg)}</span>
      </li>`;
    })
    .join("");

  const rows = [];
  const add = (label, value, opts) => {
    if (!value) return;
    rows.push(`<div class="cred-field"><span class="cred-label">${esc(label)}</span>
      <span class="cred-value">${detailCell(value, opts)}</span></div>`);
  };
  add("Reconstructed path", path);
  add("Parent folder", x.parent_name);
  add("Parent path", x.parent_path);
  add("BagMRU node", x.shellbag_node);
  add("Parent BagMRU key", x.parent_registry_key);
  add("Shell item type", x.shell_item_kind + (x.shell_item_type_hex ? ` (${x.shell_item_type_hex})` : ""));
  if (x.shell_item_name_source) add("Name source", x.shell_item_name_source);
  if (x.shell_item_recovered_strings) add("Strings in this item", x.shell_item_recovered_strings);
  if (x.registry_last_write) add("BagMRU last write", x.registry_last_write);

  return `<div class="cred-panel sb-panel">
    <h4>Explorer navigation &mdash; reconstructed hierarchy</h4>
    <ol class="sb-chain">${chain}</ol>
    ${
      complete
        ? ""
        : `<p class="cred-note sb-warn">${esc(x.path_limitation || "")}</p>`
    }
    ${rows.join("")}
    <p class="cred-note">${esc(x.evidence_meaning || "")}</p>
    <p class="cred-note">${esc(x.timestamp_meaning || "")}</p>
  </div>`;
}

// filezillaPanel renders a FileZilla entry as the connection record it
// is, with the address question -- "is there an IPv4 here?" -- answered
// explicitly either way rather than left to be inferred from a missing
// field.
//
// There is no password row and there is no way to add one: the value is
// never carried out of internal/filezilla, so the event this renders
// does not contain it.
function filezillaPanel(ev) {
  const x = (ev && ev.extra) || {};
  if (!ev || ev.event_type !== "filezilla_server_entry") return "";

  const rows = [];
  const add = (label, value, opts) => {
    if (value === undefined || value === null || value === "") return;
    rows.push(`<div class="cred-field"><span class="cred-label">${esc(label)}</span>
      <span class="cred-value">${detailCell(value, opts)}</span></div>`);
  };

  if (x.server_ipv4) add("Server (IPv4)", x.server_ipv4);
  else if (x.server_ipv6) add("Server (IPv6)", x.server_ipv6);
  else if (x.server_hostname) add("Server (hostname)", x.server_hostname);
  else add("Server", x.server_host);

  add("Address type", x.server_address_type);
  if (x.ipv4_availability) add("IPv4 availability", x.ipv4_availability);
  add("Protocol", x.protocol + (x.protocol_code ? ` (code ${x.protocol_code})` : ""));
  if (x.protocol_note) add("Protocol note", x.protocol_note);
  add("Port", x.server_port || x.server_port_raw);
  add("Username", x.server_username);
  add("Account", x.server_account);
  add("Site name", x.site_name);
  add("Site comment", x.site_comment);
  add("Remote directory", x.remote_directory);
  add("Local directory", x.local_directory);
  add("Logon type", x.logon_type || x.logon_type_code);
  add("Transfer mode", x.transfer_mode);
  add("Stored password", x.password_present === "true" ? "present - not extracted" : "none stored");
  if (x.password_storage) add("Password storage", x.password_storage);
  add("Source", x.source_file);
  add("FileZilla version", x.filezilla_version);
  if (x.parse_warnings) add("Parse warnings", x.parse_warnings);

  return `<div class="cred-panel fz-panel">
    <h4>FileZilla server entry</h4>
    ${rows.join("")}
    ${x.password_present === "true" ? `<p class="cred-note">${esc(x.password_handling || "")}</p>` : ""}
    <p class="cred-note">${esc(x.evidence_meaning || "")}</p>
    <p class="cred-note">${esc(x.timestamp_basis || x.timestamp_meaning || "")}</p>
  </div>`;
}

// imageGeoPanel renders an image's embedded location with OBSERVED and
// DERIVED kept visually apart.
//
// The split is the whole point of the panel. The raw sexagesimal
// components and the hemisphere letters are what the file holds; the
// decimal coordinate is arithmetic on them; the country is a lookup
// Tracefall performed against a bundled dataset and is not in the image
// at all. Presenting the country beside the coordinate without saying
// which of them the image actually recorded is the misreading this
// layout exists to prevent.
function imageGeoPanel(ev) {
  const x = (ev && ev.extra) || {};
  if (!ev) return "";
  const isGPS = ev.event_type === "image_gps_recorded";
  if (!isGPS && ev.event_type !== "image_metadata_recorded") return "";

  const rows = [];
  const add = (label, value, opts) => {
    if (value === undefined || value === null || value === "") return;
    rows.push(`<div class="cred-field"><span class="cred-label">${esc(label)}</span>
      <span class="cred-value">${detailCell(value, opts)}</span></div>`);
  };

  const section = (title) =>
    rows.push(`<div class="img-section">${esc(title)}</div>`);

  section("Observed - stored in the file");
  add("Image", x.image_file);
  add("Format", x.image_format);
  add("Dimensions", x.image_dimensions);
  if (x.dimensions_disagree) add("Dimensions note", x.dimensions_disagree);
  add("Make", x.camera_make);
  add("Model", x.camera_model);
  add("Writing software", x.writing_software);
  add("Body serial", x.camera_body_serial);
  add("Lens", x.lens_model);

  for (const tag of ["datetimeoriginal", "datetimedigitized", "datetime"]) {
    const v = x["exif_" + tag];
    if (!v) continue;
    add(`EXIF ${tag === "datetime" ? "ModifyDate" : tag === "datetimeoriginal" ? "DateTimeOriginal" : "DateTimeDigitized"}`, v);
    add("  meaning", x["exif_" + tag + "_meaning"]);
  }
  if (x.exif_present === "false") add("EXIF", x.exif_note);

  if (isGPS) {
    add("GPS latitude (as stored)", x.gps_latitude_raw);
    add("GPS longitude (as stored)", x.gps_longitude_raw);
    add("EXIF components", x.gps_components_observed);
    if (x.gps_altitude) add("Altitude", x.gps_altitude);
    if (x.gps_time_raw) add("GPS fix time", `${x.gps_date_raw || ""} ${x.gps_time_raw}`.trim());

    section("Derived - computed by Tracefall, not stored in the file");
    add("Decimal coordinate", x.gps_coordinates);
    add("Derivation", x.gps_decimal_derivation);
    if (x.gps_precision) add("Coordinate precision", x.gps_precision);
    if (x.gps_precision_note) add("Precision note", x.gps_precision_note);
    add("Country", x.country || "unavailable");
    if (x.country_iso_a2) add("Country code", `${x.country_iso_a2}${x.country_iso_a3 ? " / " + x.country_iso_a3 : ""}`);
    if (x.country_status) add("Country status", x.country_status);
    if (x.country_confidence) add("Country confidence", x.country_confidence);
    if (x.country_confidence_note) add("Confidence note", x.country_confidence_note);
    if (x.country_nearest_land) add("Nearest land", x.country_nearest_land);
    add("Geolocation method", x.geolocation_method);
    add("Dataset", x.geolocation_dataset);
    if (x.geolocation_dataset_source) add("Dataset source", x.geolocation_dataset_source);
    if (x.geolocation_dataset_license) add("Dataset license", x.geolocation_dataset_license);
  }

  if (x.parse_warnings) add("Parse warnings", x.parse_warnings);

  // Phase 21: the reverse of the map's "View timeline event". Both
  // directions address the SAME event -- there is no second record for
  // the map to point at.
  const onMap = isGPS && currentCaseId()
    ? `<p class="img-map-link"><a class="btn-secondary" href="#/cases/${esc(currentCaseId())}/geomap"
         data-geo-focus="${esc(ev.id || "")}">View on map</a></p>`
    : "";

  return `<div class="cred-panel img-panel">
    <h4>${isGPS ? "Image location &mdash; EXIF GPS" : "Image metadata &mdash; EXIF"}</h4>
    ${onMap}
    ${rows.join("")}
    ${isGPS ? `<p class="cred-note">${esc(x.country_derivation || "")}</p>` : ""}
    ${isGPS ? `<p class="cred-note">${esc(x.gps_observation_note || "")}</p>` : ""}
    <p class="cred-note">${esc(x.evidence_meaning || "")}</p>
    <p class="cred-note">${esc(x.timestamp_meaning || "")}</p>
  </div>`;
}

function credentialPanel(ev) {
  const x = (ev && ev.extra) || {};
  if (!ev || ev.event_type !== "sam_local_account") return "";

  const rows = [];
  const add = (label, value, opts) => {
    if (value === undefined || value === null || value === "") return;
    rows.push(`<div class="cred-field"><span class="cred-label">${esc(label)}</span>
      <span class="cred-value">${detailCell(value, opts)}</span></div>`);
  };

  add("Account", x.account_name);
  add("RID", x.rid);
  if (x.account_full_name) add("Full name", x.account_full_name);
  add("Scope", x.account_scope);
  if (x.account_control) add("Account control", x.account_control);
  if (x.account_disabled) add("Disabled", x.account_disabled);

  if (x.ntlm_hash) {
    // truncateAt is short on purpose: the whole value is one click away
    // and one click to the clipboard, and a hash does not need to sit
    // fully rendered on screen to be usable evidence.
    rows.push(`<div class="cred-field cred-hash"><span class="cred-label">NTLM hash</span>
      <span class="cred-value">${detailCell(x.ntlm_hash, { truncateAt: 8, revealLabel: "Reveal hash" })}</span></div>`);
    add("Hash status", "decoded");
    rows.push(`<p class="cred-note">${esc(x.ntlm_hash_meaning || "")}</p>`);
  } else {
    // WORDING MATTERS HERE. An encrypted hash is not a missing one.
    //
    // "not available" told an analyst the same thing for an account
    // with no password and for an account whose hash is sitting in the
    // evidence needing one more file to read. Those are different
    // findings and they lead to different next steps, so they get
    // different words -- and the encrypted cases say plainly that the
    // hash material EXISTS.
    const state = hashStateLabel(x);
    rows.push(`<div class="cred-field cred-hash"><span class="cred-label">NTLM hash</span>
      <span class="cred-value ${state.encrypted ? "cred-encrypted" : "cred-unavailable"}">${esc(state.value)}</span></div>`);
    add("Hash status", x.ntlm_hash_status || "unknown");
    rows.push(`<p class="cred-note">${esc(x.ntlm_hash_unavailable_reason || "")}</p>`);
  }

  // The account's own timestamps, each labelled with what it is. None of
  // them is this event's time -- the event has none.
  const times = [
    ["Last logon", x.last_logon],
    ["Password last set", x.password_last_set],
    ["Last incorrect password", x.last_incorrect_password],
    ["Account expires", x.account_expires],
  ].filter(([, v]) => v);
  if (times.length) {
    rows.push(`<div class="cred-times">` +
      times.map(([l, v]) => `<div class="cred-field"><span class="cred-label">${esc(l)}</span>
        <span class="cred-value">${esc(v)}</span></div>`).join("") +
      `</div>`);
  }

  // The boot key is the SECOND piece of evidence a decoded hash stands
  // on. Named on the event so provenance is complete: "decoded" without
  // saying decoded USING WHAT is half a record.
  if (x.boot_key_source) {
    add("Boot key source", x.boot_key_source + (x.boot_key_control_set ? ` (${x.boot_key_control_set})` : ""));
  } else if (x.boot_key_status && x.boot_key_status !== "derived") {
    add("Boot key source", "none available");
  }

  return `<div class="cred-panel">
    <h4>Windows local account &mdash; credential evidence</h4>
    ${rows.join("")}
    <p class="cred-note">${esc(x.evidence_meaning || "")}</p>
    <p class="cred-note">${esc(x.timestamp_basis || "")}</p>
  </div>`;
}

function cachedCredentialPanel(ev) {
  const x = (ev && ev.extra) || {};
  if (!ev || ev.event_type !== "cached_domain_logon") return "";

  const rows = [];
  const add = (label, value, opts) => {
    if (value === undefined || value === null || value === "") return;
    rows.push(`<div class="cred-field"><span class="cred-label">${esc(label)}</span>
      <span class="cred-value">${detailCell(value, opts)}</span></div>`);
  };

  add("Account", x.account_name || ev.user);
  add("Domain", x.dns_domain_name || x.domain_name);
  if (x.upn) add("UPN", x.upn);
  if (x.account_full_name) add("Full name", x.account_full_name);
  add("Cache slot", x.cache_slot);
  add("User RID", x.user_rid);
  if (x.privileged_groups) add("Privileged groups", x.privileged_groups);
  add("Iterations", x.iteration_count);

  if (x.dcc2_hash) {
    rows.push(`<div class="cred-field cred-hash"><span class="cred-label">DCC2 hash</span>
      <span class="cred-value">${detailCell(x.dcc2_hash, { truncateAt: 16, revealLabel: "Reveal hash" })}</span></div>`);
    add("Hash status", "decoded");
    rows.push(`<p class="cred-note">${esc(x.dcc2_hash_meaning || "")}</p>`);
  } else {
    rows.push(`<div class="cred-field cred-hash"><span class="cred-label">DCC2 hash</span>
      <span class="cred-value ${x.dcc2_hash_present_but_encrypted === "true" ? "cred-encrypted" : "cred-unavailable"}">${esc(x.dcc2_hash_status || "unavailable")}</span></div>`);
    rows.push(`<p class="cred-note">${esc(x.dcc2_hash_unavailable_reason || "")}</p>`);
  }

  if (x.boot_key_source) {
    add("Boot key source", x.boot_key_source + (x.boot_key_control_set ? ` (${x.boot_key_control_set})` : ""));
  }

  return `<div class="cred-panel">
    <h4>Windows SECURITY &mdash; cached domain logon (DCC2)</h4>
    ${rows.join("")}
    <p class="cred-note">${esc(x.evidence_meaning || "")}</p>
  </div>`;
}

function renderProvenanceText(prov) {
  const observedIn = (prov.observations || []).map((o) => collectionLabel(o.collection_id));
  const multi = observedIn.length > 1 ? " (independently observed via more than one source file)" : "";
  return (
    `event type: ${prov.event.event_type}\n` +
    `source file: ${prov.source_file.path}\n` +
    `parser: ${prov.source_file.parser}\n` +
    `source reference: ${prov.event.source_reference}\n` +
    `observed in: ${observedIn.join(", ")}${multi}\n\n` +
    `raw record:\n${prov.raw_evidence.raw}`
  );
}

// ---------------- Findings tab ----------------

// buildStatusIndex maps target_id -> AnalystStatus, from the flat list
// GET .../analyst-status returns -- the same client-side-join pattern
// buildEventFindingIndex etc. already use for other cross-references.
function buildStatusIndex(statuses) {
  if (!Array.isArray(statuses)) return null;
  const idx = {};
  statuses.forEach((a) => (idx[a.target_id] = a));
  return idx;
}

// fetchEventsById returns {id: event} for the events the ids name. The findings
// and correlations tabs used to download the whole timeline to look these up,
// which on a 363,000 event case was 482 MB for the browser and about 2 GB of
// memory on the server, every time the tab opened. This asks only for what is
// cited, in requests of at most 1000 ids, four at a time.
async function fetchEventsById(caseId, ids) {
  const unique = [...new Set((ids || []).filter(Boolean))];
  const CHUNK = 1000;
  const PARALLEL = 4;
  const chunks = [];
  for (let i = 0; i < unique.length; i += CHUNK) chunks.push(unique.slice(i, i + CHUNK));
  const byId = {};
  let next = 0;
  async function worker() {
    while (next < chunks.length) {
      const chunk = chunks[next++];
      const events = await api(`/cases/${caseId}/events/lookup`, {
        method: "POST",
        body: JSON.stringify({ ids: chunk }),
      });
      for (const e of events) byId[e.id] = e;
    }
  }
  await Promise.all(Array.from({ length: Math.min(PARALLEL, chunks.length) }, worker));
  return byId;
}

async function renderFindingsTab(content, caseId) {
  content.classList.add("case-review");
  content.innerHTML = `<p class="empty">Loading findings...</p>`;
  const [rawFindings, correlations, statuses] = await Promise.all([
    api(`/cases/${caseId}/findings`),
    api(`/cases/${caseId}/correlations`).catch(() => []),
    api(`/cases/${caseId}/analyst-status`).catch(() => null),
  ]);
  if (!content.isConnected) return;
  const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
  const confRank = { high: 3, medium: 2, low: 1 };
  const findings = [...rawFindings].sort((a, b) => {
    const sr = (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0);
    if (sr !== 0) return sr;
    const cr = (confRank[b.confidence] || 0) - (confRank[a.confidence] || 0);
    if (cr !== 0) return cr;
    return String(b.first_seen || "").localeCompare(String(a.first_seen || ""));
  });
  const statusIdx = buildStatusIndex(statuses);
  if (findings.length === 0) {
    content.innerHTML = `<p class="empty">No findings yet. Run analysis first.</p>`;
    return;
  }
  const eventsById = await fetchEventsById(caseId, findings.flatMap((f) => f.supporting_event_ids || []))
    .catch(() => ({}));
  if (!content.isConnected) return;
  const eventCorrIdx = buildEventCorrelationIndex(correlations);
  // Host/user/collection options come from the findings' own supporting
  // events -- the same join findingMatchesFilters uses to match on them,
  // so the offered options and the filter's behavior can't disagree.
  const ruleTitles = new Map(findings.map((f) => [f.detection_rule, f.title]));
  const supportingOf = (f) => (f.supporting_event_ids || []).map((id) => eventsById[id]).filter(Boolean);
  const supportingEvents = findings.flatMap(supportingOf);

  content.innerHTML = `
    <div class="row between"><h2 id="findings-heading">Findings (${findings.length})</h2></div>
    <div class="review-filters">${renderFilterBar("fd", {
      scope: caseId,
      search: "Search findings...",
      severity: true,
      confidence: true,
      host: filterOptions(supportingEvents.map((e) => e.host)),
      user: filterOptions(supportingEvents.map((e) => e.user)),
      technique: filterOptions(findings.flatMap((f) => f.attack_techniques || [])),
      rule: filterOptions(
        findings.map((f) => f.detection_rule),
        (id) => ruleTitles.get(id) || id
      ),
      collection: filterOptions(
        supportingEvents.map((e) => e.collection_id),
        (id) => collectionLabel(id)
      ),
      timeRange: true,
    })}</div>
    <div id="finding-cards"></div>
  `;
  pagerFor("fd", { scope: caseId, sizes: [10, 25, 50, 100], defaultSize: 10 });

  const rerender = () => renderFindingCards(caseId, findings, eventsById, eventCorrIdx, readFilterBar("fd"), statusIdx);
  wireFilterBar("fd", () => {
    resetPage("fd");
    rerender();
  });
  wirePager("fd", content, rerender);
  rerender();
}

// findingMatchesFilters resolves host/user/collection through the
// finding's own supporting events (a Finding has no host/user field of
// its own -- see model.Finding -- it's a property of the evidence it's
// backed by), exactly the same join renderFindingCards uses to display
// them on the card.
function findingMatchesFilters(f, filters, eventsById) {
  if (!selMatches(filters.severity, f.severity)) return false;
  if (!selMatches(filters.confidence, f.confidence)) return false;
  if (!selMatches(filters.rule, f.detection_rule)) return false;
  if (!selMatchesAny(filters.technique, f.attack_techniques)) return false;
  // A finding spans a time range, so a date filter is an OVERLAP test:
  // a finding is shown when any part of its first_seen..last_seen span
  // falls inside the selected window. Both bounds are inclusive.
  if (filters.from && new Date(f.last_seen) < filters.from) return false;
  if (filters.to && new Date(f.first_seen) > filters.to) return false;
  if (filters.q && !findingSearchHaystack(f).includes(filters.q)) return false;

  if (hasSel(filters.host) || hasSel(filters.user) || hasSel(filters.collection)) {
    const supporting = (f.supporting_event_ids || []).map((id) => eventsById[id]).filter(Boolean);
    if (hasSel(filters.host) && !supporting.some((e) => selMatches(filters.host, e.host))) return false;
    if (hasSel(filters.user) && !supporting.some((e) => selMatches(filters.user, e.user))) return false;
    if (hasSel(filters.collection) && !supporting.some((e) => selMatches(filters.collection, e.collection_id))) return false;
  }
  return true;
}

// findingEntities returns the distinct hosts/users among a finding's
// supporting events, for the card's Host/User summary line -- "insufficient
// evidence" is shown (never a blank) if no supporting event resolved.
function findingEntities(f, eventsById) {
  const supporting = (f.supporting_event_ids || []).map((id) => eventsById[id]).filter(Boolean);
  const hosts = Array.from(new Set(supporting.map((e) => e.host).filter(Boolean)));
  const users = Array.from(new Set(supporting.map((e) => e.user).filter(Boolean)));
  return { hosts, users };
}

// integrityHashCell renders the SHA-512 of the original evidence object.
//
// A 128-character hash is unreadable inline, so it is shown truncated
// with the FULL value available three ways: the title attribute, the
// copy button, and expansion. Truncation is display-only -- what gets
// copied is always the complete digest, because a partially-copied hash
// is worse than no hash at all.
function integrityHashCell(hash) {
  if (!hash) {
    return `<div class="mono small muted">Not recorded (collection predates integrity hashing)</div>`;
  }
  return `<div class="integrity-hash">
    <code class="hash-value" title="${esc(hash)}" data-full="${esc(hash)}">${esc(hash.slice(0, 32))}&hellip;</code>
    <button type="button" class="secondary small copy-hash" data-hash="${esc(hash)}"
            title="Copy the full SHA-512">Copy</button>
    <button type="button" class="secondary small expand-hash" title="Show the full value">Show full</button>
  </div>`;
}

// integrityTablePagerHost names the container the per-file integrity
// table is paged into, scoped per collection so two expanded collections
// page independently.
function integrityTablePagerHost(collectionID) {
  return `integrity-files-${collectionID}`;
}

// mountIntegrityTable pages the per-file integrity table from the server.
//
// The table lists EVERY file in the collection -- discovered as well as
// imported -- because its purpose is the recorded SHA-256 of each file,
// which exists whether or not the file was parsed. On a disk image that is
// tens of thousands of rows. The collection detail does not carry the file
// list (on a 45,618-file image it was 37.8 MB), so each page is requested
// from /evidence/{id}/files, which is the same paged endpoint the Evidence
// tab already uses.
function mountIntegrityTable(root, caseId, collectionID, total) {
  const host = root.querySelector(`#${CSS.escape(integrityTablePagerHost(collectionID))}`);
  if (!host || !total) return;

  const prefix = `intg${collectionID}`;
  pagerFor(prefix, { scope: collectionID, sizes: [10, 25, 50, 100, 250], defaultSize: 10 });

  // Only the newest page request may paint. A click made while an earlier
  // page is still loading must not be overwritten when that page arrives.
  let latest = 0;
  const render = async () => {
    const st = pagerStates.get(prefix);
    const ticket = ++latest;
    let res;
    try {
      res = await api(`/cases/${caseId}/evidence/${collectionID}/files?page=${st.page}&page_size=${st.pageSize}`);
    } catch (err) {
      if (ticket === latest) {
        host.innerHTML = `<p class="empty">Could not load this page of files: ${esc(err.message || String(err))}</p>`;
      }
      return;
    }
    if (ticket !== latest) return;
    st.page = res.page; // the server clamps an out-of-range page
    const items = res.items || [];
    const start = (res.page - 1) * res.page_size;
    const page = {
      items,
      page: res.page,
      pageSize: res.page_size,
      total: res.total,
      totalPages: res.total_pages,
      from: res.total === 0 ? 0 : start + 1,
      to: start + items.length,
    };
    host.innerHTML = `
      <div class="table-wrap"><table class="data-table">
        <thead><tr><th>Filename</th><th>SHA-256</th><th>Size</th><th>Discovered</th><th>Imported</th><th>Status</th><th>Events</th></tr></thead>
        <tbody>${page.items.map(integrityFileRow).join("")}</tbody>
      </table></div>
      ${renderPager(prefix, page, { noun: "files", label: "Per-file integrity pagination" })}`;
  };
  wirePager(prefix, host, render);
  render();
}

function integrityFileRow(sf) {
  return `<tr>
    <td class="mono small">${esc(sf.original_filename)}</td>
    <td class="mono small">${sha256Cell(sf, "Unknown")}</td>
    <td class="small">${fmtBytes(sf.size_bytes)}</td>
    <td class="small">${esc(fmtTime(sf.discovered_at))}</td>
    <td class="small">${sf.imported_at ? esc(fmtTime(sf.imported_at)) : "-"}</td>
    <td class="small">${esc(sf.import_status)} ${partialSourceBadge(sf.parse_coverage)}</td>
    <td class="small">${sf.event_count || "-"}</td>
  </tr>`;
}

// wireIntegrityHash makes the copy and expand controls work. Copying
// goes through the SAME copyText helper the Detail column uses, so
// there is one clipboard implementation to reason about and both
// controls behave identically over plain HTTP on a LAN -- which is
// exactly how Tracefall is normally reached.
//
// The hash keeps one extra step the Detail column does not need: if the
// clipboard is unreachable entirely, the digest is expanded in place
// and SELECTED, so Ctrl+C still yields the complete value. That is a
// fallback for a failure, not a claim of success -- the button says so.
function wireIntegrityHash(root) {
  root.querySelectorAll(".copy-hash").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const ok = await copyText(btn.dataset.hash);
      if (!ok) {
        // Rather than tell the investigator to press Ctrl+C with
        // nothing selected, expand the hash in place and select it.
        const code = setHashExpanded(btn.parentElement, true);
        const range = document.createRange();
        range.selectNodeContents(code);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
      const original = btn.textContent;
      btn.textContent = ok ? "Copied" : "Copy failed - press Ctrl+C";
      btn.classList.toggle("copy-ok", ok);
      btn.classList.toggle("copy-failed", !ok);
      setTimeout(() => {
        btn.textContent = original;
        btn.classList.remove("copy-ok", "copy-failed");
      }, 2000);
    });
  });
  root.querySelectorAll(".expand-hash").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const code = btn.parentElement.querySelector(".hash-value");
      setHashExpanded(btn.parentElement, code.textContent !== code.dataset.full);
    });
  });
}

// setHashExpanded is the SINGLE place the expanded/collapsed state of a
// hash is changed, because two controls can change it: the "Show full"
// toggle, and the copy fallback (which expands the value so it can be
// selected). When the fallback expanded the hash on its own, the toggle
// still read "Show full" while already showing the full value -- so
// clicking it collapsed the hash the investigator had just been told to
// press Ctrl+C on. Driving the text and the button label together makes
// that state impossible.
function setHashExpanded(container, expanded) {
  const code = container.querySelector(".hash-value");
  const btn = container.querySelector(".expand-hash");
  const full = code.dataset.full;
  code.textContent = expanded ? full : full.slice(0, 32) + "\u2026";
  if (btn) btn.textContent = expanded ? "Show less" : "Show full";
  return code;
}

// ---------------- Provenance views (Phase 11) ----------------
//
// These answer "what evidence is this standing on?" by walking
// relationships that already existed -- finding -> supporting events ->
// source files -> collection -> evidence hash. Nothing here invents a
// link: an unresolved step is shown as unresolved.

async function mountFindingProvenance(detail, caseId, findingId) {
  const host = document.createElement("div");
  host.className = "provenance";
  host.innerHTML = `<h4>Evidence provenance</h4><p class="muted small">Loading provenance...</p>`;
  detail.appendChild(host);
  try {
    const p = await api(`/cases/${caseId}/findings/${findingId}/provenance`);
    host.innerHTML = `<h4>Evidence provenance</h4>${renderFindingProvenance(p)}`;
    wireIntegrityHash(host);
  } catch (e) {
    host.innerHTML = `<h4>Evidence provenance</h4>${errorBox(e)}`;
  }
}

function renderFindingProvenance(p) {
  // The gap between referenced and resolved events is itself
  // provenance: it means evidence this finding rests on has since been
  // deleted, which an analyst must not have to infer from a smaller
  // number than they expected.
  const missing = p.supporting_event_count - p.resolved_event_count;
  const eventLine =
    `${fmtCount(p.resolved_event_count)} supporting event(s)` +
    (missing > 0 ? ` <span class="prov-badge-deleted">${fmtCount(missing)} no longer present</span>` : "") +
    (p.timestampless_event_count
      ? ` <span class="muted small">&middot; ${fmtCount(p.timestampless_event_count)} with no timestamp</span>`
      : "");

  const files = p.source_files.length
    ? p.source_files
        .map(
          (f) => `<div class="prov-file">
            <span class="mono small ${f.deleted ? "prov-deleted" : ""}" title="${esc(f.path)}">${esc(f.original_filename || f.path)}</span>
            ${f.deleted ? `<span class="prov-badge-deleted">Deleted</span>` : ""}
            ${f.parser ? `<span class="muted small">${esc(f.parser)}</span>` : ""}
            ${partialSourceBadge(f.parse_coverage)}
            ${truncatedTail(f.parse_coverage) ? `<div class="muted small">${esc(partialTailText(f.parse_coverage))}</div>` : ""}
          </div>`
        )
        .join("")
    : `<span class="muted small">No source file could be resolved for this finding's events.</span>`;

  const collections = p.collections.length
    ? p.collections.map((c) => renderProvenanceCollection(c, true)).join("")
    : `<span class="muted small">No evidence collection could be resolved.</span>`;

  return `
    <div class="prov-chain">
      <div class="prov-step">
        <div class="prov-label">Finding</div>
        <div class="prov-value">${esc(p.title)} <span class="muted small mono">${esc(p.rule_id)}</span></div>
      </div>
      <div class="prov-step">
        <div class="prov-label">Supporting events</div>
        <div class="prov-value">${eventLine}</div>
      </div>
      <div class="prov-step">
        <div class="prov-label">Source files (${fmtCount(p.source_files.length)})</div>
        <div class="prov-value">${files}</div>
      </div>
      <div class="prov-step">
        <div class="prov-label">Evidence</div>
        <div class="prov-value">${collections}</div>
      </div>
      <div class="prov-step">
        <div class="prov-label">Produced by</div>
        <div class="prov-value">${renderAnalysisRunRef(p)}</div>
      </div>
    </div>`;
}

// renderAnalysisRunRef states which analysis produced a finding, or says
// plainly that the finding predates run tracking. It never invents a
// run: "legacy" is the correct answer, not a placeholder id.
function renderAnalysisRunRef(p) {
  if (!p.analysis_run_available || !p.analysis_run) {
    return `<span class="prov-badge-legacy">Legacy</span> <span class="muted small">This finding predates analysis-run tracking, so the run that produced it was never recorded.</span>`;
  }
  const r = p.analysis_run;
  return `<span class="mono small">${esc(r.analysis_run_id)}</span>
    <div class="muted small">${esc(fmtTime(r.completed_at || r.started_at))}${r.tool_version ? " &middot; " + esc(r.tool_version) : ""}</div>`;
}

// evidenceDisplayName names an evidence object for a provenance chain.
//
// For an upload this is the filename. For a local-path collection
// Collection.OriginalFilename is the absolute path the ANALYST typed,
// which Tracefall has always displayed verbatim in the evidence list --
// but a full server path is noise in a provenance chain and unreadable
// at narrow widths, so the chain shows the last segment with the whole
// value on hover. Nothing is hidden that the evidence list does not
// already show in full.
function evidenceDisplayName(c) {
  const raw = c.original_filename || "";
  if (!raw) return collectionLabel(c.collection_id);
  const parts = raw.split(/[\\/]/).filter(Boolean);
  return parts.length ? parts[parts.length - 1] : raw;
}

function renderProvenanceCollection(c, showLabel = false) {
  return `<div class="prov-collection">
    <div class="small" title="${esc(c.original_filename || "")}">${showLabel && c.original_filename ? collectionBadge(c.collection_id) + " " : ""}${esc(evidenceDisplayName(c))}
      <span class="muted small">&middot; ${esc(SOURCE_TYPE_LABELS[c.source_type] || c.source_type)}</span></div>
    <div class="muted small">Imported ${esc(fmtTime(c.imported_at))}</div>
    ${
      c.integrity_recorded
        ? `<div class="muted small" style="margin-top:4px">Evidence integrity (SHA-512)</div>${integrityHashCell(c.integrity_sha512)}`
        : `<div class="muted small">${esc(LEGACY_UNAVAILABLE)}: no integrity digest was recorded for this collection.</div>`
    }
  </div>`;
}

// toggleSourceFileProvenance shows what one source file produced.
//
// The counts come from the server, which derives them by counting real
// relationships at read time. They are deliberately NOT read from a
// stored counter: a counter drifts from the truth after evidence
// deletion or re-analysis, and a provenance figure that can be wrong is
// worse than one that costs a query.
async function toggleSourceFileProvenance(caseId, btn) {
  const host = btn.closest(".evidence-file-row").querySelector(".evidence-file-provenance");
  if (!host.hidden) {
    host.hidden = true;
    btn.setAttribute("aria-expanded", "false");
    btn.textContent = "Provenance";
    return;
  }
  host.hidden = false;
  btn.setAttribute("aria-expanded", "true");
  btn.textContent = "Hide";
  if (host.dataset.loaded) return;

  host.innerHTML = `<p class="muted small">Loading provenance...</p>`;
  try {
    const p = await api(`/cases/${caseId}/sources/${btn.dataset.id}/provenance`);
    host.innerHTML = renderSourceFileProvenance(p);
    host.dataset.loaded = "1";
    wireIntegrityHash(host);
  } catch (e) {
    host.innerHTML = errorBox(e);
  }
}

function renderSourceFileProvenance(p) {
  const sf = p.source_file;
  const row = (label, value) =>
    value ? `<div class="prov-step"><div class="prov-label">${label}</div><div class="prov-value">${value}</div></div>` : "";

  return `<div class="prov-chain">
    ${row("File", `<span class="mono small ${sf.deleted ? "prov-deleted" : ""}">${esc(sf.original_filename)}</span>
       ${sf.deleted ? `<span class="prov-badge-deleted">Deleted</span>` : ""}`)}
    ${row("Path in evidence", `<span class="mono small">${esc(sf.path)}</span>`)}
    ${row("Artifact type", esc(artifactLabel(sf.artifact_type)))}
    ${row("Parser", sf.parser ? `<span class="mono small">${esc(sf.parser)}</span>` : `<span class="muted small">${esc(LEGACY_UNAVAILABLE)}</span>`)}
    ${row("Status", esc(SOURCE_FILE_STATUS_LABELS[sf.import_status] || sf.import_status) + " " + partialSourceBadge(sf.parse_coverage))}
    ${row("Parser coverage", esc(parseCoverageText(sf.parse_coverage) + (["ntfs_mft", "ntfs_usnjrnl", "ntfs_logfile"].includes(sf.artifact_type) && !sf.parse_coverage?.ntfs ? "; NTFS coverage detail: not recorded" + (sf.import_status === "failed" ? "; this source produced no events, which is not evidence of no activity" : "") : "")))}
    ${row("Imported", sf.imported_at ? esc(fmtTime(sf.imported_at)) : `<span class="muted small">Not recorded</span>`)}
    ${sf.deleted ? row("Deleted", esc(fmtTime(sf.deleted_at))) : ""}
    ${row("File hash (SHA-256)", sf.sha256 ? `<span class="mono small">${esc(sf.sha256)}</span>` : `<span class="muted small">Not recorded</span>`)}
    ${row("Produced", `Used by <strong>${fmtCount(p.event_count)}</strong> event(s) &middot; contributed to <strong>${fmtCount(p.finding_count)}</strong> finding(s)
       ${noEventNote(sf, p.event_count)}`)}
    ${p.collection ? row("Evidence", renderProvenanceCollection(p.collection)) : ""}
  </div>
  ${renderSourceFileRecords(p)}`;
}

// noEventNote explains a successfully imported file that contributed no
// timeline events, so "0 event(s)" is never read as a silent failure.
// A file that FAILED carries the parse-error status instead, and says so
// on its own row -- this note is only for the honest case where the
// artifact genuinely records nothing datable (an NTFS $LogFile, a
// Chromium Simple Cache entry, whose format holds no timestamp). The
// evidence itself is still stored and still hashed; what it lacks is a
// point on a clock.
function parseCoverageText(c) {
  if (!c) return "Coverage not recorded";
  // Mirror model.ParseCoverage.Measured, not object presence. Historical bare
  // {} is a recorded zero; metadata-only objects are not measurements. Keep
  // this explicit field list in parity with TestUI_ParseCoverageMeasuredParity.
  const measured = c.emitted_events != null ||
    ["records_read", "mapped", "unmapped", "undated", "records_failed", "chunks_read", "chunks_failed", "unlisted_records"].some(k => (c[k] ?? 0) !== 0) ||
    c.limit_reached === true || (c.by_event || []).length > 0 || (c.tables || []).length > 0 || (c.tables_unlisted ?? 0) !== 0 || c.ntfs != null ||
    (!c.companion_of && c.hive_replay == null && !(c.notes || []).length);
  const tail = partialTailText(c);
  let text = measured ? `read=${c.records_read ?? 0} mapped=${c.mapped ?? 0} unmapped=${c.unmapped ?? 0} undated=${c.undated ?? 0} records_failed=${c.records_failed ?? 0} chunks_failed=${c.chunks_failed ?? 0} capped=${!!c.limit_reached}` : tail ? "" : "Coverage not recorded";
  const add = (s) => { text += (text ? "; " : "") + s; };
  // The parser's own tail sentence says exactly what the leading claim says;
  // printing both makes the caveat look like two separate findings.
  const tailNote = tail ? tailSummaryNote(truncatedTail(c)) : "";
  const notes = (c.notes || []).filter((n) => n !== tailNote);
  if (notes.length) add(notes.join("; "));
  if (c.ntfs) {
    // Mirror model.ParseCoverage.NtfsSummary (kept in parity by TestUI_NtfsSummaryParity).
    const n = c.ntfs, N = v => v ?? 0;
    const label = { mft: "$MFT", usn: "$UsnJrnl:$J", logfile: "$LogFile" }[n.source] || "NTFS source";
    const why = { not_a_usn_journal: "the file is not a USN change journal ($UsnJrnl:$J): no structurally valid journal record was found",
      not_an_mft: "the file is not an $MFT: no coherent FILE record was found",
      not_a_logfile: "the file is not an NTFS $LogFile: no coherent restart page was found",
      corrupt: "the structure is damaged and was refused rather than guessed at",
      unsupported_version: "the record version is not decoded by this build",
      limit: "a safety limit was reached", other: "the parser stopped with an error" };
    const emitted = c.emitted_events != null ? c.emitted_events : N(c.mapped);
    const parts = [];
    if (n.failed) {
      let t = `${label}: FAILED, this source produced no events; it is not evidence of no activity`;
      if (why[n.failure_class]) { t += ` (${why[n.failure_class]}`; if (n.failure_offset != null) t += `; at offset ${n.failure_offset}`; t += ")"; }
      parts.push(t);
    }
    if (n.source === "logfile") {
      parts.push(`${label}: ${N(n.log_records)} log records decoded, ${N(n.log_records_retained)} kept as detail; log records carry no timestamp, so this is transaction metadata and not a timeline (${emitted} events)`);
    } else {
      parts.push(`${label}: ${N(c.records_read)} records read, ${N(c.mapped)} mapped, ${N(c.unmapped)} unmapped, ${emitted} events emitted`);
      const w = [];
      const add = (k, t) => { if (N(k) > 0) w.push(`${k} ${t}`); };
      add(n.unmapped_non_base, "extension (non-base) records, which belong to a base record");
      add(n.unmapped_no_name, "without a file name");
      add(n.unmapped_no_time, "without a standard-information time");
      add(n.unmapped_undated, "without a usable timestamp");
      add(n.unmapped_unsupported_version, "of a record version not decoded");
      if (w.length) parts.push("unmapped because: " + w.join("; "));
      if (N(n.zero_slots) > 0) parts.push(`${n.zero_slots} empty slots were skipped and are not counted as records`);
      if (N(n.free_mapped) > 0) parts.push(`${n.free_mapped} mapped records are marked free (not in use); they are emitted labelled as free, and a free record is not a deletion time`);
      if (N(n.attribute_list_records) > 0) parts.push(`${n.attribute_list_records} records with an attribute list, whose names and sizes may be incomplete`);
    }
    if (N(n.non_record_bytes) > 0) {
      let t = `${n.non_record_bytes} bytes were not decoded as journal records`;
      if (n.first_non_record_offset != null) t += ` (first at offset ${n.first_non_record_offset})`;
      parts.push(t + "; source coverage is not complete");
    }
    if (c.limit_reached) parts.push("reading stopped at a safety limit; the rest of the source was not read");
    add(parts.join("; "));
  }
  if (measured && ((c.tables || []).length || c.tables_unlisted)) {
    // Table census of a database source (SRUM): mirror model.ParseCoverage.TableSummary.
    const tl = c.tables || [], total = tl.length + (c.tables_unlisted || 0);
    add(`table census: ${total} ${total === 1 ? "table" : "tables"}, ${tl.filter(t => t.interpreted).length} interpreted, ${tl.filter(t => !t.interpreted).reduce((a, t) => a + (t.rows || 0), 0)} rows not interpreted`);
    if (c.tables_unlisted) add(`${c.tables_unlisted} more tables not listed, so these counts are lower bounds`);
    if (c.database_state) add("database state: " + c.database_state);
  }
  if (c.hive_replay) {
    add("hive transaction logs: " + c.hive_replay.state);
    if ((c.hive_replay.logs_applied || []).length) add("logs applied: " + c.hive_replay.logs_applied.length);
    for (const companion of c.hive_replay.companions || []) add(`companion ${companion.path}: ${companion.status}`);
  }
  if (c.companion_of) add("companion of " + c.companion_of);
  // The truncation claim leads, so a partial source can never be read as a
  // complete one; everything else it measured follows.
  if (tail) text = text ? tail + "; " + text : tail;
  return text;
}

// The truncation helpers follow parseCoverageText as const arrows rather than
// function declarations ON PURPOSE: the standalone UI harnesses extract one
// function by text up to the next "function" line, so this keeps the claim
// sentence, its validation and its badge in one extractable unit. They are
// initialised at load time, before any renderer can call them.
//
// truncatedTail returns the parser's explicit truncated-tail claim, but only
// while every number in it is a non-negative safe integer. A claim the UI
// cannot read is never rendered as a confident "partial" marker, and never
// silently turned into a "complete" one either.
const truncatedTail = (c) => {
  const t = c && c.truncated_tail;
  if (!t || typeof t !== "object") return null;
  const records = t.records, start = t.start_offset, unread = t.bytes_unread;
  if (![records, start, unread].every(Number.isSafeInteger)) return null;
  if (records < 0 || start < 0 || unread < 1) return null;
  return { records, start, unread };
};

// partialTailText states the claim as one sentence, or "" when there is no
// claim. The sentence LEADS the coverage text: a file whose last record was
// cut short must not read as a complete source before an investigator
// reaches the thirtieth note.
const partialTailText = (c) => {
  const t = truncatedTail(c);
  if (!t) return "";
  return `PARTIAL: ${t.records} records imported; the final record was cut short at byte offset ${t.start}; ${t.unread} bytes were not read. The bytes that were read are valid; absence of activity in the unread bytes is not evidence of absence.`;
};

// tailSummaryNote is the sentence parsers have historically appended to
// ParseCoverage.Notes for this same claim (model.ParseCoverage.TailSummary).
// When the coverage text opens with the claim, repeating it at the end is
// noise, so exactly that note is dropped -- no other note is touched.
const tailSummaryNote = (t) =>
  `partial: ${t.records} records imported; the final record was cut short at byte offset ${t.start}, so ${t.unread} bytes of the file were not read`;

// partialSourceBadge is an ADDITIVE marker for a partially read source. It
// never replaces the raw import_status: "imported" still means the complete
// records were imported, and this badge says the tail was not read.
const partialSourceBadge = (c) => {
  if (!truncatedTail(c)) return "";
  return `<span class="badge partial" title="Partially read: the final record was cut short, so the end of the file was not read. Absence of activity there is not evidence of absence.">partial</span>`;
};

function noEventNote(sf, eventCount) {
  if (eventCount !== 0 || sf.import_status !== "imported") return "";
  if (sf.parse_coverage) return `<div class="muted small">Parsed successfully; ${esc(parseCoverageText(sf.parse_coverage))}. No normalized events were produced. Unmapped records were not analyzed; this is not evidence of no activity.</div>`;
  return `<div class="muted small" style="margin-top:4px">Parsed successfully. No normalized events were produced. Coverage was not recorded; inspect the source and any structured records before concluding that no activity occurred.</div>`;
}

// renderSourceFileRecords shows what a file parsed to when it produced
// records with NO event.
//
// A record attached to an event is already reachable by opening that
// event. A record with none -- an NTFS $LogFile's transaction metadata,
// a browser-cache container, a Recycle Bin $R file's recovered content
// and hash -- had nowhere to be seen, so a real forensic record was
// stored and never shown. Rendered only in that case, so a file with
// events is not given a second, redundant copy of what its rows already
// say.
function renderSourceFileRecords(p) {
  const records = p.raw_evidence || [];
  if (!records.length || p.event_count > 0) return "";
  return `
    <details class="prov-records">
      <summary class="muted small" style="cursor:pointer">
        Parsed record${records.length === 1 ? "" : "s"} (${fmtCount(records.length)})${
          p.raw_evidence_truncated ? " -- showing the first " + fmtCount(records.length) : ""
        }
      </summary>
      ${records
        .map(
          (r) => `<div class="prov-record">
            <div class="muted small mono">${esc(r.source_reference || "")}</div>
            <div class="evidence-box">${esc(prettyJSON(r.raw))}</div>
          </div>`
        )
        .join("")}
    </details>`;
}

// prettyJSON re-indents a stored record for reading, and returns it
// untouched when it is not JSON -- a raw CSV line is evidence too.
function prettyJSON(raw) {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

// LEGACY_UNAVAILABLE is the one wording used everywhere a record
// predates the provenance being captured, so the distinction between
// "unknown" and "absent" reads the same on every screen.
const LEGACY_UNAVAILABLE = "Legacy - provenance unavailable";

// renderDeleteCollectionControl offers collection-level deletion.
//
// Hidden entirely when the case's evidence is locked. That is a
// convenience, not the control: the server refuses the request on a
// contained or closed case regardless of what the page renders.
function renderDeleteCollectionControl(cd) {
  if (!lifecycleState.evidenceMutable) return "";
  return `
    <div class="collection-danger">
      <button type="button" class="danger small delete-collection-btn"
              data-collection="${esc(cd.collection_id)}">Delete collection</button>
      <span class="muted small">Removes this collection and everything discovered inside it.</span>
    </div>`;
}

// wireDeleteCollection confirms, then deletes.
//
// The confirmation states what will actually go -- the collection's
// name, what it holds, and the consequence for the analysis -- because
// this is the most destructive action in the application and a generic
// "are you sure?" gives an analyst nothing to check their intent
// against.
function wireDeleteCollection(caseId, cd, root) {
  const btn = root.querySelector(".delete-collection-btn");
  if (!btn) return;

  btn.addEventListener("click", async (e) => {
    e.stopPropagation(); // never toggle the card open/closed

    const name = cd.original_filename || collectionLabel(cd.collection_id);
    // The same modal and the same warning as deleting individual files:
    // deleting a collection IS deleting evidence, and the consequence
    // for the analysis is identical.
    const ok = await confirmDestructive({
      title: "Delete Evidence?",
      message: EVIDENCE_DELETION_WARNING,
      details:
        `Collection "${name}" (${SOURCE_TYPE_LABELS[cd.source_type] || cd.source_type}): ` +
        `${fmtCount(cd.file_count)} discovered file(s), ${fmtCount(cd.imported_file_count)} imported, ` +
        `${fmtCount(cd.parsed_event_count)} event(s) parsed. Events also observed in another ` +
        `collection are kept and re-attributed to that collection.`,
      confirmLabel: "Delete Evidence",
    });
    if (!ok) return;

    // Deletion is SYNCHRONOUS: the request returns only once every row
    // and the collection's directory are gone, so "Deleting..." is held
    // until the response arrives and nothing here claims completion
    // early. A pending collection of several thousand discovered files
    // is the slow case -- every one of them is a catalog row.
    const original = btn.textContent;
    const host = root.querySelector(".collection-danger");
    const previousError = host ? host.querySelector(".error-box") : null;
    if (previousError) previousError.remove(); // don't stack failures

    btn.disabled = true;
    btn.textContent = "Deleting...";

    let deleted = false;
    try {
      await api(`/cases/${caseId}/collections/${cd.collection_id}`, { method: "DELETE" });
      deleted = true;
    } catch (err) {
      if (host) host.insertAdjacentHTML("beforeend", errorBox(err));
    } finally {
      // Restored on BOTH paths, and in a finally so it cannot be skipped.
      //
      // On success the card is about to be replaced by the re-render, so
      // this is invisible. It is here for the case that is not: if the
      // response arrives and anything afterwards throws -- a failed
      // re-render, a transport error surfacing late -- the control would
      // otherwise sit on "Deleting..." for the rest of the session,
      // looking like a deletion that never finished when in fact it had.
      btn.disabled = false;
      btn.textContent = original;
    }

    if (deleted) {
      // A full re-render is right here: the collection is gone, so its
      // card, the case counters and the stale-analysis banner all have
      // to be rebuilt from the server's new answer rather than patched.
      renderedCaseId = null;
      route();
    }
  });
}

// ---------------- Integrity verification (Phase 11) ----------------
//
// Phase 10A RECORDED a SHA-512 of each collection's original evidence.
// This is where an investigator re-checks it: has the evidence changed
// since Tracefall first saw it?
//
// The recorded digest is a historical fact and is never rewritten by a
// check. What the panel shows is a comparison, and it distinguishes
// three outcomes rather than two -- verified, mismatch, and "could not
// be checked" -- because not knowing is not the same as knowing the
// evidence changed.

function renderIntegrityVerifyPanel(caseId, cd) {
  if (!cd.integrity_sha512) {
    // Nothing to verify against. Say why, rather than offering a button
    // that could only ever report a non-answer.
    return `<div class="integrity-verify">
      <p class="muted small">Integrity verification is unavailable for this collection: it was ingested before Tracefall recorded integrity digests, so there is no original digest to compare against.</p>
    </div>`;
  }
  return `<div class="integrity-verify">
    <button type="button" class="secondary small verify-integrity-btn"
            aria-describedby="verify-result-${esc(cd.collection_id)}">Verify Integrity</button>
    <div class="verify-result" id="verify-result-${esc(cd.collection_id)}" role="status" aria-live="polite"></div>
  </div>`;
}

function wireIntegrityVerify(caseId, collectionId, root) {
  const btn = root.querySelector(".verify-integrity-btn");
  if (!btn) return;
  const result = root.querySelector(".verify-result");

  btn.addEventListener("click", async (e) => {
    // The panel lives inside the collection card, whose own click
    // handler toggles the card open/closed.
    e.stopPropagation();
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Verifying...";
    // Real work, not a fake bar: re-hashing a large evidence object
    // genuinely takes time, and the honest thing to show is that it is
    // in progress, not an invented percentage.
    result.innerHTML = `<p class="muted small">Recomputing SHA-512 over the original evidence...</p>`;
    try {
      const res = await api(`/cases/${caseId}/evidence/${collectionId}/verify-integrity`, { method: "POST" });
      result.innerHTML = renderIntegrityResult(res);
      wireIntegrityHash(result);
    } catch (err) {
      result.innerHTML = errorBox(err);
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
  });
}

// renderIntegrityResult states the outcome in words first, then the
// evidence for it.
//
// The status is carried by text and an icon, never by colour alone --
// a red/green swap would be the only signal for a reader who cannot
// distinguish them, on a result that matters.
function renderIntegrityResult(res) {
  const when = `<div class="muted small">Checked ${esc(fmtTime(res.verified_at))} &middot; ${esc(res.tool_version || "")}${
    res.duration_ms ? ` &middot; ${fmtCount(res.duration_ms)} ms` : ""
  }</div>`;

  if (res.status === "verified") {
    return `<div class="verify-box verify-ok">
      <div class="verify-head"><span aria-hidden="true">&#10003;</span> <strong>INTEGRITY VERIFIED</strong></div>
      <div class="small">The evidence hashes exactly as it did when Tracefall received it.</div>
      <div class="muted small">Covered: ${esc(res.evidence_kind || "evidence")}</div>
      ${integrityHashCell(res.recorded_sha512)}
      ${when}
    </div>`;
  }
  if (res.status === "mismatch") {
    return `<div class="verify-box verify-bad">
      <div class="verify-head"><span aria-hidden="true">&#9888;</span> <strong>INTEGRITY MISMATCH</strong></div>
      <div class="small">The evidence does not hash as it did when Tracefall received it. It has changed on disk since ingestion.</div>
      <div class="muted small">Covered: ${esc(res.evidence_kind || "evidence")}</div>
      <div class="verify-digest">
        <div class="muted small">Recorded at ingestion</div>
        ${integrityHashCell(res.recorded_sha512)}
      </div>
      <div class="verify-digest">
        <div class="muted small">Computed now</div>
        ${integrityHashCell(res.computed_sha512)}
      </div>
      ${when}
    </div>`;
  }
  return `<div class="verify-box verify-unknown">
    <div class="verify-head"><span aria-hidden="true">&#9432;</span> <strong>NOT VERIFIED</strong></div>
    <div class="small">${esc(res.reason || "This collection's integrity could not be checked.")}</div>
    ${res.recorded_sha512 ? `<div class="verify-digest"><div class="muted small">Recorded at ingestion (unchanged)</div>${integrityHashCell(res.recorded_sha512)}</div>` : ""}
    ${when}
  </div>`;
}

// renderSeverityExplanation answers "why is this finding this severe?".
//
// Every statement it shows is generated by the server from either the
// producing rule's declared reasoning or facts counted from this
// finding's own supporting events (see internal/api/explain.go). The UI
// adds no judgement of its own -- if a factor is not in the data, it is
// not displayed.
function renderSeverityExplanation(x) {
  if (!x || !Array.isArray(x.factors) || x.factors.length === 0) return "";

  const rows = x.factors
    .map(
      (f) => `<div class="why-factor why-${esc(f.kind)}">
                <div class="why-label">${esc(f.label)}</div>
                <div class="why-detail small">${esc(f.detail)}</div>
              </div>`
    )
    .join("");

  return `
    <div class="why-panel" role="group" aria-label="Engine rationale">
      <div class="why-head">
        <span class="why-title">Why this severity?</span>
        ${severityBadge(x.severity)}
        ${confBadge(x.confidence)}
        ${x.escalated ? `<span class="badge conf why-escalated">raised above rule baseline</span>` : ""}
      </div>
      <div class="why-factors">${rows}</div>
      ${
        x.rule
          ? `<p class="muted small why-rule-note">Rule <span class="mono">${esc(x.rule.rule_id)}</span> assigns
               ${esc(x.rule.base_severity)} severity at minimum${
              x.rule.max_severity !== x.rule.base_severity ? `, up to ${esc(x.rule.max_severity)}` : ""
            }. Severity is set by the detection rule from the evidence, not scored or configurable.</p>`
          : ""
      }
    </div>`;
}

function renderFindingCards(caseId, findings, eventsById, eventCorrIdx, filters, statusIdx, prefix = "fd") {
  const container = document.getElementById("finding-cards");
  const heading = document.getElementById("findings-heading");
  const filtered = findings.filter((f) => findingMatchesFilters(f, filters, eventsById));
  heading.textContent = `Findings (${filtered.length} of ${findings.length})`;
  container.innerHTML = "";
  if (filtered.length === 0) {
    container.innerHTML = `<p class="empty">No findings match the current filters.</p>`;
    return;
  }

  preparePendingFindingPage(caseId, filtered);
  const page = paginate(prefix, filtered);
  page.items.forEach((f) => {
    const detailId = `finding-detail-${++cellIdCounter}`;

    const { hosts, users } = findingEntities(f, eventsById);
    const entityLine = hosts.length || users.length ? `${hosts.length ? "Host: " + esc(hosts.join(", ")) : ""}${hosts.length && users.length ? " &middot; " : ""}${users.length ? "User: " + esc(users.join(", ")) : ""}` : `<span class="muted">insufficient evidence for host/user</span>`;

    // Correlation/activity-chain cross-reference: any correlation that
    // shares at least one supporting event with this finding.
    const relatedCorrIds = new Set();
    const relatedCorrs = [];
    (f.supporting_event_ids || []).forEach((eid) => {
      (eventCorrIdx[eid] || []).forEach((c) => {
        if (!relatedCorrIds.has(c.correlation_id)) {
          relatedCorrIds.add(c.correlation_id);
          relatedCorrs.push(c);
        }
      });
    });
    const corrLine = relatedCorrs.length
      ? `<div class="muted small">Part of: ${relatedCorrs.map((c) => `<span class="badge conf">${esc(CORR_LABELS[c.correlation_type] || c.correlation_type)}</span>`).join(" ")}</div>`
      : "";

    const card = h(`
      <div class="finding-card" data-finding-id="${esc(f.finding_id)}">
        <div class="finding-summary">
          <div class="row review-ratings">
            <span class="review-label">Engine</span>${severityBadge(f.severity)} ${confBadge(f.confidence)}
            <span class="muted small mono">${esc(f.detection_rule)}</span>
          </div>
          <h3 class="finding-title">${esc(f.title)}</h3>
          <div class="finding-desc">${detailCell(f.description, { truncateAt: 280, revealLabel: "Show more" })}</div>
          <div class="row finding-context"><span class="muted small">${entityLine}</span>${techChips(f.attack_techniques)}</div>
          <div class="muted small">${esc(fmtTime(f.first_seen) === NO_TIMESTAMP_LABEL && fmtTime(f.last_seen) === NO_TIMESTAMP_LABEL ? "Undated static snapshot" : `${fmtTime(f.first_seen)} → ${fmtTime(f.last_seen)}`)} &middot; ${f.supporting_event_ids.length} supporting event(s)</div>
          <div class="row between finding-links">
            <button type="button" class="secondary small finding-toggle" aria-controls="${detailId}" aria-expanded="false" aria-label="Reason and evidence: ${esc(f.title)}">Reason &amp; evidence</button>
            ${corrLine}
          </div>
        </div>
        <div class="finding-assessment-slot"></div>
        <div class="finding-detail" id="${detailId}" data-id="${esc(f.finding_id)}"></div>
      </div>
    `);
    card.querySelector(".finding-assessment-slot").appendChild(renderStatusControl(caseId, "finding", f.finding_id, statusIdx));
    card.querySelector(".finding-summary").addEventListener("click", (ev) => {
      if (ev.target.closest(".detail-toggle-btn, .detail-copy-btn")) return;
      toggleFindingDetail(card, caseId, f.finding_id);
    });
    wireDetailCells(card);
    container.appendChild(card);
  });

  container.insertAdjacentHTML("beforeend",
    renderPager(prefix, page, { noun: "findings", label: "Findings pagination" }));
  applyPendingFindingJump(caseId, container);
}

async function toggleFindingDetail(card, caseId, findingId) {
  const detail = card.querySelector(".finding-detail");
  const open = detail.classList.contains("open");
  card.querySelector(".finding-toggle").setAttribute("aria-expanded", String(!open));
  if (open) {
    detail.classList.remove("open");
    return;
  }
  detail.classList.add("open");
  if (detail.dataset.loaded || detail.hasAttribute("aria-busy")) return;
  detail.setAttribute("aria-busy", "true");
  detail.innerHTML = `<p class="empty">Loading evidence...</p>`;
  try {
    const fd = await api(`/cases/${caseId}/findings/${findingId}`);
    detail.innerHTML = `
      ${renderSeverityExplanation(fd.severity_explanation)}
      <h3>Supporting evidence</h3>
      <div class="table-wrap" role="region" aria-label="Supporting events" tabindex="0"><table class="data-table">
        <thead><tr><th>Time</th><th>Record</th><th>Type</th><th>Process</th><th>Detail</th><th>Source</th><th>Collection</th></tr></thead>
        <tbody>
          ${fd.supporting_event_details
            .map(
              (e) => `<tr>
                <td class="mono small">${esc(fmtTime(e.timestamp))}</td>
                <td><button type="button" class="secondary small view-raw-btn" data-event="${esc(e.id)}" aria-expanded="false">Raw record</button></td>
                <td>${esc(eventTypeLabel(e.event_type))}${memoryProvenanceBadges(e)}</td>
                <td class="mono small">${esc(e.process_name)}</td>
                <td class="mono small detail-td">${detailCell(eventDetailValue(e))}</td>
                <td class="small">${esc(artifactLabel(e.artifact_type))}</td>
                <td class="small">${collectionBadge(e.collection_id)}</td>
              </tr>
              <tr class="raw-row" data-for="${esc(e.id)}" style="display:none"><td colspan="7"><div class="evidence-box"></div></td></tr>`
            )
            .join("")}
        </tbody>
      </table></div>
    `;
    detail.dataset.loaded = "1";
    wireDetailCells(detail);
    // Provenance is loaded separately and appended, so a provenance
    // failure can never blank the supporting-evidence table the analyst
    // came here to read.
    mountFindingProvenance(detail, caseId, findingId);
    detail.querySelectorAll(".view-raw-btn").forEach((btn) => {
      btn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const eventId = btn.dataset.event;
        const row = btn.closest("tr").nextElementSibling;
        const box = row.querySelector(".evidence-box");
        const showing = row.style.display !== "none";
        btn.setAttribute("aria-expanded", String(!showing));
        btn.textContent = showing ? "Raw record" : "Hide record";
        if (showing) {
          row.style.display = "none";
          return;
        }
        row.style.display = "table-row";
        await loadProvenanceInto(caseId, eventId, box);
      });
    });
  } catch (e) {
    detail.innerHTML = errorBox(e);
  } finally {
    detail.removeAttribute("aria-busy");
  }
}

// ---------------- Investigations (Phase 5) ----------------
//
// An Investigation groups related Findings/Correlations into one
// evidence-backed story (see internal/investigate) -- distinct from
// buildInvestigationSummary above, which is Phase 1's short deterministic
// paragraph on the case overview; naming collision is unfortunate but
// pre-existing, so functions below are named renderInvestigation* to stay
// clearly distinguishable at a glance.

const INVESTIGATION_CATEGORY_LABELS = {
  suspicious_execution: "Suspicious Execution",
  persistence: "Persistence",
  credential_attack: "Credential/Authentication Attack",
  suspicious_network: "Suspicious Network Activity",
  service_persistence: "Service-Based Persistence",
  script_based_attack: "Script-Based Attack",
  multi_stage_attack: "Multi-Stage Attack",
};

const SEVERITY_EMOJI = { critical: "\u{1F534}", high: "\u{1F7E0}", medium: "\u{1F7E1}", low: "\u{1F7E2}" };

// renderInvestigationList is the compact list used both on the case
// overview (top 5) and, unsliced, on the full Investigations tab --
// title, severity/confidence, time range, and event/finding/technique
// counts, per this phase's dashboard mockup. Each row links to
// renderInvestigationDetail.
function renderInvestigationList(caseId, investigations) {
  if (investigations.length === 0) {
    return `<p class="empty">No investigations yet -- run analysis first. Investigations are derived from Findings/Correlations, so they appear as soon as analysis produces any.</p>`;
  }
  return `<div class="investigation-list">
    ${investigations
      .map(
        (inv) => `
      <a class="investigation-row" href="#/cases/${caseId}/investigations/${esc(inv.investigation_id)}">
        <div class="row between">
          <div class="inv-row-head">
            <span>${SEVERITY_EMOJI[inv.severity] || ""}</span>
            ${severityBadge(inv.severity)}
            ${confBadge(inv.confidence)}
            <strong>${esc(inv.title)}</strong>
          </div>
          <span class="muted small mono">score ${inv.risk_score}</span>
        </div>
        <div class="muted small" style="margin-top:4px">
          ${esc(fmtTime(inv.start_time))} &rarr; ${esc(fmtTime(inv.end_time))}
          &middot; ${inv.event_ids.length} event(s) &middot; ${inv.finding_ids.length} finding(s)
          &middot; ${inv.attack_techniques.length} ATT&amp;CK technique(s)
          ${inv.hosts.length ? "&middot; " + esc(inv.hosts.join(", ")) : ""}
        </div>
      </a>`
      )
      .join("")}
  </div>`;
}

function sortInvestigationsForUI(list, mode = "risk") {
  const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
  const tsVal = (x) => {
    const t = x ? new Date(x).getTime() : NaN;
    return Number.isFinite(t) ? t : 0;
  };
  return [...(list || [])].sort((a, b) => {
    if (mode === "oldest") {
      const ta = tsVal(a.start_time), tb = tsVal(b.start_time);
      if (ta !== tb) return ta - tb;
    } else if (mode === "newest") {
      const ta = tsVal(a.start_time), tb = tsVal(b.start_time);
      if (ta !== tb) return tb - ta;
    } else {
      const sd = (b.risk_score ?? b.score ?? 0) - (a.risk_score ?? a.score ?? 0);
      if (sd !== 0) return sd;
      const sr = (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0);
      if (sr !== 0) return sr;
      const tb = tsVal(b.start_time), ta = tsVal(a.start_time);
      if (tb !== ta) return tb - ta;
    }
    return String(a.investigation_id || a.id || "").localeCompare(String(b.investigation_id || b.id || ""));
  });
}

async function renderInvestigationsTab(content, caseId) {
  content.classList.add("case-review");
  content.innerHTML = `<p class="empty">Loading investigations...</p>`;
  const rawInvestigations = await api(`/cases/${caseId}/investigations`);
  if (!content.isConnected) return;
  if (!rawInvestigations.length) {
    content.innerHTML = `<p class="empty">No investigations yet for this case.</p>`;
    return;
  }
  let sortMode = "risk";
  content.innerHTML = `
    <div class="row between">
      <h2 id="investigations-heading">Investigations (${rawInvestigations.length})</h2>
      <label class="small muted row" style="gap:6px">Sort
        <select id="investigations-sort" aria-label="Sort investigations">
          <option value="risk" selected>Highest risk</option>
          <option value="newest">Newest first</option>
          <option value="oldest">Oldest first</option>
        </select>
      </label>
    </div>
    <div class="review-filters">${renderFilterBar("iv", {
      scope: caseId,
      search: "Search investigations...",
      severity: true,
      confidence: true,
      technique: filterOptions(rawInvestigations.flatMap((i) => i.attack_techniques || [])),
    })}</div>
    <div id="investigations-body"></div>
  `;
  pagerFor("iv", { scope: caseId, sizes: [10, 25, 50, 100], defaultSize: 10 });

  const rerender = () => {
    if (!content.isConnected) return;
    const filters = readFilterBar("iv");
    const sorted = sortInvestigationsForUI(rawInvestigations, sortMode);
    const filtered = sorted.filter((inv) => {
      if (!selMatches(filters.severity, inv.severity)) return false;
      if (!selMatches(filters.confidence, inv.confidence)) return false;
      if (!selMatchesAny(filters.technique, inv.attack_techniques)) return false;
      if (filters.q && !investigationSearchHaystack(inv).includes(filters.q)) return false;
      return true;
    });
    const heading = content.querySelector("#investigations-heading");
    const body = content.querySelector("#investigations-body");
    if (!heading || !body) return;
    heading.textContent = `Investigations (${filtered.length} of ${rawInvestigations.length})`;
    // Only the current page reaches the DOM: a case can hold a thousand
    // investigations, and rendering them all is what makes the tab slow
    // to open and impossible to scan.
    const page = paginate("iv", filtered);
    body.innerHTML =
      filtered.length === 0
        ? `<p class="empty">No investigations match the current filters.</p>`
        : renderInvestigationList(caseId, page.items) + renderPager("iv", page, { noun: "investigations", label: "Investigations pagination" });
  };
  const sortSel = content.querySelector("#investigations-sort");
  if (sortSel) {
    sortSel.addEventListener("change", () => {
      sortMode = sortSel.value || "risk";
      resetPage("iv");
      rerender();
    });
  }
  // A filter change alters the result set, so page 7 of the old result
  // is meaningless against the new one -- back to page 1. Pagination
  // itself must NOT reset the filters, which is why only this direction
  // is wired.
  wireFilterBar("iv", () => {
    resetPage("iv");
    rerender();
  });
  wirePager("iv", content, rerender);
  rerender();
}

// renderInvestigationDetail is the dedicated page opened by clicking an
// investigation ("Overview / Timeline / Findings / Correlations / ATT&CK
// / Evidence / Raw Records" -- shown here as sections on one page rather
// than sub-tabs, so every section is reachable without extra clicks).
// It deliberately REUSES the existing Timeline/Findings/Correlations
// rendering (renderTimelineRows, renderFindingCards, renderCorrelationCard,
// renderActivityChain) scoped to this investigation's own event/finding/
// correlation IDs, rather than building a second, parallel
// implementation of any of them -- exactly the "reuse the existing
// timeline/event model" requirement.
async function renderInvestigationDetail(caseId, investigationId, gen = ++routeRenderGen) {
  app.innerHTML = `<p class="empty">Loading investigation...</p>`;
  let detail, collections, statuses;
  try {
    [detail, collections, statuses] = await Promise.all([
      api(`/cases/${caseId}/investigations/${investigationId}`),
      api(`/cases/${caseId}/evidence`),
      api(`/cases/${caseId}/analyst-status`).catch(() => null),
    ]);
  } catch (e) {
    if (gen !== routeRenderGen) return;
    app.innerHTML = errorBox(e);
    return;
  }
  if (gen !== routeRenderGen) return;
  currentCollections = collections;
  const statusIdx = buildStatusIndex(statuses);

  const eventsById = Object.fromEntries(detail.event_details.map((e) => [e.id, e]));
  const eventFindingIdx = buildEventFindingIndex(detail.finding_details);
  const eventCorrIdx = buildEventCorrelationIndex(detail.correlation_details);
  const chains = detail.correlation_details.filter((c) => isChainCorrelationType(c.correlation_type));
  const others = detail.correlation_details.filter((c) => !isChainCorrelationType(c.correlation_type));

  const collectionsLine =
    detail.collection_ids.length > 1
      ? `<p class="small">Evidence Collections: ${detail.collection_ids.map(collectionLabel).join(", ")}<br/>
         <span class="muted">Independently observed in ${detail.collection_ids.length} evidence collections.</span></p>`
      : detail.collection_ids.length === 1
        ? `<p class="small">Evidence Collection: ${collectionLabel(detail.collection_ids[0])}</p>`
        : "";

  app.innerHTML = `
    <div class="investigation-detail case-review">
    <nav class="row inv-navigation" aria-label="Investigation sections">
      <a href="#/cases/${esc(caseId)}/investigations">&larr; All investigations</a>
      <button type="button" class="secondary small" aria-controls="timeline-heading">Timeline</button>
      <button type="button" class="secondary small" aria-controls="findings-heading">Findings</button>
      ${detail.correlation_details.length ? `<button type="button" class="secondary small" aria-controls="inv-correlations-heading">Correlations</button>` : ""}
      ${detail.attack_breakdown.length ? `<button type="button" class="secondary small" aria-controls="inv-attack-heading">ATT&amp;CK</button>` : ""}
      <a class="secondary small" href="/api/cases/${esc(caseId)}/investigations/${esc(investigationId)}/export" target="_blank" rel="noopener">Export Investigation JSON</a>
    </nav>
    <div class="inv-overview">
    <section class="panel inv-engine" aria-label="Engine assessment">
      <div class="row review-ratings">
        <span class="review-label">Engine</span>
        ${severityBadge(detail.severity)} ${confBadge(detail.confidence)}
        <span class="badge conf">${esc(INVESTIGATION_CATEGORY_LABELS[detail.category] || detail.category)}</span>
        <span class="inv-score">Risk score ${esc(detail.risk_score)} / 100</span>
      </div>
      <h1>${esc(detail.title)}</h1>
      <div class="muted small">${esc(fmtTime(detail.start_time))} &rarr; ${esc(fmtTime(detail.end_time))}
        ${detail.hosts.length ? "&middot; Host(s): " + esc(detail.hosts.join(", ")) : ""}
        ${detail.users.length ? "&middot; User(s): " + esc(detail.users.join(", ")) : ""}
      </div>
      <p class="inv-summary">${esc(detail.summary)}</p>
      ${collectionsLine}
      <details>
        <summary>Risk score rationale</summary>
        <ul class="small">${detail.score_rationale.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
        <p class="small muted">${esc(detail.confidence_rationale)}</p>
      </details>
    </section>
    <section class="panel inv-review" aria-label="Analyst review">
      <div id="inv-assessment-slot"></div>
      <div id="inv-notes"></div>
      <div id="inv-tags"></div>
    </section>
    </div>

    <div class="panel">
      <h2 id="timeline-heading" tabindex="-1">Timeline</h2>
      <p class="muted small">Select an event to inspect the original record and its source.</p>
      <div id="timeline-body"></div>
    </div>

    <div class="panel">
      <h2 id="findings-heading" tabindex="-1">Findings (${detail.finding_details.length})</h2>
      <div id="finding-cards"></div>
    </div>

    ${
      detail.correlation_details.length
        ? `<div class="panel">
      <h2 id="inv-correlations-heading" tabindex="-1">Correlations (${detail.correlation_details.length})</h2>
      ${chains.length ? `<div id="inv-activity-chains"></div>` : ""}
      ${others.length ? `<div id="inv-other-correlations" style="margin-top:10px"></div>` : ""}
    </div>`
        : ""
    }

    ${
      detail.attack_breakdown.length
        ? `<div class="panel">
      <h2 id="inv-attack-heading" tabindex="-1">ATT&amp;CK</h2>
      <div id="inv-attack-groups"></div>
    </div>`
        : ""
    }
    </div>
  `;
  app.querySelectorAll(".inv-navigation button").forEach((button) => {
    button.addEventListener("click", () => {
      const heading = document.getElementById(button.getAttribute("aria-controls"));
      heading.focus({ preventScroll: true });
      heading.scrollIntoView({ block: "start" });
    });
  });

  document.getElementById("inv-assessment-slot").appendChild(renderStatusControl(caseId, "investigation", investigationId, statusIdx));
  renderNotesSection(document.getElementById("inv-notes"), caseId, "investigation", investigationId);
  renderTagsSection(document.getElementById("inv-tags"), caseId, "investigation", investigationId);

  // Detail pagers must not inherit the case tabs' pages or event handlers.
  const scope = `${caseId}/${investigationId}`;
  pagerFor("inv-events", { scope });
  pagerFor("inv-findings", { scope });
  const eventsPage = () => renderTimelineRows(caseId, detail.event_details, eventFindingIdx, eventCorrIdx, {});
  const findingsPage = () => renderFindingCards(caseId, detail.finding_details, eventsById, eventCorrIdx, {}, statusIdx, "inv-findings");
  wirePager("inv-events", document.getElementById("timeline-body"), eventsPage);
  wirePager("inv-findings", document.getElementById("finding-cards"), findingsPage);
  eventsPage();
  findingsPage();

  // Correlations: exact reuse of renderActivityChain/renderCorrelationCard.
  if (chains.length) {
    const container = document.getElementById("inv-activity-chains");
    chains.forEach((c) => container.appendChild(renderActivityChain(caseId, c, eventsById, eventFindingIdx)));
  }
  if (others.length) {
    const container = document.getElementById("inv-other-correlations");
    others.forEach((c) => container.appendChild(renderCorrelationCard(c, eventsById, eventFindingIdx, caseId)));
  }

  // ATT&CK: Tactic -> Techniques -> Supporting Findings -> Supporting Events,
  // scoped to this investigation (see InvestigationTacticGroup on the Go side).
  if (detail.attack_breakdown.length) {
    const groups = document.getElementById("inv-attack-groups");
    detail.attack_breakdown.forEach((tg) => {
      const group = h(`
        <div class="tactic-group">
          <h3 class="tactic-heading">${esc(tg.tactic)} <span class="muted small">(${tg.techniques.length} technique${tg.techniques.length === 1 ? "" : "s"})</span></h3>
          <div class="tactic-techniques"></div>
        </div>`);
      const list = group.querySelector(".tactic-techniques");
      tg.techniques.forEach((t) => {
        list.appendChild(
          h(`<div class="finding-card" style="cursor:default">
            <div class="row between">
              <div><span class="tech-chip">${esc(t.id)}</span> <strong>${esc(t.name)}</strong></div>
              <a href="${esc(t.url)}" target="_blank" rel="noopener">mitre.org &#8599;</a>
            </div>
            <div class="muted small" style="margin-top:6px">${t.finding_ids.length} finding(s) &middot; ${t.event_ids.length} event(s)</div>
          </div>`)
        );
      });
      groups.appendChild(group);
    });
  }
}

// isChainCorrelationType matches internal/investigate's isChainCorrelation:
// narrative multi-step chain types render as a visual step flow
// (renderActivityChain); everything else (including process_chain and context
// links) renders as a plain card.
function isChainCorrelationType(t) {
  if (!t) return false;
  if (t === "activity_chain" || t === "credential_chain" || t === "service_chain") {
    return true;
  }
  return t.endsWith("_chain") && t !== "process_chain";
}

// ---------------- ATT&CK tab ----------------

// renderAttackTab groups techniques by MITRE tactic, in kill-chain order
// (CANONICAL_TACTICS), not alphabetically or by discovery order. A
// technique belonging to more than one tactic (attck.Technique.Tactic is
// a real, sometimes multi-valued MITRE field, e.g. "Persistence,
// Privilege Escalation") is shown once under each -- that's accurate
// coverage, not duplication. Only techniques /attack actually returns
// (i.e. this case has a finding mapped to) are ever shown; there is no
// tactic heading for a tactic with zero techniques.
async function renderAttackTab(content, caseId) {
  content.innerHTML = `<p class="empty">Loading ATT&amp;CK mappings...</p>`;
  const techniques = await api(`/cases/${caseId}/attack`);
  if (!content.isConnected) return;
  if (techniques.length === 0) {
    content.innerHTML = `<p class="empty">No ATT&amp;CK techniques mapped yet. Run analysis first.</p>`;
    return;
  }

  const byTactic = {};
  techniques.forEach((t) => {
    splitTactics(t.tactic).forEach((tac) => {
      (byTactic[tac] = byTactic[tac] || []).push(t);
    });
  });
  const order = [...CANONICAL_TACTICS.filter((t) => byTactic[t]), ...Object.keys(byTactic).filter((t) => !CANONICAL_TACTICS.includes(t))];

  content.classList.add("case-review", "case-attack");
  content.innerHTML = `
    <h2>MITRE ATT&amp;CK · ${techniques.length} unique technique${techniques.length === 1 ? "" : "s"} across ${order.length} tactic${order.length === 1 ? "" : "s"}</h2>
    <p class="muted">Only mappings from this case are shown. A technique can appear under several tactics. Select one to see its supporting findings.</p>
    <div id="attack-groups"></div>`;
  const groups = content.querySelector("#attack-groups");
  groups.addEventListener("click", (ev) => {
    const finding = ev.target.closest("button[data-finding-id]");
    if (finding) jumpToCaseFinding(caseId, finding.dataset.findingId);
  });
  order.forEach((tactic) => {
    const group = h(`
      <div class="tactic-group">
        <h3 class="tactic-heading">${esc(tactic)} <span class="muted small">(${byTactic[tactic].length} technique${byTactic[tactic].length === 1 ? "" : "s"})</span></h3>
        <div class="tactic-techniques"></div>
      </div>`);
    const list = group.querySelector(".tactic-techniques");
    byTactic[tactic].forEach((t) => list.appendChild(attackTechniqueCard(t)));
    groups.appendChild(group);
  });
}

// attackTechniqueCard shows technique ID/name, the finding+event counts
// this case's evidence actually supports (not MITRE's abstract
// technique description), a rolled-up severity badge, and -- on click
// -- the specific findings behind the mapping, per "do not claim a
// technique merely because a process name resembles it."
function attackTechniqueCard(t) {
  const eventIds = new Set();
  t.findings.forEach((f) => (f.supporting_event_ids || []).forEach((id) => eventIds.add(id)));
  const sev = maxSeverity(t.findings.map((f) => f.severity));
  const card = h(`
    <div class="finding-card">
      <div class="technique-head">
        <button type="button" class="technique-toggle" aria-expanded="false">
          <span class="tech-chip">${esc(t.id)}</span>
          <strong>${esc(t.name)}</strong>
          ${sev ? severityBadge(sev) : ""}
          <span class="technique-count">${t.findings.length} finding${t.findings.length === 1 ? "" : "s"} · ${eventIds.size} event${eventIds.size === 1 ? "" : "s"}</span>
        </button>
        <a href="${esc(t.url)}" target="_blank" rel="noopener" aria-label="${esc(t.id)} on MITRE (new tab)">MITRE ↗</a>
      </div>
      <div class="attack-technique-detail" hidden></div>
    </div>`);
  const toggle = card.querySelector(".technique-toggle");
  const detail = card.querySelector(".attack-technique-detail");
  toggle.addEventListener("click", () => {
    detail.hidden = !detail.hidden;
    toggle.setAttribute("aria-expanded", String(!detail.hidden));
    if (detail.hidden || detail.firstChild) return;
    detail.innerHTML = `
      <h4>Supporting findings</h4>
      ${t.findings.map((f) => `
        <button type="button" data-finding-id="${esc(f.finding_id)}">
          ${severityBadge(f.severity)} <span>${esc(f.title)}</span>
          <span class="mono muted">${esc(f.detection_rule)}</span>
          <span aria-hidden="true">→</span>
        </button>`).join("")}`;
  });
  return card;
}

// ---------------- Correlations tab ----------------

const CORR_LABELS = {
  task_instance_context: "Task instance context",
  wmi_configuration_context: "WMI configuration context",
  task_process_context: "Task process context",
  activity_chain: "Activity chain",
  process_chain: "Process chain",
  entity: "Entity correlation",
  temporal: "Temporal cluster",
  // Phase 4 additions -- both are narrative chains like activity_chain
  // (ordered event_ids, a beginning and an end), not a bare link like
  // process_chain/entity/temporal.
  credential_chain: "Credential chain",
  service_chain: "Service chain",
  // Phase 14: the same web host seen in two independent browser
  // artifacts. A link between sources, not a narrative chain.
  web_resource: "Web resource correlation",
  // An estimate of how far one machine's clock is from the capture's.
  clock_skew: "Clock offset",
  // A file delivered over HTTP in a capture, then named on a host.
  web_to_host: "Web delivery to host",
  // One machine in the case reaching another.
  host_relation: "Host-to-host relation",
  // Network telemetry correlated with endpoint process, DNS, or auth events.
  network_to_endpoint: "Network-to-endpoint correlation",
  memory_injection_to_c2_chain: "Memory injection to C2 chain",
  byovd_edr_blinding_chain: "BYOVD EDR blinding chain",
  lsass_credential_theft_to_lateral_chain: "LSASS credential theft to lateral movement",
  linux_fileless_implant_chain: "Linux fileless implant chain",
  cloud_control_plane_to_memory_chain: "Cloud control plane to endpoint memory",
  linux_ssh_to_persistence_chain: "Linux SSH to persistence chain",
  linux_web_or_db_to_root_escalation_chain: "Linux web/DB exploit to root escalation",
  linux_timestomp_or_logwipe_chain: "Linux anti-forensics (timestomp / log wipe)",
  m365_bec_to_azure_controlplane_chain: "M365 BEC to Azure control-plane chain",
  cloud_remote_exec_to_host_chain: "Cloud remote execution to host chain",
  k8s_pod_exec_to_linux_implant_chain: "Kubernetes pod exec to Linux implant chain",
  cloud_key_persistence_to_exfil_chain: "Cloud key persistence to exfiltration chain",
  macos_delivery_to_persistence_chain: "macOS delivery to persistence chain",
  macos_tcc_tamper_to_exfil_chain: "macOS TCC tamper to exfiltration chain",
  macos_memory_to_disk_chain: "macOS memory anomaly to disk persistence chain",
  ios_sysdiagnose_exploit_chain: "iOS / macOS sysdiagnose crash to network chain",
  collab_delivery_to_execution_chain: "Collaboration (Teams/Slack) delivery to host execution chain",
  vss_tamper_to_ransomware_chain: "VSS shadow-copy tampering to ransomware/exfil chain",
  linux_ebpf_or_deleted_implant_chain: "Linux eBPF / deleted binary implant to socket/firewall chain",
  network_object_to_host_or_memory_chain: "Network payload/tunnel to host execution or memory artifact chain",
  mobile_smishing_to_spyware_or_download_chain: "Mobile smishing link to APK download, install, or spyware chain",
  mobile_spyware_persistence_to_exfil_chain: "Mobile spyware persistence to DataUsage exfil or evidence destruction chain",
};

// renderCorrelationsTab splits correlations into activity chains (a
// reconstructed narrative sequence, rendered as a visual step flow --
// see renderActivityChain) and everything else (process/entity/temporal
// relationships, still shown as compact cards, same as before -- they
// describe a link between events, not a story with a beginning and end).
async function renderCorrelationsTab(content, caseId) {
  content.innerHTML = `<p class="empty">Loading correlated activity...</p>`;
  const [corrs, findings] = await Promise.all([
    api(`/cases/${caseId}/correlations`),
    api(`/cases/${caseId}/findings`).catch(() => []),
  ]);
  if (!content.isConnected) return;
  if (corrs.length === 0) {
    const analyzed = overviewData && overviewData.c && (overviewData.c.status === "analyzed" || overviewData.c.analyzed_at);
    content.innerHTML = analyzed
      ? `<p class="empty">No cross-event correlations matched in this analysis.</p>`
      : `<p class="empty">No correlations yet. Run analysis first.</p>`;
    return;
  }
  const eventFindingIdx = buildEventFindingIndex(findings);
  const chains = corrs.filter((c) => isChainCorrelationType(c.correlation_type));
  const others = corrs.filter((c) => !isChainCorrelationType(c.correlation_type));
  const eventsById = {};
  let pageRenderSeq = 0;

  content.classList.add("case-review", "case-correlations");
  content.innerHTML = `
    <div class="row between">
      <h2>Correlated activity (${corrs.length})</h2>
      ${chains.length && others.length ? `<button type="button" class="secondary small" id="jump-other">Other correlations (${others.length}) ↓</button>` : ""}
    </div>
    ${chains.length ? `<h3>Activity chains (${chains.length})</h3>
      <p class="muted">The reconstructed sequence does not prove causation. Select a step to inspect its source.</p>
      <div id="activity-chains"></div>` : ""}
    ${others.length ? `<h3 id="other-heading" tabindex="-1">Other correlations (${others.length})</h3>
      <p class="muted">Open a correlation to inspect the underlying events and their ordering.</p>
      <div id="other-correlations"></div><div id="other-correlations-pager"></div>` : ""}
  `;
  content.querySelector("#jump-other")?.addEventListener("click", () => {
    const heading = content.querySelector("#other-heading");
    heading.focus({ preventScroll: true });
    heading.scrollIntoView({ block: "start" });
  });

  if (chains.length) {
    const chainIds = chains.flatMap((c) => c.event_ids || []);
    const resolved = await fetchEventsById(caseId, chainIds).catch(() => ({}));
    if (!content.isConnected) return;
    Object.assign(eventsById, resolved);
    const container = content.querySelector("#activity-chains");
    if (container) {
      chains.forEach((c) => container.appendChild(renderActivityChain(caseId, c, eventsById, eventFindingIdx)));
    }
  }

  if (others.length) {
    const st = pagerFor("corr", { scope: caseId, sizes: [10, 25, 50, 100], defaultSize: 25 });
    if (pendingSearchJump?.type === "correlation" && pendingSearchJump.caseId === caseId) {
      const idx = others.findIndex((c) => c.correlation_id === pendingSearchJump.id);
      if (idx >= 0) st.page = Math.floor(idx / st.pageSize) + 1;
    }
    const renderOthersPage = async () => {
      const seq = ++pageRenderSeq;
      const container = content.querySelector("#other-correlations");
      const pagerHost = content.querySelector("#other-correlations-pager");
      if (!container || !content.isConnected) return;
      const page = paginate("corr", others);
      const missingIds = page.items.flatMap((c) => (c.event_ids || []).slice(0, 100)).filter((id) => !eventsById[id]);
      if (missingIds.length) {
        const fetched = await fetchEventsById(caseId, missingIds).catch(() => ({}));
        if (!content.isConnected || seq !== pageRenderSeq) return;
        Object.assign(eventsById, fetched);
      }
      container.replaceChildren();
      page.items.forEach((c) => container.appendChild(renderCorrelationCard(c, eventsById, eventFindingIdx, caseId)));
      if (pagerHost) {
        pagerHost.innerHTML = renderPager("corr", page, { noun: "correlations", label: "Correlations pagination" });
      }
      applyPendingCorrelationJump(caseId, content);
    };
    wirePager("corr", content, () => {
      renderOthersPage().catch(() => {});
    });
    await renderOthersPage();
  } else {
    applyPendingCorrelationJump(caseId, content);
  }
}

function renderCorrelationCard(c, eventsById, eventFindingIdx, caseId) {
  const contextOnly = c.correlation_type === "wmi_configuration_context" || c.correlation_type === "task_instance_context" || c.correlation_type === "task_process_context";
  const span = contextOnly
    ? `Recorded observation window: ${esc(fmtTime(c.first_seen))} — ${esc(fmtTime(c.last_seen))} (known times only; not causal order)`
    : `${esc(fmtTime(c.first_seen))} &rarr; ${esc(fmtTime(c.last_seen))}`;
  const collIds = new Set(c.event_ids.map((id) => eventsById[id] && eventsById[id].collection_id).filter(Boolean));
  const collectionsLine = collIds.size > 1 ? `<div class="muted small" style="margin-top:6px">Spans ${[...collIds].map(collectionLabel).join(", ")}</div>` : "";
  const card = h(`
    <div class="finding-card" style="cursor:default" data-correlation-id="${esc(c.correlation_id)}">
      <div class="row between">
        <span class="badge conf">${esc(CORR_LABELS[c.correlation_type] || c.correlation_type)}</span>
        <span class="muted small" title="Underlying events in this reconstructed correlation">${fmtCount(c.event_ids.length)} underlying event(s)</span>
      </div>
      <div class="finding-title">${esc(c.title)}</div>
      <div class="finding-desc">${esc(c.description)}</div>
      <div class="muted small correlation-span">${span}</div>
      ${collectionsLine}
      <div class="correlation-detail-host"></div>
    </div>`);
  mountCorrelationEventDetail(card.querySelector(".correlation-detail-host"), c, eventsById, eventFindingIdx, caseId);
  return card;
}

// ---------------- correlation event drill-down ----------------
//
// A correlation card used to state a number and stop: "Activity burst on
// DESKTOP-0J3S8C2 (60 events)" with no way to see any of the 60. That is
// not a finding an investigator can act on or defend -- the whole point
// of a correlation is the events underneath it.
//
// The events are resolved from c.event_ids against the timeline already
// fetched for this tab. Nothing is re-requested and no event data is
// duplicated into the correlation: the correlation stores references,
// and this follows them.

// correlationEventsFor resolves a correlation's event IDs to events, in
// a DETERMINISTIC order.
//
// Activity chains keep c.event_ids order exactly: that sequence IS the
// reconstructed narrative, built and order-locked on the Go side (see
// internal/correlate/activity_chain.go and
// TestBuildActivityChains_FullNarrative). Re-sorting it here would
// silently rewrite the story.
//
// Every other correlation type is ordered chronologically by the event's
// own timestamp, with the event ID as a tiebreak so events sharing an
// instant -- common in a burst -- still order identically on every
// render.
function correlationEventsFor(c, eventsById) {
  const resolved = c.event_ids.map((id) => eventsById[id]).filter(Boolean);
  const missing = c.event_ids.length - resolved.length;
  if (isChainCorrelationType(c.correlation_type)) {
    return { events: resolved, missing, ordering: "narrative" };
  }
  const ordered = [...resolved].sort((a, b) => {
    const at = new Date(a.timestamp).getTime();
    const bt = new Date(b.timestamp).getTime();
    if (at !== bt) return at - bt;
    return String(a.id).localeCompare(String(b.id));
  });
  return { events: ordered, missing, ordering: "chronological" };
}

// correlationPagerPrefix builds a pager key unique to one correlation.
// Non-alphanumerics are stripped because the prefix is also used as a
// dataset key, and a hyphenated UUID is not a valid one.
function correlationPagerPrefix(correlationID) {
  return "corr" + String(correlationID).replace(/[^A-Za-z0-9]/g, "");
}

// mountCorrelationEventDetail adds the expandable, paginated event list.
//
// Collapsed by default and paginated when open: 60 event rows unfurling
// inside a card is the "unreadable wall of text" this is meant to
// replace, and a case can hold correlations far larger than 60.
function mountCorrelationEventDetail(host, c, eventsById, eventFindingIdx, caseId) {
  if (!host) return;
  const { events, missing, ordering } = correlationEventsFor(c, eventsById);
  const total = c.event_ids.length;

  if (total === 0) {
    // A correlation with no events is not expandable, and says so rather
    // than offering an empty panel.
    host.innerHTML = `<p class="muted small">This correlation references no events.</p>`;
    return;
  }

  const detailId = `corr-events-${esc(c.correlation_id)}`;
  host.innerHTML = `
    <button type="button" class="secondary small corr-toggle" aria-expanded="false" aria-controls="${detailId}">
      View ${fmtCount(total)} underlying event${total === 1 ? "" : "s"}
    </button>
    <div class="correlation-events" id="${detailId}" hidden></div>`;

  const panel = host.querySelector(".correlation-events");
  const toggle = host.querySelector(".corr-toggle");
  const prefix = correlationPagerPrefix(c.correlation_id);

  function render() {
    // Small correlations do not need a pager; large ones must have one.
    const paged = events.length > 10 ? paginate(prefix, events) : null;
    const shown = paged ? paged.items : events;
    panel.innerHTML = `
      <p class="muted small corr-ordering">
        ${fmtCount(total)} event(s) in this ${isChainCorrelationType(c.correlation_type) ? "activity chain" : "correlation"},
        shown in ${ordering === "narrative" ? "reconstructed sequence" : "chronological"} order.
        ${missing ? `<strong>${fmtCount(missing)} event(s) could not be resolved and are not shown.</strong>` : ""}
      </p>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Underlying events"><table class="data-table wide">
        <thead><tr>
          <th>Time (${esc(tzLabel())})</th><th>Category</th><th>Type</th><th>Host</th><th>User</th>
          <th>Process</th><th>Parent</th><th>PID</th><th>PPID</th><th>Detail</th>
          <th>Finding</th><th>ATT&amp;CK</th><th>Source</th><th>Collection</th>
        </tr></thead>
        <tbody>${shown.map((e) => rowForEvent(e, (eventFindingIdx || {})[e.id], [c])).join("")}</tbody>
      </table></div>
      ${paged ? renderPager(prefix, paged, { noun: "events", label: "Correlation event pagination" }) : ""}`;
    wireDetailCells(panel);
    if (caseId) wireTimelineRowClicks(caseId, panel);
    if (paged) wirePager(prefix, panel, render);
  }

  toggle.addEventListener("click", () => {
    const open = !panel.hidden;
    if (open) {
      panel.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
      toggle.textContent = `View ${fmtCount(total)} underlying event${total === 1 ? "" : "s"}`;
      return;
    }
    // The pager is created on first open, scoped to this correlation so
    // paging one card never moves another.
    if (events.length > 10) {
      pagerFor(prefix, { sizes: [10, 25, 50, 100], defaultSize: 25, scope: c.correlation_id });
    }
    panel.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
    toggle.textContent = "Hide events";
    render();
  });
}

// renderActivityChain builds the vertical step-by-step visualization
// (User Logon -> WINWORD.EXE -> POWERSHELL.EXE -> ... -> Network
// Connection). Steps render in exactly the order
// correlate.BuildActivityChains recorded them -- c.event_ids is already
// an ordered narrative, never re-sorted or re-inferred here; see
// internal/correlate/activity_chain.go and
// TestBuildActivityChains_FullNarrative, which locks that ordering
// guarantee in on the Go side. If an event ID fails to resolve (should
// not happen against a consistent case, but never silently draw a
// shorter chain as if it were the whole story), that's surfaced
// explicitly rather than skipped quietly.
function renderActivityChain(caseId, c, eventsById, eventFindingIdx) {
  const steps = c.event_ids.map((id, i) => ({ event: eventsById[id], position: i + 1 })).filter((s) => s.event);
  const wrap = h(`
    <div class="finding-card activity-chain-card" style="cursor:default" data-correlation-id="${esc(c.correlation_id)}">
      <div class="row between">
        <strong class="chain-label">${esc(CORR_LABELS[c.correlation_type] || c.correlation_type)}</strong>
        <span class="muted small">${esc(fmtTime(c.first_seen))} &rarr; ${esc(fmtTime(c.last_seen))}</span>
      </div>
      ${c.description ? `<details class="chain-context"><summary>Reconstruction and limitations</summary><p>${esc(c.description)}</p></details>` : ""}
      <div class="chain-flow"></div>
    </div>`);
  const flow = wrap.querySelector(".chain-flow");
  if (steps.length < c.event_ids.length) {
    flow.appendChild(h(`<p class="muted small">insufficient evidence to resolve ${c.event_ids.length - steps.length} step(s) of this chain</p>`));
  }

  // A long chain is drawn as its first steps plus a paginated table of
  // every event, rather than as sixty stacked nodes. The step flow is
  // the readable summary; the table is where the chain is actually
  // INSPECTED. Both show the same events in the same recorded order.
  const shown = steps.length > CHAIN_INLINE_STEPS ? steps.slice(0, CHAIN_INLINE_STEPS) : steps;
  shown.forEach(({ event, position }) => {
    flow.appendChild(renderChainNode(caseId, event, eventFindingIdx[event.id] || [], position));
  });
  if (steps.length > CHAIN_INLINE_STEPS) {
    flow.appendChild(
      h(`<p class="muted small chain-truncation-note">
           Showing the first ${CHAIN_INLINE_STEPS} of ${fmtCount(steps.length)} steps in sequence.
           Open the event table below for all resolved steps in the same order.
         </p>`)
    );
  }

  // The drill-down is present on every chain, not only long ones: the
  // step flow names each step but does not carry the full forensic
  // detail (PID, parent, command line, source evidence) that the table
  // does.
  const detailHost = h(`<div class="correlation-detail-host"></div>`);
  wrap.appendChild(detailHost);
  mountCorrelationEventDetail(detailHost, c, eventsById, eventFindingIdx, caseId);
  return wrap;
}

// CHAIN_INLINE_STEPS bounds how many chain nodes are drawn as the visual
// flow. Beyond this the flow stops being a narrative anyone can read and
// becomes the wall of text the drill-down exists to replace.
const CHAIN_INLINE_STEPS = 12;

// chainNodeLabel names a step by what it actually represents forensically
// (User Logon, a process name, a persistence mechanism, a network
// destination), not its raw internal event_type string.
function chainNodeLabel(e) {
  switch (e.event_type) {
    case "logon_success":
      return `User Logon${e.user ? " (" + e.user + ")" : ""}`;
    case "logon_failure":
      return `Failed Logon${e.user ? " (" + e.user + ")" : ""}`;
    case "process_create":
    case "prefetch_execution":
    case "powershell_script_block":
      return e.process_name || e.event_type;
    case "registry_run_key_set":
      return "Registry Persistence";
    case "scheduled_task_created":
      return "Scheduled Task Persistence";
    case "network_connection":
      return `Network Connection${e.network_dest ? " (" + e.network_dest + ")" : ""}`;
    // Phase 4 additions.
    case "logon_explicit_credentials":
      return `Explicit Credential Logon${e.user ? " (" + e.user + ")" : ""}`;
    case "privileged_logon":
      return `Privileged Logon${e.user ? " (" + e.user + ")" : ""}`;
    case "kerberos_tgt_request":
      return "Kerberos TGT Request";
    case "kerberos_service_ticket_request":
      return "Kerberos Service Ticket Request";
    case "ntlm_authentication":
      return "NTLM Authentication";
    case "service_install":
      return "Service Persistence";
    case "registry_persistence":
      return "Registry Persistence";
    case "file_create":
      return `File Dropped${e.file_path ? " (" + e.file_path + ")" : ""}`;
    case "dns_query":
      return `DNS Query${e.network_dest ? " (" + e.network_dest + ")" : ""}`;
    default:
      return eventTypeLabel(e.event_type);
  }
}

// renderChainNode is one step: timestamp, process/entity, a rolled-up
// severity badge and ATT&CK chips from whatever findings actually cover
// this event (never fabricated if none do), and -- per "clicking a node
// should reveal the underlying evidence" -- a click-to-expand provenance
// panel using the exact same drill-down as Timeline/Findings.
function renderChainNode(caseId, e, relatedFindings, position) {
  const sev = maxSeverity(relatedFindings.map((f) => f.severity));
  const techniques = techniquesForFindings(relatedFindings);
  const node = h(`
    <div class="chain-node" data-event="${esc(e.id)}">
      <button type="button" class="chain-toggle" aria-expanded="false">
        <span class="chain-number">${position}</span>
        <span class="chain-when">${esc(fmtTime(e.timestamp))}${collectionBadge(e.collection_id)}</span>
        <span class="chain-what"><strong>${esc(chainNodeLabel(e))}</strong>${sev ? severityBadge(sev) : ""}
          ${e.host ? `<span class="muted">${esc(e.host)}</span>` : ""}</span>
        <span class="chain-tech">${techChips(techniques)}</span>
      </button>
      <div class="chain-node-detail" hidden></div>
    </div>`);
  const toggle = node.querySelector(".chain-toggle");
  const detail = node.querySelector(".chain-node-detail");
  toggle.addEventListener("click", () => {
    detail.hidden = !detail.hidden;
    toggle.setAttribute("aria-expanded", String(!detail.hidden));
    if (!detail.hidden && !detail.firstChild) {
      const box = h(`<div class="evidence-box"></div>`);
      detail.appendChild(box);
      loadProvenanceInto(caseId, e.id, box);
    }
  });
  return node;
}

// ---------------- Evidence tab ----------------
//
// Unlike the dashboard's compact "Evidence Collections" panel (a
// collection-level summary), this tab operates at the individual
// evidence-FILE level: every imported file gets its own checkbox and
// Delete action, grouped under the collection ("import batch") it came
// from -- see docs/data-model.md's "Evidence file model" section for why
// both levels of the hierarchy are kept.

async function renderEvidenceTab(content, caseId, collections) {
  content.classList.add("case-evidence");
  if (collections.length === 0) {
    content.innerHTML = `
      <div class="panel">
        <div class="row between">
          <h2>Evidence</h2>
          <button type="button" id="add-evidence-btn" class="secondary">Cancel</button>
        </div>
        <div id="tab-lock-banner"></div>
        <p class="small muted">No evidence collections yet.</p>
        ${renderAddEvidenceForm(caseId, true)}
        <div id="memory-watch-list"></div>
      </div>
    `;
    wireEvidenceHeader(caseId);
    const watchListEl = document.getElementById("memory-watch-list");
    wireMemoryWatch(caseId, watchListEl);
    wireMemoryWatchForm(caseId, document.getElementById("memory-watch-panel"), watchListEl);
    applyTabLifecycleLocks();
    return;
  }
  content.innerHTML = `
    <div class="row between evidence-heading">
      <h2>Evidence</h2>
      <button type="button" id="add-evidence-btn">+ Add Evidence</button>
    </div>
    <div id="tab-lock-banner"></div>
    ${renderAddEvidenceForm(caseId, false)}
    <div id="memory-watch-list"></div>
    <div class="evidence-tab-search-bar">
      <input type="search" id="evidence-files-search" class="evidence-search" placeholder="Filter by name, path or artifact" aria-label="Filter evidence files across collections" autocomplete="off" />
      <button type="button" class="secondary small" id="evidence-select-all-btn">Select shown</button>
      <button type="button" class="secondary small" id="evidence-clear-btn">Clear selection</button>
      <div id="evidence-bulk-bar" class="bulk-bar-host" aria-live="polite"></div>
    </div>
    <div id="evidence-collections-detail"></div>
  `;
  wireEvidenceHeader(caseId);
  const watchListEl = document.getElementById("memory-watch-list");
  wireMemoryWatch(caseId, watchListEl);
  wireMemoryWatchForm(caseId, document.getElementById("memory-watch-panel"), watchListEl);
  applyTabLifecycleLocks();
  const evSearchInput = content.querySelector("#evidence-files-search");
  const pendingEvJump = consumePendingEvidenceJump(caseId);
  if (pendingEvJump && evSearchInput) {
    evSearchInput.value = pendingEvJump.query || "";
  }
  const container = document.getElementById("evidence-collections-detail");
  const reloaders = [];
  const updateBulkBar = wireEvidenceFileSelection(caseId, container);
  for (const [i, col] of collections.entries()) {
    if (!content.isConnected) return;
    if (col.memory_watch) continue;
    if (pendingMemoryScanInfo(col)) {
      container.insertAdjacentHTML("beforeend", renderPendingMemoryScanCard(col));
      continue;
    }
    const card = h(`<section class="panel evidence-collection" data-collection="${esc(col.collection_id)}"><p class="empty">Loading files...</p></section>`);
    container.appendChild(card);
    const reload = await mountCollectionFileList(card, caseId, col, i, {
      getQuery: () => (evSearchInput ? evSearchInput.value.trim() : ""),
      initialStatus: pendingEvJump ? "" : "imported",
      updateBulkBar,
    });
    if (reload) reloaders.push(reload);
  }
  if (evSearchInput) {
    let evSearchTimer = null;
    evSearchInput.addEventListener("input", () => {
      clearTimeout(evSearchTimer);
      evSearchTimer = setTimeout(() => {
        reloaders.forEach((fn) => fn(true));
      }, 200);
    });
  }
  if (pendingEvJump && pendingEvJump.id) {
    highlightEvidenceFileRow(container, pendingEvJump.id);
  }
  wireCollectionIntegrity(caseId, container);
}

// mountCollectionFileList renders one collection's files, a page at a
// time, from the same server-paginated endpoint the selection screen
// uses.
//
// Before Phase 10B this rendered every file the collection held. On a
// 7,074-file image that was a megabyte of markup in one card -- the
// exact "renders a large number of evidence rows at once" problem, just
// on a different screen from the one usually blamed for it.
async function mountCollectionFileList(card, caseId, col, index, opts = {}) {
  // A pager per collection: two collections on screen page independently.
  const prefix = `evc${index}`;
  pagerFor(prefix, { scope: col.collection_id, sizes: [10, 25, 50, 100, 250], defaultSize: 10 });

  // Imported files are the default view -- this screen is about evidence
  // actually in the case. Everything else stays one control away rather
  // than padding the list.
  let status = opts.initialStatus !== undefined ? opts.initialStatus : "imported";
  const getQuery = typeof opts.getQuery === "function" ? opts.getQuery : () => "";
  let inFlight = 0;

  async function load(reset = false) {
    const request = ++inFlight;
    if (reset) resetPage(prefix);
    const st = pagerStates.get(prefix);
    const q = new URLSearchParams({ page: String(st.page), page_size: String(st.pageSize) });
    if (status) q.set("status", status);
    const term = getQuery();
    if (term) q.set("q", term);
    try {
      const page = await api(`/cases/${caseId}/evidence/${col.collection_id}/files?${q}`);
      if (request !== inFlight || !card.isConnected) return;
      const restoreFilter = document.activeElement === card.querySelector("[data-evstatus]");
      card.innerHTML = renderEvidenceCollectionCard(index, col, page, status, prefix);
      if (restoreFilter) card.querySelector("[data-evstatus]").focus({ preventScroll: true });
      card.querySelectorAll(".evidence-file-delete-btn").forEach((b) => (b.hidden = !lifecycleState.evidenceMutable));
    } catch (e) {
      if (request !== inFlight || !card.isConnected) return;
      card.innerHTML = errorBox(e);
    }
    // Replaced rows no longer belong to the shown-only deletion scope.
    card.querySelectorAll(".evidence-file-checkbox").forEach((cb) => (cb.disabled = !lifecycleState.evidenceMutable || !canDelete()));
    opts.updateBulkBar();
  }

  card.addEventListener("change", (e) => {
    const sel = e.target.closest(`select[data-evstatus="${prefix}"]`);
    if (!sel) return;
    status = sel.value;
    resetPage(prefix);
    load();
  });
  wirePager(prefix, card, () => load(false));
  await load(false);
  return load;
}

// renderEvidenceCollectionCard shows one page of a collection's files.
//
// The status control replaces the old "imported list plus a collapsed
// <details> of everything else" split. That split rendered BOTH lists in
// full, so a large collection paid for every file twice over; a filter
// the server applies costs one page either way, and lets an
// investigator look at duplicates or parse errors directly rather than
// scrolling a mixed list.
function renderEvidenceCollectionCard(index, col, page, status, prefix) {
  const statusOptions = [
    ["imported", "Imported"],
    ["supported", "Discovered (not imported)"],
    ["unsupported", "Unsupported"],
    ["duplicate", "Duplicate"],
    ["failed", "Parse error"],
    ...(page.statuses || []).filter((s) => s.value === "importing").map(() => ["importing", "Importing"]),
    ["", "All files"],
  ];
  const p = {
    page: page.page, pageSize: page.page_size, total: page.total, totalPages: page.total_pages,
    from: page.total === 0 ? 0 : (page.page - 1) * page.page_size + 1,
    to: (page.page - 1) * page.page_size + page.items.length,
  };
  const count = (n) => Number.isFinite(n) ? fmtCount(n) : "N/A";
  const statuses = new Map((page.statuses || []).map((s) => [s.value, s.count]));
  return `
    <div class="row between evidence-collection-title">
      <div class="row"><h3>Collection #${index + 1}</h3>
        <span class="small muted">${esc(SOURCE_TYPE_LABELS[col.source_type] || col.source_type)} &middot; ${esc(fmtDate(col.created_at))}</span>
      </div>
      <button type="button" class="secondary small evidence-integrity-toggle" aria-expanded="false" aria-controls="integrity-${prefix}">Integrity &amp; metadata</button>
    </div>
    ${col.original_filename ? `<div class="small evidence-path"><bdi>${esc(col.original_filename)}</bdi></div>` : ""}
    <div class="collection-integrity-detail" id="integrity-${prefix}"></div>
    ${col.ingestion_status === "failed" ? FAILED_COLLECTION_NOTE : ""}
    ${renderCollectionCoverageWarning(col)}
    <div class="row between evidence-collection-summary">
      <div class="evidence-totals small">
        <span><strong>${count(col.file_count)}</strong> discovered</span>
        <span><strong>${count(col.imported_file_count)}</strong> imported</span>
        <span><strong>${count(col.unsupported_file_count)}</strong> unsupported</span>
        ${statuses.get("failed") ? `<span class="critical"><strong>${count(statuses.get("failed"))}</strong> failed</span>` : ""}
        ${statuses.get("duplicate") ? `<span><strong>${count(statuses.get("duplicate"))}</strong> duplicate</span>` : ""}
        <span><strong>${count(col.parsed_event_count)}</strong> parsed events</span>
      </div>
      <div class="row">
        <label class="small muted" for="evstatus-${esc(prefix)}">Show</label>
        <select id="evstatus-${esc(prefix)}" class="filter-input" data-evstatus="${esc(prefix)}">
          ${statusOptions.map(([v, l]) => `<option value="${v}"${v === status ? " selected" : ""}>${l}${statuses.has(v) ? ` (${count(statuses.get(v))})` : ""}</option>`).join("")}
        </select>
      </div>
    </div>
    <div class="evidence-file-list">
      ${page.items.length ? `
        <div class="evidence-file-columns small" aria-hidden="true">
          <span>Filename</span><span>Artifact type</span><span>Size</span><span>Import status / events</span><span>Actions</span>
        </div>
        ${page.items.map(rowForEvidenceFile).join("")}`
        : `<p class="empty">No files match this view. Check the filter or choose All files.</p>`}
    </div>
    ${page.total > 0 ? renderPager(prefix, p, { noun: "files", label: `Collection ${index + 1} file pagination` }) : ""}
  `;
}

// rowForEvidenceFile renders one imported evidence file: a checkbox for
// bulk selection, its key facts, and a per-row Delete action (deleting
// exactly this one file never requires deleting the whole collection).
function rowForEvidenceFile(f) {
  const partial = partialSourceBadge(f.parse_coverage);
  const status = f.import_status === "discovered" ? evidenceStatusValue(f) : f.import_status;
  return `
    <div class="evidence-file-row" data-file-id="${esc(f.id)}">
      <label class="evidence-file-label" title="${esc(f.original_filename)}">
        <input type="checkbox" class="evidence-file-checkbox" data-id="${esc(f.id)}" data-name="${esc(f.original_filename)}" />
        <span class="evidence-file-name">${esc(f.original_filename)}</span>
      </label>
      <span class="evidence-file-meta" title="${esc(artifactLabel(f.artifact_type))}">${esc(artifactLabel(f.artifact_type))}</span>
      <span class="evidence-file-meta num">${fmtBytes(f.size_bytes)}</span>
      <span class="evidence-file-meta evidence-file-status">
        ${f.import_status === "imported"
          ? `<span class="source-imported">Imported</span> &middot; ${Number.isFinite(f.event_count) ? `${fmtCount(f.event_count)} ${f.event_count === 1 ? "event" : "events"}` : "Events N/A"}`
          : `<span class="${f.import_status === "failed" ? "critical" : ""}">${esc(EVIDENCE_STATUS_LABELS[status] || SOURCE_FILE_STATUS_LABELS[status] || status || "Unknown")}</span>`}
        ${partial}
      </span>
      <span class="evidence-file-actions">
        <button type="button" class="secondary small evidence-file-prov-btn" data-id="${esc(f.id)}"
                aria-expanded="false" aria-label="Show provenance for ${esc(f.original_filename)}">Provenance</button>
        ${canDelete() ? `<button type="button" class="small danger evidence-file-delete-btn" data-id="${esc(f.id)}" data-name="${esc(f.original_filename)}">Delete</button>` : ""}
      </span>
      ${f.import_status === "imported" && f.event_count === 0
        ? `<div class="small muted evidence-file-note">No normalized events. Check provenance and records before drawing conclusions.</div>`
        : f.unsupported_reason || f.note ? `<div class="small muted evidence-file-note">${esc(f.unsupported_reason || f.note)}</div>` : ""}
      <div class="evidence-file-provenance" hidden></div>
    </div>`;
}

// wireEvidenceFileSelection powers per-file Delete buttons, the Select
// All/Clear controls, and the bulk action bar -- which, per requirement
// 16, is only ever injected into the DOM while at least one file is
// checked.
function wireEvidenceFileSelection(caseId, container) {
  const checkboxes = () => Array.from(container.querySelectorAll(".evidence-file-checkbox"));
  const bulkBar = document.getElementById("evidence-bulk-bar");

  function updateBulkBar() {
    const selected = checkboxes().filter((cb) => cb.checked);
    // .bulk-bar-host reserves this row's height whether or not a bar is
    // in it, so ticking a checkbox no longer pushes the whole evidence
    // list down (and the row under the cursor no longer moves).
    // Suppressed for a non-admin, as above.
    if (selected.length === 0 || !canDelete()) {
      bulkBar.innerHTML = "";
      return;
    }
    bulkBar.innerHTML = `
      <div class="bulk-action-bar">
        <span>${fmtCount(selected.length)} selected</span>
        <button type="button" class="danger" id="evidence-delete-selected-btn">Delete Selected (${selected.length})</button>
      </div>`;
    const remove = bulkBar.querySelector("#evidence-delete-selected-btn");
    remove.hidden = !lifecycleState.evidenceMutable;
    remove.addEventListener("click", () => {
      const ids = checkboxes().filter((cb) => cb.checked && !cb.disabled).map((cb) => cb.dataset.id);
      if (ids.length && lifecycleState.evidenceMutable && canDelete()) confirmAndDeleteEvidence(caseId, ids);
    });
  }

  // DELEGATED, not bound per element. The collection cards re-render on
  // every page change now that this list is paginated, and per-element
  // handlers would be discarded with the markup -- leaving Delete and
  // the checkboxes silently inert from page 2 onwards.
  container.addEventListener("change", (e) => {
    if (e.target.closest(".evidence-file-checkbox")) updateBulkBar();
  });
  container.addEventListener("click", (e) => {
    const btn = e.target.closest(".evidence-file-delete-btn");
    if (btn) {
      confirmAndDeleteEvidence(caseId, [btn.dataset.id]);
      return;
    }
    const provBtn = e.target.closest(".evidence-file-prov-btn");
    if (provBtn) toggleSourceFileProvenance(caseId, provBtn);
  });

  // Scoped to the files currently shown, and labelled that way. Unlike
  // the import selection screen -- where selection is a set that
  // outlives the page -- these buttons feed a DELETE, so acting on
  // records the investigator cannot see would be the most dangerous
  // thing this screen could do.
  document.getElementById("evidence-select-all-btn").addEventListener("click", () => {
    checkboxes().forEach((cb) => (cb.checked = true));
    updateBulkBar();
  });
  document.getElementById("evidence-clear-btn").addEventListener("click", () => {
    checkboxes().forEach((cb) => (cb.checked = false));
    updateBulkBar();
  });
  return updateBulkBar;
}

// confirmAndDeleteEvidence requires explicit confirmation (see
// requirement 13) and explains that derived analysis will need to be
// recalculated, before permanently removing one or more evidence files.
// confirmDestructive shows a modal and resolves true only if the user
// chooses the confirming action.
//
// window.confirm cannot express this: its buttons are OK/Cancel and
// cannot be named, so a destructive action would be confirmed by a
// button that does not say what it does. A native <dialog> gives the
// focus trap, the Escape key and the backdrop for free, so the only
// thing built here is the content and the promise.
//
// details is optional supplementary text -- counts, names -- shown under
// the main message in a quieter style. The main message is never
// abbreviated to make room for it.
function confirmDestructive({ title, message, details, confirmLabel, cancelLabel = "Cancel" }) {
  return new Promise((resolve) => {
    const dlg = document.createElement("dialog");
    dlg.className = "confirm-modal";
    dlg.setAttribute("aria-labelledby", "confirm-modal-title");
    dlg.innerHTML = `
      <h2 id="confirm-modal-title">${esc(title)}</h2>
      <p class="confirm-modal-message">${esc(message)}</p>
      ${details ? `<div class="confirm-modal-details">${esc(details)}</div>` : ""}
      <div class="confirm-modal-actions">
        <button type="button" class="secondary" data-choice="cancel">${esc(cancelLabel)}</button>
        <button type="button" class="danger" data-choice="confirm">${esc(confirmLabel)}</button>
      </div>`;

    let settled = false;
    const finish = (ok) => {
      if (settled) return;
      settled = true;
      dlg.close();
      dlg.remove();
      resolve(ok);
    };
    dlg.addEventListener("click", (e) => {
      const choice = e.target.closest("[data-choice]");
      if (choice) finish(choice.dataset.choice === "confirm");
    });
    // Escape and the backdrop both mean cancel -- the safe outcome is
    // the one a stray keypress lands on.
    dlg.addEventListener("cancel", (e) => {
      e.preventDefault();
      finish(false);
    });

    document.body.appendChild(dlg);
    dlg.showModal();
    // Focus starts on Cancel, so Enter never confirms a deletion the
    // user has not read.
    dlg.querySelector('[data-choice="cancel"]').focus();
  });
}

// EVIDENCE_DELETION_WARNING is the one wording every evidence-deletion
// path uses. Deleting evidence does not merely make analysis stale -- it
// INVALIDATES it, because the results were derived from evidence that
// will no longer exist, and the backend removes them from every current
// view (see Service.invalidateAnalysisAfterDeletion).
const EVIDENCE_DELETION_WARNING =
  "Deleting this evidence will invalidate the current analysis results derived from it, " +
  "including findings, investigations, correlations, activity chains, and ATT&CK mappings. " +
  "This action cannot be undone.";

async function confirmAndDeleteEvidence(caseId, ids) {
  const ok = await confirmDestructive({
    title: "Delete Evidence?",
    message: EVIDENCE_DELETION_WARNING,
    details:
      `${fmtCount(ids.length)} evidence file(s) selected. Events observed only in these files are ` +
      `removed with them; events also observed elsewhere are kept and re-attributed to the ` +
      `collection that still holds them.`,
    confirmLabel: "Delete Evidence",
  });
  if (!ok) return;
  try {
    if (ids.length === 1) {
      await api(`/cases/${caseId}/evidence/${ids[0]}`, { method: "DELETE" });
    } else {
      await api(`/cases/${caseId}/evidence`, { method: "DELETE", body: JSON.stringify({ source_file_ids: ids }) });
    }
    window.location.reload();
  } catch (e) {
    window.alert("Failed to delete evidence: " + (e.message || e));
  }
}

// ============================================================================
// Global Case Quick Search (Ctrl+K / Command Palette)
// ============================================================================

const GLOBAL_SEARCH_DEBOUNCE_MS = 180;
const GLOBAL_SEARCH_LIMIT = 8;

const GLOBAL_SEARCH_CATEGORIES = [
  { key: "all", label: "All" },
  { key: "findings", label: "Findings" },
  { key: "events", label: "Events" },
  { key: "correlations", label: "Correlations" },
  { key: "files", label: "Files" },
  { key: "iocs", label: "IOCs" },
];

const globalSearchState = {
  initialized: false,
  open: false,
  mode: "case", // "case" | "cases"
  caseId: "",
  query: "",
  category: "all",
  activeIndex: 0,
  loading: false,
  error: "",
  data: null,
  casesCache: null,
  flatItems: [],
  debounceTimer: null,
  abortController: null,
  lastFocused: null,
};

let pendingSearchJump = null;

function globalSearchEscapeSelector(id) {
  if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
    return CSS.escape(String(id || ""));
  }
  return String(id || "").replace(/["\\]/g, "\\$&");
}

function globalSearchIsEditableTarget(target) {
  if (!target) return false;
  const tag = (target.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select") return true;
  if (target.isContentEditable) return true;
  return false;
}

function globalSearchCanOpen() {
  if (typeof deleteInFlight !== "undefined" && deleteInFlight) return false;
  if (typeof authState !== "undefined" && authState.enabled) {
    if (!authState.authenticated || authState.mustChangePassword) return false;
  }
  return true;
}

function globalSearchHighlight(text, query) {
  const raw = String(text == null ? "" : text);
  const q = String(query == null ? "" : query).trim();
  if (!raw || !q) return esc(raw);
  const lower = raw.toLowerCase();
  const needle = q.toLowerCase();
  let out = "";
  let pos = 0;
  while (pos < raw.length) {
    const idx = lower.indexOf(needle, pos);
    if (idx === -1) {
      out += esc(raw.slice(pos));
      break;
    }
    if (idx > pos) {
      out += esc(raw.slice(pos, idx));
    }
    out += `<mark class="global-search-mark">${esc(raw.slice(idx, idx + needle.length))}</mark>`;
    pos = idx + needle.length;
  }
  return out;
}

function globalSearchFilterCases(cases, query) {
  const list = Array.isArray(cases) ? cases : [];
  const q = String(query == null ? "" : query).trim().toLowerCase();
  if (!q) return list.slice(0, 20);
  return list
    .filter((c) => {
      const hay = [c.name, c.description, c.id, c.case_status, c.priority]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    })
    .slice(0, 20);
}

function globalSearchFlattenResults(data, category) {
  if (!data) return [];
  const cat = category || "all";
  const items = [];
  const pushBucket = (type, list) => {
    if (cat !== "all" && cat !== type) return;
    (list || []).forEach((entry) => items.push({ kind: type, entry }));
  };
  pushBucket("findings", data.findings);
  pushBucket("events", data.events);
  pushBucket("correlations", data.correlations);
  pushBucket("files", data.files);
  pushBucket("iocs", data.iocs);
  return items;
}

function globalSearchBuildTabsData(data, activeCategory) {
  const counts = (data && data.counts) || {};
  return GLOBAL_SEARCH_CATEGORIES.map((c) => ({
    key: c.key,
    label: c.label,
    count: c.key === "all" ? Number(counts.total || 0) : Number(counts[c.key] || 0),
    selected: (activeCategory || "all") === c.key,
  }));
}

function globalSearchRenderTabs(data, activeCategory) {
  const tabs = globalSearchBuildTabsData(data, activeCategory);
  return tabs
    .map(
      (t) => `<button type="button" class="global-search-tab${t.selected ? " is-selected" : ""}" role="tab" aria-selected="${t.selected ? "true" : "false"}" data-search-cat="${esc(t.key)}">${esc(t.label)} <span class="global-search-tab-count">${esc(String(t.count))}</span></button>`
    )
    .join("");
}

function globalSearchRenderResultItem(item, index, activeIndex, query) {
  const active = index === activeIndex;
  const e = item.entry || {};
  let badge = "";
  let title = "";
  let meta = "";
  let snippet = "";

  switch (item.kind) {
    case "findings":
      badge = `<span class="badge ${esc((e.severity || "low").toLowerCase())}">${esc(e.severity || "finding")}</span>`;
      title = globalSearchHighlight(e.title || e.rule_id || e.id, query);
      meta = e.rule_id ? esc(e.rule_id) : "";
      snippet = e.snippet ? globalSearchHighlight(e.snippet, query) : "";
      break;
    case "events":
      badge = `<span class="badge conf">${esc(e.artifact_type ? artifactLabel(e.artifact_type) : e.event_type || "event")}</span>`;
      title = globalSearchHighlight(
        [e.event_type ? eventTypeLabel(e.event_type) : "Event", e.process_name, e.host, e.user].filter(Boolean).join(" · "),
        query
      );
      meta = e.timestamp ? esc(fmtTime(e.timestamp)) : "";
      snippet = e.snippet ? globalSearchHighlight(e.snippet, query) : "";
      break;
    case "correlations":
      badge = `<span class="badge conf">${esc((typeof CORR_LABELS !== "undefined" && CORR_LABELS[e.type]) || e.type || "correlation")}</span>`;
      title = globalSearchHighlight(e.title || e.id, query);
      meta = e.first_seen ? esc(fmtTime(e.first_seen)) : "";
      snippet = e.snippet ? globalSearchHighlight(e.snippet, query) : "";
      break;
    case "files":
      badge = `<span class="badge status">${esc(e.import_status || "file")}</span>`;
      title = globalSearchHighlight(e.original_filename || e.path || e.id, query);
      meta = `${esc(String(e.event_count || 0))} events`;
      snippet = globalSearchHighlight(e.path || e.artifact_type || "", query);
      break;
    case "iocs":
      badge = `<span class="badge ${esc((e.max_severity || "medium").toLowerCase())}">${esc(e.type || "ioc")}</span>`;
      title = globalSearchHighlight(e.defanged || e.value || "", query);
      meta = `${esc(String(e.count || 0))} hit(s)`;
      snippet = e.value && e.defanged && e.value !== e.defanged ? globalSearchHighlight(e.value, query) : "";
      break;
    case "case":
      badge = `<span class="badge status">${esc(e.case_status || "open")}</span>`;
      title = globalSearchHighlight(e.name || e.id, query);
      meta = e.priority ? esc(e.priority) : "";
      snippet = e.description ? globalSearchHighlight(e.description, query) : globalSearchHighlight(e.id || "", query);
      break;
    default:
      title = globalSearchHighlight(e.title || e.id || "", query);
  }

  return `<button type="button" class="global-search-item${active ? " is-active" : ""}" id="global-search-option-${index}" tabindex="-1" role="option" aria-selected="${active ? "true" : "false"}" data-search-index="${index}">
    <div class="global-search-item-top">
      ${badge}
      <span class="global-search-item-title">${title}</span>
      ${meta ? `<span class="global-search-item-meta mono">${meta}</span>` : ""}
    </div>
    ${snippet ? `<div class="global-search-item-snippet">${snippet}</div>` : ""}
  </button>`;
}

function updateGlobalSearchTrigger() {
  const btn = document.getElementById("global-search-trigger");
  if (!btn) return;
  const visible = globalSearchCanOpen();
  btn.classList.toggle("hidden", !visible);
  const label = btn.querySelector(".global-search-trigger-label");
  const cid = currentCaseId();
  if (label) {
    label.textContent = cid ? "Search case..." : "Search cases...";
  }
  btn.setAttribute("aria-label", cid ? "Search current case (Ctrl+K)" : "Search cases (Ctrl+K)");
}

function initGlobalSearch() {
  if (globalSearchState.initialized) return;
  globalSearchState.initialized = true;

  const trigger = document.getElementById("global-search-trigger");
  const modal = document.getElementById("global-search-modal");
  const input = document.getElementById("global-search-input");
  const closeBtn = document.getElementById("global-search-close");
  const tabsHost = document.getElementById("global-search-tabs");
  const resultsHost = document.getElementById("global-search-results");
  const footerHost = document.getElementById("global-search-footer");

  if (!modal || !input || !resultsHost) return;

  updateGlobalSearchTrigger();

  if (trigger) {
    trigger.addEventListener("click", () => openGlobalSearch());
  }
  if (closeBtn) {
    closeBtn.addEventListener("click", () => closeGlobalSearch());
  }
  modal.addEventListener("keydown", (ev) => {
    keepTabInside(ev, modal);
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      closeGlobalSearch();
    }
  });
  modal.addEventListener("click", (ev) => {
    if (ev.target === modal) closeGlobalSearch();
  });

  input.addEventListener("input", () => {
    globalSearchState.query = input.value;
    globalSearchState.activeIndex = 0;
    scheduleGlobalSearchFetch();
  });

  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      moveGlobalSearchActive(1);
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      moveGlobalSearchActive(-1);
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      activateGlobalSearchIndex(globalSearchState.activeIndex);
    }
  });

  if (tabsHost) {
    tabsHost.addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-search-cat]");
      if (!btn) return;
      globalSearchState.category = btn.dataset.searchCat || "all";
      globalSearchState.activeIndex = 0;
      renderGlobalSearchBody();
      input.focus();
    });
  }

  resultsHost.addEventListener("click", (ev) => {
    const item = ev.target.closest("[data-search-index]");
    if (!item) return;
    const idx = Number(item.dataset.searchIndex);
    if (!Number.isNaN(idx)) activateGlobalSearchIndex(idx);
  });

  if (footerHost) {
    footerHost.addEventListener("click", (ev) => {
      const btn = ev.target.closest("#global-search-all-events");
      if (!btn) return;
      const cid = globalSearchState.caseId;
      const q = globalSearchState.query.trim();
      closeGlobalSearch();
      if (cid && q) {
        jumpToCaseTimeline(cid, q, null);
      }
    });
  }

  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && ev.key.toLowerCase() === "k") {
      if (!globalSearchCanOpen()) return;
      ev.preventDefault();
      if (globalSearchState.open) closeGlobalSearch();
      else openGlobalSearch();
      return;
    }
    if (ev.key === "Escape" && globalSearchState.open) {
      ev.preventDefault();
      closeGlobalSearch();
      return;
    }
    if (
      ev.key === "/" &&
      !ev.ctrlKey &&
      !ev.metaKey &&
      !ev.altKey &&
      !globalSearchState.open &&
      !globalSearchIsEditableTarget(ev.target) &&
      !document.querySelector("dialog[open]")
    ) {
      if (!globalSearchCanOpen()) return;
      ev.preventDefault();
      openGlobalSearch();
    }
  });
}

function openGlobalSearch() {
  if (!globalSearchCanOpen() || document.querySelector("dialog[open]")) return;
  const modal = document.getElementById("global-search-modal");
  const input = document.getElementById("global-search-input");
  if (!modal || !input) return;

  const cid = currentCaseId();
  const modeChanged = globalSearchState.caseId !== cid || globalSearchState.mode !== (cid ? "case" : "cases");
  if (document.body.classList.contains("sidebar-open")) closeSidebarAndRestoreFocus();
  globalSearchState.lastFocused = document.activeElement;
  globalSearchState.open = true;
  globalSearchState.caseId = cid;
  globalSearchState.mode = cid ? "case" : "cases";
  if (modeChanged) {
    globalSearchState.data = null;
    globalSearchState.error = "";
    globalSearchState.category = "all";
    globalSearchState.activeIndex = 0;
  }

  const scope = document.getElementById("global-search-scope");
  const name = cid && renderedCaseId === cid && document.querySelector(".case-identity h1")?.textContent;
  scope.textContent = cid ? (name || cid) : "All cases";
  scope.title = scope.textContent;
  modal.setAttribute("aria-label", cid ? "Search case" : "Search cases");
  input.placeholder = cid
    ? "Search IP, user, file, command, hash, GUID, rule, IOC..."
    : "Jump to a case by name, description, or ID...";

  modal.classList.remove("hidden");
  modal.setAttribute("aria-hidden", "false");
  input.value = globalSearchState.query;
  renderGlobalSearchBody();
  requestAnimationFrame(() => {
    input.focus();
    input.select();
  });

  if (globalSearchState.mode === "cases") {
    loadGlobalSearchCases();
  } else if (globalSearchState.query.trim()) {
    scheduleGlobalSearchFetch(true);
  }
}

function closeGlobalSearch() {
  const modal = document.getElementById("global-search-modal");
  if (globalSearchState.debounceTimer) {
    clearTimeout(globalSearchState.debounceTimer);
    globalSearchState.debounceTimer = null;
  }
  if (globalSearchState.abortController) {
    globalSearchState.abortController.abort();
    globalSearchState.abortController = null;
  }
  globalSearchState.open = false;
  syncSearchSelection();
  if (modal) {
    modal.classList.add("hidden");
    modal.setAttribute("aria-hidden", "true");
  }
  const prev = globalSearchState.lastFocused;
  globalSearchState.lastFocused = null;
  if (prev && prev !== document.body && prev.isConnected && prev.getClientRects().length) {
    prev.focus();
  } else {
    document.getElementById("global-search-trigger")?.focus();
  }
}

function scheduleGlobalSearchFetch(immediate = false) {
  if (globalSearchState.debounceTimer) {
    clearTimeout(globalSearchState.debounceTimer);
    globalSearchState.debounceTimer = null;
  }
  if (globalSearchState.mode === "cases") {
    renderGlobalSearchBody();
    return;
  }
  const q = globalSearchState.query.trim();
  if (!q) {
    if (globalSearchState.abortController) {
      globalSearchState.abortController.abort();
      globalSearchState.abortController = null;
    }
    globalSearchState.loading = false;
    globalSearchState.error = "";
    globalSearchState.data = null;
    globalSearchState.flatItems = [];
    renderGlobalSearchBody();
    return;
  }
  const run = () => executeGlobalCaseSearch(globalSearchState.caseId, q);
  if (immediate) run();
  else globalSearchState.debounceTimer = setTimeout(run, GLOBAL_SEARCH_DEBOUNCE_MS);
}

async function loadGlobalSearchCases() {
  globalSearchState.loading = true;
  globalSearchState.error = "";
  renderGlobalSearchBody();
  try {
    const cases = await api("/cases");
    globalSearchState.casesCache = Array.isArray(cases) ? cases : [];
    globalSearchState.loading = false;
    renderGlobalSearchBody();
  } catch (e) {
    globalSearchState.loading = false;
    globalSearchState.error = e.message || String(e);
    renderGlobalSearchBody();
  }
}

async function executeGlobalCaseSearch(caseId, q) {
  if (!caseId || !q) return;
  if (globalSearchState.abortController) {
    globalSearchState.abortController.abort();
  }
  const controller = new AbortController();
  globalSearchState.abortController = controller;
  globalSearchState.loading = true;
  globalSearchState.error = "";
  renderGlobalSearchBody();

  try {
    const params = new URLSearchParams({ q, limit: String(GLOBAL_SEARCH_LIMIT) });
    const data = await api(`/cases/${encodeURIComponent(caseId)}/search?${params.toString()}`, {
      signal: controller.signal,
    });
    if (globalSearchState.abortController !== controller) return;
    globalSearchState.loading = false;
    globalSearchState.data = data;
    globalSearchState.activeIndex = 0;
    renderGlobalSearchBody();
  } catch (e) {
    if (e && e.name === "AbortError") return;
    if (globalSearchState.abortController !== controller) return;
    globalSearchState.loading = false;
    globalSearchState.error = (e && e.message) || "Search failed";
    globalSearchState.data = null;
    renderGlobalSearchBody();
  }
}

// The combobox keeps DOM focus while the selected option changes. Never
// leave a reference to the previous result set when it disappears.
function syncSearchSelection() {
  const input = document.getElementById("global-search-input");
  const option = globalSearchState.open && document.querySelector("#global-search-results .is-active");
  input.setAttribute("aria-expanded", String(!!option));
  if (option) input.setAttribute("aria-activedescendant", option.id);
  else input.removeAttribute("aria-activedescendant");
}

function renderGlobalSearchBody() {
  const tabsHost = document.getElementById("global-search-tabs");
  const resultsHost = document.getElementById("global-search-results");
  const footerHost = document.getElementById("global-search-footer");
  if (!resultsHost) return;

  const q = globalSearchState.query.trim();

  if (globalSearchState.mode === "cases") {
    if (tabsHost) tabsHost.innerHTML = "";
    if (globalSearchState.loading && !globalSearchState.casesCache) {
      resultsHost.innerHTML = `<div class="global-search-state">Loading cases...</div>`;
    } else if (globalSearchState.error) {
      resultsHost.innerHTML = `<div class="global-search-state">${esc(globalSearchState.error)}</div>`;
    } else {
      const matched = globalSearchFilterCases(globalSearchState.casesCache || [], q);
      globalSearchState.flatItems = matched.map((c) => ({ kind: "case", entry: c }));
      if (globalSearchState.activeIndex >= globalSearchState.flatItems.length) {
        globalSearchState.activeIndex = 0;
      }
      if (globalSearchState.flatItems.length === 0) {
        resultsHost.innerHTML = `<div class="global-search-state">No matching cases found.</div>`;
      } else {
        const heading = `<div class="global-search-group-title"><span>Cases</span><span>${esc(String(globalSearchState.flatItems.length))}</span></div>`;
        resultsHost.innerHTML =
          heading +
          globalSearchState.flatItems
            .map((item, idx) => globalSearchRenderResultItem(item, idx, globalSearchState.activeIndex, q))
            .join("");
      }
    }
    if (footerHost) {
      footerHost.innerHTML = `<span class="global-search-hints"><kbd class="global-search-kbd">&uarr;&darr;</kbd> navigate &middot; <kbd class="global-search-kbd">Enter</kbd> open case &middot; <kbd class="global-search-kbd">Esc</kbd> close</span>`;
    }
    syncSearchSelection();
    return;
  }

  // Case search mode
  if (tabsHost) {
    tabsHost.innerHTML = globalSearchState.data
      ? globalSearchRenderTabs(globalSearchState.data, globalSearchState.category)
      : "";
  }

  if (!q) {
    globalSearchState.flatItems = [];
    resultsHost.innerHTML = `<div class="global-search-state">Type a keyword, IP, user, filename, command, SHA-256, rule ID, or ATT&amp;CK technique to search across this case.</div>`;
  } else if (globalSearchState.loading && !globalSearchState.data) {
    resultsHost.innerHTML = `<div class="global-search-state">Searching case...</div>`;
  } else if (globalSearchState.error) {
    globalSearchState.flatItems = [];
    resultsHost.innerHTML = `<div class="global-search-state">${esc(globalSearchState.error)}</div>`;
  } else if (globalSearchState.data) {
    const flat = globalSearchFlattenResults(globalSearchState.data, globalSearchState.category);
    globalSearchState.flatItems = flat;
    if (globalSearchState.activeIndex >= flat.length) {
      globalSearchState.activeIndex = 0;
    }
    if (flat.length === 0) {
      resultsHost.innerHTML = `<div class="global-search-state">No matches for &ldquo;${esc(q)}&rdquo;${globalSearchState.category !== "all" ? ` in ${esc(globalSearchState.category)}` : ""}.</div>`;
    } else {
      const counts = globalSearchState.data.counts || {};
      const groupLabels = {
        findings: "Findings",
        events: "Events",
        correlations: "Correlations",
        files: "Source Files",
        iocs: "IOCs",
      };
      let html = "";
      let lastKind = "";
      flat.forEach((item, idx) => {
        if (item.kind !== lastKind) {
          lastKind = item.kind;
          const total = Number(counts[item.kind] || 0);
          html += `<div class="global-search-group-title"><span>${esc(groupLabels[item.kind] || item.kind)}</span><span>${esc(String(total))}</span></div>`;
        }
        html += globalSearchRenderResultItem(item, idx, globalSearchState.activeIndex, q);
      });
      resultsHost.innerHTML = html;
    }
  }

  if (footerHost) {
    const evCount = Number((globalSearchState.data && globalSearchState.data.counts && globalSearchState.data.counts.events) || 0);
    const evShortcut =
      evCount > 0 && q
        ? `<button type="button" id="global-search-all-events" class="global-search-footer-btn">View all ${esc(fmtCount(evCount))} matching event${evCount === 1 ? "" : "s"} in Timeline &rarr;</button>`
        : "";
    footerHost.innerHTML = `<span class="global-search-hints"><kbd class="global-search-kbd">&uarr;&darr;</kbd> navigate &middot; <kbd class="global-search-kbd">Enter</kbd> jump &middot; <kbd class="global-search-kbd">Esc</kbd> close</span>${evShortcut}`;
  }
  syncSearchSelection();
}

function moveGlobalSearchActive(delta) {
  const total = globalSearchState.flatItems.length;
  if (total === 0) return;
  globalSearchState.activeIndex = (globalSearchState.activeIndex + delta + total) % total;
  const resultsHost = document.getElementById("global-search-results");
  if (!resultsHost) return;
  resultsHost.querySelectorAll(".global-search-item").forEach((el) => {
    const isActive = Number(el.dataset.searchIndex) === globalSearchState.activeIndex;
    el.classList.toggle("is-active", isActive);
    el.setAttribute("aria-selected", isActive ? "true" : "false");
    if (isActive && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest" });
    }
  });
  syncSearchSelection();
}

function activateGlobalSearchIndex(index) {
  const item = globalSearchState.flatItems[index];
  if (!item) return;
  const caseId = globalSearchState.caseId;
  const query = globalSearchState.query.trim();
  closeGlobalSearch();

  switch (item.kind) {
    case "case":
      if (item.entry && item.entry.id) {
        window.location.hash = `#/cases/${item.entry.id}/overview`;
      }
      break;
    case "findings":
      jumpToCaseFinding(caseId, item.entry.id);
      break;
    case "events":
      jumpToCaseTimeline(caseId, query, item.entry.id);
      break;
    case "correlations":
      jumpToCaseCorrelation(caseId, item.entry.id);
      break;
    case "files":
      jumpToCaseEvidenceFile(caseId, item.entry.id, item.entry.original_filename || item.entry.path || query);
      break;
    case "iocs":
      jumpToCaseTimeline(caseId, item.entry.value || query, null);
      break;
  }
}

function navigateCaseTabForSearch(caseId, tab) {
  const targetHash = `#/cases/${caseId}/${tab}`;
  if (renderedCaseId === caseId && renderedTab === tab && window.location.hash === targetHash) {
    switchTab(caseId, tab);
    return;
  }
  window.location.hash = targetHash;
}

function pulseSearchHighlight(el) {
  if (!el) return;
  el.classList.add("search-jump-highlight");
  if (typeof el.scrollIntoView === "function") {
    const behavior = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth";
    el.scrollIntoView({ behavior, block: "center" });
  }
  setTimeout(() => el.classList.remove("search-jump-highlight"), 2800);
}

function jumpToCaseTimeline(caseId, query, eventId) {
  filterStates.set("tl", {
    fields: [],
    scope: caseId,
    sel: {},
    from: null,
    to: null,
    raw: {},
    timeRange: true,
    hasSearch: true,
    q: query || "",
    searchFields: TIMELINE_SEARCH_FIELDS,
    qField: "",
    searchDebounceMs: 300,
  });
  resetPage("tl");
  pendingSearchJump = eventId ? { caseId, type: "event", id: eventId, query } : null;
  navigateCaseTabForSearch(caseId, "summary");
}

function applyPendingTimelineJump(caseId, body) {
  if (!pendingSearchJump || pendingSearchJump.type !== "event" || pendingSearchJump.caseId !== caseId) {
    return;
  }
  const eventId = pendingSearchJump.id;
  pendingSearchJump = null;
  if (!eventId || !body) return;

  const escId = globalSearchEscapeSelector(eventId);
  const row = body.querySelector(`.timeline-row[data-event="${escId}"]`);
  if (row) {
    const raw = body.querySelector(`.raw-row[data-for="${escId}"]`);
    if (raw) {
      raw.style.display = "table-row";
      row.classList.add("selected");
      row.setAttribute("aria-expanded", "true");
      const box = raw.querySelector(".evidence-box");
      if (box) loadProvenanceInto(caseId, eventId, box);
    }
    row.focus({ preventScroll: true });
    pulseSearchHighlight(row);
    return;
  }

  // Event is outside the current page: show its provenance panel right above the table.
  const panel = h(`
    <div class="search-event-jump-panel search-jump-highlight">
      <div class="search-event-jump-head">
        <strong>Selected Event Provenance</strong>
        <button type="button" class="secondary small" id="dismiss-event-jump-btn">Dismiss</button>
      </div>
      <div class="evidence-box"></div>
    </div>
  `);
  const dismiss = panel.querySelector("#dismiss-event-jump-btn");
  dismiss.addEventListener("click", () => {
    panel.remove();
    document.getElementById("tl-f-q")?.focus();
  });
  body.prepend(panel);
  dismiss.focus({ preventScroll: true });
  loadProvenanceInto(caseId, eventId, panel.querySelector(".evidence-box"));
  if (typeof panel.scrollIntoView === "function") {
    panel.scrollIntoView({ block: "start" });
  }
}

function jumpToCaseFinding(caseId, findingId) {
  filterStates.delete("fd");
  resetPage("fd");
  pendingSearchJump = { caseId, type: "finding", id: findingId };
  navigateCaseTabForSearch(caseId, "findings");
}

function preparePendingFindingPage(caseId, filteredFindings) {
  if (!pendingSearchJump || pendingSearchJump.type !== "finding" || pendingSearchJump.caseId !== caseId) {
    return;
  }
  const idx = (filteredFindings || []).findIndex((f) => f.finding_id === pendingSearchJump.id);
  if (idx < 0) return;
  const st = pagerStates.get("fd");
  if (st && st.pageSize > 0) {
    st.page = Math.floor(idx / st.pageSize) + 1;
  }
}

function applyPendingFindingJump(caseId, container) {
  if (!pendingSearchJump || pendingSearchJump.type !== "finding" || pendingSearchJump.caseId !== caseId) {
    return;
  }
  const findingId = pendingSearchJump.id;
  pendingSearchJump = null;
  if (!container || !findingId) return;

  const card = container.querySelector(`.finding-card[data-finding-id="${globalSearchEscapeSelector(findingId)}"]`);
  if (!card) return;
  card.querySelector(".finding-toggle").focus({ preventScroll: true });
  pulseSearchHighlight(card);
  const detail = card.querySelector(".finding-detail");
  if (detail && !detail.classList.contains("open")) {
    toggleFindingDetail(card, caseId, findingId);
  }
}

function jumpToCaseCorrelation(caseId, correlationId) {
  pendingSearchJump = { caseId, type: "correlation", id: correlationId };
  navigateCaseTabForSearch(caseId, "correlations");
}

function applyPendingCorrelationJump(caseId, content) {
  if (!pendingSearchJump || pendingSearchJump.type !== "correlation" || pendingSearchJump.caseId !== caseId) {
    return;
  }
  const corrId = pendingSearchJump.id;
  pendingSearchJump = null;
  if (!content || !corrId) return;

  const card = content.querySelector(`[data-correlation-id="${globalSearchEscapeSelector(corrId)}"]`);
  if (card) {
    card.querySelector(".corr-toggle")?.focus({ preventScroll: true });
    pulseSearchHighlight(card);
  }
}

function jumpToCaseEvidenceFile(caseId, fileId, searchTerm) {
  pendingSearchJump = { caseId, type: "file", id: fileId, query: searchTerm || "" };
  navigateCaseTabForSearch(caseId, "evidence");
}

function consumePendingEvidenceJump(caseId) {
  if (!pendingSearchJump || pendingSearchJump.type !== "file" || pendingSearchJump.caseId !== caseId) {
    return null;
  }
  const jump = pendingSearchJump;
  pendingSearchJump = null;
  return jump;
}

function highlightEvidenceFileRow(container, fileId) {
  if (!container || !fileId) return;
  const row = container.querySelector(`.evidence-file-row[data-file-id="${globalSearchEscapeSelector(fileId)}"]`);
  if (row) pulseSearchHighlight(row);
}

window.addEventListener("unhandledrejection", (ev) => {
  if (ev && ev.reason && ev.reason.name === "AbortError") {
    ev.preventDefault();
  }
});
