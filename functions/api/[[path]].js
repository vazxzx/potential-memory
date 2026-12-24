const SESSION_COOKIE = "council_session";
const SESSION_TTL_SECONDS = 12 * 60 * 60;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 10;

const json = (data, status = 200, extraHeaders = {}) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extraHeaders }
});
const fail = (message, status = 400) => json({ error: message }, status);
const now = () => new Date().toISOString();
const uuid = () => crypto.randomUUID();
function activityStatement(db, eventType, message, entityId = null, createdAt = now()) {
  return db.prepare("INSERT INTO activity_logs (id, event_type, message, entity_id, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(uuid(), eventType, String(message || "").slice(0, 500), entityId, createdAt);
}
async function logActivity(db, eventType, message, entityId = null) {
  try { await activityStatement(db, eventType, message, entityId).run(); }
  catch (error) { console.error("Activity log write failed:", error); }
}
async function runBatches(db, statements, batchSize = 40) {
  for (let i = 0; i < statements.length; i += batchSize) await db.batch(statements.slice(i, i + batchSize));
}
const rupees = cents => "₹" + (Number(cents || 0) / 100).toFixed(2);

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sessionKey(env) {
  const secret = String(env.COUNCIL_SESSION_SECRET || "");
  if (secret.length < 32) throw new Error("Council password sign-in is not configured.");
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function signSession(env, payload) {
  const signature = await crypto.subtle.sign("HMAC", await sessionKey(env), new TextEncoder().encode(payload));
  return encodeBase64Url(new Uint8Array(signature));
}

function cookieValue(request, name) {
  const prefix = name + "=";
  const cookie = (request.headers.get("cookie") || "").split(";").map(value => value.trim()).find(value => value.startsWith(prefix));
  return cookie ? cookie.slice(prefix.length) : "";
}

async function hasSession(request, env) {
  if (env.LOCAL_DEV === "true") return true;
  const token = cookieValue(request, SESSION_COOKIE), parts = token.split(".");
  if (parts.length !== 2) return false;
  try {
    const valid = await crypto.subtle.verify("HMAC", await sessionKey(env), decodeBase64Url(parts[1]), new TextEncoder().encode(parts[0]));
    if (!valid) return false;
    const payload = new TextDecoder().decode(decodeBase64Url(parts[0]));
    const expiry = Number(payload.split(".")[0]);
    return Number.isSafeInteger(expiry) && expiry > Math.floor(Date.now() / 1000);
  } catch { return false; }
}

async function loginIpKey(request, env) {
  const key = await sessionKey(env);
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("login-ip:" + ip));
  return encodeBase64Url(new Uint8Array(digest));
}

async function authenticate(request, env, parts) {
  const method = request.method.toUpperCase();
  if (parts.length === 2 && parts[1] === "session" && method === "GET") {
    return json({ authenticated: await hasSession(request, env) });
  }
  if (parts.length === 2 && parts[1] === "logout" && method === "POST") {
    return json({ authenticated: false }, 200, { "set-cookie": SESSION_COOKIE + "=; Path=/api; Max-Age=0; HttpOnly; Secure; SameSite=Strict" });
  }
  if (parts.length !== 2 || parts[1] !== "login" || method !== "POST") return fail("API route not found.", 404);
  if (env.LOCAL_DEV === "true") return json({ authenticated: true });
  if (!env.COUNCIL_PASSWORD || !env.COUNCIL_SESSION_SECRET) return fail("Council password sign-in is not configured.", 503);

  const ipKey = await loginIpKey(request, env), timestamp = Date.now();
  const attempts = await env.DB.prepare("SELECT failures, window_started_at, blocked_until FROM login_attempts WHERE ip_key=?").bind(ipKey).first();
  if (attempts && Number(attempts.blocked_until) > timestamp) {
    return fail("Too many incorrect passwords. Try again in a few minutes.", 429);
  }

  const body = await bodyJson(request), supplied = String(body.password || "");
  const expectedBytes = new TextEncoder().encode(String(env.COUNCIL_PASSWORD));
  const suppliedBytes = new TextEncoder().encode(supplied);
  let mismatch = expectedBytes.length ^ suppliedBytes.length;
  for (let i = 0; i < Math.max(expectedBytes.length, suppliedBytes.length); i++) mismatch |= (expectedBytes[i] || 0) ^ (suppliedBytes[i] || 0);
  if (mismatch !== 0) {
    const freshWindow = !attempts || timestamp - Number(attempts.window_started_at) >= LOGIN_WINDOW_MS;
    const failures = freshWindow ? 1 : Number(attempts.failures) + 1;
    const windowStartedAt = freshWindow ? timestamp : Number(attempts.window_started_at);
    const blockedUntil = failures >= LOGIN_MAX_FAILURES ? timestamp + LOGIN_WINDOW_MS : 0;
    await env.DB.prepare("INSERT INTO login_attempts (ip_key, failures, window_started_at, blocked_until) VALUES (?, ?, ?, ?) ON CONFLICT(ip_key) DO UPDATE SET failures=excluded.failures, window_started_at=excluded.window_started_at, blocked_until=excluded.blocked_until")
      .bind(ipKey, failures, windowStartedAt, blockedUntil).run();
    return fail("Incorrect password.", 401);
  }

  await env.DB.prepare("DELETE FROM login_attempts WHERE ip_key=?").bind(ipKey).run();
  const expires = Math.floor(timestamp / 1000) + SESSION_TTL_SECONDS;
  const payload = encodeBase64Url(new TextEncoder().encode(expires + "." + uuid()));
  const signature = await signSession(env, payload);
  const cookie = SESSION_COOKIE + "=" + payload + "." + signature + "; Path=/api; Max-Age=" + SESSION_TTL_SECONDS + "; HttpOnly; Secure; SameSite=Strict";
  return json({ authenticated: true }, 200, { "set-cookie": cookie });
}

async function requireCouncil(request, env) {
  if (await hasSession(request, env)) return { role: "council" };
  throw new Error("Council sign-in is required.");
}

function googleRedirectUri(request) {
  return new URL("/api/drive/callback", request.url).toString();
}

function googleClient(env) {
  const clientId = String(env.GOOGLE_CLIENT_ID || "").trim();
  const clientSecret = String(env.GOOGLE_CLIENT_SECRET || "").trim();
  if (!clientId || !clientSecret) throw new Error("Google Drive is not configured for this Pages project.");
  return { clientId, clientSecret };
}

async function sha256Base64Url(value) {
  return encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
}

async function refreshTokenKey(env) {
  const secret = String(env.COUNCIL_SESSION_SECRET || "");
  if (secret.length < 32) throw new Error("Google Drive token encryption is not configured.");
  const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("google-drive-refresh-token:" + secret));
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptRefreshToken(env, token) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await refreshTokenKey(env), new TextEncoder().encode(token));
  return { ciphertext: encodeBase64Url(new Uint8Array(encrypted)), iv: encodeBase64Url(iv) };
}

async function decryptRefreshToken(env, row) {
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decodeBase64Url(row.refresh_token_iv) }, await refreshTokenKey(env), decodeBase64Url(row.refresh_token_ciphertext));
  return new TextDecoder().decode(plain);
}

async function googleAccessToken(env, config) {
  const { clientId, clientSecret } = googleClient(env);
  let refreshToken;
  try { refreshToken = await decryptRefreshToken(env, config); }
  catch { throw new Error("Google Drive connection is unavailable. Reconnect Google Drive."); }
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret, refresh_token: refreshToken, grant_type: "refresh_token" })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.access_token) throw new Error("Google Drive authorization expired. Reconnect Google Drive.");
  return data.access_token;
}

async function driveConfig(db) {
  return db.prepare("SELECT refresh_token_ciphertext, refresh_token_iv, folder_id FROM google_drive_config WHERE id=1").first();
}

async function createDriveFolder(accessToken) {
  const response = await fetch("https://www.googleapis.com/drive/v3/files?fields=id", {
    method: "POST",
    headers: { authorization: "Bearer " + accessToken, "content-type": "application/json" },
    body: JSON.stringify({ name: "Council Finance Bills", mimeType: "application/vnd.google-apps.folder" })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.id) throw new Error("Could not create the council bills folder in Google Drive.");
  return data.id;
}

async function driveStatus(db) {
  return { connected: !!await driveConfig(db) };
}

async function startGoogleConnect(request, env) {
  const { clientId } = googleClient(env), db = env.DB;
  const stateBytes = crypto.getRandomValues(new Uint8Array(32));
  const state = encodeBase64Url(stateBytes);
  const verifier = encodeBase64Url(crypto.getRandomValues(new Uint8Array(48)));
  const challenge = await sha256Base64Url(verifier);
  const expiresAt = Date.now() + 10 * 60 * 1000;
  await db.prepare("DELETE FROM google_oauth_states WHERE expires_at<=?").bind(Date.now()).run();
  await db.prepare("INSERT INTO google_oauth_states (state_hash, code_verifier, expires_at) VALUES (?, ?, ?)").bind(await sha256Base64Url(state), verifier, expiresAt).run();
  const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  authUrl.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: googleRedirectUri(request),
    response_type: "code",
    scope: "https://www.googleapis.com/auth/drive.file",
    access_type: "offline",
    prompt: "consent",
    include_granted_scopes: "true",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256"
  }).toString();
  return json({ authorizationUrl: authUrl.toString() });
}

async function finishGoogleConnect(request, env) {
  const callback = new URL(request.url), state = callback.searchParams.get("state") || "", code = callback.searchParams.get("code") || "";
  if (!state || !code || callback.searchParams.has("error")) return Response.redirect(new URL("/?drive=cancelled", request.url), 303);
  const stateHash = await sha256Base64Url(state);
  const consumed = await env.DB.prepare("DELETE FROM google_oauth_states WHERE state_hash=? AND expires_at>? RETURNING code_verifier").bind(stateHash, Date.now()).first();
  if (!consumed) return Response.redirect(new URL("/?drive=state-expired", request.url), 303);

  const { clientId, clientSecret } = googleClient(env);
  const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code,
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uri: googleRedirectUri(request),
      grant_type: "authorization_code",
      code_verifier: consumed.code_verifier
    })
  });
  const tokens = await tokenResponse.json().catch(() => ({}));
  if (!tokenResponse.ok || !tokens.access_token) return Response.redirect(new URL("/?drive=connect-failed", request.url), 303);
  const existing = await driveConfig(env.DB);
  const refreshToken = tokens.refresh_token || (existing ? await decryptRefreshToken(env, existing) : "");
  if (!refreshToken) return Response.redirect(new URL("/?drive=missing-refresh-token", request.url), 303);
  const accessToken = tokens.access_token;
  let folderId = existing?.folder_id || "";
  if (!folderId) folderId = await createDriveFolder(accessToken);
  const encrypted = await encryptRefreshToken(env, refreshToken);
  await env.DB.prepare("INSERT INTO google_drive_config (id, refresh_token_ciphertext, refresh_token_iv, folder_id, connected_at) VALUES (1, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET refresh_token_ciphertext=excluded.refresh_token_ciphertext, refresh_token_iv=excluded.refresh_token_iv, folder_id=excluded.folder_id, connected_at=excluded.connected_at")
    .bind(encrypted.ciphertext, encrypted.iv, folderId, now()).run();
  await logActivity(env.DB, "drive_connected", "Google Drive connected for bill storage.");
  return Response.redirect(new URL("/?drive=connected", request.url), 303);
}

async function uploadDriveBill(db, env, expense, file) {
  if (!(file instanceof File) || !["image/jpeg", "image/png", "image/webp"].includes(file.type)) return fail("Choose a JPEG, PNG, or WebP bill image.");
  if (file.size > 8 * 1024 * 1024) return fail("Bill images must be 8 MB or smaller.");
  const config = await driveConfig(db);
  if (!config) return fail("Connect Google Drive before uploading a bill.", 409);
  const accessToken = await googleAccessToken(env, config);
  const boundary = "council-bill-" + uuid();
  const metadata = JSON.stringify({ name: String(file.name || "bill image").replace(/[\\/\0-\x1f]/g, "_").slice(0, 180), parents: [config.folder_id] });
  const prefix = new TextEncoder().encode("--" + boundary + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + metadata + "\r\n--" + boundary + "\r\nContent-Type: " + file.type + "\r\n\r\n");
  const suffix = new TextEncoder().encode("\r\n--" + boundary + "--");
  const bytes = new Uint8Array(await file.arrayBuffer());
  const payload = new Uint8Array(prefix.length + bytes.length + suffix.length);
  payload.set(prefix, 0); payload.set(bytes, prefix.length); payload.set(suffix, prefix.length + bytes.length);
  const response = await fetch("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,mimeType", {
    method: "POST",
    headers: { authorization: "Bearer " + accessToken, "content-type": "multipart/related; boundary=" + boundary },
    body: payload
  });
  const uploaded = await response.json().catch(() => ({}));
  if (!response.ok || !uploaded.id) return fail("Google Drive could not save the bill image. Check the Drive connection and storage quota.", 502);
  await db.prepare("UPDATE expenses SET bill_drive_file_id=?, bill_name=?, bill_type=?, bill_url=NULL, updated_at=? WHERE id=?")
    .bind(uploaded.id, String(uploaded.name || file.name || "bill image").slice(0, 180), String(uploaded.mimeType || file.type), now(), expense.id).run();
  await logActivity(db, "bill_uploaded", (expense.bill_drive_file_id ? "Bill image replaced for expense: " : "Bill image added to expense: ") + expense.description, expense.id);
  if (expense.bill_drive_file_id) {
    await fetch("https://www.googleapis.com/drive/v3/files/" + encodeURIComponent(expense.bill_drive_file_id), { method: "DELETE", headers: { authorization: "Bearer " + accessToken } }).catch(() => {});
  }
  return json({ ok: true, fileId: uploaded.id });
}

async function streamDriveBill(request, env, expense) {
  const config = await driveConfig(env.DB);
  if (!config) return fail("Google Drive is not connected.", 409);
  const accessToken = await googleAccessToken(env, config);
  const response = await fetch("https://www.googleapis.com/drive/v3/files/" + encodeURIComponent(expense.bill_drive_file_id) + "?alt=media", { headers: { authorization: "Bearer " + accessToken } });
  if (!response.ok) return fail("The bill could not be opened from Google Drive.", 502);
  const mime = ["image/jpeg", "image/png", "image/webp"].includes(expense.bill_type) ? expense.bill_type : "application/octet-stream";
  return new Response(response.body, { headers: { "content-type": mime, "content-disposition": "inline; filename*=UTF-8''" + encodeURIComponent(expense.bill_name || "bill"), "cache-control": "private, no-store", "x-content-type-options": "nosniff" } });
}

function parseSheetUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error("Enter a valid Google Sheets URL."); }
  const match = url.pathname.match(/\/spreadsheets\/d\/([^/]+)/);
  if (url.hostname !== "docs.google.com" || !match || match[1] === "e") throw new Error("Use a Google Sheets edit URL for a response tab.");
  const gid = url.searchParams.get("gid") || (url.hash.match(/gid=(\d+)/) || [])[1] || "0";
  if (!/^\d+$/.test(gid)) throw new Error("The Google Sheets tab link must include a numeric gid.");
  return { sheetId: match[1], gid, id: match[1] + ":" + gid, url: url.toString() };
}

function parseCsv(text) {
  const rows = [];
  let row = [], cell = "", quoted = false;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (quoted) {
      if (char === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (char === '"') quoted = false;
      else cell += char;
    } else if (char === '"') quoted = true;
    else if (char === ",") { row.push(cell); cell = ""; }
    else if (char === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; }
    else if (char !== "\r") cell += char;
  }
  if (cell.length || row.length) { row.push(cell); rows.push(row); }
  return rows.filter(line => line.some(value => String(value).trim()));
}

function norm(value) { return String(value || "").toLowerCase().trim().replace(/[^a-z0-9]/g, ""); }
function choose(headers, names, pattern) {
  let i = headers.findIndex(header => names.includes(norm(header)));
  return i >= 0 ? i : headers.findIndex(header => pattern.test(norm(header)));
}
function dateValue(value) {
  if (!value) return new Date().toISOString().slice(0, 10);
  const date = new Date(String(value).trim());
  return Number.isNaN(+date) ? String(value).trim().slice(0, 40) : date.toISOString().slice(0, 10);
}
async function rowHash(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}

async function readSheet(source) {
  const base = "https://docs.google.com/spreadsheets/d/" + encodeURIComponent(source.sheet_id);
  let response = await fetch(base + "/export?format=csv&gid=" + encodeURIComponent(source.gid), { redirect: "follow" });
  let body = response.ok ? await response.text() : "";
  if (!body || /<html|<!doctype/i.test(body.slice(0, 400))) {
    response = await fetch(base + "/gviz/tq?tqx=out:csv&gid=" + encodeURIComponent(source.gid), { redirect: "follow" });
    body = response.ok ? await response.text() : "";
  }
  if (!response.ok || !body || /<html|<!doctype/i.test(body.slice(0, 400))) throw new Error("Google could not read this tab. Make sure it is shared as anyone-with-the-link viewer or published read-only.");
  const rows = parseCsv(body);
  if (rows.length < 2) return [];
  const headers = rows.shift().map(value => value.trim());
  const nameI = choose(headers, ["name", "fullname", "payer", "paidby", "contributor", "membername", "studentname", "yourname"], /name|payer|contributor|member|student/);
  const amountI = choose(headers, ["amount", "amountpaid", "paymentamount", "contributionamount", "paidamount", "money", "total", "rupees", "amountinr"], /amount|rupee|money|contribut|paid/);
  const dateI = choose(headers, ["timestamp", "date", "paidon", "paymentdate", "submissiontime", "submittedat"], /timestamp|date|submitted/);
  const responseI = headers.findIndex(h => /paid|paymentstatus|status|response/i.test(h));
  const rollI = choose(headers, ["rollno", "rollnumber", "studentid"], /rollno|rollnumber/);
  let fixedI = -1, fixedAmount = 0;
  if (amountI < 0) {
    fixedI = headers.findIndex(h => /pay/i.test(h) && /(?:₹|rs\.?|inr)\s*[\d,]+/i.test(h));
    const match = fixedI >= 0 ? headers[fixedI].match(/(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d+)?)/i) : null;
    fixedAmount = match ? Number(match[1].replace(/,/g, "")) : 0;
  }
  if (amountI < 0 && !fixedAmount) throw new Error("No amount column found. Add an amount column or put a fixed rupee amount in the payment question header.");
  const occurrences = new Map(), stableOccurrences = new Map(), output = [];
  for (let index = 0; index < rows.length; index++) {
    const row = rows[index];
    const response = fixedI >= 0 ? String(row[fixedI] || "").trim() : responseI >= 0 ? String(row[responseI] || "").trim() : "";
    if (response && !/\b(paid|yes|done|complete|completed|success|successful|confirmed)\b/i.test(response)) continue;
    const raw = amountI >= 0 ? String(row[amountI] || "").replace(/[₹,$\s,]/g, "") : String(fixedAmount);
    const amount = Number(raw);
    if (!Number.isFinite(amount) || amount <= 0) continue;
    const name = nameI >= 0 && String(row[nameI] || "").trim() ? String(row[nameI]).trim().slice(0, 120) : "Form respondent";
    const date = dateValue(dateI >= 0 ? row[dateI] : "");
    const roll = rollI >= 0 ? String(row[rollI] || "").trim() : "";
    const cents = Math.round(amount * 100);
    const legacyIdentity = [date, norm(name), cents, norm(roll)].join("|");
    const legacyOccurrence = occurrences.get(legacyIdentity) || 0;
    occurrences.set(legacyIdentity, legacyOccurrence + 1);
    const legacyRowKey = await rowHash(source.id + "|" + legacyIdentity + "|" + legacyOccurrence);
    const stableIdentity = [dateI >= 0 ? String(row[dateI] || "").trim() : date, norm(name), norm(roll)].join("|");
    const stableOccurrence = stableOccurrences.get(stableIdentity) || 0;
    stableOccurrences.set(stableIdentity, stableOccurrence + 1);
    const identityKey = await rowHash(source.id + "|" + stableIdentity + "|" + stableOccurrence);
    const id = "sheet-" + identityKey;
    output.push({ id, row_key: identityKey, identity_key: identityKey, legacy_row_key: legacyRowKey, name, amount_cents: cents, date });
  }
  return output;
}

async function readSheetTitle(source) {
  const url = "https://docs.google.com/spreadsheets/d/" + encodeURIComponent(source.sheet_id) + "/edit?gid=" + encodeURIComponent(source.gid);
  const response = await fetch(url, { redirect: "follow" });
  if (!response.ok) return "";
  const html = (await response.text()).slice(0, 200000);
  const match = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!match) return "";
  const title = match[1].replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/\s*-\s*Google Sheets\s*$/i, "").trim();
  return !title || /^(google sheets|sign in|google drive)$/i.test(title) ? "" : title.slice(0, 100);
}

async function syncSource(db, source) {
  try {
    const titlePromise = /^(?:Council response sheet|Google Sheet(?: \d+)?)$/i.test(String(source.name || "")) ? readSheetTitle(source).catch(() => "") : Promise.resolve("");
    const [rows, sheetTitle] = await Promise.all([readSheet(source), titlePromise]);
    const stamp = now();
    const statements = [];
    if (sheetTitle && sheetTitle !== source.name) {
      statements.push(db.prepare("UPDATE sources SET name=? WHERE id=?").bind(sheetTitle, source.id));
      source.name = sheetTitle;
    }
    const [ignored, existing] = await Promise.all([
      db.prepare("SELECT source_row_key, source_identity_key FROM ignored_contributions WHERE source_id=?").bind(source.id).all(),
      db.prepare("SELECT id, source_row_key, source_identity_key, name, date, amount_cents, amount_override_cents FROM contributions WHERE source_id=? AND origin='sheet' ORDER BY created_at, id").bind(source.id).all()
    ]);
    const ignoredKeys = new Set(ignored.results.flatMap(item => [item.source_row_key, item.source_identity_key].filter(Boolean)));
    const currentKeys = new Set(rows.map(row => row.row_key));
    const existingByKey = new Map(existing.results.filter(item => item.source_row_key).map(item => [item.source_row_key, item]));
    const legacyCandidates = new Map();
    for (const item of existing.results) {
      if (currentKeys.has(item.source_row_key) || ignoredKeys.has(item.source_row_key) || ignoredKeys.has(item.source_identity_key)) continue;
      const key = String(item.date || "") + "|" + norm(item.name);
      const list = legacyCandidates.get(key) || [];
      list.push(item);
      legacyCandidates.set(key, list);
    }
    for (const row of rows) {
      if (ignoredKeys.has(row.row_key) || ignoredKeys.has(row.legacy_row_key)) continue;
      const existingRow = existingByKey.get(row.row_key);
      if (existingRow) {
        const amountChanged = existingRow.amount_override_cents == null && Number(existingRow.amount_cents) !== Number(row.amount_cents);
        const changed = existingRow.name !== row.name || String(existingRow.date) !== String(row.date) || amountChanged;
        const syncedAmount = existingRow.amount_override_cents == null ? row.amount_cents : Number(existingRow.amount_override_cents);
        statements.push(db.prepare("UPDATE contributions SET name=?, amount_cents=?, date=?, source_identity_key=?, updated_at=? WHERE id=?")
          .bind(row.name, syncedAmount, row.date, row.identity_key, stamp, existingRow.id));
        if (changed) statements.push(activityStatement(db, "sheet_contribution_updated", "Sheet contribution updated: " + row.name + (amountChanged ? " · " + rupees(row.amount_cents) : "") + " · " + source.name, existingRow.id, stamp));
        continue;
      }
      const candidateKey = String(row.date || "") + "|" + norm(row.name);
      const candidates = legacyCandidates.get(candidateKey) || [];
      const legacy = candidates.shift();
      if (legacy) {
        const amountChanged = legacy.amount_override_cents == null && Number(legacy.amount_cents) !== Number(row.amount_cents);
        const syncedAmount = legacy.amount_override_cents == null ? row.amount_cents : Number(legacy.amount_override_cents);
        statements.push(db.prepare("UPDATE contributions SET source_row_key=?, source_identity_key=?, name=?, amount_cents=?, date=?, updated_at=? WHERE id=?")
          .bind(row.row_key, row.identity_key, row.name, syncedAmount, row.date, stamp, legacy.id));
        existingByKey.set(row.row_key, legacy);
        if (amountChanged) statements.push(activityStatement(db, "sheet_contribution_updated", "Sheet contribution amount updated: " + row.name + " · " + rupees(legacy.amount_cents) + " → " + rupees(row.amount_cents) + " · " + source.name, legacy.id, stamp));
      } else {
        statements.push(db.prepare("INSERT INTO contributions (id, source_id, source_row_key, source_identity_key, origin, name, amount_cents, date, purpose, verified, created_at, updated_at) VALUES (?, ?, ?, ?, 'sheet', ?, ?, ?, '', 0, ?, ?) ON CONFLICT(source_id, source_row_key) DO UPDATE SET name=excluded.name, amount_cents=COALESCE(contributions.amount_override_cents, excluded.amount_cents), date=excluded.date, source_identity_key=excluded.source_identity_key, updated_at=excluded.updated_at")
          .bind(row.id, source.id, row.row_key, row.identity_key, row.name, row.amount_cents, row.date, stamp, stamp));
        statements.push(activityStatement(db, "sheet_contribution_imported", "Contribution imported from " + source.name + ": " + row.name + " · " + rupees(row.amount_cents), row.id, stamp));
      }
    }
    statements.push(db.prepare("UPDATE sources SET last_synced=?, sync_error=NULL WHERE id=?").bind(stamp, source.id));
    await runBatches(db, statements);
    return { id: source.id, count: rows.length, error: null };
  } catch (error) {
    await db.prepare("UPDATE sources SET sync_error=? WHERE id=?").bind(String(error.message || "Sheet sync failed").slice(0, 400), source.id).run();
    await logActivity(db, "sheet_sync_failed", "Sheet sync failed for " + source.name + ": " + String(error.message || "Unknown error"), source.id);
    return { id: source.id, count: 0, error: String(error.message || "Sheet sync failed") };
  }
}

async function bootstrap(env) {
  const [sources, contributions, expenses, drive] = await Promise.all([
    env.DB.prepare("SELECT id, name, url, last_synced, sync_error FROM sources WHERE active=1 ORDER BY created_at").all(),
    env.DB.prepare("SELECT c.id, c.origin, c.name, c.amount_cents, c.date, c.purpose, c.verified, c.declined, c.created_at, s.name AS source_name FROM contributions c LEFT JOIN sources s ON s.id=c.source_id WHERE c.removed=0 ORDER BY c.date DESC, c.created_at DESC").all(),
    env.DB.prepare("SELECT expense_no, id, date, description, department, required_amount_cents, paid_amount_cents, bill_url, bill_drive_file_id, bill_name, bill_type, created_at, updated_at FROM expenses ORDER BY date DESC, created_at DESC").all(),
    driveConfig(env.DB)
  ]);
  const lastSync = sources.results.reduce((latest, source) => source.last_synced && source.last_synced > latest ? source.last_synced : latest, "");
  const cleanExpenses = expenses.results.map(expense => ({ ...expense, status: expense.paid_amount_cents >= expense.required_amount_cents ? "paid" : "pending" }));
  return json({ sources: sources.results, contributions: contributions.results, expenses: cleanExpenses, lastSync, driveConnected: !!drive });
}

async function bodyJson(request) {
  try { return await request.json(); } catch { throw new Error("Request body must be valid JSON."); }
}
function validDate(value) { return /^\d{4}-\d{2}-\d{2}$/.test(String(value || "")); }
function validDriveBillUrl(value) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  let url;
  try { url = new URL(raw); } catch { throw new Error("Enter a valid Google Drive bill link."); }
  const filePath = /^\/file\/d\/[A-Za-z0-9_-]+(?:\/|$)/.test(url.pathname);
  const openLink = url.pathname === "/open" && /^[A-Za-z0-9_-]+$/.test(url.searchParams.get("id") || "");
  if (url.protocol !== "https:" || url.hostname !== "drive.google.com" || url.username || url.password || (!filePath && !openLink)) {
    throw new Error("Use a Google Drive file link, such as https://drive.google.com/file/d/…/view.");
  }
  return url.toString();
}
function safeExpense(row) { return { ...row, status: Number(row.paid_amount_cents) >= Number(row.required_amount_cents) ? "paid" : "pending" }; }

async function route(request, env) {
  const url = new URL(request.url);
  const parts = url.pathname.split("/").filter(Boolean).slice(1);
  const method = request.method.toUpperCase();
  if (parts.length === 1 && parts[0] === "logs" && method === "GET") {
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit")) || 100));
    const beforeTime = url.searchParams.get("beforeTime"), beforeId = url.searchParams.get("beforeId");
    const result = beforeTime && beforeId
      ? await env.DB.prepare("SELECT id, event_type, message, entity_id, created_at FROM activity_logs WHERE created_at<? OR (created_at=? AND id<?) ORDER BY created_at DESC, id DESC LIMIT ?").bind(beforeTime, beforeTime, beforeId, limit).all()
      : await env.DB.prepare("SELECT id, event_type, message, entity_id, created_at FROM activity_logs ORDER BY created_at DESC, id DESC LIMIT ?").bind(limit).all();
    const entries = result.results || [], last = entries[entries.length - 1];
    return json({ entries, hasMore: entries.length === limit, cursor: last ? { beforeTime: last.created_at, beforeId: last.id } : null });
  }
  if (parts.length === 1 && parts[0] === "bootstrap" && method === "GET") return bootstrap(env);
  if (parts.length === 2 && parts[0] === "drive" && parts[1] === "connect" && method === "POST") return startGoogleConnect(request, env);
  if (parts.length === 2 && parts[0] === "drive" && parts[1] === "callback" && method === "GET") return finishGoogleConnect(request, env);

  if (parts.length === 1 && parts[0] === "sync" && method === "POST") {
    const sources = await env.DB.prepare("SELECT * FROM sources WHERE active=1 ORDER BY created_at").all();
    const results = [];
    for (const source of sources.results) results.push(await syncSource(env.DB, source));
    return json({ results, lastSync: now() });
  }

  if (parts.length === 1 && parts[0] === "sources" && method === "GET") {
    const result = await env.DB.prepare("SELECT id, name, url, last_synced, sync_error FROM sources WHERE active=1 ORDER BY created_at").all();
    return json({ sources: result.results });
  }
  if (parts.length === 1 && parts[0] === "sources" && method === "POST") {
    const body = await bodyJson(request);
    const parsed = parseSheetUrl(body.url);
    const name = String(body.name || "Google Sheet").trim().slice(0, 100) || "Google Sheet";
    await env.DB.prepare("INSERT INTO sources (id, sheet_id, gid, name, url, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, url=excluded.url, active=1")
      .bind(parsed.id, parsed.sheetId, parsed.gid, name, parsed.url, now()).run();
    const source = await env.DB.prepare("SELECT * FROM sources WHERE id=?").bind(parsed.id).first();
    const result = await syncSource(env.DB, source);
    await logActivity(env.DB, "sheet_connected", "Sheet connected: " + source.name, source.id);
    return json({ id: parsed.id, sync: result }, result.error ? 207 : 201);
  }
  if (parts.length === 2 && parts[0] === "sources" && method === "DELETE") {
    const id = decodeURIComponent(parts[1]), source = await env.DB.prepare("SELECT name FROM sources WHERE id=? AND active=1").bind(id).first();
    await env.DB.prepare("UPDATE sources SET active=0 WHERE id=?").bind(id).run();
    if (source) await logActivity(env.DB, "sheet_disconnected", "Sheet disconnected: " + source.name, id);
    return json({ ok: true, historyKept: true });
  }

  if (parts.length === 1 && parts[0] === "contributions" && method === "POST") {
    const body = await bodyJson(request), name = String(body.name || "").trim().slice(0, 120), amount = Number(body.amount_cents), date = String(body.date || "");
    if (!name) return fail("Enter the contributor's name.");
    if (!Number.isSafeInteger(amount) || amount <= 0) return fail("Enter a valid contribution amount.");
    if (!validDate(date)) return fail("Enter a valid contribution date.");
    const id = uuid(), stamp = now(), purpose = String(body.purpose || "").trim().slice(0, 160);
    await env.DB.prepare("INSERT INTO contributions (id, origin, name, amount_cents, date, purpose, verified, created_at, updated_at) VALUES (?, 'manual', ?, ?, ?, ?, 1, ?, ?)")
      .bind(id, name, amount, date, purpose, stamp, stamp).run();
    await logActivity(env.DB, "contribution_added", "Manual contribution added: " + name + " · " + rupees(amount), id);
    return json({ id, verified: 1 }, 201);
  }
  if (parts.length === 2 && parts[0] === "contributions" && method === "PATCH") {
    const body = await bodyJson(request), id = decodeURIComponent(parts[1]);
    const contribution = await env.DB.prepare("SELECT origin, name, amount_cents, verified, declined, removed FROM contributions WHERE id=?").bind(id).first();
    if (!contribution) return fail("Contribution not found.", 404);
    if (Object.prototype.hasOwnProperty.call(body, "amount_cents")) {
      if (Number(contribution.verified) !== 1 || Number(contribution.declined) === 1 || Number(contribution.removed) === 1) return fail("Only an approved contribution can have its amount edited.", 409);
      const amount = Number(body.amount_cents);
      if (!Number.isSafeInteger(amount) || amount <= 0) return fail("Enter a valid contribution amount.");
      if (amount === Number(contribution.amount_cents)) return json({ ok: true, amount_cents: amount });
      await env.DB.prepare("UPDATE contributions SET amount_cents=?, amount_override_cents=?, updated_at=? WHERE id=?")
        .bind(amount, amount, now(), id).run();
      await logActivity(env.DB, "contribution_amount_edited", "Approved contribution amount edited: " + contribution.name + " · " + rupees(contribution.amount_cents) + " → " + rupees(amount), id);
      return json({ ok: true, amount_cents: amount });
    }
    if (Object.prototype.hasOwnProperty.call(body, "declined")) {
      if (Number(contribution.removed) === 1) return fail("This contribution has been removed.", 409);
      const declined = body.declined === true ? 1 : 0;
      if (Number(contribution.declined) === declined) return json({ ok: true, declined: declined === 1 });
      await env.DB.prepare("UPDATE contributions SET declined=?, removed=0, updated_at=? WHERE id=?").bind(declined, now(), id).run();
      await logActivity(env.DB, declined ? "contribution_declined" : "contribution_restored", (declined ? "Contribution declined: " : "Contribution returned to review: ") + contribution.name + " · " + rupees(contribution.amount_cents), id);
      return json({ ok: true, declined: body.declined === true });
    }
    if (contribution.origin !== "sheet") return fail("Only imported sheet contributions need bank confirmation.", 409);
    if (Number(contribution.declined) === 1 || Number(contribution.removed) === 1) return fail("Restore this contribution before confirming it.", 409);
    const verified = body.verified === true ? 1 : 0;
    if (Number(contribution.verified) === verified) return json({ ok: true, verified });
    await env.DB.prepare("UPDATE contributions SET verified=?, updated_at=? WHERE id=?").bind(verified, now(), id).run();
    await logActivity(env.DB, verified ? "contribution_approved" : "contribution_unapproved", (verified ? "Contribution approved: " : "Contribution approval reversed: ") + contribution.name + " · " + rupees(contribution.amount_cents), id);
    return json({ ok: true, verified: body.verified === true ? 1 : 0 });
  }
  if (parts.length === 3 && parts[0] === "contributions" && parts[2] === "permanent" && method === "DELETE") {
    const id = decodeURIComponent(parts[1]);
    const contribution = await env.DB.prepare("SELECT source_id, source_row_key, source_identity_key, name, amount_cents, declined FROM contributions WHERE id=?").bind(id).first();
    if (!contribution) return fail("Contribution not found.", 404);
    if (Number(contribution.declined) !== 1) return fail("Only declined contributions can be permanently deleted.", 409);
    if (contribution.source_id && contribution.source_row_key) {
      await env.DB.prepare("INSERT OR IGNORE INTO ignored_contributions (source_id, source_row_key, source_identity_key, created_at) VALUES (?, ?, ?, ?)")
        .bind(contribution.source_id, contribution.source_row_key, contribution.source_identity_key, now()).run();
    }
    await env.DB.prepare("DELETE FROM contributions WHERE id=?").bind(id).run();
    await logActivity(env.DB, "contribution_deleted_forever", "Declined contribution permanently deleted: " + contribution.name + " · " + rupees(contribution.amount_cents), id);
    return json({ ok: true, permanentlyDeleted: true });
  }
  if (parts.length === 2 && parts[0] === "contributions" && method === "DELETE") {
    const id = decodeURIComponent(parts[1]);
    const contribution = await env.DB.prepare("SELECT name, amount_cents FROM contributions WHERE id=? AND removed=0").bind(id).first();
    const result = await env.DB.prepare("UPDATE contributions SET removed=1, updated_at=? WHERE id=? AND removed=0").bind(now(), id).run();
    if (!result.meta.changes) return fail("Contribution not found.", 404);
    if (contribution) await logActivity(env.DB, "contribution_removed", "Contribution removed from register: " + contribution.name + " · " + rupees(contribution.amount_cents), id);
    return json({ ok: true, removed: true });
  }

  if (parts.length === 1 && parts[0] === "expenses" && method === "POST") {
    const body = await bodyJson(request), date = String(body.date || ""), description = String(body.description || "").trim().slice(0, 180), department = String(body.department || "").trim().slice(0, 80), required = Number(body.required_amount_cents), paid = Number(body.paid_amount_cents), billUrl = validDriveBillUrl(body.bill_url);
    if (!validDate(date) || !description || !department) return fail("Date, description, and department are required.");
    if (!Number.isSafeInteger(required) || required <= 0 || !Number.isSafeInteger(paid) || paid < 0) return fail("Enter valid amount required and amount paid values.");
    const id = uuid(), stamp = now(), requestKey = String(body.request_key || uuid()).slice(0, 80);
    const result = await env.DB.prepare("INSERT INTO expenses (id, request_key, date, description, department, required_amount_cents, paid_amount_cents, bill_url, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(request_key) DO NOTHING")
      .bind(id, requestKey, date, description, department, required, paid, billUrl, stamp, stamp).run();
    const saved = await env.DB.prepare("SELECT id FROM expenses WHERE request_key=?").bind(requestKey).first();
    if (result.meta.changes) await logActivity(env.DB, "expense_added", "Expense added: " + description + " · " + department + " · " + rupees(required) + " required, " + rupees(paid) + " paid", id);
    return json({ id: saved?.id || id }, result.meta.changes ? 201 : 200);
  }
  if (parts.length === 2 && parts[0] === "expenses" && method === "PUT") {
    const body = await bodyJson(request), id = decodeURIComponent(parts[1]), date = String(body.date || ""), description = String(body.description || "").trim().slice(0, 180), department = String(body.department || "").trim().slice(0, 80), required = Number(body.required_amount_cents), paid = Number(body.paid_amount_cents), billUrl = validDriveBillUrl(body.bill_url);
    if (!validDate(date) || !description || !department) return fail("Date, description, and department are required.");
    if (!Number.isSafeInteger(required) || required <= 0 || !Number.isSafeInteger(paid) || paid < 0) return fail("Enter valid amount required and amount paid values.");
    const before = await env.DB.prepare("SELECT description, department, date, required_amount_cents, paid_amount_cents FROM expenses WHERE id=?").bind(id).first();
    if (!before) return fail("Expense not found.", 404);
    const result = await env.DB.prepare("UPDATE expenses SET date=?, description=?, department=?, required_amount_cents=?, paid_amount_cents=?, bill_url=?, bill_drive_file_id=CASE WHEN ?!='' THEN NULL ELSE bill_drive_file_id END, updated_at=? WHERE id=?")
      .bind(date, description, department, required, paid, billUrl, billUrl, now(), id).run();
    if (!result.meta.changes) return fail("Expense not found.", 404);
    await logActivity(env.DB, "expense_updated", "Expense updated: " + description + " · required " + rupees(before.required_amount_cents) + " → " + rupees(required) + ", paid " + rupees(before.paid_amount_cents) + " → " + rupees(paid), id);
    return json({ id });
  }
  if (parts.length === 2 && parts[0] === "expenses" && method === "DELETE") {
    const id = decodeURIComponent(parts[1]);
    const expense = await env.DB.prepare("SELECT id, description, department, required_amount_cents, paid_amount_cents, bill_drive_file_id FROM expenses WHERE id=?").bind(id).first();
    if (!expense) return fail("Expense not found.", 404);
    await logActivity(env.DB, "expense_deleted", "Expense deleted: " + expense.description + " · " + expense.department + " · " + rupees(expense.required_amount_cents) + " required, " + rupees(expense.paid_amount_cents) + " paid", id);
    await env.DB.prepare("DELETE FROM expenses WHERE id=?").bind(id).run();
    if (expense.bill_drive_file_id) {
      try {
        const config = await driveConfig(env.DB);
        if (config) {
          const accessToken = await googleAccessToken(env, config);
          await fetch("https://www.googleapis.com/drive/v3/files/" + encodeURIComponent(expense.bill_drive_file_id), { method: "DELETE", headers: { authorization: "Bearer " + accessToken } });
        }
      } catch { /* Keep expense deletion successful if Drive cleanup is unavailable. */ }
    }
    return json({ ok: true, deleted: true });
  }
  if (parts.length === 3 && parts[0] === "expenses" && parts[2] === "bill") {
    const id = decodeURIComponent(parts[1]);
    const expense = await env.DB.prepare("SELECT id, description, bill_url, bill_drive_file_id, bill_name, bill_type FROM expenses WHERE id=?").bind(id).first();
    if (!expense) return fail("Expense not found.", 404);
    if (method === "POST") {
      const form = await request.formData();
      return uploadDriveBill(env.DB, env, expense, form.get("bill"));
    }
    if (method === "GET") {
      if (expense.bill_drive_file_id) return streamDriveBill(request, env, expense);
      if (expense.bill_url) {
        const safeUrl = validDriveBillUrl(expense.bill_url);
        return new Response(null, { status: 302, headers: { location: safeUrl, "cache-control": "private, no-store" } });
      }
      return fail("No bill image is attached to this expense.", 404);
    }
  }
  return fail("API route not found.", 404);
}

export async function onRequest(context) {
  try {
    if (["POST", "PUT", "PATCH", "DELETE"].includes(context.request.method.toUpperCase()) && context.request.headers.get("origin") !== new URL(context.request.url).origin) {
      return fail("Cross-site requests are not allowed.", 403);
    }
    const parts = new URL(context.request.url).pathname.split("/").filter(Boolean).slice(1);
    if (parts[0] === "auth") return await authenticate(context.request, context.env, parts);
    if (parts[0] === "drive" && parts[1] === "callback" && context.request.method.toUpperCase() === "GET") return await route(context.request, context.env);
    await requireCouncil(context.request, context.env);
    return await route(context.request, context.env);
  } catch (error) {
    const message = String(error.message || "Request failed.");
    const status = /sign-in|token|verify council/i.test(message) ? 401 : /Google Drive bill link|Google Drive file link/i.test(message) ? 400 : 500;
    return fail(message, status);
  }
}

