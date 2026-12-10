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
    fixedI = headers.findIndex(h => /pay/i.test(h) && /(?:â‚¹|rs\.?|inr)\s*[\d,]+/i.test(h));
    const match = fixedI >= 0 ? headers[fixedI].match(/(?:â‚¹|rs\.?|inr)\s*([\d,]+(?:\.\d+)?)/i) : null;
    fixedAmount = match ? Number(match[1].replace(/,/g, "")) : 0;
  }
  if (amountI < 0 && !fixedAmount) throw new Error("No amount column found. Add an amount column or put a fixed rupee amount in the payment question header.");
  const occurrences = new Map(), output = [];
  for (let index = 0; index < rows.length; index++) {
    const row = rows[index];
    const response = fixedI >= 0 ? String(row[fixedI] || "").trim() : responseI >= 0 ? String(row[responseI] || "").trim() : "";
    if (response && !/\b(paid|yes|done|complete|completed|success|successful|confirmed)\b/i.test(response)) continue;
    const raw = amountI >= 0 ? String(row[amountI] || "").replace(/[â‚¹,$\s,]/g, "") : String(fixedAmount);
    const amount = Number(raw);
    if (!Number.isFinite(amount) || amount <= 0) continue;
    const name = nameI >= 0 && String(row[nameI] || "").trim() ? String(row[nameI]).trim().slice(0, 120) : "Form respondent";
    const date = dateValue(dateI >= 0 ? row[dateI] : "");
    const roll = rollI >= 0 ? String(row[rollI] || "").trim() : "";
    const cents = Math.round(amount * 100);
    const identity = [date, norm(name), cents, norm(roll)].join("|");
    const occurrence = occurrences.get(identity) || 0;
    occurrences.set(identity, occurrence + 1);
    const rowKey = await rowHash(source.id + "|" + identity + "|" + occurrence);
    const id = "sheet-" + await rowHash(source.id + "|" + rowKey);
    output.push({ id, row_key: rowKey, name, amount_cents: cents, date });
  }
  return output;
}

async function syncSource(db, source) {
  try {
    const rows = await readSheet(source);
    const stamp = now();
    for (const row of rows) {
      await db.prepare("INSERT INTO contributions (id, source_id, source_row_key, origin, name, amount_cents, date, purpose, verified, created_at, updated_at) VALUES (?, ?, ?, 'sheet', ?, ?, ?, '', 0, ?, ?) ON CONFLICT(source_id, source_row_key) DO UPDATE SET name=excluded.name, amount_cents=excluded.amount_cents, date=excluded.date, updated_at=excluded.updated_at")
        .bind(row.id, source.id, row.row_key, row.name, row.amount_cents, row.date, stamp, stamp).run();
    }
    await db.prepare("UPDATE sources SET last_synced=?, sync_error=NULL WHERE id=?").bind(stamp, source.id).run();
    return { id: source.id, count: rows.length, error: null };
  } catch (error) {
    await db.prepare("UPDATE sources SET sync_error=? WHERE id=?").bind(String(error.message || "Sheet sync failed").slice(0, 400), source.id).run();
    return { id: source.id, count: 0, error: String(error.message || "Sheet sync failed") };
  }
}

async function bootstrap(env) {
  const [sources, contributions, expenses] = await Promise.all([
    env.DB.prepare("SELECT id, name, url, last_synced, sync_error FROM sources WHERE active=1 ORDER BY created_at").all(),
    env.DB.prepare("SELECT c.id, c.origin, c.name, c.amount_cents, c.date, c.purpose, c.verified, s.name AS source_name FROM contributions c LEFT JOIN sources s ON s.id=c.source_id ORDER BY c.date DESC, c.created_at DESC").all(),
    env.DB.prepare("SELECT expense_no, id, date, description, department, required_amount_cents, paid_amount_cents, bill_url, created_at, updated_at FROM expenses ORDER BY date DESC, created_at DESC").all()
  ]);
  const lastSync = sources.results.reduce((latest, source) => source.last_synced && source.last_synced > latest ? source.last_synced : latest, "");
  const cleanExpenses = expenses.results.map(expense => ({ ...expense, status: expense.paid_amount_cents >= expense.required_amount_cents ? "paid" : "pending" }));
  return json({ sources: sources.results, contributions: contributions.results, expenses: cleanExpenses, lastSync });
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
    throw new Error("Use a Google Drive file link, such as https://drive.google.com/file/d/â€¦/view.");
  }
  return url.toString();
}
function safeExpense(row) { return { ...row, status: Number(row.paid_amount_cents) >= Number(row.required_amount_cents) ? "paid" : "pending" }; }

async function route(request, env) {
  const url = new URL(request.url);
  const parts = url.pathname.split("/").filter(Boolean).slice(1);
  const method = request.method.toUpperCase();
  if (parts.length === 1 && parts[0] === "bootstrap" && method === "GET") return bootstrap(env);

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
    return json({ id: parsed.id, sync: result }, result.error ? 207 : 201);
  }
  if (parts.length === 2 && parts[0] === "sources" && method === "DELETE") {
    await env.DB.prepare("UPDATE sources SET active=0 WHERE id=?").bind(decodeURIComponent(parts[1])).run();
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
    return json({ id, verified: 1 }, 201);
  }
  if (parts.length === 2 && parts[0] === "contributions" && method === "PATCH") {
    const body = await bodyJson(request), id = decodeURIComponent(parts[1]);
    const contribution = await env.DB.prepare("SELECT origin FROM contributions WHERE id=?").bind(id).first();
    if (!contribution) return fail("Contribution not found.", 404);
    if (contribution.origin !== "sheet") return fail("Only imported sheet contributions need bank confirmation.", 409);
    await env.DB.prepare("UPDATE contributions SET verified=?, updated_at=? WHERE id=?").bind(body.verified === true ? 1 : 0, now(), id).run();
    return json({ ok: true, verified: body.verified === true ? 1 : 0 });
  }

  if (parts.length === 1 && parts[0] === "expenses" && method === "POST") {
    const body = await body|÷Í-¢G§²ÚîÆ­yÐÀèÀÀœ¤íÉ•ÑÕÉ¸9Õµ‰•È¹¥Í9…8 ­¤ý•ÍŒ¡Ù…±Õ”¤é¹Ñ½1½…±•…Ñ•MÑÉ¥¹œ •¸µ%8œ±í‘…äèœÈµ‘¥¥Ðœ±µ½¹Ñ èÍ¡½ÉÐœ±å•…Èè¹Õµ•É¥Œô¥ô)™Õ¹Ñ¥½¸Ñ½‘…ä ¥í½¹ÍÐõ¹•Ü…Ñ” ¤íÉ•ÑÕÉ¸¹•Ü…Ñ”¡¹•ÑQ¥µ” ¤µ¹•ÑQ¥µ•é½¹•=™™Í•Ð ¤¨ØÀÀÀÀ¤¹Ñ½%M=MÑÉ¥¹œ ¤¹Í±¥” À°ÄÀ¥ô)…Íå¹Œ™Õ¹Ñ¥½¸…Á¤¡Á…Ñ ±½ÁÑ¥½¹Ìõíô¥í½¹ÍÐÉ•Ìõ…Ý…¥Ð™•Ñ  œ½…Á¤¼œ­Á…Ñ ±íÉ•‘•¹Ñ¥…±ÌèÍ…µ”µ½É¥¥¸œ°¸¸¹½ÁÑ¥½¹Ì±¡•…‘•ÉÌéì¸¸¸¡½ÁÑ¥½¹Ì¹‰½‘ä¥¹ÍÑ…¹•½˜½Éµ…Ñ„ýíôéì½¹Ñ•¹ÐµQåÁ”œè…ÁÁ±¥…Ñ¥½¸½©Í½¸ô¤°¸¸¸¡½ÁÑ¥½¹Ì¹¡•…‘•ÉÍññíô¥õô¤í±•Ð‘…Ñ„õíôíÑÉåí‘…Ñ„õ…Ý…¥ÐÉ•Ì¹©Í½¸ ¥õ…Ñ¡íõ¥˜ …É•Ì¹½¬¥í¥˜¡É•Ì¹ÍÑ…ÑÕÌôôôÐÀÄ˜˜…Á…Ñ ¹ÍÑ…ÉÑÍ]¥Ñ  …ÕÑ ¼œ¤¥Í¡½Ý1½¥¸ e½ÕÈÍ•ÍÍ¥½¸•áÁ¥É•¸M¥¸¥¸……¥¸¸œ¤íÑ¡É½ÜÉÉ½È¡‘…Ñ„¹•ÉÉ½Éñð I•ÅÕ•ÍÐ™…¥±•€ œ­É•Ì¹ÍÑ…ÑÕÌ¬œ¤¸œ¤¥õÉ•ÑÕÉ¸‘…Ñ…ô)™Õ¹Ñ¥½¸Í¡½Ý9½Ñ¥”¡µ•ÍÍ…”¥ì ¹½Ñ¥”œ¤¹Ñ•áÑ½¹Ñ•¹Ðõµ•ÍÍ…”ì ¹½Ñ¥”œ¤¹±…ÍÍ1¥ÍÐ¹…‘ Í¡½Üœ¥ô)™Õ¹Ñ¥½¸±•…É9½Ñ¥” ¥ì ¹½Ñ¥”œ¤¹Ñ•áÑ½¹Ñ•¹Ðôœœì ¹½Ñ¥”œ¤¹±…ÍÍ1¥ÍÐ¹É•µ½Ù” Í¡½Üœ¥ô)™Õ¹Ñ¥½¸Ñ½…ÍÐ¡µ•ÍÍ…”¥í½¹ÍÐÐô Ñ½…ÍÐœ¤íÐ¹Ñ•áÑ½¹Ñ•¹Ðõµ•ÍÍ…”íÐ¹±…ÍÍ1¥ÍÐ¹…‘ Í¡½Üœ¤í±•…ÉQ¥µ•½ÕÐ¡Ñ½…ÍÐ¹Ñ¥µ•È¤íÑ½…ÍÐ¹Ñ¥µ•ÈõÍ•ÑQ¥µ•½ÕÐ  ¤ôùÐ¹±…ÍÍ1¥ÍÐ¹É•µ½Ù” Í¡½Üœ¤°ÌØÀÀ¥ô)™Õ¹Ñ¥½¸Í•Ñ	ÕÍä¡Ù…±Õ”¥íÍÑ…Ñ”¹‰ÕÍäõÙ…±Õ”ì É•™É•Í µ‰Ñ¸œ¤¹‘¥Í…‰±•õÙ…±Õ”ì É•™É•Í µ‰Ñ¸œ¤¹¥¹¹•É!Q50õÙ…±Õ”üœñÍÁ…¸±…ÍÌô‰ÍÁ¥¸ˆûŠìð½ÍÁ…¸øMå¹¥¹ŸŠ˜œèŸŠì€™¹‰ÍÀíI•™É•Í ô)™Õ¹Ñ¥½¸½¹™¥Éµ• ¥íÉ•ÑÕÉ¸ÍÑ…Ñ”¹½¹ÑÉ¥‰ÕÑ¥½¹Ì¹™¥±Ñ•È¡Œôù9Õµ‰•È¡Œ¹Ù•É¥™¥•¤ôôôÄ¥ô)™Õ¹Ñ¥½¸É•¹‘•ÉMÕµµ…Éä ¥í½¹ÍÐÁ…¥‘½¹ÑÉ¥‰ÕÑ¥½¹Ìõ½¹™¥Éµ• ¤±½±±•Ñ•õÁ…¥‘½¹ÑÉ¥‰ÕÑ¥½¹Ì¹É•‘Õ” ¡¸±Œ¤ôù¸­9Õµ‰•È¡Œ¹…µ½Õ¹Ñ}•¹ÑÍñðÀ¤°À¤±•áÁ•¹Í•ÌõÍÑ…Ñ”¹•áÁ•¹Í•Ì¹É•‘Õ” ¡¸±”¤ôù¸­9Õµ‰•È¡”¹Á…¥‘}…µ½Õ¹Ñ}•¹ÑÍñðÀ¤°À¤±•ÉÉ½ÉÌõÍÑ…Ñ”¹Í½ÕÉ•Ì¹™¥±Ñ•È¡ÌôùÌ¹Íå¹}•ÉÉ½È¤ì Ñ½Ñ…°µ½±±•Ñ•œ¤¹Ñ•áÑ½¹Ñ•¹Ðõµ½¹•å•¹ÑÌ¡½±±•Ñ•¤ì Ñ½Ñ…°µ•áÁ•¹Í•Ìœ¤¹Ñ•áÑ½¹Ñ•¹Ðõµ½¹•å•¹ÑÌ¡•áÁ•¹Í•Ì¤ì ‰…±…¹”œ¤¹Ñ•áÑ½¹Ñ•¹Ðõµ½¹•å•¹ÑÌ¡½±±•Ñ•µ•áÁ•¹Í•Ì¤ì Ñ½Ñ…°µ½¹ÑÉ¥‰ÕÑ½ÉÌœ¤¹Ñ•áÑ½¹Ñ•¹ÐõMÑÉ¥¹œ¡Á…¥‘½¹ÑÉ¥‰ÕÑ¥½¹Ì¹±•¹Ñ ¤í½¹ÍÐÁ•¹‘¥¹œõÍÑ…Ñ”¹½¹ÑÉ¥‰ÕÑ¥½¹Ì¹™¥±Ñ•È¡Œôù9Õµ‰•È¡Œ¹Ù•É¥™¥•¤„ôôÄ¤¹±•¹Ñ ì É•Ù¥•Üµ½Õ¹Ðœ¤¹Ñ•áÑ½¹Ñ•¹ÐõÁ•¹‘¥¹œüœ œ­Á•¹‘¥¹œ¬œ¤œèœœì É•Ù¥•Üµ‰Ñ¸œ¤¹±…ÍÍ1¥ÍÐ¹Ñ½±” ‘…¹•Èœ±Á•¹‘¥¹œøÀ¤ì Í¥‘”µÍÑ…ÑÕÌœ¤¹Ñ•áÑ½¹Ñ•¹ÐõÍÑ…Ñ”¹É•…‘äü½Õ¹¥°±•‘•ÈÉ•…‘äœè½¹¹•Ñ¥¹ŸŠ˜œì Í¥‘”µ‘•Ñ…¥°œ¤¹Ñ•áÑ½¹Ñ•¹ÐõÍÑ…Ñ”¹Í½ÕÉ•Ì¹±•¹Ñ ¬œ…Ñ¥Ù”Í¡••Ðœ¬¡ÍÑ…Ñ”¹Í½ÕÉ•Ì¹±•¹Ñ ôôôÄüœœèÌœ¤¬œƒ
ÜÍ¡…É•É•½É‘Ìœí½¹ÍÐ‘½Ðô ÍÑ…ÑÕÌµ‘½Ðœ¤í‘½Ð¹±…ÍÍ9…µ”ôÍÑ…ÑÕÌµ‘½Ð€œ¬¡ÍÑ…Ñ”¹É•…‘äü¡•ÉÉ½ÉÌ¹±•¹Ñ ü•ÉÈœè½¬œ¤è•ÉÈœ¤ì Íå¹ŒµÑ•áÐœ¤¹Ñ•áÑ½¹Ñ•¹Ðô…ÍÑ…Ñ”¹É•…‘äüM¡…É•±•‘•ÈÕ¹…Ù…¥±…‰±”œé•ÉÉ½ÉÌ¹±•¹Ñ üM¡••ÐÍå¹Œ¹••‘Ì…ÑÑ•¹Ñ¥½¸œéÍÑ…Ñ”¹±…ÍÑMå¹ŒüUÁ‘…Ñ•€œ­¹•Ü…Ñ”¡ÍÑ…Ñ”¹±…ÍÑMå¹Œ¤¹Ñ½1½…±•Q¥µ•MÑÉ¥¹œ¡mt±í¡½ÕÈè¹Õµ•É¥Œœ±µ¥¹ÕÑ”èœÈµ‘¥¥Ðô¤èM¡…É•±•‘•È½¹¹•Ñ•ô)™Õ¹Ñ¥½¸É•¹‘•ÉáÁ•¹Í•Ì ¥í½¹ÍÐÅÕ•Éäô •áÁ•¹Í”µÍ•…É œ¤¹Ù…±Õ”¹ÑÉ¥´ ¤¹Ñ½1½Ý•É…Í” ¤±™¥±Ñ•Èô ÍÑ…ÑÕÌµ™¥±Ñ•Èœ¤¹Ù…±Õ”±…±°õl¸¸¹ÍÑ…Ñ”¹•áÁ•¹Í•Ít¹Í½ÉÐ ¡„±ˆ¤ôùMÑÉ¥¹œ¡ˆ¹‘…Ñ”¤¹±½…±•½µÁ…É”¡MÑÉ¥¹œ¡„¹‘…Ñ”¤¥ññMÑÉ¥¹œ¡ˆ¹É•…Ñ•‘}…Ññðœœ¤¹±½…±•½µÁ…É”¡MÑÉ¥¹œ¡„¹É•…Ñ•‘}…Ññðœœ¤¤¤±É½ÝÌõ…±°¹™¥±Ñ•È¡”ôø¡™¥±Ñ•Èôôô…±°ññ”¹ÍÑ…ÑÕÌôôõ™¥±Ñ•È¤˜˜ …ÅÕ•Éåññm”¹‘•ÍÉ¥ÁÑ¥½¸±”¹‘•Á…ÉÑµ•¹Ñt¹Í½µ”¡àôùMÑÉ¥¹œ¡áñðœœ¤¹Ñ½1½Ý•É…Í” ¤¹¥¹±Õ‘•Ì¡ÅÕ•Éä¤¤¤¤ì •áÁ•¹Í”µ½Õ¹Ðœ¤¹Ñ•áÑ½¹Ñ•¹Ðõ…±°¹±•¹Ñ ¬œ•áÁ•¹Í”œ¬¡…±°¹±•¹Ñ ôôôÄüœœèÌœ¤ì ™¥±Ñ•É•µ½Õ¹Ðœ¤¹Ñ•áÑ½¹Ñ•¹ÐõÉ½ÝÌ¹±•¹Ñ ôôõ…±°¹±•¹Ñ üœœéÉ½ÝÌ¹±•¹Ñ ¬œÍ¡½Ý¸œì É•¥ÍÑ•ÈµÍÕµµ…Éäœ¤¹Ñ•áÑ½¹Ñ•¹ÐõÉ½ÝÌ¹±•¹Ñ üM¡½Ý¥¹œ€œ­É½ÝÌ¹±•¹Ñ ¬œ½˜€œ­…±°¹±•¹Ñ ¬œ•áÁ•¹Í•Ìƒ
Ü…µ½Õ¹ÑÌ¥¸%9H¸œèµ½Õ¹ÑÌÍ¡½Ý¸¥¸%9H¸œí¥˜ …É½ÝÌ¹±•¹Ñ ¥ì •áÁ•¹Í”µÉ½½Ðœ¤¹¥¹¹•É!Q50ôœñ‘¥Ø±…ÍÌô‰•µÁÑäˆøñˆøœ¬¡…±°¹±•¹Ñ ü9¼µ…Ñ¡¥¹œ•áÁ•¹Í•Ìœè9¼•áÁ•¹Í•Ìå•Ðœ¤¬œð½ˆøœ¬¡…±°¹±•¹Ñ üQÉä„‘¥™™•É•¹ÐÍ•…É ½ÈÍÑ…ÑÕÌ¸œè‘…¸•áÁ•¹Í”Ñ¼ÍÑ…ÉÐÑ¡”É•¥ÍÑ•È¸œ¤¬œð½‘¥ØøœíÉ•ÑÕÉ¹õ½¹ÍÐ¡Ñµ°õÉ½ÝÌ¹µ…À¡”ôùí½¹ÍÐÁ…¥õ9Õµ‰•È¡”¹Á…¥‘}…µ½Õ¹Ñ}•¹ÑÍñðÀ¤±É•ÅÕ¥É•õ9Õµ‰•È¡”¹É•ÅÕ¥É•‘}…µ½Õ¹Ñ}•¹ÑÍñðÀ¤±ÍÑ…ÑÕÌõÁ…¥øõÉ•ÅÕ¥É•üÁ…¥œèÁ•¹‘¥¹œœíÉ•ÑÕÉ¸€œñÑÈøñÑùa@´œ­MÑÉ¥¹œ¡”¹•áÁ•¹Í•}¹½ñðÀ¤¹Á…‘MÑ…ÉÐ Ì°œÀœ¤¬œð½ÑøñÑøœ­‘…Ñ•µÐ¡”¹‘…Ñ”¤¬œð½ÑøñÑøñ‘¥Ø±…ÍÌô‰‘•ÍŒˆøœ­•ÍŒ¡”¹‘•ÍÉ¥ÁÑ¥½¸¤¬œð½‘¥Øøð½ÑøñÑøœ­•ÍŒ¡”¹‘•Á…ÉÑµ•¹Ð¤¬œð½ÑøñÑ±…ÍÌô‰…µ½Õ¹Ðˆøœ­µ½¹•å•¹ÑÌ¡É•ÅÕ¥É•¤¬œð½ÑøñÑ±…ÍÌô‰…µ½Õ¹Ð€œ¬¡Á…¥üÁ…¥œèœœ¤¬œˆøœ­µ½¹•å•¹ÑÌ¡Á…¥¤¬œð½ÑøñÑøñÍÁ…¸±…ÍÌô‰‰…‘”€œ­ÍÑ…ÑÕÌ¬œˆøœ¬¡ÍÑ…ÑÕÌôôôÁ…¥œüŸŠ^<A…¥œèŸŠ^ÜA•¹‘¥¹œœ¤¬œð½ÍÁ…¸øð½ÑøñÑøœ¬¡”¹‰¥±±}ÕÉ°üœñ‰ÕÑÑ½¸±…ÍÌô‰‰¥±°µ‰ÕÑÑ½¸ˆ‘…Ñ„µ…Ñ¥½¸ô‰Ù¥•Üµ‰¥±°ˆ‘…Ñ„µ¥ôˆœ­•ÍŒ¡”¹¥¤¬œˆÑ¥Ñ±”ô‰=Á•¸½½±”É¥Ù”‰¥±°ˆ…É¥„µ±…‰•°ô‰=Á•¸½½±”É¥Ù”‰¥±°ˆûŠZœð½‰ÕÑÑ½¸øœèœñÍÁ…¸±…ÍÌô‰½Õ¹ÐˆûŠPð½ÍÁ…¸øœ¤¬œð½ÑøñÑøñ‰ÕÑÑ½¸±…ÍÌô‰‰Ñ¸ÅÕ¥•Ðˆ‘…Ñ„µ…Ñ¥½¸ô‰•‘¥Ðµ•áÁ•¹Í”ˆ‘…Ñ„µ¥ôˆœ­•ÍŒ¡”¹¥¤¬œˆ…É¥„µ±…‰•°ô‰‘¥Ð•áÁ•¹Í”ˆù‘¥Ðð½‰ÕÑÑ½¸øð½Ñøð½ÑÈøô¤¹©½¥¸ œœ¤ì •áÁ•¹Í”µÉ½½Ðœ¤¹¥¹¹•É!Q50ôœñ‘¥Ø±…ÍÌô‰Ñ…‰±”µÝÉ…ÀˆøñÑ…‰±”±…ÍÌô‰Ñ…‰±”ˆøñÑ¡•…øñÑÈøñÑ ù%ð½Ñ øñÑ ù…Ñ”ð½Ñ øñÑ ù•ÍÉ¥ÁÑ¥½¸ð½Ñ øñÑ ù•Á…ÉÑµ•¹Ðð½Ñ øñÑ ùµ½Õ¹ÐI•ÅÕ¥É•ð½Ñ øñÑ ùµ½Õ¹ÐA…¥ð½Ñ øñÑ ùMÑ…ÑÕÌð½Ñ øñÑ ù	¥±°ð½Ñ øñÑ øð½Ñ øð½ÑÈøð½Ñ¡•…øñÑ‰½‘äøœ­¡Ñµ°¬œð½Ñ‰½‘äøð½Ñ…‰±”øð½‘¥Øøô)™Õ¹Ñ¥½¸É•¹‘•È ¥íÉ•¹‘•ÉMÕµµ…Éä ¤íÉ•¹‘•ÉáÁ•¹Í•Ì ¥ô)…Íå¹Œ™Õ¹Ñ¥½¸±½…‘…Ñ„ ¥íÑÉåí½¹ÍÐ‘…Ñ„õ…Ý…¥Ð…Á¤ ‰½½ÑÍÑÉ…Àœ¤íÍÑ…Ñ”¹Í½ÕÉ•Ìõ‘…Ñ„¹Í½ÕÉ•ÍññmtíÍÑ…Ñ”¹½¹ÑÉ¥‰ÕÑ¥½¹Ìõ‘…Ñ„¹½¹ÑÉ¥‰ÕÑ¥½¹ÍññmtíÍÑ…Ñ”¹•áÁ•¹Í•Ìõ‘…Ñ„¹•áÁ•¹Í•ÍññmtíÍÑ…Ñ”¹±…ÍÑMå¹Œõ‘…Ñ„¹±…ÍÑMå¹ñðœœíÍÑ…Ñ”¹É•…‘äõÑÉÕ”í±•…É9½Ñ¥” ¤íÉ•¹‘•È ¥õ…Ñ ¡”¥íÍÑ…Ñ”¹É•…‘äõ™…±Í”íÉ•¹‘•È ¤íÍ¡½Ý9½Ñ¥” Q¡”Í¡…É•±•‘•È¥Ì¹½Ð½¹¹•Ñ•¸½È±½…°ÕÍ”°ÍÑ…ÉÐÑ¡”±½Õ‘™±…É”A…•Ì‘•Ù•±½Áµ•¹ÐÍ•ÉÙ•È…Ì‘•ÍÉ¥‰•¥¸I5¹µ¸½ÈÑ¡”ÁÕ‰±¥Í¡•Í¥Ñ”°¡•¬Ñ¡…Ð±½Õ‘™±…É”A…•Ì¡…Ì¥ÑÌÄ‰¥¹‘¥¹œ…¹½Õ¹¥°Á…ÍÍÝ½ÉÍ¥¸µ¥¸½¹™¥ÕÉ•¸œ¤í½¹Í½±”¹•ÉÉ½È¡”¥õô)…Íå¹Œ™Õ¹Ñ¥½¸É•™É•Í ¡Íå¹ŒõÑÉÕ”¥í¥˜¡ÍÑ…Ñ”¹‰ÕÍä¥É•ÑÕÉ¸íÍ•Ñ	ÕÍä¡ÑÉÕ”¤íÑÉåí¥˜¡Íå¹Œ¥…Ý…¥Ð…Á¤ Íå¹Œœ±íµ•Ñ¡½èA=MPœ±‰½‘äé)M=8¹ÍÑÉ¥¹¥™ä¡íô¥ô¤í½¹ÍÐ‘…Ñ„õ…Ý…¥Ð…Á¤ ‰½½ÑÍÑÉ…Àœ¤íÍÑ…Ñ”¹Í½ÕÉ•Ìõ‘…Ñ„¹Í½ÕÉ•ÍññmtíÍÑ…Ñ”¹½¹ÑÉ¥‰ÕÑ¥½¹Ìõ‘…Ñ„¹½¹ÑÉ¥‰ÕÑ¥½¹ÍññmtíÍÑ…Ñ”¹•áÁ•¹Í•Ìõ‘…Ñ„¹•áÁ•¹Í•ÍññmtíÍÑ…Ñ”¹±…ÍÑMå¹Œõ‘…Ñ„¹±…ÍÑMå¹ññ¹•Ü…Ñ” ¤¹Ñ½%M=MÑÉ¥¹œ ¤íÍÑ…Ñ”¹É•…‘äõÑÉÕ”íÉ•¹‘•È ¤í½¹ÍÐ¥ÍÍÕ”õÍÑ…Ñ”¹Í½ÕÉ•Ì¹™¥¹¡ÌôùÌ¹Íå¹}•ÉÉ½È¤í¥˜¡¥ÍÍÕ”¥Í¡½Ý9½Ñ¥”¡¥ÍÍÕ”¹¹…µ”¬œè€œ­¥ÍÍÕ”¹Íå¹}•ÉÉ½È¤í•±Í”±•…É9½Ñ¥” ¤í¥˜¡Íå¹Œ˜˜…¥ÍÍÕ”¥Ñ½…ÍÐ M¡••ÑÌÉ•™É•Í¡•¸%µÁ½ÉÑ•½¹ÑÉ¥‰ÕÑ¥½¹Ì…É”Ý…¥Ñ¥¹œ™½È‰…¹¬½¹™¥Éµ…Ñ¥½¸¸œ¥õ…Ñ ¡”¥íÍÑ…Ñ”¹É•…‘äõ™…±Í”íÉ•¹‘•È ¤íÍ¡½Ý9½Ñ¥”¡”¹µ•ÍÍ…•ñð½Õ±¹½ÐÉ•™É•Í Ñ¡”Í¡…É•±•‘•È¸œ¤íÑ½…ÍÐ¡”¹µ•ÍÍ…•ñðI•™É•Í ™…¥±•¸œ¥õ™¥¹…±±åíÍ•Ñ	ÕÍä¡™…±Í”¥õô)™Õ¹Ñ¥½¸½Á•¹5½‘…°¡Ñ¥Ñ±”±‘•ÍÉ¥ÁÑ¥½¸±½¹Ñ•¹Ð±Ý¥‘”õ™…±Í”¥ì µ½‘…°µÉ½½Ðœ¤¹¥¹¹•É!Q50ôœñ‘¥Ø±…ÍÌô‰µ½‘…°µ‰…¬ˆ‘…Ñ„µ…Ñ¥½¸ô‰‰…­‘É½ÀˆøñÍ•Ñ¥½¸±…ÍÌô‰µ½‘…°€œ¬¡Ý¥‘”üÝ¥‘”œèœœ¤¬œˆÉ½±”ô‰‘¥…±½œˆ…É¥„µµ½‘…°ô‰ÑÉÕ”ˆ…É¥„µ±…‰•°ôˆœ­•ÍŒ¡Ñ¥Ñ±”¤¬œˆøñ‘¥Ø±…ÍÌô‰µ½‘…°µ¡•…ˆøñ‘¥Øøñ Èøœ­•ÍŒ¡Ñ¥Ñ±”¤¬œð½ ÈøñÀøœ­•ÍŒ¡‘•ÍÉ¥ÁÑ¥½¹ñðœœ¤¬œð½Àøð½‘¥Øøñ‰ÕÑÑ½¸±…ÍÌô‰±½Í”ˆ‘…Ñ„µ…Ñ¥½¸ô‰±½Í”ˆ…É¥„µ±…‰•°ô‰±½Í”ˆû\ð½‰ÕÑÑ½¸øð½‘¥Øøœ­½¹Ñ•¹Ð¬œð½Í•Ñ¥½¸øð½‘¥Øøô)™Õ¹Ñ¥½¸±½Í•5½‘…° ¥ì µ½‘…°µÉ½½Ðœ¤¹¥¹¹•É!Q50ôœô)™Õ¹Ñ¥½¸½Á•¹áÁ•¹Í•½É´¡•áÁ•¹Í”õ¹Õ±°¥í½¹ÍÐ”õ•áÁ•¹Í•ññíô±•‘¥Ñ¥¹œô„…•áÁ•¹Í”í½¹ÍÐ½¹Ñ•¹Ðôœñ™½É´¥ô‰•áÁ•¹Í”µ™½É´ˆøñ‘¥Ø±…ÍÌô‰™¥•±‘Ìˆøñ‘¥Ø±…ÍÌô‰™¥•±ˆøñ±…‰•°™½Èô‰•áÁ•¹Í”µ‘…Ñ”ˆù…Ñ”ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰•áÁ•¹Í”µ‘…Ñ”ˆÑåÁ”ô‰‘…Ñ”ˆÙ…±Õ”ôˆœ­•ÍŒ¡”¹‘…Ñ•ññÑ½‘…ä ¤¤¬œˆÉ•ÅÕ¥É•øð½‘¥Øøñ‘¥Ø±…ÍÌô‰™¥•±ˆøñ±…‰•°™½Èô‰•áÁ•¹Í”µ‘•Á…ÉÑµ•¹Ðˆù•Á…ÉÑµ•¹Ðð½±…‰•°øñ¥¹ÁÕÐ¥ô‰•áÁ•¹Í”µ‘•Á…ÉÑµ•¹Ðˆµ…á±•¹Ñ ôˆàÀˆÙ…±Õ”ôˆœ­•ÍŒ¡”¹‘•Á…ÉÑµ•¹Ññðœœ¤¬œˆÉ•ÅÕ¥É•Á±…•¡½±‘•Èô‰”¹œ¸1½¥ÍÑ¥Ìˆøð½‘¥Øøñ‘¥Ø±…ÍÌô‰™¥•±™Õ±°ˆøñ±…‰•°™½Èô‰•áÁ•¹Í”µ‘•ÍÉ¥ÁÑ¥½¸ˆù•ÍÉ¥ÁÑ¥½¸ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰•áÁ•¹Í”µ‘•ÍÉ¥ÁÑ¥½¸ˆµ…á±•¹Ñ ôˆÄàÀˆÙ…±Õ”ôˆœ­•ÍŒ¡”¹‘•ÍÉ¥ÁÑ¥½¹ñðœœ¤¬œˆÉ•ÅÕ¥É•Á±…•¡½±‘•Èô‰]¡…ÐÝ…ÌÁÕÉ¡…Í•üˆøð½‘¥Øøñ‘¥Ø±…ÍÌô‰™¥•±ˆøñ±…‰•°™½Èô‰•áÁ•¹Í”µÉ•ÅÕ¥É•ˆùµ½Õ¹ÐÉ•ÅÕ¥É•€£Š
ä¤ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰•áÁ•¹Í”µÉ•ÅÕ¥É•ˆÑåÁ”ô‰¹Õµ‰•Èˆµ¥¸ôˆÀ¸ÀÄˆÍÑ•ÀôˆÀ¸ÀÄˆÙ…±Õ”ôˆœ¬¡•‘¥Ñ¥¹œü¡9Õµ‰•È¡”¹É•ÅÕ¥É•‘}…µ½Õ¹Ñ}•¹ÑÌ¤¼ÄÀÀ¤èœœ¤¬œˆÉ•ÅÕ¥É•øð½‘¥Øøñ‘¥Ø±…ÍÌô‰™¥•±ˆøñ±…‰•°™½Èô‰•áÁ•¹Í”µÁ…¥ˆùµ½Õ¹ÐÁ…¥€£Š
ä¤ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰•áÁ•¹Í”µÁ…¥ˆÑåÁ”ô‰¹Õµ‰•Èˆµ¥¸ôˆÀˆÍÑ•ÀôˆÀ¸ÀÄˆÙ…±Õ”ôˆœ¬¡•‘¥Ñ¥¹œü¡9Õµ‰•È¡”¹Á…¥‘}…µ½Õ¹Ñ}•¹ÑÌ¤¼ÄÀÀ¤èœÀœ¤¬œˆÉ•ÅÕ¥É•øð½‘¥Øøñ‘¥Ø±…ÍÌô‰™¥•±™Õ±°ˆøñ±…‰•°™½Èô‰•áÁ•¹Í”µ‰¥±°µÕÉ°ˆù½½±”É¥Ù”‰¥±°±¥¹¬€¡½ÁÑ¥½¹…°¤ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰•áÁ•¹Í”µ‰¥±°µÕÉ°ˆÑåÁ”ô‰ÕÉ°ˆµ…á±•¹Ñ ôˆÄÀÀÀˆÙ…±Õ”ôˆœ­•ÍŒ¡”¹‰¥±±}ÕÉ±ñðœœ¤¬œˆÁ±…•¡½±‘•Èô‰¡ÑÑÁÌè¼½‘É¥Ù”¹½½±”¹½´½™¥±”½¿Š˜½Ù¥•Üˆøñ‘¥Ø±…ÍÌô‰¡¥¹ÐˆùUÁ±½…Ñ¡”‰¥±°Ñ¼½½±”É¥Ù”°½Áä¥ÑÌÍ¡…É”±¥¹¬°…¹Á…ÍÑ”¥Ð¡•É”¸½Õ¹¥°µ•µ‰•ÉÌ¹••Á•Éµ¥ÍÍ¥½¸Ñ¼Ù¥•ÜÑ¡”™¥±”¥¸É¥Ù”¸ð½‘¥Øøð½‘¥Øøð½‘¥Øøñ‘¥Ø±…ÍÌô‰µ½‘…°µ…Ñ¥½¹Ìˆøñ‰ÕÑÑ½¸ÑåÁ”ô‰‰ÕÑÑ½¸ˆ±…ÍÌô‰‰Ñ¸Á±…¥¸ˆ‘…Ñ„µ…Ñ¥½¸ô‰±½Í”ˆù…¹•°ð½‰ÕÑÑ½¸øñ‰ÕÑÑ½¸±…ÍÌô‰‰Ñ¸ÁÉ¥µ…Éäˆøœ¬¡•‘¥Ñ¥¹œüM…Ù”¡…¹•ÌœèM…Ù”•áÁ•¹Í”œ¤¬œð½‰ÕÑÑ½¸øð½‘¥Øøð½™½É´øœí½Á•¹5½‘…°¡•‘¥Ñ¥¹œü‘¥Ð•áÁ•¹Í”œè‘•áÁ•¹Í”œ±•‘¥Ñ¥¹œüUÁ‘…Ñ”Ñ¡”•áÁ•¹Í”½ÈÉ•½É…¹½Ñ¡•ÈÁ…åµ•¹ÐÑ½Ý…É¥Ð¸œè‘Ñ¡”É•ÅÕ¥É•Ñ½Ñ…°…¹Ñ¡”…µ½Õ¹ÐÁ…¥Í¼™…È¸œ±½¹Ñ•¹Ð¤ì •áÁ•¹Í”µ™½É´œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ÍÕ‰µ¥Ðœ±•ØôùÍ…Ù•áÁ•¹Í”¡•Ø±”¹¥‘ññ¹Õ±°¤¥ô)…Íå¹Œ™Õ¹Ñ¥½¸Í…Ù•áÁ•¹Í”¡•Ù•¹Ð±¥¥í•Ù•¹Ð¹ÁÉ•Ù•¹Ñ•™…Õ±Ð ¤í½¹ÍÐÉ•ÅÕ¥É•õµ½¹•å%¹ÁÕÐ  •áÁ•¹Í”µÉ•ÅÕ¥É•œ¤¹Ù…±Õ”¤±Á…¥õµ½¹•å%¹ÁÕÐ  •áÁ•¹Í”µÁ…¥œ¤¹Ù…±Õ”¤±‰¥±±UÉ°ô •áÁ•¹Í”µ‰¥±°µÕÉ°œ¤¹Ù…±Õ”¹ÑÉ¥´ ¤í¥˜ …9Õµ‰•È¹¥Í¥¹¥Ñ”¡É•ÅÕ¥É•¥ññÉ•ÅÕ¥É•ðôÁñð…9Õµ‰•È¹¥Í¥¹¥Ñ”¡Á…¥¥ññÁ…¥ðÀ¥íÑ½…ÍÐ ¹Ñ•ÈÙ…±¥ÉÕÁ•”…µ½Õ¹ÑÌ¸œ¤íÉ•ÑÕÉ¹õ¥˜¡‰¥±±UÉ°¥íÑÉåí½¹ÍÐÕÉ°õ¹•ÜUI0¡‰¥±±UÉ°¤í¥˜¡ÕÉ°¹ÁÉ½Ñ½½°„ôô¡ÑÑÁÌèññÕÉ°¹¡½ÍÑ¹…µ”„ôô‘É¥Ù”¹½½±”¹½´ñð„ ½yp½™¥±•p½‘p½mµi„µèÀ´å|µt¬ üép½ð¤¼¹Ñ•ÍÐ¡ÕÉ°¹Á…Ñ¡¹…µ”¥ñð¡ÕÉ°¹Á…Ñ¡¹…µ”ôôôœ½½Á•¸œ˜™ÕÉ°¹Í•…É¡A…É…µÌ¹¡…Ì ¥œ¤¤¤¥Ñ¡É½Ü€Áõ…Ñ¡íÑ½…ÍÐ ¹Ñ•È„½½±”É¥Ù”™¥±”±¥¹¬¸œ¤íÉ•ÑÕÉ¹õõ½¹ÍÐÁ…å±½…õí‘…Ñ”è •áÁ•¹Í”µ‘…Ñ”œ¤¹Ù…±Õ”±‘•ÍÉ¥ÁÑ¥½¸è •áÁ•¹Í”µ‘•ÍÉ¥ÁÑ¥½¸œ¤¹Ù…±Õ”¹ÑÉ¥´ ¤±‘•Á…ÉÑµ•¹Ðè •áÁ•¹Í”µ‘•Á…ÉÑµ•¹Ðœ¤¹Ù…±Õ”¹ÑÉ¥´ ¤±É•ÅÕ¥É•‘}…µ½Õ¹Ñ}•¹ÑÌéÉ•ÅÕ¥É•±Á…¥‘}…µ½Õ¹Ñ}•¹ÑÌéÁ…¥±‰¥±±}ÕÉ°é‰¥±±UÉ±ôíÑÉåí…Ý…¥Ð…Á¤¡¥ü•áÁ•¹Í•Ì¼œ­•¹½‘•UI%½µÁ½¹•¹Ð¡¥¤è•áÁ•¹Í•Ìœ±íµ•Ñ¡½é¥üAUPœèA=MPœ±‰½‘äé)M=8¹ÍÑÉ¥¹¥™ä¡Á…å±½…¥ô¤í±½Í•5½‘…° ¤í…Ý…¥ÐÉ•™É•Í ¡™…±Í”¤íÑ½…ÍÐ¡¥üáÁ•¹Í”ÕÁ‘…Ñ•¸œèáÁ•¹Í”Í…Ù•Ñ¼Ñ¡”Í¡…É•±•‘•È¸œ¥õ…Ñ ¡”¥íÑ½…ÍÐ¡”¹µ•ÍÍ…•ñð½Õ±¹½ÐÍ…Ù”Ñ¡”•áÁ•¹Í”¸œ¥õô)™Õ¹Ñ¥½¸½Á•¹½¹ÑÉ¥‰ÕÑ¥½¹½É´ ¥í½¹ÍÐ½¹Ñ•¹Ðôœñ™½É´¥ô‰½¹ÑÉ¥‰ÕÑ¥½¸µ™½É´ˆøñ‘¥Ø±…ÍÌô‰™¥•±‘Ìˆøñ‘¥Ø±…ÍÌô‰™¥•±™Õ±°ˆøñ±…‰•°™½Èô‰½¹ÑÉ¥‰ÕÑ½Èµ¹…µ”ˆù]¡¼Á…¥üð½±…‰•°øñ¥¹ÁÕÐ¥ô‰½¹ÑÉ¥‰ÕÑ½Èµ¹…µ”ˆµ…á±•¹Ñ ôˆÄÈÀˆÉ•ÅÕ¥É•Á±…•¡½±‘•Èô‰½¹ÑÉ¥‰ÕÑ½È¹…µ”ˆøð½‘¥Øøñ‘¥Ø±…ÍÌô‰™¥•±ˆøñ±…‰•°™½Èô‰½¹ÑÉ¥‰ÕÑ½Èµ…µ½Õ¹Ðˆùµ½Õ¹Ð€£Š
ä¤ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰½¹ÑÉ¥‰ÕÑ½Èµ…µ½Õ¹ÐˆÑåÁ”ô‰¹Õµ‰•Èˆµ¥¸ôˆÀ¸ÀÄˆÍÑ•ÀôˆÀ¸ÀÄˆÉ•ÅÕ¥É•øð½‘¥Øøñ‘¥Ø±…ÍÌô‰™¥•±ˆøñ±…‰•°™½Èô‰½¹ÑÉ¥‰ÕÑ½Èµ‘…Ñ”ˆù…Ñ”É••¥Ù•ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰½¹ÑÉ¥‰ÕÑ½Èµ‘…Ñ”ˆÑåÁ”ô‰‘…Ñ”ˆÙ…±Õ”ôˆœ­Ñ½‘…ä ¤¬œˆÉ•ÅÕ¥É•øð½‘¥Øøñ‘¥Ø±…ÍÌô‰™¥•±™Õ±°ˆøñ±…‰•°™½Èô‰½¹ÑÉ¥‰ÕÑ½ÈµÁÕÉÁ½Í”ˆùAÕÉÁ½Í”€¡½ÁÑ¥½¹…°¤ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰½¹ÑÉ¥‰ÕÑ½ÈµÁÕÉÁ½Í”ˆµ…á±•¹Ñ ôˆÄØÀˆÙ…±Õ”ôˆˆÁ±…•¡½±‘•Èô‰1•…Ù”‰±…¹¬™½È„‘½¹…Ñ¥½¸ˆøð½‘¥Øøð½‘¥Øøñ‘¥Ø±…ÍÌô‰µ½‘…°µ…Ñ¥½¹Ìˆøñ‰ÕÑÑ½¸ÑåÁ”ô‰‰ÕÑÑ½¸ˆ±…ÍÌô‰‰Ñ¸Á±…¥¸ˆ‘…Ñ„µ…Ñ¥½¸ô‰±½Í”ˆù…¹•°ð½‰ÕÑÑ½¸øñ‰ÕÑÑ½¸±…ÍÌô‰‰Ñ¸ÁÉ¥µ…ÉäˆùM…Ù”½¹ÑÉ¥‰ÕÑ¥½¸ð½‰ÕÑÑ½¸øð½‘¥Øøð½™½É´øœí½Á•¹5½‘…° ‘½¹ÑÉ¥‰ÕÑ¥½¸œ°I•½É„½¹ÑÉ¥‰ÕÑ¥½¸…±É•…‘äÉ••¥Ù•‰äÑ¡”½Õ¹¥°¸5…¹Õ…±±ä•¹Ñ•É•½¹ÑÉ¥‰ÕÑ¥½¹Ì½Õ¹ÐÑ½Ý…ÉÑ¡”Ñ½Ñ…±Ì¥µµ•‘¥…Ñ•±ä¸œ±½¹Ñ•¹Ð¤ì ½¹ÑÉ¥‰ÕÑ¥½¸µ™½É´œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ÍÕ‰µ¥Ðœ±Í…Ù•½¹ÑÉ¥‰ÕÑ¥½¸¥ô)…Íå¹Œ™Õ¹Ñ¥½¸Í…Ù•½¹ÑÉ¥‰ÕÑ¥½¸¡•Ù•¹Ð¥í•Ù•¹Ð¹ÁÉ•Ù•¹Ñ•™…Õ±Ð ¤í½¹ÍÐ…µ½Õ¹Ðõµ½¹•å%¹ÁÕÐ  ½¹ÑÉ¥‰ÕÑ½Èµ…µ½Õ¹Ðœ¤¹Ù…±Õ”¤í¥˜ …9Õµ‰•È¹¥Í¥¹¥Ñ”¡…µ½Õ¹Ð¥ññ…µ½Õ¹ÐðôÀ¥íÑ½…ÍÐ ¹Ñ•È„Ù…±¥½¹ÑÉ¥‰ÕÑ¥½¸…µ½Õ¹Ð¸œ¤íÉ•ÑÕÉ¹õÑÉåí…Ý…¥Ð…Á¤ ½¹ÑÉ¥‰ÕÑ¥½¹Ìœ±íµ•Ñ¡½èA=MPœ±‰½‘äé)M=8¹ÍÑÉ¥¹¥™ä¡í¹…µ”è ½¹ÑÉ¥‰ÕÑ½Èµ¹…µ”œ¤¹Ù…±Õ”¹ÑÉ¥´ ¤±…µ½Õ¹Ñ}•¹ÑÌé…µ½Õ¹Ð±‘…Ñ”è ½¹ÑÉ¥‰ÕÑ½Èµ‘…Ñ”œ¤¹Ù…±Õ”±ÁÕÉÁ½Í”è ½¹ÑÉ¥‰ÕÑ½ÈµÁÕÉÁ½Í”œ¤¹Ù…±Õ”¹ÑÉ¥´ ¥ô¥ô¤í±½Í•5½‘…° ¤í…Ý…¥ÐÉ•™É•Í ¡™…±Í”¤íÑ½…ÍÐ ½¹ÑÉ¥‰ÕÑ¥½¸Í…Ù•Ñ¼Ñ¡”Í¡…É•±•‘•È¸œ¥õ…Ñ ¡”¥íÑ½…ÍÐ¡”¹µ•ÍÍ…•ñð½Õ±¹½ÐÍ…Ù”½¹ÑÉ¥‰ÕÑ¥½¸¸œ¥õô)™Õ¹Ñ¥½¸½Á•¹I•Ù¥•Ü ¥í½¹ÍÐÁ•¹‘¥¹œõÍÑ…Ñ”¹½¹ÑÉ¥‰ÕÑ¥½¹Ì¹™¥±Ñ•È¡Œôù9Õµ‰•È¡Œ¹Ù•É¥™¥•¤„ôôÄ¤¹Í½ÉÐ ¡„±ˆ¤ôùMÑÉ¥¹œ¡ˆ¹‘…Ñ”¤¹±½…±•½µÁ…É”¡MÑÉ¥¹œ¡„¹‘…Ñ”¤¤¤í½¹ÍÐ±¥ÍÐõÁ•¹‘¥¹œ¹±•¹Ñ ýÁ•¹‘¥¹œ¹µ…À¡Œôøœñ‘¥Ø±…ÍÌô‰É•Ù¥•ÜµÉ½Üˆøñ‘¥Ø±…ÍÌô‰É•Ù¥•Üµµ…¥¸ˆøñ‘¥Ø±…ÍÌô‰É•Ù¥•Üµ¹…µ”ˆøœ­•ÍŒ¡Œ¹¹…µ•ñð½É´É•ÍÁ½¹‘•¹Ðœ¤¬œð½‘¥Øøñ‘¥Ø±…ÍÌô‰µ•Ñ„ˆøœ­‘…Ñ•µÐ¡Œ¹‘…Ñ”¤¬œƒ
Ü€œ­•ÍŒ¡Œ¹Í½ÕÉ•}¹…µ•ñð½¹¹•Ñ•Í¡••Ðœ¤¬œð½‘¥Øøð½‘¥Øøñˆ±…ÍÌô‰…µ½Õ¹Ðˆøœ­µ½¹•å•¹ÑÌ¡Œ¹…µ½Õ¹Ñ}•¹ÑÌ¤¬œð½ˆøñ‰ÕÑÑ½¸±…ÍÌô‰‰Ñ¸ÁÉ¥µ…Éäˆ‘…Ñ„µ…Ñ¥½¸ô‰½¹™¥É´µ½¹ÑÉ¥‰ÕÑ¥½¸ˆ‘…Ñ„µ¥ôˆœ­•ÍŒ¡Œ¹¥¤¬œˆù½¹™¥É´É••¥Ù•ð½‰ÕÑÑ½¸øð½‘¥Øøœ¤¹©½¥¸ œœ¤èœñ‘¥Ø±…ÍÌô‰•µÁÑäˆøñˆù9¼½¹ÑÉ¥‰ÕÑ¥½¹Ì…Ý…¥Ñ¥¹œÉ•Ù¥•Üð½ˆù9•ÜÍ¡••Ð•¹ÑÉ¥•Ìµ…É­•A…¥Ý¥±°…ÁÁ•…È¡•É”…™Ñ•ÈÉ•™É•Í ¸ð½‘¥Øøœí½¹ÍÐ½¹Ñ•¹Ðôœñ‘¥Ø±…ÍÌô‰Í¡••Ðµ±¥ÍÐˆøœ­±¥ÍÐ¬œð½‘¥Øøñ‘¥Ø±…ÍÌô‰…±•ÉÐˆù¡•¬Ñ¡”¥¹½µ¥¹œÉ•‘¥Ð¥¸Ñ¡”½Õ¹¥°‰…¹¬ÍÑ…Ñ•µ•¹Ð‰•™½É”½¹™¥Éµ¥¹œ¸™½É´É•ÍÁ½¹Í”µ…É­•ƒŠqA…¥“Št¥Ì¹½Ð¥¹‘•Á•¹‘•¹ÐÁÉ½½˜½˜Á…åµ•¹Ð¸ð½‘¥Øøñ‘¥Ø±…ÍÌô‰µ½‘…°µ…Ñ¥½¹Ìˆøñ‰ÕÑÑ½¸±…ÍÌô‰‰Ñ¸Á±…¥¸ˆ‘…Ñ„µ…Ñ¥½¸ô‰±½Í”ˆù½¹”ð½‰ÕÑÑ½¸øð½‘¥Øøœí½Á•¹5½‘…° I•Ù¥•Ü½¹ÑÉ¥‰ÕÑ¥½¹Ìœ°½¹™¥É´•… É•Á½ÉÑ•Á…åµ•¹Ð…™Ñ•È¡•­¥¹œÑ¡”‰…¹¬ÍÑ…Ñ•µ•¹Ð¸œ±½¹Ñ•¹Ð±ÑÉÕ”¥ô)…Íå¹Œ™Õ¹Ñ¥½¸½¹™¥Éµ½¹ÑÉ¥‰ÕÑ¥½¸¡¥¥íÑÉåí…Ý…¥Ð…Á¤ ½¹ÑÉ¥‰ÕÑ¥½¹Ì¼œ­•¹½‘•UI%½µÁ½¹•¹Ð¡¥¤±íµ•Ñ¡½èAQ œ±‰½‘äé)M=8¹ÍÑÉ¥¹¥™ä¡íÙ•É¥™¥•éÑÉÕ•ô¥ô¤í…Ý…¥ÐÉ•™É•Í ¡™…±Í”¤í½Á•¹I•Ù¥•Ü ¤íÑ½…ÍÐ ½¹ÑÉ¥‰ÕÑ¥½¸½¹™¥Éµ•¸œ¥õ…Ñ ¡”¥íÑ½…ÍÐ¡”¹µ•ÍÍ…•ñð½Õ±¹½Ð½¹™¥É´½¹ÑÉ¥‰ÕÑ¥½¸¸œ¥õô)™Õ¹Ñ¥½¸Í½ÕÉ•9…µ”¡ÕÉ°±¥¹‘•à¥íÑÉåí½¹ÍÐÔõ¹•ÜUI0¡ÕÉ°¤±´õÔ¹Á…Ñ¡¹…µ”¹µ…Ñ  ½p½ÍÁÉ•…‘Í¡••ÑÍp½‘p¼¡mx½t¬¤¼¤íÉ•ÑÕÉ¸´˜™µlÅtôôôœÅI(á½	ME™á9\ÈÝ)=PÍÑé]Y­É=¥™©-	é1Y	E™Q…¡œü½Õ¹¥°É•ÍÁ½¹Í”Í¡••Ðœè½½±”M¡••Ð€œ¬¡¥¹‘•à¬Ä¥õ…Ñ¡íÉ•ÑÕÉ¸½½±”M¡••Ð€œ¬¡¥¹‘•à¬Ä¥õô)™Õ¹Ñ¥½¸½Á•¹M¡••ÑÌ ¥í½¹ÍÐ±¥ÍÐõÍÑ…Ñ”¹Í½ÕÉ•Ì¹±•¹Ñ ýÍÑ…Ñ”¹Í½ÕÉ•Ì¹µ…À¡Ìôøœñ‘¥Ø±…ÍÌô‰Í½ÕÉ”µÉ½Üˆøñ‘¥Ø±…ÍÌô‰Í½ÕÉ”µµ…¥¸ˆøñ‘¥Ø±…ÍÌô‰Í½ÕÉ”µ¹…µ”ˆøœ­•ÍŒ¡Ì¹¹…µ”¤¬œð½‘¥Øøñ‘¥Ø±…ÍÌô‰Í½ÕÉ”µÕÉ°ˆøœ­•ÍŒ¡Ì¹ÕÉ°¤¬œð½‘¥Øøñ‘¥Ø±…ÍÌô‰µ•Ñ„ˆøœ¬¡Ì¹Íå¹}•ÉÉ½ÈüMå¹Œ¥ÍÍÕ”è€œ­•ÍŒ¡Ì¹Íå¹}•ÉÉ½È¤éÌ¹±…ÍÑ}Íå¹•ü1…ÍÐÍå¹•€œ­¹•Ü…Ñ”¡Ì¹±…ÍÑ}Íå¹•¤¹Ñ½1½…±•MÑÉ¥¹œ ¤è9½ÐÍå¹•å•Ðœ¤¬œð½‘¥Øøð½‘¥Øøñ‰ÕÑÑ½¸±…ÍÌô‰‰Ñ¸Á±…¥¸‘…¹•Èˆ‘…Ñ„µ…Ñ¥½¸ô‰É•µ½Ù”µÍ½ÕÉ”ˆ‘…Ñ„µ¥ôˆœ­•ÍŒ¡Ì¹¥¤¬œˆù¥Í½¹¹•Ðð½‰ÕÑÑ½¸øð½‘¥Øøœ¤¹©½¥¸ œœ¤èœñ‘¥Ø±…ÍÌô‰•µÁÑäˆøñˆù9¼Í¡••ÑÌ½¹¹•Ñ•ð½ˆù‘„ÁÕ‰±¥Í¡•°É•…µ½¹±ä½½±”M¡••ÑÌÉ•ÍÁ½¹Í”Ñ…ˆ¸ð½‘¥Øøœí½¹ÍÐ½¹Ñ•¹Ðôœñ‘¥Ø±…ÍÌô‰Í¡••Ðµ±¥ÍÐˆøœ­±¥ÍÐ¬œð½‘¥Øøñ™½É´¥ô‰Í½ÕÉ”µ™½É´ˆÍÑå±”ô‰µ…É¥¸µÑ½ÀèÄÕÁàˆøñ‘¥Ø±…ÍÌô‰™¥•±ˆøñ±…‰•°™½Èô‰Í¡••ÐµÕÉ°ˆù½½±”M¡••ÑÌUI0ð½±…‰•°øñ¥¹ÁÕÐ¥ô‰Í¡••ÐµÕÉ°ˆÑåÁ”ô‰ÕÉ°ˆÉ•ÅÕ¥É•Á±…•¡½±‘•Èô‰¡ÑÑÁÌè¼½‘½Ì¹½½±”¹½´½ÍÁÉ•…‘Í¡••ÑÌ½¿Š˜½•‘¥Ðý¥÷Š˜ˆøñ‘¥Ø±…ÍÌô‰¡¥¹Ðˆù½¹¹•Ð„Í•Á…É…Ñ”É•ÍÁ½¹Í”Ñ…ˆ½¹Ñ…¥¹¥¹œ½¹±äÑ¡”™¥•±‘Ì¹••‘•™½ÈÑ¡”±•‘•È¸Q¡”•á¥ÍÑ¥¹œ½Õ¹¥°É•ÍÁ½¹Í”Í¡••Ð¥ÌÁÉ•±½…‘•¸ð½‘¥Øøð½‘¥Øøñ‘¥Ø±…ÍÌô‰…±•ÉÐˆù½½±”M¡••ÑÌÍ½ÕÉ•ÌµÕÍÐ‰”ÁÕ‰±¥Œ½É•…µ½¹±ä™½ÈÑ¡”Í•ÉÙ•ÈÑ¼¥µÁ½ÉÐÑ¡•´¸¼¹½Ð½¹¹•Ð„Ñ…ˆ½¹Ñ…¥¹¥¹œÁÉ¥Ù…Ñ”•µ…¥±Ì°Á¡½¹”¹Õµ‰•ÉÌ°½È½Ñ¡•ÈÍ•¹Í¥Ñ¥Ù”…¹ÍÝ•ÉÌ¸ð½‘¥Øøñ‘¥Ø±…ÍÌô‰µ½‘…°µ…Ñ¥½¹Ìˆøñ‰ÕÑÑ½¸ÑåÁ”ô‰‰ÕÑÑ½¸ˆ±…ÍÌô‰‰Ñ¸Á±…¥¸ˆ‘…Ñ„µ…Ñ¥½¸ô‰±½Í”ˆù½¹”ð½‰ÕÑÑ½¸øñ‰ÕÑÑ½¸±…ÍÌô‰‰Ñ¸ÁÉ¥µ…Éäˆù‘Í¡••Ðð½‰ÕÑÑ½¸øð½‘¥Øøð½™½É´øœí½Á•¹5½‘…° ½½±”M¡••ÑÌœ°½¹¹•ÐµÕ±Ñ¥Á±”™½É´É•ÍÁ½¹Í”Ñ…‰Ì¸œ±½¹Ñ•¹Ð±ÑÉÕ”¤ì Í½ÕÉ”µ™½É´œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ÍÕ‰µ¥Ðœ±…‘‘M½ÕÉ”¥ô)…Íå¹Œ™Õ¹Ñ¥½¸…‘‘M½ÕÉ”¡•Ù•¹Ð¥í•Ù•¹Ð¹ÁÉ•Ù•¹Ñ•™…Õ±Ð ¤í½¹ÍÐÕÉ°ô Í¡••ÐµÕÉ°œ¤¹Ù…±Õ”¹ÑÉ¥´ ¤íÑÉåí…Ý…¥Ð…Á¤ Í½ÕÉ•Ìœ±íµ•Ñ¡½èA=MPœ±‰½‘äé)M=8¹ÍÑÉ¥¹¥™ä¡íÕÉ°±¹…µ”éÍ½ÕÉ•9…µ”¡ÕÉ°±ÍÑ…Ñ”¹Í½ÕÉ•Ì¹±•¹Ñ ¥ô¥ô¤í…Ý…¥ÐÉ•™É•Í ¡ÑÉÕ”¤í½Á•¹M¡••ÑÌ ¤íÑ½…ÍÐ ½½±”M¡••Ð½¹¹•Ñ•¸œ¥õ…Ñ ¡”¥íÑ½…ÍÐ¡”¹µ•ÍÍ…•ñð½Õ±¹½Ð½¹¹•ÐÑ¡”Í¡••Ð¸œ¥õô)…Íå¹Œ™Õ¹Ñ¥½¸É•µ½Ù•M½ÕÉ”¡¥¥í¥˜ …½¹™¥É´ ¥Í½¹¹•ÐÑ¡¥ÌÍ¡••ÐüAÉ•Ù¥½ÕÍ±ä¥µÁ½ÉÑ•½¹ÑÉ¥‰ÕÑ¥½¹ÌÝ¥±°É•µ…¥¸¥¸Ñ¡”±•‘•È¸œ¤¥É•ÑÕÉ¸íÑÉåí…Ý…¥Ð…Á¤ Í½ÕÉ•Ì¼œ­•¹½‘•UI%½µÁ½¹•¹Ð¡¥¤±íµ•Ñ¡½è1Qô¤í…Ý…¥ÐÉ•™É•Í ¡™…±Í”¤í½Á•¹M¡••ÑÌ ¤íÑ½…ÍÐ M¡••Ð‘¥Í½¹¹•Ñ•ì•á¥ÍÑ¥¹œÉ•½É‘ÌÝ•É”­•ÁÐ¸œ¥õ…Ñ ¡”¥íÑ½…ÍÐ¡”¹µ•ÍÍ…•ñð½Õ±¹½Ð‘¥Í½¹¹•ÐÑ¡”Í¡••Ð¸œ¥õô)™Õ¹Ñ¥½¸Ù¥•Ý	¥±°¡¥¥í½¹ÍÐ„õ‘½Õµ•¹Ð¹É•…Ñ•±•µ•¹Ð „œ¤í„¹¡É•˜ôœ½…Á¤½•áÁ•¹Í•Ì¼œ­•¹½‘•UI%½µÁ½¹•¹Ð¡¥¤¬œ½‰¥±°œí„¹Ñ…É•Ðô}‰±…¹¬œí„¹É•°ô¹½½Á•¹•Èœí‘½Õµ•¹Ð¹‰½‘ä¹…ÁÁ•¹‘¡¥±¡„¤í„¹±¥¬ ¤í„¹É•µ½Ù” ¥ô)‘½Õµ•¹Ð¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ±¥¬œ±•Ù•¹Ðôùí½¹ÍÐ‰ÕÑÑ½¸õ•Ù•¹Ð¹Ñ…É•Ð¹±½Í•ÍÐ m‘…Ñ„µ…Ñ¥½¹tœ¤í¥˜ …‰ÕÑÑ½¸¥É•ÑÕÉ¸í½¹ÍÐ…Ñ¥½¸õ‰ÕÑÑ½¸¹‘…Ñ…Í•Ð¹…Ñ¥½¸±¥õ‰ÕÑÑ½¸¹‘…Ñ…Í•Ð¹¥í¥˜¡…Ñ¥½¸ôôô±½Í”œ¥±½Í•5½‘…° ¤í¥˜¡…Ñ¥½¸ôôô‰…­‘É½Àœ˜™•Ù•¹Ð¹Ñ…É•Ðôôõ‰ÕÑÑ½¸¥±½Í•5½‘…° ¤í¥˜¡…Ñ¥½¸ôôô•‘¥Ðµ•áÁ•¹Í”œ¥í½¹ÍÐ•áÁ•¹Í”õÍÑ…Ñ”¹•áÁ•¹Í•Ì¹™¥¹¡”ôù”¹¥ôôõ¥¤í¥˜¡•áÁ•¹Í”¥½Á•¹áÁ•¹Í•½É´¡•áÁ•¹Í”¥õ¥˜¡…Ñ¥½¸ôôôÙ¥•Üµ‰¥±°œ¥Ù¥•Ý	¥±°¡¥¤í¥˜¡…Ñ¥½¸ôôô½¹™¥É´µ½¹ÑÉ¥‰ÕÑ¥½¸œ¥½¹™¥Éµ½¹ÑÉ¥‰ÕÑ¥½¸¡¥¤í¥˜¡…Ñ¥½¸ôôôÉ•µ½Ù”µÍ½ÕÉ”œ¥É•µ½Ù•M½ÕÉ”¡¥¥ô¤ì( …‘µ•áÁ•¹Í”µ‰Ñ¸œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ±¥¬œ° ¤ôù½Á•¹áÁ•¹Í•½É´ ¤¤ì …‘µ½¹ÑÉ¥‰ÕÑ¥½¸µ‰Ñ¸œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ±¥¬œ±½Á•¹½¹ÑÉ¥‰ÕÑ¥½¹½É´¤ì É•Ù¥•Üµ‰Ñ¸œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ±¥¬œ±½Á•¹I•Ù¥•Ü¤ì Í¡••ÑÌµ‰Ñ¸œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ±¥¬œ±½Á•¹M¡••ÑÌ¤ì É•™É•Í µ‰Ñ¸œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ±¥¬œ° ¤ôùÉ•™É•Í ¡ÑÉÕ”¤¤ì •áÁ•¹Í”µÍ•…É œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ¥¹ÁÕÐœ±É•¹‘•ÉáÁ•¹Í•Ì¤ì ÍÑ…ÑÕÌµ™¥±Ñ•Èœ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ¡…¹”œ±É•¹‘•ÉáÁ•¹Í•Ì¤ì)™Õ¹Ñ¥½¸Í¡½Ý1½¥¸¡µ•ÍÍ…”ôœœ¥ì€ …ÁÀµÍ¡•±°œ¤¹±…ÍÍ1¥ÍÐ¹…‘ ¡¥‘‘•¸œ¤ì ±½¥¸µÍÉ••¸œ¤¹±…ÍÍ1¥ÍÐ¹É•µ½Ù” ¡¥‘‘•¸œ¤ì ±½¥¸µ•ÉÉ½Èœ¤¹Ñ•áÑ½¹Ñ•¹Ðõµ•ÍÍ…”ì ½Õ¹¥°µÁ…ÍÍÝ½Éœ¤¹™½ÕÌ ¤ô)™Õ¹Ñ¥½¸Í¡½Ý]½É­ÍÁ…” ¥ì€ ±½¥¸µÍÉ••¸œ¤¹±…ÍÍ1¥ÍÐ¹…‘ ¡¥‘‘•¸œ¤ì …ÁÀµÍ¡•±°œ¤¹±…ÍÍ1¥ÍÐ¹É•µ½Ù” ¡¥‘‘•¸œ¤ô)…Íå¹Œ™Õ¹Ñ¥½¸ÍÕ‰µ¥Ñ1½¥¸¡•Ù•¹Ð¥í•Ù•¹Ð¹ÁÉ•Ù•¹Ñ•™…Õ±Ð ¤í½¹ÍÐ‰ÕÑÑ½¸ô ±½¥¸µ‰Ñ¸œ¤í‰ÕÑÑ½¸¹‘¥Í…‰±•õÑÉÕ”í‰ÕÑÑ½¸¹Ñ•áÑ½¹Ñ•¹ÐôM¥¹¥¹œ¥»Š˜œì ±½¥¸µ•ÉÉ½Èœ¤¹Ñ•áÑ½¹Ñ•¹ÐôœœíÑÉåí…Ý…¥Ð…Á¤ …ÕÑ ½±½¥¸œ±íµ•Ñ¡½èA=MPœ±‰½‘äé)M=8¹ÍÑÉ¥¹¥™ä¡íÁ…ÍÍÝ½Éè ½Õ¹¥°µÁ…ÍÍÝ½Éœ¤¹Ù…±Õ•ô¥ô¤ì ½Õ¹¥°µÁ…ÍÍÝ½Éœ¤¹Ù…±Õ”ôœœíÍ¡½Ý]½É­ÍÁ…” ¤í…Ý…¥Ð±½…‘…Ñ„ ¤í¥˜¡ÍÑ…Ñ”¹É•…‘ä˜™ÍÑ…Ñ”¹Í½ÕÉ•Ì¹±•¹Ñ ¥É•™É•Í ¡ÑÉÕ”¥õ…Ñ ¡”¥ì ±½¥¸µ•ÉÉ½Èœ¤¹Ñ•áÑ½¹Ñ•¹Ðõ”¹µ•ÍÍ…•ñð½Õ±¹½ÐÍ¥¸¥¸¸œì ½Õ¹¥°µÁ…ÍÍÝ½Éœ¤¹Í•±•Ð ¥õ™¥¹…±±åí‰ÕÑÑ½¸¹‘¥Í…‰±•õ™…±Í”í‰ÕÑÑ½¸¹Ñ•áÑ½¹Ñ•¹ÐôM¥¸¥¸õô)…Íå¹Œ™Õ¹Ñ¥½¸Í¥¹=ÕÐ ¥íÑÉåí…Ý…¥Ð…Á¤ …ÕÑ ½±½½ÕÐœ±íµ•Ñ¡½èA=MPœ±‰½‘äé)M=8¹ÍÑÉ¥¹¥™ä¡íô¥ô¥õ…Ñ¡íõÍÑ…Ñ”õíÍ½ÕÉ•Ìémt±½¹ÑÉ¥‰ÕÑ¥½¹Ìémt±•áÁ•¹Í•Ìémt±É•…‘äé™…±Í”±‰ÕÍäé™…±Í•ôíÍ¡½Ý1½¥¸ e½Ô¡…Ù”Í¥¹•½ÕÐ¸œ¥ô)…Íå¹Œ™Õ¹Ñ¥½¸‰½½Ð ¥íÑÉåí½¹ÍÐÍ•ÍÍ¥½¸õ…Ý…¥Ð…Á¤ …ÕÑ ½Í•ÍÍ¥½¸œ¤í¥˜ …Í•ÍÍ¥½¸¹…ÕÑ¡•¹Ñ¥…Ñ•¥íÍ¡½Ý1½¥¸ ¤íÉ•ÑÕÉ¹õÍ¡½Ý]½É­ÍÁ…” ¤í…Ý…¥Ð±½…‘…Ñ„ ¤í¥˜¡ÍÑ…Ñ”¹É•…‘ä˜™ÍÑ…Ñ”¹Í½ÕÉ•Ì¹±•¹Ñ ¥É•™É•Í ¡ÑÉÕ”¥õ…Ñ¡íÍ¡½Ý1½¥¸ ½Õ±¹½Ð¡•¬å½ÕÈÍ¥¸µ¥¸¸A±•…Í”ÑÉä……¥¸¸œ¥õô ±½¥¸µ™½É´œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ÍÕ‰µ¥Ðœ±ÍÕ‰µ¥Ñ1½¥¸¤ì ±½½ÕÐµ‰Ñ¸œ¤¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ±¥¬œ±Í¥¹=ÕÐ¤í‰½½Ð ¤íÝ¥¹‘½Ü¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È ™½ÕÌœ° ¤ôùí¥˜¡ÍÑ…Ñ”¹É•…‘ä¥É•™É•Í ¡ÑÉÕ”¥ô¤í‘½Õµ•¹Ð¹…‘‘Ù•¹Ñ1¥ÍÑ•¹•È Ù¥Í¥‰¥±¥Ñå¡…¹”œ° ¤ôùí¥˜ …‘½Õµ•¹Ð¹¡¥‘‘•¸˜™ÍÑ…Ñ”¹É•…‘ä¥É•™É•Í ¡ÑÉÕ”¥ô¤íÍ•Ñ%¹Ñ•ÉÙ…°  ¤ôùí¥˜ …‘½Õµ•¹Ð¹¡¥‘‘•¸˜™ÍÑ…Ñ”¹É•…‘ä¥É•™É•Í ¡ÑÉÕ”¥ô°ÄÈÀÀÀÀ¤ì(ð½ÍÉ¥ÁÐø(ð½‰½‘äø(ð½¡Ñµ°ø