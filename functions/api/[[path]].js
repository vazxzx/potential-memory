let accessKeys = { keys: null, expires: 0 };

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});
const fail = (message, status = 400) => json({ error: message }, status);
const now = () => new Date().toISOString();
const uuid = () => crypto.randomUUID();

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

async function getAccessKeys(issuer) {
  if (accessKeys.keys && accessKeys.expires > Date.now()) return accessKeys.keys;
  const response = await fetch(issuer + "/cdn-cgi/access/certs", { cf: { cacheTtl: 300 } });
  if (!response.ok) throw new Error("Could not retrieve sign-in verification keys.");
  const data = await response.json();
  accessKeys = { keys: data.keys || [], expires: Date.now() + 5 * 60 * 1000 };
  return accessKeys.keys;
}

async function requireCouncil(request, env) {
  if (env.LOCAL_DEV === "true") return { email: "local@localhost" };
  const team = String(env.CF_ACCESS_TEAM_DOMAIN || "").replace(/^https?:\/\//, "").replace(/\/$/, "");
  const audience = String(env.CF_ACCESS_AUD || "");
  const token = request.headers.get("cf-access-jwt-assertion");
  if (!team || !audience || !token) throw new Error("Council sign-in is required.");
  const issuer = "https://" + team;
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid council sign-in token.");
  const header = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0])));
  const claims = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1])));
  if (header.alg !== "RS256" || claims.iss !== issuer || !Array.isArray(claims.aud) || !claims.aud.includes(audience) || !Number.isFinite(Number(claims.exp)) || Number(claims.exp) <= Date.now() / 1000) {
    throw new Error("Council sign-in token is not valid for this site.");
  }
  const jwk = (await getAccessKeys(issuer)).find(key => key.kid === header.kid);
  if (!jwk) throw new Error("Could not verify council sign-in token.");
  const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, decodeBase64Url(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
  if (!valid) throw new Error("Council sign-in token signature is invalid.");
  return { email: String(claims.email || "").toLowerCase() };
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
  const occurrences = new Map(), output = [];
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
    env.DB.prepare("SELECT expense_no, id, date, description, department, required_amount_cents, paid_amount_cents, bill_key, bill_name, bill_type, created_at, updated_at FROM expenses ORDER BY date DESC, created_at DESC").all()
  ]);
  const lastSync = sources.results.reduce((latest, source) => source.last_synced && source.last_synced > latest ? source.last_synced : latest, "");
  const cleanExpenses = expenses.results.map(expense => ({ ...expense, status: expense.paid_amount_cents >= expense.required_amount_cents ? "paid" : "pending" }));
  return json({ sources: sources.results, contributions: contributions.results, expenses: cleanExpenses, lastSync });
}

async function bodyJson(request) {
  try { return await request.json(); } catch { throw new Error("Request body must be valid JSON."); }
}
function validDate(value) { return /^\d{4}-\d{2}-\d{2}$/.test(String(value || "")); }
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
    const body = await bodyJson(request), date = String(body.date || ""), description = String(body.description || "").trim().slice(0, 180), department = String(body.department || "").trim().slice(0, 80), required = Number(body.required_amount_cents), paid = Number(body.paid_amount_cents);
    if (!validDate(date) || !description || !department) return fail("Date, description, and department are required.");
    if (!Number.isSafeInteger(required) || required <= 0 || !Number.isSafeInteger(paid) || paid < 0) return fail("Enter valid amount required and amount paid values.");
    const id = uuid(), stamp = now();
    await env.DB.prepare("INSERT INTO expenses (id, date, description, department, required_amount_cents, paid_amount_cents, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(id, date, description, department, required, paid, stamp, stamp).run();
    return json({ id }, 201);
  }
  if (parts.length === 2 && parts[0] === "expenses" && method === "PUT") {
    const body = await bodyJson(request), id = decodeURIComponent(parts[1]), date = String(body.date || ""), description = String(body.description || "").trim().slice(0, 180), department = String(body.department || "").trim().slice(0, 80), required = Number(body.required_amount_cents), paid = Number(body.paid_amount_cents);
    if (!validDate(date) || !description || !department) return fail("Date, description, and department are required.");
    if (!Number.isSafeInteger(required) || required <= 0 || !Number.isSafeInteger(paid) || paid < 0) return fail("Enter valid amount required and amount paid values.");
    const result = await env.DB.prepare("UPDATE expenses SET date=?, description=?, department=?, required_amount_cents=?, paid_amount_cents=?, updated_at=? WHERE id=?")
      .bind(date, description, department, required, paid, now(), id).run();
    if (!result.meta.changes) return fail("Expense not found.", 404);
    return json({ id });
  }
  if (parts.length === 3 && parts[0] === "expenses" && parts[2] === "bill") {
    const id = decodeURIComponent(parts[1]);
    const expense = await env.DB.prepare("SELECT id, bill_key, bill_name, bill_type FROM expenses WHERE id=?").bind(id).first();
    if (!expense) return fail("Expense not found.", 404);
    if (method === "POST") {
      const form = await request.formData(), file = form.get("bill");
      if (!(file instanceof File) || !["image/jpeg", "image/png", "image/webp"].includes(file.type)) return fail("Upload a JPEG, PNG, or WebP bill image.");
      if (file.size > 8 * 1024 * 1024) return fail("Bill images must be 8 MB or smaller.");
      const key = "bills/" + id + "/" + uuid();
      await env.BILLS.put(key, file.stream(), { httpMetadata: { contentType: file.type } });
      if (expense.bill_key) await env.BILLS.delete(expense.bill_key);
      await env.DB.prepare("UPDATE expenses SET bill_key=?, bill_name=?, bill_type=?, updated_at=? WHERE id=?")
        .bind(key, String(file.name || "bill image").slice(0, 180), file.type, now(), id).run();
      return json({ ok: true });
    }
    if (method === "GET") {
      if (!expense.bill_key) return fail("No bill image is attached to this expense.", 404);
      const object = await env.BILLS.get(expense.bill_key);
      if (!object) return fail("The bill image could not be found.", 404);
      return new Response(object.body, { headers: { "content-type": expense.bill_type || "application/octet-stream", "content-disposition": "inline; filename*=UTF-8''" + encodeURIComponent(expense.bill_name || "bill"), "cache-control": "private, no-store", "x-content-type-options": "nosniff" } });
    }
  }
  return fail("API route not found.", 404);
}

export async function onRequest(context) {
  try {
    if (["POST", "PUT", "PATCH", "DELETE"].includes(context.request.method.toUpperCase()) && context.request.headers.get("origin") !== new URL(context.request.url).origin) {
      return fail("Cross-site requests are not allowed.", 403);
    }
    await requireCouncil(context.request, context.env);
    return await route(context.request, context.env);
  } catch (error) {
    const message = String(error.message || "Request failed.");
    const status = /sign-in|token|verify council/i.test(message) ? 401 : 500;
    return fail(message, status);
  }
}
