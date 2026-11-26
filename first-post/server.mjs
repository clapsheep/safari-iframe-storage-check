import https from "node:https";
import fs from "node:fs";
import path from "node:path";
import { createHash, createPublicKey, randomBytes, randomUUID, verify } from "node:crypto";
import { fileURLToPath } from "node:url";

const [runtime, work, report] = process.argv.slice(2);
const run = randomUUID(), paths = ["new", "relogin", "left", "right"];
const source = "login.example.test", zone = "loginba.example.test";
const client = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "client.js"));
const attempts = new Map(), rows = new Map();
const nonce = () => randomBytes(32).toString("base64url");
const sessions = new Map();
let original, origin, otherOrigin, releaseGate;
const digest = buf => createHash("sha256").update(buf).digest("hex");
const start = name => origin + "/start/" + name;
const first = name => otherOrigin + "/first/" + name;
const cookie = (name, val, ttl) => name + "=" + val + "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" + ttl;
function send(res, code, type, data, extra = {}) {
  res.writeHead(code, { "Content-Type": type, "Cache-Control": "no-store", ...extra });
  res.end(data);
}
const json = (res, value, extra) => send(res, 200, "application/json", JSON.stringify(value), extra);
function page(res, data, extra) {
  send(res, 200, "text/html; charset=utf-8", '<!doctype html><title>Synthetic sign-in probe</title><main>Checking</main>' +
    '<script type="application/json" id="page">' + JSON.stringify(data).replaceAll("<", "\\u003c") +
    '</script><script src="/client.js"></script>', extra);
}
async function body(req) {
  let result = "";
  for await (const part of req) {
    result += part;
    if (result.length > 16384) throw Error("Body too large");
  }
  return result;
}
function summarize(incomplete = false) {
  const checks = paths.map(n => rows.get(n)).filter(Boolean);
  const left = rows.get("left"), right = rows.get("right");
  const tabsDistinct = Boolean(left?.tab && right?.tab && left.tab !== right.tab);
  const ua = checks.find(r => r.agent)?.agent || "";
  const branded = {
    macos: /Macintosh.*Version\/[\d.]+ Safari\//.test(ua),
    ios: /iPhone.*Version\/[\d.]+ Mobile\/\S+ Safari\//.test(ua),
    chrome: /Chrome\//.test(ua) && !/Edg\//.test(ua),
    edge: /Edg\//.test(ua), firefox: /Firefox\//.test(ua)
  }[runtime] === true;
  const browserChecks = checks.length === 4 && checks.every(r =>
    r.formPost && r.topLevel && r.secureContext && r.pendingHidden && r.pendingReturned &&
    r.proofMatched && r.challengeMatched && r.signatureVerified && r.originalKeyVerified &&
    r.nonextractable && r.created === (r.name === "new") && r.pendingCleared && r.sidIssued &&
    r.signedGetVerified && r.signedGetCookieAbsent && r.finalSessionCookieAbsent &&
    r.siblingCookieAbsent && !r.error
  );
  const pass = branded && browserChecks && tabsDistinct && right?.bothPendingCookies === true &&
    left?.twoAttemptsOverlapped === true && rows.get("new")?.missingProofRejected && rows.get("new")?.missingCookieRejected;
  const output = {
    runtime, at: new Date().toISOString(), outcome: pass ? "pass" : (incomplete ? "incomplete" : "failed"),
    userAgent: ua, branded, tabsDistinct, twoAttemptsOverlapped: Boolean(left?.twoAttemptsOverlapped),
    rows: checks.map(({ tab, agent, ...safe }) => safe)
  };
  const target = report + (incomplete ? ".progress" : "");
  fs.writeFileSync(target + ".tmp", JSON.stringify(output, null, 2));
  fs.renameSync(target + ".tmp", target);
}
const server = https.createServer({
  key: fs.readFileSync(path.join(work, "server.key")), cert: fs.readFileSync(path.join(work, "server.pem"))
}, async (req, res) => {
  try {
    const host = req.headers.host?.split(":")[0];
    const [ , op, arg ] = req.url.split("/");
    const cookies = Object.fromEntries((req.headers.cookie || "").split(/;\s*/).filter(Boolean).map(
      part => { const pos = part.indexOf("="); return [part.slice(0,pos), part.slice(pos+1)]; }
    ));
    if (![source,zone].includes(host)) return send(res, 404, "text/plain", "Unknown host");
    if (op === "client.js") return send(res, 200, "text/javascript", client);
    if (op === "start" && host === source && req.method === "GET" && paths.includes(arg) && !rows.has(arg)) {
      rows.set(arg, { name: arg, siblingCookieAbsent: !Object.keys(cookies).some(k => k.startsWith("__Host-fixture-")) });
      return page(res, { start: true, post: first(arg) });
    }
    if (op === "first" && host === zone && req.method === "POST" && paths.includes(arg) && req.headers.origin === origin &&
        (await body(req)) === "sample=synthetic" && rows.has(arg) && !rows.get(arg).formPost) {
      const r = rows.get(arg), id = randomUUID(), proof = nonce(), challenge = nonce(), value = nonce();
      const cookieName = "__Host-fixture-pending-" + id;
      r.formPost = true;
      attempts.set(id, { name: arg, proof, challenge, value, cookieName, used: false, createdAt: Date.now() });
      console.log("Accepted sibling top-level form POST:", arg);
      summarize(true);
      return page(res, { run, name: arg, id, proof, challenge, cookieName }, { "Set-Cookie": cookie(cookieName,value,180) });
    }
    if (host === zone && req.url === "/api/sample" && req.method === "GET") {
      const sid = req.headers["x-fixture-sid"], iat = req.headers["x-fixture-iat"];
      const session = sessions.get(sid);
      if (!session || !iat || !req.headers["x-fixture-signature"]) return send(res,403,"text/plain","Invalid signed GET");
      const record = rows.get(session.name);
      const message = ["request", sid, iat, req.url].join("\n");
      record.signedGetCookieAbsent = req.headers.cookie === undefined;
      record.signedGetVerified = /^\d{10}$/.test(iat) && Math.abs(Date.now()/1000 - Number(iat)) < 120 &&
        verify("sha256", Buffer.from(message), { key: original.key, dsaEncoding: "ieee-p1363" },
          Buffer.from(req.headers["x-fixture-signature"],"base64"));
      if (!record.signedGetVerified || !record.signedGetCookieAbsent) {
        summarize(true); return send(res,403,"text/plain","Invalid signed GET");
      }
      console.log("Verified regular GET with original key and no Cookie header:", session.name);
      if (session.name === "right" && releaseGate) {
        fs.writeFileSync(path.join(work, "resume-tab"), "ready");
        releaseGate(); releaseGate = undefined;
      }
      summarize(true);
      if (paths.every(n => rows.get(n)?.signedGetVerified)) summarize();
      return json(res, { ok: true });
    }
    const a = attempts.get(arg), r = a && rows.get(a.name);
    if (host !== zone || !a) return send(res, 404, "text/plain", "Unknown path");
    if (op === "gate" && a.name === "left" && req.method === "POST" && req.headers.origin === otherOrigin) {
      const meta = JSON.parse(await body(req));
      r.tab = meta.tab;
      fs.writeFileSync(path.join(work, "second-tab"), start("right"));
      console.log("First concurrent tab ready, opening another tab");
      releaseGate = () => json(res, { ready: true });
      return;
    }
    if (op === "confirm" && req.method === "POST" && req.headers.origin === otherOrigin && !a.used) {
      const data = JSON.parse(await body(req));
      if (cookies[a.cookieName] !== a.value || data.proof !== a.proof) {
        if (a.name === "new" && !req.headers.cookie && data.proof === a.proof) r.missingCookieRejected = true;
        if (a.name === "new" && cookies[a.cookieName] === a.value && data.proof === undefined) r.missingProofRejected = true;
        return send(res, 403, "text/plain", "Pending evidence is required");
      }
      r.pendingReturned = cookies[a.cookieName] === a.value;
      r.proofMatched = data.proof === a.proof;
      r.challengeMatched = data.challenge === a.challenge;
      const spki = Buffer.from(data.spki, "base64");
      const pub = createPublicKey({ key: spki, format: "der", type: "spki" });
      const validSig = key => verify("sha256", Buffer.from(a.challenge), { key, dsaEncoding: "ieee-p1363" }, Buffer.from(data.sig, "base64"));
      r.signatureVerified = validSig(pub);
      if (!original && a.name === "new" && r.signatureVerified && r.pendingReturned && r.proofMatched && r.challengeMatched) {
        original = { key: pub, digest: digest(spki) };
      }
      r.originalKeyVerified = Boolean(original && digest(spki) === original.digest && validSig(original.key));
      Object.assign(r, { created: data.created, nonextractable: data.nonextractable, secureContext: data.secureContext,
        topLevel: data.topLevel, pendingHidden: data.pendingHidden, tab: data.tab, agent: data.agent });
      if (a.name === "right") {
        const left = [...attempts.values()].find(item => item.name === "left");
        r.bothPendingCookies = Boolean(left && !left.used && cookies[left.cookieName] === left.value && r.pendingReturned);
        rows.get("left").twoAttemptsOverlapped = r.bothPendingCookies;
      }
      if (!r.pendingReturned || !r.proofMatched || !r.challengeMatched || !r.originalKeyVerified || Date.now()-a.createdAt>180000) {
        summarize(true);
        return send(res, 403, "text/plain", "Synthetic verification failed");
      }
      a.used = true;
      console.log("Server verified signature and per-attempt cookie/proof:", a.name);
      const sid = randomUUID();
      sessions.set(sid, { name: a.name });
      r.sidIssued = true;
      return json(res, { sid }, { "Set-Cookie": cookie(a.cookieName,"",0) });
    }
    if (op === "finish" && req.method === "GET" && a.used) {
      r.pendingCleared = !(a.cookieName in cookies);
      r.finalSessionCookieAbsent = !Object.keys(cookies).some(name => !name.startsWith("__Host-fixture-pending-"));
      console.log("Completed:", a.name);
      summarize(true);
      const next = { new: "relogin", relogin: "left" }[a.name];
      return json(res, { next: next ? start(next) : null });
    }
    if (op === "error" && req.method === "POST") {
      const diagnostic = JSON.parse(await body(req));
      r.error = String(diagnostic.error).slice(0,90) + ": " + String(diagnostic.message).slice(0,180);
      summarize(); return json(res, { received: true });
    }
    return send(res, 404, "text/plain", "Unknown fixture request");
  } catch (e) { console.error(e.name, e.message); return send(res, 500, "text/plain", "Fixture error"); }
});
server.listen(0,"127.0.0.1", () => {
  const port = server.address().port;
  origin = "https://" + source + ":" + port;
  otherOrigin = "https://" + zone + ":" + port;
  fs.writeFileSync(path.join(work, "ready"), start("new"));
});
