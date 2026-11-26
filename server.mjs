import https from "node:https";
import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

const [runtime, workingDir, outputFile] = process.argv.slice(2);
if (!workingDir || !outputFile || !["macos", "ios", "smoke"].includes(runtime)) {
  throw new Error("Usage: node server.mjs <macos|ios|smoke> <TLS and ready-file directory> <report path>");
}
const run = randomUUID();
const rows = [];
const stages = ["A1", "B", "A2"];
const topHosts = { A1: "login.example.test", B: "loginba.example.test", A2: "login.example.test" };
const frameHost = "example.test";
const assets = path.dirname(fileURLToPath(import.meta.url));
const frameJS = fs.readFileSync(path.join(assets, "frame.js"));
const parentJS = fs.readFileSync(path.join(assets, "parent.js"));
let port;
const makeOrigin = host => "https://" + host + ":" + port;
const frameURL = () => makeOrigin(frameHost) + "/frame.html";
const parentURL = stage => makeOrigin(topHosts[stage]) + "/p/" + run + "/" + stage;

function complete(result) {
  const [first, middle, last] = rows;
  const allFramesValid = rows.length === 3 && rows.every((item, index) =>
    item.frameURL === frameURL() && item.scriptURL === makeOrigin(frameHost) + "/frame.js" &&
    item.topOrigin === makeOrigin(topHosts[stages[index]]) && item.secureContext
  ) && new Set(rows.map(item => item.frameDocument)).size === 3;
  const userAgent = first?.userAgent || "";
  const safari = /Version\/[\d.]+.*Safari\//.test(userAgent) && !/Chrome|CriOS|Edg|FxiOS/.test(userAgent);
  const intendedBrowser = runtime === "smoke" ||
    (safari && (runtime === "ios" ? /iPhone/.test(userAgent) : /Macintosh/.test(userAgent)));
  const controls = allFramesValid && intendedBrowser && !first.error && !last.error &&
    first.created && !middle.created && !last.created && first.localVerified && last.localVerified &&
    first.privateExtractable === false && last.privateExtractable === false &&
    first.publicFingerprint === last.publicFingerprint &&
    last.originalVerified?.A1 === true && last.originalVerified?.A2 === true;
  let outcome = "inconclusive";
  if (controls && !middle.error) {
    if (!middle.found) outcome = "original-record-missing-under-B";
    else if (middle.localVerified && middle.privateExtractable === false &&
      first.publicFingerprint === middle.publicFingerprint && last.originalVerified.B === true) {
      outcome = "original-key-used-under-both-parents";
    } else outcome = "B-record-or-signature-differs";
  }
  const report = {
    runtime, run, completed: new Date().toISOString(), outcome, intendedBrowser, allFramesValid,
    parentA: makeOrigin(topHosts.A1), parentB: makeOrigin(topHosts.B), frameURL: frameURL(),
    rows, ...result
  };
  const destination = path.resolve(outputFile);
  fs.writeFileSync(destination + ".tmp", JSON.stringify(report, null, 2));
  fs.renameSync(destination + ".tmp", destination);
  console.log(outcome);
}

function send(res, status, type, body) {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
  res.end(body);
}

const server = https.createServer({
  key: fs.readFileSync(path.join(workingDir, "server.key")),
  cert: fs.readFileSync(path.join(workingDir, "server.pem"))
}, async (req, res) => {
  try {
    const host = (req.headers.host || "").split(":")[0];
    console.log(req.method, host, req.url.replace(run, "<run>"));
    let match;
    if (req.method === "POST" && req.url === "/handoff/" + run && host === topHosts.B &&
      rows.length === 1 && req.headers.origin === makeOrigin(topHosts.A1)) {
      req.resume();
      res.writeHead(302, { Location: parentURL("B"), "Cache-Control": "no-store" });
      res.end();
      return;
    }
    if (req.method === "GET" && host === frameHost && req.url === "/frame.html") {
      return send(res, 200, "text/html", '<!doctype html><meta charset="utf-8"><title>Key probe</title><script src="/frame.js"></script>');
    }
    if (req.method === "GET" && host === frameHost && req.url === "/frame.js") {
      return send(res, 200, "text/javascript", frameJS);
    }
    if (req.method === "GET" && Object.values(topHosts).includes(host) && req.url === "/parent.js") {
      return send(res, 200, "text/javascript", parentJS);
    }
    const route = new RegExp("^/(p|report)/" + run + "/(A1|B|A2)$");
    if (!(match = route.exec(req.url)) || host !== topHosts[match[2]]) {
      return send(res, 404, "text/plain", "Unknown route");
    }
    const [, action, stage] = match;
    if (req.method === "GET" && action === "p") {
      const job = {
        type: "probe", stage, run, topOrigin: makeOrigin(host), frameURL: frameURL(),
        previous: rows.map(({ stage, signature }) => ({ stage, signature })),
        reportPath: "/report/" + run + "/" + stage,
        handoff: stage === "A1" ? makeOrigin(topHosts.B) + "/handoff/" + run : null,
        next: stage === "A2" ? null : parentURL(stages[stages.indexOf(stage) + 1])
      };
      const data = JSON.stringify(job).replaceAll("<", "\\u003c");
      return send(res, 200, "text/html", '<!doctype html><meta charset="utf-8"><title>Safari key probe</title>' +
        '<main>Running ' + stage + '</main><script type="application/json" id="job">' + data +
        '</script><script src="/parent.js"></script>');
    }
    if (req.method === "POST" && action === "report" && req.headers.origin === makeOrigin(host)) {
      if (stage !== stages[rows.length]) return send(res, 409, "text/plain", "Unexpected stage");
      let body = "";
      for await (const part of req) {
        body += part;
        if (body.length > 10000) return send(res, 413, "text/plain", "Report too large");
      }
      const row = JSON.parse(body);
      if (row.stage !== stage) return send(res, 400, "text/plain", "Stage mismatch");
      rows.push(row);
      if (rows.length === 3) complete({});
      return send(res, 200, "text/plain", "OK");
    }
    send(res, 405, "text/plain", "Unsupported request");
  } catch (error) {
    console.error(error.message);
    send(res, 500, "text/plain", "Probe server error");
  }
});
server.on("tlsClientError", error => console.error("TLS client error:", error.code, error.message));
server.listen(0, "127.0.0.1", () => {
  port = server.address().port;
  fs.writeFileSync(path.join(workingDir, "ready"), parentURL("A1"));
  console.log("A/B/A fixture is ready");
});
