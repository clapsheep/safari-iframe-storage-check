"use strict";
const page = JSON.parse(document.querySelector("#page").textContent);
const statusElement = document.querySelector("main");
const encode = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const bytes = s => new TextEncoder().encode(s);
const dbRequest = req => new Promise((ok, fail) => {
  req.onsuccess = () => ok(req.result);
  req.onerror = () => fail(req.error);
});

async function getPair() {
  const req = indexedDB.open("synthetic-browser-key-" + page.run, 1);
  req.onupgradeneeded = () => req.result.createObjectStore("keys");
  const db = await dbRequest(req);
  try {
    const read = () => dbRequest(db.transaction("keys").objectStore("keys").get("device"));
    let pair = await read();
    const created = !pair;
    if (!pair) {
      const candidate = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]
      );
      await new Promise((ok, fail) => {
        const tx = db.transaction("keys", "readwrite");
        tx.oncomplete = ok;
        tx.onabort = () => fail(tx.error);
        tx.objectStore("keys").add(candidate, "device");
      });
      pair = await read();
    }
    return { pair, created };
  } finally { db.close(); }
}

async function request(path, data) {
  const res = await fetch(path, data === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data)
  });
  if (!res.ok) throw new Error("Fixture HTTP " + res.status + " on " + path.split("/")[1]);
  return res.json();
}

async function main() {
  if (page.start) {
    const form = document.createElement("form");
    form.method = "post";
    form.action = page.post;
    const field = document.createElement("input");
    field.type = "hidden"; field.name = "sample"; field.value = "synthetic";
    form.append(field);
    document.body.append(form);
    form.submit();
    return;
  }
  if (top !== self || !isSecureContext || !crypto.subtle) throw new Error("Top-level HTTPS required");
  let tab = sessionStorage.getItem("fixture-tab");
  if (!tab) {
    tab = crypto.randomUUID();
    sessionStorage.setItem("fixture-tab", tab);
  }
  const { pair, created } = await getPair();
  const alg = { name: "ECDSA", hash: "SHA-256" };
  const sig = await crypto.subtle.sign(alg, pair.privateKey, bytes(page.challenge));
  const data = {
    proof: page.proof, challenge: page.challenge, sig: encode(sig), spki: encode(await crypto.subtle.exportKey("spki", pair.publicKey)),
    created, nonextractable: pair.privateKey.extractable === false, topLevel: top === self,
    secureContext: isSecureContext, pendingHidden: !document.cookie.split(";").some(part => part.trim().startsWith(page.cookieName + "=")),
    tab, agent: navigator.userAgent
  };
  if (page.name === "new") {
    const tryIncomplete = async (credentials, payload) => {
      const response = await fetch("/confirm/" + page.id, {
        method: "POST", credentials, headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload)
      });
      if (response.status !== 403) throw new Error("Incomplete pending evidence accepted");
    };
    await tryIncomplete("omit", data);
    const { proof, ...withoutProof } = data;
    await tryIncomplete("same-origin", withoutProof);
  }
  if (page.name === "left") await request("/gate/" + page.id, { tab });
  const { sid } = await request("/confirm/" + page.id, data);
  const done = await request("/finish/" + page.id);
  const resource = "/api/sample";
  const iat = String(Math.floor(Date.now() / 1000));
  const message = ["request", sid, iat, resource].join("\n");
  const { pair: reloadedPair } = await getPair();
  const signature = await crypto.subtle.sign(alg, reloadedPair.privateKey, bytes(message));
  const api = await fetch(resource, { credentials: "omit", headers: {
    "X-Fixture-Sid": sid, "X-Fixture-Iat": iat, "X-Fixture-Signature": encode(signature)
  } });
  if (!api.ok) throw new Error("Cookie-free signed GET failed");
  statusElement.textContent = "Completed " + page.name;
  if (done.next) location.replace(done.next);
}
main().catch(async error => {
  statusElement.textContent = error.name + " " + error.message;
  if (page.id) await request("/error/" + page.id, { error: error.name, message: error.message });
});
