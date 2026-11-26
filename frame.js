"use strict";

const storeName = "keypairs";
const originalId = "original";
const algorithm = { name: "ECDSA", namedCurve: "P-256" };
const signingAlgorithm = { name: "ECDSA", hash: "SHA-256" };

function bytesToBase64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function withDatabase(run, action) {
  const request = indexedDB.open("safari-key-probe-" + run, 1);
  request.onupgradeneeded = () => request.result.createObjectStore(storeName);
  const db = await requestResult(request);
  try {
    return await action(db);
  } finally {
    db.close();
  }
}

async function savePair(run, pair) {
  await withDatabase(run, db => new Promise((resolve, reject) => {
    const transaction = db.transaction(storeName, "readwrite");
    transaction.oncomplete = resolve;
    transaction.onabort = () => reject(transaction.error || new Error("Write aborted"));
    transaction.objectStore(storeName).add(pair, originalId);
  }));
}

function challenge(run, stage) {
  return new TextEncoder().encode("Safari synthetic key probe " + run + " " + stage);
}

async function runProbe(job) {
  const result = {
    stage: job.stage,
    frameURL: location.href,
    scriptURL: document.querySelector("script[src]").src,
    frameDocument: crypto.randomUUID(),
    topOrigin: job.topOrigin,
    secureContext: isSecureContext,
    userAgent: navigator.userAgent,
    created: false,
    found: false,
    signed: false,
    operation: "check secure context"
  };
  try {
    if (!isSecureContext || !crypto.subtle) throw new Error("WebCrypto secure context unavailable");
    if (job.stage === "A1") {
      result.operation = "generate non-extractable private key";
      const pair = await crypto.subtle.generateKey(algorithm, false, ["sign", "verify"]);
      if (pair.privateKey.extractable) throw new Error("Unexpected extractable private key");
      result.operation = "commit keypair";
      await savePair(job.run, pair);
      result.created = true;
    }
    result.operation = "read original record";
    const pair = await withDatabase(job.run, db => requestResult(
      db.transaction(storeName).objectStore(storeName).get(originalId)
    ));
    if (!pair) return result;
    result.found = true;
    result.privateExtractable = pair.privateKey.extractable;
    result.namedCurve = pair.privateKey.algorithm.namedCurve;
    if (pair.privateKey.extractable || result.namedCurve !== "P-256") {
      throw new Error("Unexpected key characteristics");
    }
    result.operation = "fingerprint public key";
    const publicBytes = await crypto.subtle.exportKey("spki", pair.publicKey);
    result.publicFingerprint = bytesToBase64(await crypto.subtle.digest("SHA-256", publicBytes));
    result.operation = "sign and verify stage challenge";
    const data = challenge(job.run, job.stage);
    const signature = await crypto.subtle.sign(signingAlgorithm, pair.privateKey, data);
    result.signed = true;
    result.localVerified = await crypto.subtle.verify(signingAlgorithm, pair.publicKey, signature, data);
    result.signature = bytesToBase64(signature);
    if (job.stage === "A2") {
      result.operation = "verify all signatures with A public key";
      result.originalVerified = {};
      for (const item of [...job.previous, result]) {
        if (!item.signature) continue;
        const bytes = Uint8Array.from(atob(item.signature), char => char.charCodeAt(0));
        result.originalVerified[item.stage] = await crypto.subtle.verify(
          signingAlgorithm, pair.publicKey, bytes, challenge(job.run, item.stage)
        );
      }
    }
    result.operation = "complete";
  } catch (error) {
    result.error = { name: error.name, message: error.message };
  }
  return result;
}

const permittedParents = ["login.example.test", "loginba.example.test"].map(host =>
  "https://" + host + ":" + location.port
);
addEventListener("message", async event => {
  if (event.source !== parent || !permittedParents.includes(event.origin)) return;
  const job = event.data;
  if (job.type !== "probe" || job.topOrigin !== event.origin) return;
  try {
    const result = await runProbe(job);
    parent.postMessage({ type: "result", result }, event.origin);
  } catch (error) {
    parent.postMessage({ type: "result", result: {
      stage: job.stage, operation: "initialize frame", error: { name: error.name, message: error.message }
    } }, event.origin);
  }
});
