"use strict";

const job = JSON.parse(document.querySelector("#job").textContent);
const frame = document.createElement("iframe");
frame.title = "Signing probe";
const frameOrigin = new URL(job.frameURL).origin;
let finished = false;
async function record(result) {
  if (finished) return;
  finished = true;
  clearTimeout(timeout);
  try {
    const response = await fetch(job.reportPath, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(result)
    });
    if (!response.ok) throw new Error("HTTP " + response.status);
    if (job.handoff) {
      const form = document.createElement("form");
      form.method = "post";
      form.action = job.handoff;
      document.body.appendChild(form);
      form.submit();
    } else if (job.next) location.replace(job.next);
    else document.querySelector("main").textContent = "Completed A/B/A";
  } catch (error) {
    document.querySelector("main").textContent = "Failed to record stage " + job.stage + ": " + error.message;
  }
}
const timeout = setTimeout(() => record({
  stage: job.stage, topOrigin: location.origin, userAgent: navigator.userAgent,
  operation: "wait for iframe", error: { name: "Timeout", message: "No iframe result within 25 seconds" }
}), 25000);
addEventListener("message", event => {
  if (event.source === frame.contentWindow && event.origin === frameOrigin && event.data.type === "result") {
    void record(event.data.result);
  }
});
frame.addEventListener("load", () => frame.contentWindow.postMessage(job, frameOrigin));
frame.src = job.frameURL;
document.body.appendChild(frame);
