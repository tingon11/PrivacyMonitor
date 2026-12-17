// bridge.js — isolated-world content script. Receives the batches that hook.js
// (page world) dispatches as a DOM event and forwards them to the service worker.

document.addEventListener("osintinfo-pm-events", (e) => {
  if (typeof e.detail !== "string" || e.detail.length > 2000000) return;
  let payload;
  try {
    payload = JSON.parse(e.detail);
  } catch (err) {
    return;
  }
  try {
    chrome.runtime.sendMessage({ type: "PM_EVENTS", payload }).catch(() => {});
  } catch (err) {
    /* extension reloaded: this page needs a reload */
  }
});
