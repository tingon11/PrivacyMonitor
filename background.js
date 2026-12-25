// background.js — service worker.
// Builds a per-tab report of what the open website collects:
//  - every network request (domains, third parties, known trackers)
//  - cookies set through Set-Cookie headers
//  - data sent out (URL parameters and request bodies), classified
//  - API calls reported by hook.js (fingerprinting, storage, listeners, permissions)
// The report is reset when the tab loads a new page and kept in
// chrome.storage.session so it survives service-worker restarts.

importScripts("trackers.js");

const tabs = new Map(); // tabId -> report of the page currently shown in the tab
const pending = new Map(); // tabId -> report of a navigation that has not committed yet
const prerender = new Map(); // tabId -> report of a page Chrome is prerendering for that tab
const dirty = new Set();
let saveTimer = null;

const MAX_API_KEYS = 3000;
const MAX_COOKIES = 600;
const MAX_SENT_KEYS = 150;
const MAX_SENT_DOMAINS = 200;

const ready = chrome.storage.session
  .get(null)
  .then((all) => {
    for (const [k, v] of Object.entries(all || {})) {
      if (k.startsWith("tab:") && v) tabs.set(Number(k.slice(4)), v);
    }
  })
  .catch(() => {});

function safeURL(u) {
  try {
    return new URL(u);
  } catch (e) {
    return null;
  }
}

function newReport(url, partial) {
  const u = safeURL(url);
  const host = u ? u.hostname : "";
  return {
    url: url || "",
    host,
    site: siteOf(host),
    started: Date.now(),
    partial: !!partial, // monitoring began after the page had loaded
    rev: 0,
    mainRequestId: null,
    requests: 0,
    types: {},
    domains: {}, // host -> {n, types{}, site, third, tracker, cookies}
    cookies: {}, // name|domain -> cookie info
    sent: {}, // host -> {n, methods{}, types{}, keys{}, examples[]}
    api: {}, // kind|api|src|detail -> {kind, cat, api, src, detail, n, origin}
    inv: {}, // origin -> {local[], session[], cookies[]}
  };
}

function touch(tabId) {
  const r = tabs.get(tabId);
  if (r) r.rev++;
  dirty.add(tabId);
  if (!saveTimer) saveTimer = setTimeout(save, 1000);
}

function save() {
  saveTimer = null;
  const out = {};
  for (const id of dirty) {
    const r = tabs.get(id);
    if (r) out["tab:" + id] = r;
    updateBadge(id);
  }
  dirty.clear();
  chrome.storage.session.set(out).catch(() => {});
}

// Report for a tab that was already open when the extension started.
function ensureReport(tabId, fallbackUrl) {
  let r = tabs.get(tabId);
  if (r) return r;
  r = newReport(fallbackUrl, true);
  tabs.set(tabId, r);
  chrome.tabs
    .get(tabId)
    .then((t) => {
      if (t && t.url && !r.host) {
        const u = safeURL(t.url);
        r.url = t.url;
        r.host = u ? u.hostname : "";
        r.site = siteOf(r.host);
        touch(tabId);
      }
    })
    .catch(() => {});
  return r;
}

const noHash = (u) => String(u || "").split("#")[0];
const isHttp = (u) => /^https?:/i.test(String(u || ""));
// Main document of the tab (prerendered main frames have a non-zero frameId).
const isTop = (d) => (d.frameType ? d.frameType === "outermost_frame" : d.frameId === 0);

// Make `r` the report of the page shown in the tab.
function promote(tabId, r, documentId) {
  if (documentId) r.documentId = documentId;
  tabs.set(tabId, r);
  touch(tabId);
  return r;
}

// The page in the tab is not a website (new tab, chrome:// pages...): no report.
function clearTab(tabId) {
  tabs.delete(tabId);
  pending.delete(tabId);
  dirty.delete(tabId);
  chrome.storage.session.remove("tab:" + tabId).catch(() => {});
  chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
}

// Which report does an event belong to? Uses the document id Chrome gives every
// page, so that late events of the previous page never end up in the new one.
function route(tabId, top, documentId, lifecycle, fallbackUrl) {
  if (lifecycle === "prerender") {
    const p = prerender.get(tabId);
    if (!p) return null;
    if (top && documentId && p.documentId && p.documentId !== documentId) return null;
    if (top && documentId && !p.documentId) p.documentId = documentId;
    return p;
  }
  const r = tabs.get(tabId);
  if (top && documentId) {
    if (r && r.documentId === documentId) return r;
    const pv = prerender.get(tabId);
    if (pv && pv.documentId === documentId) {
      // a prerendered page was activated
      prerender.delete(tabId);
      pending.delete(tabId);
      return promote(tabId, pv, documentId);
    }
    const pn = pending.get(tabId);
    if (pn) {
      // first event of the new page arrived before the commit notification
      pending.delete(tabId);
      return promote(tabId, pn, documentId);
    }
    if (r && r.documentId) return null; // late event from a previous page
    if (r) {
      r.documentId = documentId;
      return r;
    }
  }
  return r || ensureReport(tabId, fallbackUrl);
}

// ---------- badge ----------
function stats(r) {
  let third = 0, trackers = 0;
  for (const d of Object.values(r.domains)) {
    if (d.third) third++;
    if (d.tracker && d.tracker.tracking) trackers++;
  }
  return { third, trackers };
}

function updateBadge(tabId) {
  const r = tabs.get(tabId);
  if (!r) return;
  const { third, trackers } = stats(r);
  chrome.action.setBadgeText({ tabId, text: third ? String(third) : "" }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: trackers ? "#d9534f" : "#5b7bd5" }).catch(() => {});
  chrome.action
    .setTitle({ tabId, title: `OSIntInfo Privacy Monitor — ${third} third-party domains, ${trackers} trackers` })
    .catch(() => {});
}

// ---------- classification of data sent ----------
const TAG_RULES = [
  ["personal", /^(em|email|e-?mail|mail|ph|phone|tel|mobile|fn|ln|first_?name|last_?name|full_?name|zip|zp|postal|ct|st|db|dob|birth|ge|gender|address|user_?name|login)$/i],
  ["identifier", /(^|[_.-])(uid|user_?id|cid|client_?id|_ga|_gid|ga_?id|fbp|_fbp|fbc|_fbc|fbclid|gclid|gbraid|wbraid|msclkid|ttclid|dclid|vid|visitor_?id|visitorid|device_?id|deviceid|anon(ymous)?_?id|sid|session_?id|sessionid|guid|uuid|_id|pid|external_?id|ecid|mid|tuid|fpid|fp|fingerprint|hash|_hj\w*|ajs_\w+)$/i],
  ["page", /^(dl|dr|dt|dp|url|page|page_?url|page_?path|path|pathname|ref|referrer|referer|href|location|loc|title|page_?title|u|r|tl|eurl|rurl|origin|host|hostname|search|query|q|keyword)$/i],
  ["device", /^(sr|vp|sd|ul|ua|de|lang|language|screen|screen_?res(olution)?|res|resolution|viewport|vw|vh|platform|os|browser|cd|dpr|uach|uaa|uab|uafvl|uamb|uam|uap|uapv|uaw|tz|timezone|cpu|cores|memory|gpu|plugins|fonts|canvas|webgl|cookie_?enabled|je|fl|bw|bh|sw|sh|cs|depth|connection)$/i],
  ["location", /^(lat|latitude|lng|lon|long|longitude|geo|ip|ip_?address|city|country|region|postcode|cc)$/i],
  ["event", /^(en|ev|event|event_?name|ec|ea|el|ev|t|action|category|label|e|events|type|evt)$/i],
];
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]+\.[a-z]{2,}$/i;
const HASH_RE = /^[a-f0-9]{64}$/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GA_CID_RE = /^(GA\d\.\d\.)?\d{6,12}\.\d{9,11}$/;

function tagFor(key, value) {
  const v = value == null ? "" : String(value);
  if (EMAIL_RE.test(v)) return "personal";
  for (const [tag, re] of TAG_RULES) if (re.test(key)) return tag;
  if (HASH_RE.test(v)) return "hashed";
  if (UUID_RE.test(v) || GA_CID_RE.test(v)) return "identifier";
  if (/^https?:\/\//i.test(v)) return "page";
  return "";
}

function decodeBody(requestBody) {
  const pairs = [];
  if (!requestBody) return { pairs, preview: "" };
  if (requestBody.formData) {
    for (const [k, vals] of Object.entries(requestBody.formData)) {
      for (const v of vals) pairs.push([k, v]);
    }
    return { pairs, preview: "" };
  }
  if (!requestBody.raw) return { pairs, preview: "" };
  let text = "";
  try {
    const dec = new TextDecoder("utf-8", { fatal: false });
    let total = 0;
    for (const part of requestBody.raw) {
      if (!part.bytes || total > 65536) continue;
      text += dec.decode(part.bytes, { stream: true });
      total += part.bytes.byteLength;
    }
  } catch (e) {
    return { pairs, preview: "" };
  }
  const t = text.trim();
  if (!t) return { pairs, preview: "" };
  if (t[0] === "{" || t[0] === "[") {
    try {
      flattenJson(JSON.parse(t), "", pairs, 0);
      return { pairs, preview: t.slice(0, 400) };
    } catch (e) {
      /* not JSON */
    }
  }
  if (/^[\w.%\[\]-]+=/.test(t)) {
    for (const line of t.split(/\r?\n/)) {
      try {
        for (const [k, v] of new URLSearchParams(line)) pairs.push([k, v]);
      } catch (e) {}
    }
    return { pairs, preview: "" };
  }
  // Binary or unknown text: only a printable preview.
  const printable = t.replace(/[^\x20-\x7e\u00a0-\uffff]/g, "·");
  return { pairs, preview: printable.slice(0, 300) };
}

function flattenJson(obj, prefix, out, depth) {
  if (out.length > 300) return;
  if (obj === null || typeof obj !== "object") {
    out.push([prefix || "(value)", obj]);
    return;
  }
  if (depth >= 3) {
    out.push([prefix, JSON.stringify(obj).slice(0, 160)]);
    return;
  }
  if (Array.isArray(obj)) {
    obj.slice(0, 5).forEach((v) => flattenJson(v, prefix ? prefix + "[]" : "[]", out, depth + 1));
    return;
  }
  for (const [k, v] of Object.entries(obj)) flattenJson(v, prefix ? prefix + "." + k : k, out, depth + 1);
}

function recordSent(r, d, u, third) {
  const body = d.method !== "GET" ? decodeBody(d.requestBody) : { pairs: [], preview: "" };
  const pairs = [];
  for (const [k, v] of u.searchParams) pairs.push([k, v]);
  pairs.push(...body.pairs);
  const isBeacon = d.type === "ping" || d.type === "beacon" || d.type === "csp_report";
  if (!pairs.length && !body.preview && !isBeacon) return;
  if (!third && !isBeacon) return;

  let s = r.sent[u.hostname];
  if (!s) {
    if (Object.keys(r.sent).length >= MAX_SENT_DOMAINS) return;
    s = r.sent[u.hostname] = { n: 0, methods: {}, types: {}, keys: {}, examples: [], third };
  }
  s.n++;
  s.methods[d.method] = (s.methods[d.method] || 0) + 1;
  s.types[d.type] = (s.types[d.type] || 0) + 1;
  for (const [rawKey, value] of pairs) {
    const key = String(rawKey).slice(0, 80);
    const leaf = key.split(/[.\[\]]+/).filter(Boolean).pop() || key;
    let k = s.keys[key];
    if (!k) {
      if (Object.keys(s.keys).length >= MAX_SENT_KEYS) continue;
      k = s.keys[key] = { n: 0, sample: "", tag: "" };
    }
    k.n++;
    k.sample = String(value == null ? "" : value).slice(0, 200);
    k.tag = tagFor(leaf, value) || k.tag;
  }
  const ex = { m: d.method, t: d.type, url: d.url.slice(0, 600) };
  if (body.preview) ex.body = body.preview;
  s.examples.unshift(ex);
  if (s.examples.length > 5) s.examples.length = 5;
}

// ---------- network ----------
function onRequest(d) {
  if (d.tabId < 0) return;
  const u = safeURL(d.url);
  if (!u || !/^(https?|wss?):$/.test(u.protocol)) return;

  let r;
  if (d.type === "main_frame") {
    // A new page starts loading. Its report stays aside until the page commits,
    // so the current page keeps its own data until it is really replaced.
    const map = d.documentLifecycle === "prerender" ? prerender : pending;
    r = map.get(d.tabId);
    if (r && r.mainRequestId === d.requestId) {
      // redirect of the same navigation: follow it without losing data
      r.url = d.url;
      r.host = u.hostname;
      r.site = siteOf(u.hostname);
    } else {
      r = newReport(d.url, false);
      r.mainRequestId = d.requestId;
      map.set(d.tabId, r);
    }
  } else {
    r = route(d.tabId, isTop(d), d.documentId, d.documentLifecycle, d.initiator);
    if (!r) return;
  }
  const host = u.hostname;
  const site = siteOf(host);
  const third = !!r.site && site !== r.site;

  r.requests++;
  r.types[d.type] = (r.types[d.type] || 0) + 1;
  let dom = r.domains[host];
  if (!dom) {
    dom = r.domains[host] = { n: 0, types: {}, site, third, tracker: lookupTracker(host), cookies: 0, first: Date.now() };
  }
  dom.third = third; // site may have been resolved later
  dom.n++;
  dom.types[d.type] = (dom.types[d.type] || 0) + 1;

  if (d.type !== "main_frame") recordSent(r, d, u, third);
  if (tabs.get(d.tabId) === r) touch(d.tabId);
}

function parseSetCookie(line) {
  const parts = line.split(";").map((p) => p.trim());
  const [nv, ...attrs] = parts;
  const eq = nv.indexOf("=");
  const c = {
    name: eq >= 0 ? nv.slice(0, eq) : nv,
    valueLen: eq >= 0 ? nv.length - eq - 1 : 0,
    domain: "",
    expires: "session",
    sameSite: "",
    secure: false,
    httpOnly: false,
  };
  for (const a of attrs) {
    const i = a.indexOf("=");
    const k = (i >= 0 ? a.slice(0, i) : a).toLowerCase();
    const v = i >= 0 ? a.slice(i + 1) : "";
    if (k === "domain") c.domain = v.replace(/^\./, "");
    else if (k === "max-age") {
      const s = Number(v);
      c.expires = s <= 0 ? "deleted" : Math.round(s / 86400) + "d";
    } else if (k === "expires" && c.expires === "session") {
      const t = Date.parse(v);
      if (!isNaN(t)) {
        const days = Math.round((t - Date.now()) / 86400000);
        c.expires = days < 0 ? "deleted" : days + "d";
      }
    } else if (k === "samesite") c.sameSite = v;
    else if (k === "secure") c.secure = true;
    else if (k === "httponly") c.httpOnly = true;
  }
  return c;
}

function onHeaders(d) {
  if (d.tabId < 0 || !d.responseHeaders) return;
  let r;
  if (d.type === "main_frame") {
    const p = pending.get(d.tabId), pr = prerender.get(d.tabId), cur = tabs.get(d.tabId);
    r = [p, pr, cur].find((x) => x && x.mainRequestId === d.requestId);
  } else {
    r = route(d.tabId, isTop(d), d.documentId, d.documentLifecycle, null);
  }
  if (!r) return;
  const u = safeURL(d.url);
  if (!u) return;
  let changed = false;
  if (d.type === "main_frame" && d.responseHeaders.some((h) => h.name.toLowerCase() === "cf-mitigated")) {
    r.challenge = "Cloudflare";
    changed = true;
  }
  for (const h of d.responseHeaders) {
    if (h.name.toLowerCase() !== "set-cookie" || !h.value) continue;
    for (const line of h.value.split("\n")) {
      if (!line.trim()) continue;
      const c = parseSetCookie(line);
      c.domain = c.domain || u.hostname;
      c.setBy = u.hostname;
      c.source = "header";
      c.third = !!r.site && siteOf(c.domain) !== r.site;
      c.tracker = lookupTracker(c.domain);
      const key = c.name + "|" + c.domain;
      if (!r.cookies[key] && Object.keys(r.cookies).length >= MAX_COOKIES) continue;
      if (!r.cookies[key] && r.domains[u.hostname]) r.domains[u.hostname].cookies++;
      r.cookies[key] = c;
      changed = true;
    }
  }
  if (changed && tabs.get(d.tabId) === r) touch(d.tabId);
}

chrome.webRequest.onBeforeRequest.addListener(
  (d) => {
    ready.then(() => onRequest(d));
  },
  { urls: ["<all_urls>"] },
  ["requestBody"]
);

chrome.webRequest.onHeadersReceived.addListener(
  (d) => {
    ready.then(() => onHeaders(d));
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders", "extraHeaders"]
);

// ---------- events from hook.js ----------
function onPageEvents(payload, sender) {
  const tabId = sender.tab && sender.tab.id;
  if (tabId == null || tabId < 0 || !payload) return;
  const top = sender.frameId === 0 || (sender.documentLifecycle === "prerender" && !sender.parentDocumentId);
  let r = route(tabId, top, sender.documentId, sender.documentLifecycle, sender.url);
  if (!r) return;
  const origin = String(payload.origin || "").slice(0, 200);

  // In-page navigation (history.pushState / back-forward inside a single-page app):
  // a new page for the user, so a new report.
  if (payload.nav && sender.frameId === 0 && tabs.get(tabId) === r && isHttp(payload.nav)) {
    const fresh = newReport(String(payload.nav).slice(0, 2000), false);
    fresh.spa = true;
    promote(tabId, fresh, r.documentId);
    return;
  }

  if (payload.skipped && sender.frameId === 0) {
    r.hookSkipped = String(payload.skipped).slice(0, 20);
  }
  if (payload.inventory) {
    const inv = payload.inventory;
    r.inv[origin] = {
      frame: sender.frameId === 0 ? "top" : "iframe",
      local: Array.isArray(inv.local) ? inv.local.slice(0, 300) : [],
      session: Array.isArray(inv.session) ? inv.session.slice(0, 300) : [],
      cookies: Array.isArray(inv.cookies) ? inv.cookies.slice(0, 300) : [],
    };
  }
  if (Array.isArray(payload.events)) {
    for (const e of payload.events.slice(0, 600)) {
      if (!e || typeof e.api !== "string") continue;
      const key = [e.kind, e.api, e.src, e.detail, origin].join("|");
      let a = r.api[key];
      if (!a) {
        if (Object.keys(r.api).length >= MAX_API_KEYS) continue;
        a = r.api[key] = {
          kind: String(e.kind).slice(0, 20),
          cat: String(e.cat || "").slice(0, 40),
          api: e.api.slice(0, 80),
          src: String(e.src || "").slice(0, 200),
          detail: String(e.detail || "").slice(0, 120),
          origin,
          n: 0,
        };
      }
      a.n += Math.max(0, Number(e.n) || 0);
    }
  }
  if (tabs.get(tabId) === r) touch(tabId);
}

// ---------- PDF report ----------
// report.html is rendered in a background tab, printed to PDF with Chrome's own
// engine (DevTools protocol Page.printToPDF) and saved to Downloads.
const readyWaiters = new Map(); // report tab id -> resolve(title)

function safeName(title) {
  return (String(title || "OSIntInfo-Privacy-Report").replace(/[\\/:*?"<>|]+/g, "_").slice(0, 150) || "report") + ".pdf";
}

async function printTabToPdf(tabId, title) {
  const target = { tabId };
  await chrome.debugger.attach(target, "1.3");
  try {
    const { data } = await chrome.debugger.sendCommand(target, "Page.printToPDF", {
      printBackground: true,
      preferCSSPageSize: true,
      displayHeaderFooter: false,
    });
    const filename = safeName(title);
    await chrome.downloads.download({ url: "data:application/pdf;base64," + data, filename, saveAs: false });
    return { ok: true, filename };
  } finally {
    chrome.debugger.detach(target).catch(() => {});
  }
}

async function makePdf(sourceTabId) {
  let tab;
  try {
    const titleReady = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("report page did not load")), 20000);
      readyWaiters.set("pending", (t) => { clearTimeout(timer); resolve(t); });
    });
    tab = await chrome.tabs.create({ url: chrome.runtime.getURL("report.html?tab=" + sourceTabId), active: false });
    const title = await titleReady;
    return await printTabToPdf(tab.id, title);
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  } finally {
    readyWaiters.delete("pending");
    if (tab) chrome.tabs.remove(tab.id).catch(() => {});
  }
}

const isOwnPage = (sender) => sender.id === chrome.runtime.id && String(sender.url || "").startsWith(chrome.runtime.getURL(""));

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg) return;
  if (msg.type === "MAKE_PDF" && isOwnPage(sender)) {
    makePdf(Number(msg.tabId)).then(sendResponse);
    return true;
  }
  if (msg.type === "REPORT_READY" && isOwnPage(sender)) {
    const w = readyWaiters.get("pending");
    if (w) w(msg.title);
    return;
  }
  if (msg.type === "PDF_THIS" && isOwnPage(sender) && sender.tab) {
    printTabToPdf(sender.tab.id, msg.title).then(sendResponse, (e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  if (msg.type === "PM_EVENTS") {
    ready.then(() => onPageEvents(msg.payload, sender));
    return;
  }
  if (msg.type === "GET_REPORT") {
    // Only the extension's own pages may read reports.
    if (sender.id !== chrome.runtime.id || (sender.tab && !String(sender.url || "").startsWith(chrome.runtime.getURL("")))) {
      sendResponse(null);
      return;
    }
    ready.then(() => sendResponse(tabs.get(msg.tabId) || null));
    return true;
  }
});

// A page commits in the tab: from here on, everything belongs to the new page.
// This also covers pages that never hit the network (back/forward cache,
// pages served by a service worker).
chrome.webNavigation.onCommitted.addListener((d) => {
  ready.then(() => {
    if (!isTop(d)) return;
    if (d.documentLifecycle === "prerender") {
      const p = prerender.get(d.tabId);
      if (p) p.documentId = d.documentId;
      return;
    }
    if (!isHttp(d.url)) {
      clearTab(d.tabId);
      return;
    }
    const cur = tabs.get(d.tabId);
    if (cur && d.documentId && cur.documentId === d.documentId) return; // already switched
    const pn = pending.get(d.tabId);
    pending.delete(d.tabId);
    if (pn && noHash(pn.url) === noHash(d.url)) {
      promote(d.tabId, pn, d.documentId);
      return;
    }
    // No request seen for this page: restored from the back/forward cache or
    // served without the network. Start fresh, flagged as partial.
    const r = newReport(d.url, true);
    r.restored = true;
    promote(d.tabId, r, d.documentId);
  });
});

// A prerendered page becomes the visible page (fallback if no event did it before).
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (!info.url) return;
  ready.then(() => {
    const pv = prerender.get(tabId);
    const cur = tabs.get(tabId);
    if (pv && noHash(pv.url) === noHash(info.url) && (!cur || noHash(cur.url) !== noHash(info.url))) {
      prerender.delete(tabId);
      promote(tabId, pv);
    }
  });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  clearTab(tabId);
  prerender.delete(tabId);
});

// ---------- page hook registration ----------
// hook.js is registered here (not in the manifest) so that it can skip bot-protection
// services and the sites where the user turned page monitoring off.
const HOOK_ID = "pm-hook";
const PROTECTION_HOSTS = [
  "challenges.cloudflare.com", "hcaptcha.com", "recaptcha.net", "arkoselabs.com", "funcaptcha.com",
  "captcha-delivery.com", "px-cloud.net", "px-cdn.net", "perimeterx.net", "geetest.com", "datadome.co",
];
const hostPatterns = (h) => [`*://${h}/*`, `*://*.${h}/*`];

let registering = Promise.resolve();
function registerHook() {
  registering = registering.then(async () => {
    const { paused = [] } = await chrome.storage.local.get("paused");
    const excludeMatches = [
      ...PROTECTION_HOSTS.flatMap(hostPatterns),
      "*://www.google.com/recaptcha/*", "*://www.gstatic.com/recaptcha/*",
      ...paused.flatMap(hostPatterns),
    ];
    await chrome.scripting.unregisterContentScripts({ ids: [HOOK_ID] }).catch(() => {});
    await chrome.scripting.registerContentScripts([{
      id: HOOK_ID,
      js: ["hook.js"],
      matches: ["http://*/*", "https://*/*"],
      excludeMatches,
      runAt: "document_start",
      allFrames: true,
      world: "MAIN",
      persistAcrossSessions: true,
    }]);
  }).catch((e) => console.warn("hook registration failed", e));
  return registering;
}
chrome.runtime.onStartup.addListener(registerHook);
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.paused) registerHook();
});

// storage.session is only for the extension's own pages (default), kept explicit.
chrome.runtime.onInstalled.addListener(() => {
  registerHook();
  chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
});
