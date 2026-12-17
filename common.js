// common.js — shared by popup.js and report.js: DOM helper, report analysis and findings.
// Expects a global `report` (the report being shown) for scriptInfo().

// ---------- tiny DOM helper (text only, never innerHTML) ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : String(kid));
  }
  return el;
}
const pill = (text, cls) => h("span", { class: "pill " + (cls || "") }, text);
const fmt = (n) => (n >= 1000 ? (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k" : String(n));

function catClass(cat) {
  if (["Advertising", "Data broker", "Session replay", "Fingerprinting"].includes(cat)) return "bad";
  if (["Analytics", "Social"].includes(cat)) return "warn";
  return "ink";
}

function hostOf(url) {
  try { return new URL(url).hostname; } catch (e) { return ""; }
}

// Short, readable label for the script that made an API call.
function scriptInfo(src) {
  if (!src || src[0] === "(") return { label: src || "(unknown)", third: false, tracker: null };
  const host = hostOf(src);
  const third = !!report.site && siteOf(host) !== report.site;
  let path = "";
  try { path = new URL(src).pathname; } catch (e) {}
  const file = path.split("/").filter(Boolean).pop() || "/";
  return { label: host + " · " + file, third, tracker: lookupTracker(host), host };
}

function scriptTag(src) {
  const s = scriptInfo(src);
  return h("span", { title: src },
    h("span", { class: "mono" }, s.label), " ",
    s.tracker ? pill(s.tracker.owner, catClass(s.tracker.category)) : s.third ? pill("3rd party", "warn") : null);
}

// ---------- analysis ----------
function analyse(r) {
  const domains = Object.entries(r.domains).map(([host, d]) => ({ host, ...d }));
  const third = domains.filter((d) => d.third);
  const trackers = domains.filter((d) => d.tracker && d.tracker.tracking);
  const owners = {};
  for (const d of domains) {
    if (!d.tracker) continue;
    const o = (owners[d.tracker.owner] = owners[d.tracker.owner] || { cats: new Set(), hosts: [] });
    o.cats.add(d.tracker.category);
    o.hosts.push(d.host);
  }
  const cookies = Object.values(r.cookies);
  const api = Object.values(r.api);
  const jsCookieWrites = api.filter((a) => a.api === "document.cookie write");
  const fp = api.filter((a) => a.kind === "fp");
  const listen = api.filter((a) => a.kind === "listen");
  const perm = api.filter((a) => a.kind === "perm");
  const store = api.filter((a) => a.kind === "store");

  const sum = (arr) => arr.reduce((t, a) => t + a.n, 0);
  const srcs = (arr) => [...new Set(arr.map((a) => a.src))];
  const by = (pred) => fp.filter(pred);

  // Fingerprinting techniques with a strong signal
  const techniques = [];
  const add = (name, why, arr, weight) => { if (arr.length) techniques.push({ name, why, calls: sum(arr), srcs: srcs(arr), weight }); };
  add("Canvas fingerprinting", "draws on a hidden canvas and reads the pixels back", by((a) => a.cat === "Canvas" && a.api !== "ctx2d.isPointInPath"), 3);
  add("GPU model (WebGL)", "reads the graphics card vendor/renderer", by((a) => a.cat === "WebGL" && /UNMASKED|debug_renderer/i.test(a.detail)), 3);
  const webglOther = by((a) => a.cat === "WebGL" && /getSupportedExtensions|getShaderPrecisionFormat|requestAdapter/.test(a.api));
  if (webglOther.length && !techniques.some((t) => t.name.startsWith("GPU"))) add("WebGL capabilities", "lists GPU extensions and precision", webglOther, 2);
  add("Audio fingerprinting", "processes a sound offline to measure the audio stack", by((a) => a.cat === "Audio"), 3);
  const measure = by((a) => a.api === "ctx2d.measureText");
  const fontCheck = by((a) => a.api === "document.fonts.check" || a.api === "queryLocalFonts");
  if (sum(measure) >= 50 || sum(fontCheck) >= 15 || fontCheck.some((a) => a.api === "queryLocalFonts"))
    add("Font probing", "tests which fonts are installed", [...measure, ...fontCheck], 3);
  add("WebRTC", "opens a peer connection (can reveal local IP addresses)", by((a) => a.cat === "WebRTC"), 2);
  const hi = by((a) => a.api === "userAgentData.getHighEntropyValues");
  add("High-entropy client hints", "asks for exact OS, CPU architecture and device model", hi, 2);
  const navProps = new Set(by((a) => a.cat === "Browser & hardware").map((a) => a.api));
  if (navProps.size >= 8)
    add("Browser & hardware profile", `reads ${navProps.size} different browser/hardware properties`, by((a) => a.cat === "Browser & hardware"), 1);
  add("Battery status", "reads the battery level", by((a) => a.api === "navigator.getBattery"), 2);
  add("Media devices list", "lists cameras, microphones and speakers", by((a) => a.api === "mediaDevices.enumerateDevices"), 2);

  // Listeners
  const thirdListen = listen.filter((a) => scriptInfo(a.src).third);
  const keyListen = listen.filter((a) => a.cat === "Keyboard" || a.cat === "Form input" || a.cat === "Clipboard");
  const fieldReads = listen.filter((a) => a.api === "input.value read");

  // Data sent
  const sent = Object.entries(r.sent).map(([host, s]) => {
    const tags = {};
    for (const k of Object.values(s.keys)) if (k.tag) tags[k.tag] = (tags[k.tag] || 0) + 1;
    return { host, ...s, tags, tracker: (r.domains[host] && r.domains[host].tracker) || lookupTracker(host) };
  });
  const sentThird = sent.filter((s) => s.third);
  const personal = sent.filter((s) => s.tags.personal || s.tags.hashed);

  // Storage inventory
  let localKeys = 0, sessionKeys = 0;
  for (const inv of Object.values(r.inv)) { localKeys += inv.local.length; sessionKeys += inv.session.length; }
  const idb = [...new Set(store.filter((a) => a.api === "indexedDB.open").map((a) => a.detail))];
  const sw = store.filter((a) => a.api === "serviceWorker.register");

  const replay = Object.entries(owners).filter(([, o]) => o.cats.has("Session replay")).map(([n]) => n);

  // Exposure score
  let score = Math.min(trackers.length * 2, 24);
  score += replay.length * 6;
  score += techniques.reduce((t, x) => t + x.weight, 0);
  score += Math.min(cookies.filter((c) => c.third).length, 10);
  if (keyListen.some((a) => scriptInfo(a.src).third)) score += 3;
  if (fieldReads.some((a) => scriptInfo(a.src).third)) score += 4;
  score += personal.length * 5;
  score += perm.length * 2;
  const level = score >= 22 ? "high" : score >= 8 ? "medium" : "low";

  return {
    domains, third, trackers, owners, cookies, jsCookieWrites, fp, listen, perm, store, techniques,
    thirdListen, keyListen, fieldReads, sent, sentThird, personal, localKeys, sessionKeys, idb, sw, replay, score, level,
  };
}

// Plain-language findings, most relevant first: [{lvl: bad|warn|info|ok, text, small}]
function findings(r, A) {
  const items = [];
  const li = (lvl, text, small) => items.push({ lvl, text, small: small || "" });

  if (A.trackers.length) {
    const names = Object.entries(A.owners).filter(([, o]) => [...o.cats].some((c) => TRACKING_CATEGORIES.has(c))).map(([n]) => n);
    li("bad", `Contacts ${A.trackers.length} known tracking domains`, names.join(", "));
  } else li("ok", "No known tracking domains contacted so far");
  li(A.third.length > 15 ? "warn" : "info", `Loads content from ${A.third.length} third-party domains`,
    A.third.slice().sort((a, b) => b.n - a.n).slice(0, 8).map((d) => d.host).join(", "));
  if (A.replay.length) li("bad", "Session recording service detected", A.replay.join(", ") + " can record clicks, scrolling, mouse movement and typing.");

  for (const t of A.techniques) li(t.weight >= 3 ? "bad" : "warn", t.name, t.why + " — by " + t.srcs.map((s) => scriptInfo(s).label).join(", "));

  const c3 = A.cookies.filter((c) => c.third);
  const longLived = A.cookies.filter((c) => parseInt(c.expires) >= 365);
  if (A.cookies.length || A.jsCookieWrites.length)
    li(c3.length ? "warn" : "info", `Sets ${A.cookies.length} cookies via HTTP and writes ${A.jsCookieWrites.length} from JavaScript`,
      `${c3.length} third-party · ${longLived.length} last a year or more`);

  const newKeys = new Set(A.store.filter((a) => a.api === "setItem").map((a) => a.detail)).size;
  if (A.localKeys + A.sessionKeys) li("info", `Keeps ${A.localKeys} items in localStorage and ${A.sessionKeys} in sessionStorage (${newKeys} written by this page)`,
    A.idb.length ? "IndexedDB databases: " + A.idb.join(", ") : null);
  if (A.sw.length) li("info", "Registers a service worker (can run in the background and cache data)", A.sw.map((a) => a.detail).join(", "));

  for (const s of A.personal) li("bad", `Sends personal or hashed personal data to ${s.host}`,
    Object.entries(s.keys).filter(([, k]) => k.tag === "personal" || k.tag === "hashed").map(([k]) => k).slice(0, 8).join(", "));
  const idSent = A.sentThird.filter((s) => s.tags.identifier);
  if (idSent.length) li("warn", `Sends user/device identifiers to ${idSent.length} third-party domains`, idSent.map((s) => s.host).slice(0, 8).join(", "));
  const pageSent = A.sentThird.filter((s) => s.tags.page);
  if (pageSent.length) li("warn", `Tells ${pageSent.length} third parties which page you are reading`, pageSent.map((s) => s.host).slice(0, 8).join(", "));

  const k3 = A.keyListen.filter((a) => scriptInfo(a.src).third);
  if (k3.length) li("warn", "Third-party scripts listen to keyboard / form input",
    [...new Set(k3.map((a) => scriptInfo(a.src).label))].slice(0, 6).join(", "));
  const f3 = A.fieldReads.filter((a) => scriptInfo(a.src).third);
  if (f3.length) li("bad", "Third-party scripts read password / email / phone fields",
    [...new Set(f3.map((a) => scriptInfo(a.src).label + " (" + a.detail + ")"))].slice(0, 6).join(", "));
  for (const p of A.perm) li("warn", "Asks for " + p.cat.toLowerCase(), p.api + " — by " + scriptInfo(p.src).label);

  const order = { bad: 0, warn: 1, info: 2, ok: 3 };
  return items.sort((a, b) => order[a.lvl] - order[b.lvl]);
}

