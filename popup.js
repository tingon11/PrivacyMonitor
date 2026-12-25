// popup.js — renders the report built by background.js for one tab.
// Opened as the toolbar popup (active tab) or as a full page: popup.html?tab=<id>.

const params = new URLSearchParams(location.search);
const FULL = params.has("tab");
if (FULL) document.body.classList.add("full");

let tabId = FULL ? Number(params.get("tab")) : null;
let report = null;
let lastRev = -1;
let current = "summary";
let jar = { site: [], third: [] }; // cookies stored in the browser
const openDetails = new Set();
let paused = [];
let pausedSite = false;

const TABS = [
  ["summary", "Summary"],
  ["domains", "Domains"],
  ["sent", "Data sent"],
  ["cookies", "Cookies"],
  ["storage", "Storage"],
  ["fp", "Fingerprinting"],
  ["behaviour", "Behaviour"],
];

// ---------- rendering ----------
function renderHookToggle(r) {
  const t = document.getElementById("hookToggle");
  pausedSite = !!r.site && paused.includes(r.site);
  t.checked = !pausedSite;
  t.disabled = !r.site;
}

function renderHeader(r, A) {
  renderHookToggle(r);
  document.getElementById("siteHost").textContent = r.host || "(no page)";
  const secs = Math.max(0, Math.round((Date.now() - r.started) / 1000));
  document.getElementById("siteSub").textContent =
    `${fmt(r.requests)} requests · ${A.domains.length} domains · monitored for ${secs < 120 ? secs + "s" : Math.round(secs / 60) + " min"}`;
  const lv = document.getElementById("level");
  lv.className = "level " + A.level;
  lv.textContent = { low: "Low exposure", medium: "Medium exposure", high: "High exposure" }[A.level];
  lv.title = "Exposure score " + A.score + " (trackers, fingerprinting, third-party cookies, data sent, listeners)";

  const tiles = document.getElementById("tiles");
  tiles.replaceChildren(
    tile(A.third.length, "third-party domains", "domains", false),
    tile(A.trackers.length, "known trackers", "domains", A.trackers.length > 0),
    tile(A.cookies.length + A.jsCookieWrites.length, "cookies set", "cookies", A.cookies.some((c) => c.third)),
    tile(A.localKeys + A.sessionKeys, "storage items", "storage", false),
    tile(A.techniques.length, "fingerprinting techniques", "fp", A.techniques.some((t) => t.weight >= 3)),
    tile(A.sentThird.length, "domains receiving data", "sent", A.personal.length > 0)
  );
}

function tile(n, label, target, hot) {
  return h("div", { class: "tile" + (hot ? " hot" : ""), onclick: () => select(target) }, h("b", null, fmt(n)), h("span", null, label));
}

function renderNav() {
  const nav = document.getElementById("nav");
  nav.replaceChildren(...TABS.map(([id, label]) => h("button", { class: id === current ? "on" : "", onclick: () => select(id) }, label)));
}

function select(id) {
  current = id;
  renderNav();
  render(true);
}

function det(key, summaryKids, innerKids) {
  const d = h("details", { open: openDetails.has(key) }, h("summary", null, summaryKids), h("div", { class: "inner" }, innerKids));
  d.addEventListener("toggle", () => (d.open ? openDetails.add(key) : openDetails.delete(key)));
  return d;
}

const panels = {
  summary(r, A) {
    const items = findings(r, A).map((f) => h("li", null, h("span", { class: "dot " + f.lvl }), h("div", null, f.text, f.small ? h("small", null, f.small) : null)));
    const out = [];
    if (r.challenge || r.hookSkipped) out.push(h("div", { class: "warnbox" },
      (r.challenge ? r.challenge + " bot check page" : "Protection or error page (HTTP " + r.hookSkipped + ")") +
      ": page scripts are not watched here so the check is not disturbed. Network, cookies and data sent are still recorded."));
    if (pausedSite) out.push(h("div", { class: "warnbox" }, "Page script monitoring is off for " + r.site +
      ": fingerprinting, storage writers and listeners are not recorded. Network, cookies and data sent are still recorded."));
    if (r.partial) out.push(h("div", { class: "warnbox" }, r.restored
      ? "This page was restored from the browser cache (back/forward), so its first requests were not seen. Press “Reload & rescan” for a full analysis."
      : "This page was already open when monitoring started. Press “Reload & rescan” to see everything from the first request."));
    out.push(h("ul", { class: "findings" }, items));
    return out;
  },

  domains(r, A) {
    if (!A.domains.length) return h("p", { class: "empty" }, "No requests yet.");
    const rows = A.domains.slice().sort((a, b) =>
      (b.third - a.third) || ((b.tracker ? 1 : 0) - (a.tracker ? 1 : 0)) || (b.n - a.n));
    return [
      h("p", { class: "note" }, "Every domain the page contacted. Third-party domains first; known trackers are labelled with their owner."),
      h("table", null,
        h("thead", null, h("tr", null, h("th", { style: "width:42%" }, "Domain"), h("th", null, "Owner / type"), h("th", { style: "width:12%", class: "num" }, "Req."), h("th", { style: "width:12%", class: "num" }, "Cookies"))),
        h("tbody", null, rows.map((d) => h("tr", { class: d.third ? "" : "dimrow" },
          h("td", { class: "mono", title: Object.entries(d.types).map(([t, n]) => t + ": " + n).join(", ") }, d.host),
          h("td", null, d.tracker ? [pill(d.tracker.owner, catClass(d.tracker.category)), pill(d.tracker.category)] : d.third ? pill("3rd party") : pill("1st party", "ok")),
          h("td", { class: "num" }, fmt(d.n)),
          h("td", { class: "num" }, d.cookies || "")))))
    ];
  },

  sent(r, A) {
    if (!A.sent.length) return h("p", { class: "empty" }, "No data sent to third parties yet.");
    const TAGCLS = { personal: "bad", hashed: "bad", identifier: "warn", location: "bad", page: "ink", device: "ink", event: "" };
    const TAGNAME = { personal: "personal data", hashed: "hashed value", identifier: "identifiers", location: "location", page: "page / URL", device: "device info", event: "events" };
    const list = A.sent.slice().sort((a, b) => (b.third - a.third) || (Object.keys(b.tags).length - Object.keys(a.tags).length) || (b.n - a.n));
    return [
      h("p", { class: "note" }, "Parameters sent in URLs and request bodies to other domains (plus beacons). Open a domain to see the values."),
      list.map((s) => det("sent:" + s.host,
        [h("div", { class: "row" }, h("b", null, s.host), h("span", { class: "meta" }, `${s.n} req · ${Object.keys(s.methods).join("/")}`)),
         h("div", null, s.tracker ? pill(s.tracker.owner, catClass(s.tracker.category)) : !s.third ? pill("1st party", "ok") : null,
           Object.keys(s.tags).map((t) => pill(TAGNAME[t] || t, TAGCLS[t])))],
        [h("table", null,
          h("thead", null, h("tr", null, h("th", { style: "width:32%" }, "Parameter"), h("th", { style: "width:18%" }, "Type"), h("th", null, "Last value"))),
          h("tbody", null, Object.entries(s.keys).sort((a, b) => (b[1].tag ? 1 : 0) - (a[1].tag ? 1 : 0)).map(([k, v]) =>
            h("tr", null, h("td", { class: "mono" }, k), h("td", null, v.tag ? pill(TAGNAME[v.tag] || v.tag, TAGCLS[v.tag]) : ""), h("td", { class: "mono" }, v.sample))))),
         h("h3", null, "Latest requests"),
         s.examples.map((e) => h("div", { class: "ex" }, `${e.m} [${e.t}] ${e.url}`, e.body ? h("div", { class: "muted" }, "body: " + e.body) : null))]
      )),
    ];
  },

  cookies(r, A) {
    const out = [];
    out.push(h("h3", null, "Set during this visit"));
    const set = A.cookies.slice().sort((a, b) => (b.third - a.third) || a.domain.localeCompare(b.domain));
    if (!set.length && !A.jsCookieWrites.length) out.push(h("p", { class: "empty" }, "No cookies set yet."));
    else out.push(h("table", null,
      h("thead", null, h("tr", null, h("th", { style: "width:28%" }, "Name"), h("th", { style: "width:30%" }, "Domain"), h("th", null, "Lifetime"), h("th", null, "Flags"))),
      h("tbody", null,
        set.map((c) => h("tr", null,
          h("td", { class: "mono" }, c.name),
          h("td", { class: "mono" }, c.domain, " ", c.tracker ? pill(c.tracker.owner, catClass(c.tracker.category)) : c.third ? pill("3rd party", "warn") : null),
          h("td", null, c.expires === "session" ? "session" : c.expires === "deleted" ? "deleted" : c.expires.replace("d", " days")),
          h("td", null, c.httpOnly ? pill("HttpOnly") : null, c.secure ? pill("Secure") : null, c.sameSite ? pill("SameSite=" + c.sameSite) : null))),
        A.jsCookieWrites.map((a) => h("tr", null,
          h("td", { class: "mono" }, a.detail),
          h("td", { class: "mono" }, hostOf(a.origin)),
          h("td", null, "—"),
          h("td", null, pill("set by JavaScript", "ink"), " ", scriptTag(a.src)))))));
    out.push(h("p", { class: "note", style: "margin-top:8px" }, "Third-party cookies may be blocked by your Chrome settings even when the server tries to set them."));

    out.push(h("h3", null, `Stored in your browser for ${r.site || "this site"} (${jar.site.length})`));
    if (jar.site.length) out.push(cookieJarTable(jar.site));
    out.push(h("h3", null, `Stored for third-party domains this page contacted (${jar.third.length})`));
    if (jar.third.length) out.push(cookieJarTable(jar.third));
    else out.push(h("p", { class: "empty" }, "None."));
    return out;
  },

  storage(r, A) {
    const out = [];
    const origins = Object.entries(r.inv).sort((a, b) => (a[1].frame === "top" ? -1 : 1));
    // keys written by this page, as "localStorage|key"
    const written = new Set(A.store.filter((a) => a.api === "setItem").map((a) => a.detail.replace(" ← ", "|") + "|" + a.origin));
    out.push(h("p", { class: "note" }, "Everything this site keeps in your browser, including items saved on earlier visits. Items written by the current page are marked “new”."));
    if (!origins.length) out.push(h("p", { class: "empty" }, "Nothing read yet (the inventory is taken 1.5 s after the page starts)."));
    for (const [origin, inv] of origins) {
      out.push(h("h3", null, origin + (inv.frame === "top" ? "" : " (iframe)")));
      const rows = [
        ...inv.local.map((x) => ["localStorage", ...x]),
        ...inv.session.map((x) => ["sessionStorage", ...x]),
      ];
      if (rows.length)
        out.push(h("table", null,
          h("thead", null, h("tr", null, h("th", { style: "width:17%" }, "Where"), h("th", { style: "width:30%" }, "Key"), h("th", { style: "width:10%", class: "num" }, "Size"), h("th", null, "Value (start)"))),
          h("tbody", null, rows.map(([w, k, len, v]) => h("tr", null, h("td", null, w), h("td", { class: "mono" }, k, written.has(w + "|" + k + "|" + origin) ? [" ", pill("new", "ink")] : null), h("td", { class: "num" }, fmt(len)), h("td", { class: "mono" }, v))))));
      else out.push(h("p", { class: "muted" }, "No localStorage / sessionStorage items."));
      if (inv.cookies.length) out.push(h("p", { class: "note", style: "margin-top:6px" }, "Cookies readable by scripts: ", h("span", { class: "mono" }, inv.cookies.join(", "))));
    }
    const other = A.store.filter((a) => ["indexedDB.open", "caches.open", "serviceWorker.register"].includes(a.api));
    if (other.length) {
      out.push(h("h3", null, "Other storage"));
      out.push(apiTable(other));
    }
    const writes = A.store.filter((a) => a.api === "setItem" || a.api === "removeItem");
    if (writes.length) {
      out.push(h("h3", null, "Who writes to storage"));
      out.push(apiTable(writes));
    }
    return out;
  },

  fp(r, A) {
    const out = [];
    out.push(h("p", { class: "note" }, "APIs used to build a unique fingerprint of your browser and device. Detected techniques first, then every call."));
    if (A.techniques.length) {
      out.push(h("ul", { class: "findings" }, A.techniques.map((t) => h("li", null, h("span", { class: "dot " + (t.weight >= 3 ? "bad" : "warn") }),
        h("div", null, t.name, " ", h("span", { class: "muted" }, `(${fmt(t.calls)} calls)`), h("small", null, t.why), h("small", null, t.srcs.map((s) => scriptTag(s))))))));
    } else out.push(h("p", { class: "empty" }, "No strong fingerprinting technique detected."));
    const cats = {};
    for (const a of A.fp) (cats[a.cat] = cats[a.cat] || []).push(a);
    for (const [cat, arr] of Object.entries(cats)) {
      out.push(h("h3", null, cat));
      out.push(apiTable(arr));
    }
    return out;
  },

  behaviour(r, A) {
    const out = [];
    out.push(h("p", { class: "note" }, "Event listeners that observe what you do, scripts that read sensitive form fields, and permission requests."));
    if (A.perm.length) { out.push(h("h3", null, "Permissions requested")); out.push(apiTable(A.perm)); }
    if (A.fieldReads.length) { out.push(h("h3", null, "Sensitive fields read by scripts")); out.push(apiTable(A.fieldReads)); }
    const cats = {};
    for (const a of A.listen) if (a.api === "addEventListener") (cats[a.cat] = cats[a.cat] || []).push(a);
    const order = ["Keyboard", "Form input", "Clipboard", "Mouse & touch", "Scroll & focus", "Page lifecycle", "Sensors", "Other"];
    for (const cat of order) {
      if (!cats[cat]) continue;
      out.push(h("h3", null, cat + " listeners"));
      out.push(apiTable(cats[cat]));
    }
    if (out.length === 1) out.push(h("p", { class: "empty" }, "Nothing detected yet."));
    return out;
  },
};

function apiTable(arr) {
  const rows = arr.slice().sort((a, b) => (scriptInfo(b.src).third - scriptInfo(a.src).third) || (b.n - a.n)).slice(0, 300);
  return h("table", null,
    h("thead", null, h("tr", null, h("th", { style: "width:36%" }, "Call"), h("th", { style: "width:9%", class: "num" }, "×"), h("th", null, "Script"))),
    h("tbody", null, rows.map((a) => h("tr", null,
      h("td", { class: "mono" }, a.api, a.detail ? h("div", { class: "muted" }, a.detail) : null),
      h("td", { class: "num" }, fmt(a.n)),
      h("td", null, scriptTag(a.src), a.origin && hostOf(a.origin) !== report.host ? h("div", { class: "muted" }, "in frame " + a.origin) : null)))));
}

function cookieJarTable(list) {
  return h("table", null,
    h("thead", null, h("tr", null, h("th", { style: "width:30%" }, "Name"), h("th", { style: "width:30%" }, "Domain"), h("th", null, "Expires"), h("th", null, "Flags"))),
    h("tbody", null, list.map((c) => {
      const t = lookupTracker(c.domain.replace(/^\./, ""));
      return h("tr", null,
        h("td", { class: "mono" }, c.name),
        h("td", { class: "mono" }, c.domain, " ", t ? pill(t.owner, catClass(t.category)) : null),
        h("td", null, c.session ? "session" : new Date(c.expirationDate * 1000).toLocaleDateString()),
        h("td", null, c.httpOnly ? pill("HttpOnly") : null, c.secure ? pill("Secure") : null, c.sameSite && c.sameSite !== "unspecified" ? pill(c.sameSite) : null));
    })));
}

function render(force) {
  const panel = document.getElementById("panel");
  if (!report) {
    document.getElementById("siteHost").textContent = "No data for this tab";
    document.getElementById("siteSub").textContent = "Reload the page to start monitoring.";
    document.getElementById("tiles").replaceChildren();
    panel.replaceChildren(h("p", { class: "empty" }, "Monitoring works on normal web pages (http/https). Chrome pages and the Web Store can't be monitored."));
    return;
  }
  const revKey = report.started + ":" + report.rev;
  if (!force && revKey === lastRev) return;
  lastRev = revKey;
  const A = analyse(report);
  renderHeader(report, A);
  const scroll = panel.scrollTop;
  panel.replaceChildren(...[panels[current](report, A)].flat(Infinity).filter(Boolean));
  panel.scrollTop = scroll;
}

async function loadJar() {
  if (!report || !report.url) return;
  try {
    jar.site = await chrome.cookies.getAll({ url: report.url });
    const sites = [...new Set(Object.values(report.domains).filter((d) => d.third).map((d) => d.site))].slice(0, 80);
    const lists = await Promise.all(sites.map((s) => chrome.cookies.getAll({ domain: s }).catch(() => [])));
    jar.third = lists.flat();
  } catch (e) {}
}

async function refresh() {
  report = await chrome.runtime.sendMessage({ type: "GET_REPORT", tabId }).catch(() => null);
  if (current === "cookies") await loadJar();
  render(current === "cookies");
}

document.getElementById("hookToggle").addEventListener("change", async (e) => {
  if (!report || !report.site) return;
  const on = e.target.checked;
  const { paused: list = [] } = await chrome.storage.local.get("paused");
  paused = on ? list.filter((s) => s !== report.site) : [...new Set([...list, report.site])];
  await chrome.storage.local.set({ paused });
  setTimeout(() => chrome.tabs.reload(tabId), 400); // new setting applies from the next page load
  lastRev = -1;
});

async function init() {
  paused = (await chrome.storage.local.get("paused")).paused || [];
  if (tabId == null) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    tabId = tab ? tab.id : -1;
  }
  renderNav();
  await refresh();
  if (report) await loadJar();
  render(true);
  setInterval(refresh, 1500);
}

document.getElementById("btnReload").addEventListener("click", () => {
  chrome.tabs.reload(tabId);
  lastRev = -1;
});
document.getElementById("btnFull").addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("popup.html?tab=" + tabId) });
});
document.getElementById("btnPdf").addEventListener("click", async (e) => {
  if (!report) return;
  const b = e.currentTarget;
  if (b.disabled) return;
  b.disabled = true;
  b.textContent = "Creating…";
  const res = await chrome.runtime.sendMessage({ type: "MAKE_PDF", tabId }).catch((err) => ({ ok: false, error: String(err) }));
  b.textContent = res && res.ok ? "✓ Downloaded" : "✕ Failed";
  b.title = res && res.ok ? res.filename : (res && res.error) || "";
  setTimeout(() => { b.disabled = false; b.textContent = "⎙ PDF report"; }, 3000);
});
document.getElementById("btnExport").addEventListener("click", () => {
  if (!report) return;
  const data = { exportedAt: new Date().toISOString(), tool: "OSIntInfo Privacy Monitor", report, cookieJar: jar };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = h("a", { href: URL.createObjectURL(blob), download: `privacy-report_${report.host || "page"}_${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json` });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
});

// Logo font (Panchang), the same as on osintinfo.net. Shared cache key with the
// other OSIntInfo extensions is not possible (separate storage), so it is
// downloaded once and cached here; if unavailable, the fallback font is kept.
(async () => {
  try {
    const { logoFont } = await chrome.storage.local.get("logoFont");
    let buf;
    if (logoFont) {
      buf = Uint8Array.from(atob(logoFont), (c) => c.charCodeAt(0)).buffer;
    } else {
      const res = await fetch("https://www.osintinfo.net/lib/fonts/panchang-variable.woff2");
      if (!res.ok) return;
      buf = await res.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let s = "";
      for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      chrome.storage.local.set({ logoFont: btoa(s) });
    }
    const face = new FontFace("Panchang", buf, { weight: "200 800" });
    await face.load();
    document.fonts.add(face);
  } catch (e) {
    /* keep the fallback font */
  }
})();

init();
