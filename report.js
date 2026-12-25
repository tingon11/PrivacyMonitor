// report.js — structured, printable report (report.html?tab=<id>).
// Takes a snapshot of the tab's report when opened and lays it out for A4;
// The PDF is rendered by background.js (Chrome's own PDF engine) and saved to Downloads.

const q = new URLSearchParams(location.search);
const tabId = Number(q.get("tab"));
let report = null; // used by scriptInfo() in common.js
let pausedSite = false;

const SEV = { bad: "High", warn: "Medium", info: "Info", ok: "OK" };
const TAGNAME = { personal: "personal data", hashed: "hashed value", identifier: "identifier", location: "location", page: "page / URL", device: "device info", event: "event" };
const TAGCLS = { personal: "bad", hashed: "bad", identifier: "warn", location: "bad", page: "ink", device: "ink", event: "" };
const tag = (text, cls) => h("span", { class: "tag " + (cls || "") }, text);
const tcls = (cat) => ({ bad: "bad", warn: "warn", ink: "ink" })[catClass(cat)];

let secNo = 0;
const section = (title, ...kids) => [h("h2", null, h("span", { class: "n" }, String(++secNo).padStart(2, "0")), title), ...kids];

function table(cols, rows) {
  return h("table", null,
    h("thead", null, h("tr", null, cols.map(([label, width, cls]) => h("th", { style: width ? "width:" + width : null, class: cls || null }, label)))),
    h("tbody", null, rows));
}

function scriptCell(src) {
  const s = scriptInfo(src);
  return [h("span", { class: "mono" }, s.label), " ", s.tracker ? tag(s.tracker.owner, tcls(s.tracker.category)) : s.third ? tag("3rd party", "warn") : null];
}

function apiRows(arr, limit) {
  return arr.slice().sort((a, b) => (scriptInfo(b.src).third - scriptInfo(a.src).third) || (b.n - a.n)).slice(0, limit || 200).map((a) =>
    h("tr", null,
      h("td", { class: "mono" }, a.api, a.detail ? h("div", { class: "muted" }, a.detail) : null),
      h("td", { class: "num" }, fmt(a.n)),
      h("td", null, scriptCell(a.src), a.origin && hostOf(a.origin) !== report.host ? h("div", { class: "muted" }, "frame: " + a.origin) : null)));
}
const API_COLS = [["Call", "38%"], ["Calls", "9%", "num"], ["Script"]];

function fmtDate(d) {
  return d.toLocaleString(undefined, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" });
}

async function reportId(r) {
  const data = new TextEncoder().encode(r.url + "|" + r.started + "|" + r.rev);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return Array.from(hash.slice(0, 5), (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

async function cookieJar(r) {
  const jar = { site: [], third: [] };
  try {
    jar.site = await chrome.cookies.getAll({ url: r.url });
    const sites = [...new Set(Object.values(r.domains).filter((d) => d.third).map((d) => d.site))].slice(0, 80);
    jar.third = (await Promise.all(sites.map((s) => chrome.cookies.getAll({ domain: s }).catch(() => [])))).flat();
  } catch (e) {}
  return jar;
}

function build(r, A, jar, id) {
  const now = new Date();
  const secs = Math.max(0, Math.round((Date.now() - r.started) / 1000));
  const out = [];

  // ---- header ----
  out.push(h("div", { class: "brand" },
    h("img", { src: "icons/osintinfo.svg", alt: "" }),
    h("div", null, h("div", { class: "logo" }, "OSInt", h("span", null, "Info")), h("div", { class: "sub" }, "Privacy Monitor")),
    h("div", { class: "right" }, h("div", null, "Report ID ", h("b", { class: "mono" }, id)), h("div", null, fmtDate(now)))));
  out.push(h("h1", null, "Website Data-Collection Report"));
  out.push(h("div", { class: "target" }, r.url));
  out.push(h("div", { class: "meta" },
    h("div", null, h("b", null, "Site"), h("span", null, r.site || r.host)),
    h("div", null, h("b", null, "Page loaded"), h("span", null, fmtDate(new Date(r.started)))),
    h("div", null, h("b", null, "Observed for"), h("span", null, secs < 120 ? secs + " s" : Math.round(secs / 60) + " min")),
    h("div", null, h("b", null, "Requests"), h("span", null, `${r.requests} to ${A.domains.length} domains`))));

  const levelText = {
    low: "Little data collection observed: few or no third parties, no strong fingerprinting and no personal data sent.",
    medium: "Moderate data collection: third-party services, cookies or identifiers are used to measure or profile visits.",
    high: "Extensive data collection: trackers, fingerprinting, session recording or personal data sent to third parties.",
  }[A.level];
  out.push(h("div", { class: "verdict " + A.level },
    h("div", { class: "lv" }, A.level + " exposure"),
    h("p", null, levelText, h("span", { class: "muted" }, ` (score ${A.score})`))));

  const kpi = (n, label, hot) => h("div", { class: "kpi" + (hot ? " hot" : "") }, h("b", null, fmt(n)), h("span", null, label));
  out.push(h("div", { class: "kpis" },
    kpi(A.third.length, "third-party domains"),
    kpi(A.trackers.length, "known trackers", A.trackers.length > 0),
    kpi(A.cookies.length + A.jsCookieWrites.length, "cookies set", A.cookies.some((c) => c.third)),
    kpi(A.localKeys + A.sessionKeys, "storage items"),
    kpi(A.techniques.length, "fingerprinting techniques", A.techniques.some((t) => t.weight >= 3)),
    kpi(A.sentThird.length, "domains receiving data", A.personal.length > 0)));

  if (r.partial) out.push(h("div", { class: "warnbox" }, r.restored
    ? "Note: the page was restored from the back/forward cache, so its first requests were not observed. Results may be incomplete."
    : "Note: monitoring started after the page had loaded. Results may be incomplete; reload the page and generate the report again for a full analysis."));
  if (r.challenge || r.hookSkipped) out.push(h("div", { class: "warnbox" },
    "Note: " + (r.challenge ? r.challenge + " bot check page" : "protection or error page (HTTP " + r.hookSkipped + ")") +
    ". Page scripts were not watched, only network activity and cookies."));
  if (pausedSite) out.push(h("div", { class: "warnbox" }, "Note: page script monitoring was turned off for this site; fingerprinting, storage writers and listeners were not recorded."));
  if (r.spa) out.push(h("div", { class: "warnbox" }, "Note: in-page navigation (single-page site). Requests made when the site first loaded belong to the previous page."));

  // ---- 1. findings ----
  const F = findings(r, A);
  out.push(...section("Key findings",
    h("ul", { class: "findings" }, F.map((f) => h("li", null, h("span", { class: "sev " + f.lvl }, SEV[f.lvl]), h("div", null, h("b", null, f.text), f.small ? h("small", null, f.small) : null))))));

  // ---- 2. organisations & domains ----
  const orgs = Object.entries(A.owners).map(([name, o]) => ({ name, cats: [...o.cats], hosts: o.hosts })).sort((a, b) => b.hosts.length - a.hosts.length);
  const dom = A.domains.slice().sort((a, b) => (b.third - a.third) || ((b.tracker ? 1 : 0) - (a.tracker ? 1 : 0)) || (b.n - a.n));
  out.push(...section("Third parties and trackers",
    h("p", { class: "note" }, `The page contacted ${A.domains.length} domains: ${A.domains.length - A.third.length} first-party and ${A.third.length} third-party. Known services are identified by owner and category from the built-in list.`),
    orgs.length ? [h("h3", null, "Identified organisations"),
      table([["Organisation", "28%"], ["Category", "26%"], ["Domains"]],
        orgs.map((o) => h("tr", null, h("td", null, h("b", null, o.name)), h("td", null, o.cats.map((c) => tag(c, tcls(c)))), h("td", { class: "mono" }, o.hosts.join(", ")))))] : null,
    h("h3", null, "All domains contacted"),
    table([["Domain", "40%"], ["Party / owner", "30%"], ["Requests", "13%", "num"], ["Cookies", "13%", "num"]],
      dom.map((d) => h("tr", null,
        h("td", { class: "mono" }, d.host),
        h("td", null, d.tracker ? [tag(d.tracker.owner, tcls(d.tracker.category)), tag(d.tracker.category)] : d.third ? tag("3rd party") : tag("1st party", "ok")),
        h("td", { class: "num" }, fmt(d.n)),
        h("td", { class: "num" }, d.cookies || ""))))));

  // ---- 3. data sent ----
  const sent = A.sent.slice().sort((a, b) => (b.third - a.third) || (Object.keys(b.tags).length - Object.keys(a.tags).length) || (b.n - a.n));
  out.push(...section("Data sent out",
    h("p", { class: "note" }, "Parameters found in request URLs and bodies sent to third-party domains, and beacons. Labels are heuristics based on parameter names and values; the last value seen is shown."),
    sent.length ? sent.map((s) => h("div", { class: "block" },
      h("div", { class: "hd" },
        h("div", null, h("b", null, s.host), " ", s.tracker ? tag(s.tracker.owner, tcls(s.tracker.category)) : !s.third ? tag("1st party", "ok") : null,
          Object.keys(s.tags).map((t) => tag(TAGNAME[t] || t, TAGCLS[t]))),
        h("span", null, `${s.n} requests · ${Object.keys(s.methods).join("/")}`)),
      Object.keys(s.keys).length ? table([["Parameter", "30%"], ["Type", "17%"], ["Value"]],
        Object.entries(s.keys).sort((a, b) => (b[1].tag ? 1 : 0) - (a[1].tag ? 1 : 0)).slice(0, 60).map(([k, v]) =>
          h("tr", null, h("td", { class: "mono" }, k), h("td", null, v.tag ? tag(TAGNAME[v.tag] || v.tag, TAGCLS[v.tag]) : ""), h("td", { class: "mono" }, v.sample)))) : null,
      s.examples.slice(0, 2).map((e) => h("div", { class: "ex" }, `${e.m} [${e.t}] ${e.url}`, e.body ? h("div", null, "body: " + e.body) : null))))
      : h("p", { class: "empty" }, "No data sent to third parties was observed.")));

  // ---- 4. cookies ----
  const set = A.cookies.slice().sort((a, b) => (b.third - a.third) || a.domain.localeCompare(b.domain));
  const life = (c) => (c.expires === "session" ? "session" : c.expires === "deleted" ? "deleted" : c.expires.replace("d", " days"));
  const flags = (c) => [c.httpOnly ? tag("HttpOnly") : null, c.secure ? tag("Secure") : null, c.sameSite && c.sameSite !== "unspecified" ? tag("SameSite=" + c.sameSite) : null];
  const jarRows = (list) => list.map((c) => {
    const t = lookupTracker(c.domain.replace(/^\./, ""));
    return h("tr", null, h("td", { class: "mono" }, c.name), h("td", { class: "mono" }, c.domain, " ", t ? tag(t.owner, tcls(t.category)) : null),
      h("td", null, c.session ? "session" : new Date(c.expirationDate * 1000).toLocaleDateString()), h("td", null, flags(c)));
  });
  const COOKIE_COLS = [["Name", "28%"], ["Domain", "32%"], ["Lifetime", "14%"], ["Flags"]];
  out.push(...section("Cookies",
    h("h3", null, `Set during this visit (${set.length + A.jsCookieWrites.length})`),
    set.length || A.jsCookieWrites.length ? table(COOKIE_COLS, [
      ...set.map((c) => h("tr", null, h("td", { class: "mono" }, c.name),
        h("td", { class: "mono" }, c.domain, " ", c.tracker ? tag(c.tracker.owner, tcls(c.tracker.category)) : c.third ? tag("3rd party", "warn") : null),
        h("td", null, life(c)), h("td", null, flags(c), tag("HTTP header")))),
      ...A.jsCookieWrites.map((a) => h("tr", null, h("td", { class: "mono" }, a.detail), h("td", { class: "mono" }, hostOf(a.origin)), h("td", null, "—"),
        h("td", null, tag("set by JavaScript", "ink"), " ", scriptCell(a.src)))),
    ]) : h("p", { class: "empty" }, "No cookies were set."),
    h("h3", null, `Stored in the browser for ${r.site} (${jar.site.length})`),
    jar.site.length ? table(COOKIE_COLS, jarRows(jar.site)) : h("p", { class: "empty" }, "None."),
    h("h3", null, `Stored for third-party domains contacted (${jar.third.length})`),
    jar.third.length ? table(COOKIE_COLS, jarRows(jar.third)) : h("p", { class: "empty" }, "None.")));

  // ---- 5. storage ----
  const written = new Set(A.store.filter((a) => a.api === "setItem").map((a) => a.detail.replace(" ← ", "|") + "|" + a.origin));
  const origins = Object.entries(r.inv).sort((a) => (a[1].frame === "top" ? -1 : 1));
  const other = A.store.filter((a) => ["indexedDB.open", "caches.open", "serviceWorker.register"].includes(a.api));
  const writes = A.store.filter((a) => a.api === "setItem" || a.api === "removeItem");
  out.push(...section("Browser storage",
    h("p", { class: "note" }, "What the site keeps in localStorage and sessionStorage (including items saved on earlier visits; “new” = written by this page), other storage and the scripts that write to it."),
    origins.length ? origins.map(([origin, inv]) => {
      const rows = [...inv.local.map((x) => ["localStorage", ...x]), ...inv.session.map((x) => ["sessionStorage", ...x])];
      return [h("h3", null, origin + (inv.frame === "top" ? "" : " (iframe)")),
        rows.length ? table([["Where", "16%"], ["Key", "30%"], ["Size", "9%", "num"], ["Value (start)"]],
          rows.map(([w, k, len, v]) => h("tr", null, h("td", null, w), h("td", { class: "mono" }, k, written.has(w + "|" + k + "|" + origin) ? [" ", tag("new", "ink")] : null),
            h("td", { class: "num" }, fmt(len)), h("td", { class: "mono" }, v)))) : h("p", { class: "empty" }, "No items."),
        inv.cookies.length ? h("p", { class: "note" }, "Cookies readable by scripts: ", h("span", { class: "mono" }, inv.cookies.join(", "))) : null];
    }) : h("p", { class: "empty" }, "No storage inventory was taken."),
    other.length ? [h("h3", null, "IndexedDB, Cache Storage, service workers"), table(API_COLS, apiRows(other))] : null,
    writes.length ? [h("h3", null, "Scripts writing to storage"), table(API_COLS, apiRows(writes))] : null));

  // ---- 6. fingerprinting ----
  const cats = {};
  for (const a of A.fp) (cats[a.cat] = cats[a.cat] || []).push(a);
  out.push(...section("Browser fingerprinting",
    h("p", { class: "note" }, "Browser and device APIs that can be combined into an identifier that works without cookies."),
    A.techniques.length ? table([["Technique", "26%"], ["What it does", "34%"], ["Calls", "8%", "num"], ["By script"]],
      A.techniques.map((t) => h("tr", null, h("td", null, h("span", { class: "tag " + (t.weight >= 3 ? "bad" : "warn") }, t.weight >= 3 ? "strong" : "weak"), " ", h("b", null, t.name)),
        h("td", null, t.why), h("td", { class: "num" }, fmt(t.calls)), h("td", null, t.srcs.map((s) => h("div", null, scriptCell(s)))))))
      : h("p", { class: "empty" }, "No strong fingerprinting technique detected."),
    Object.entries(cats).map(([cat, arr]) => [h("h3", null, cat), table(API_COLS, apiRows(arr, 60))])));

  // ---- 7. behaviour ----
  const lc = {};
  for (const a of A.listen) if (a.api === "addEventListener") (lc[a.cat] = lc[a.cat] || []).push(a);
  const order = ["Keyboard", "Form input", "Clipboard", "Mouse & touch", "Scroll & focus", "Page lifecycle", "Sensors", "Other"];
  const anyB = A.perm.length || A.fieldReads.length || Object.keys(lc).length;
  out.push(...section("Behaviour monitoring and permissions",
    h("p", { class: "note" }, "Event listeners that observe the visitor, scripts reading sensitive form fields, and requests for device permissions."),
    A.perm.length ? [h("h3", null, "Permissions requested"), table(API_COLS, apiRows(A.perm))] : null,
    A.fieldReads.length ? [h("h3", null, "Sensitive fields read by scripts"), table(API_COLS, apiRows(A.fieldReads))] : null,
    order.filter((c) => lc[c]).map((c) => [h("h3", null, c + " listeners"), table(API_COLS, apiRows(lc[c], 40))]),
    anyB ? null : h("p", { class: "empty" }, "Nothing detected.")));

  // ---- 8. method ----
  out.push(...section("Method and limitations"));
  out.push(h("div", { style: "break-inside: avoid" },
    h("ul", { class: "method" },
      h("li", null, "Network activity of the tab observed through the Chrome webRequest API: domains, Set-Cookie headers, URL parameters and request bodies."),
      h("li", null, "Page APIs (fingerprinting, storage, cookies, event listeners, permissions) observed inside the page before its scripts run; the calling script is taken from the call stack. Nothing was blocked or modified."),
      h("li", null, "Trackers are identified from a built-in list of known domains; unknown third parties are reported as “3rd party”."),
      h("li", null, "Data labels (identifier, personal data, page/URL…) are heuristics: verify the values before drawing conclusions."),
      h("li", null, "Only what happened while the page was open is recorded; content behind interaction (logins, forms, scrolling) appears only if it was triggered. WebSocket message contents are not inspected."),
      h("li", null, "Browser: " + navigator.userAgent),
      h("li", null, "Tool: OSIntInfo Privacy Monitor " + chrome.runtime.getManifest().version + " · Report ID " + id)),
    h("div", { class: "sign" },
      h("span", null, "Generated with OSIntInfo Privacy Monitor · ", fmtDate(now)),
      h("span", null, "Credits: OSIntInfo · ", h("a", { href: "https://www.osintinfo.net", target: "_blank" }, "www.osintinfo.net")))));
  return out;
}

async function loadLogoFont() {
  try {
    const { logoFont } = await chrome.storage.local.get("logoFont");
    if (!logoFont) return;
    const face = new FontFace("Panchang", Uint8Array.from(atob(logoFont), (c) => c.charCodeAt(0)).buffer, { weight: "200 800" });
    await face.load();
    document.fonts.add(face);
  } catch (e) {}
}

async function init() {
  const sheet = document.getElementById("sheet");
  report = await chrome.runtime.sendMessage({ type: "GET_REPORT", tabId }).catch(() => null);
  if (!report) {
    sheet.replaceChildren(h("p", { class: "empty" }, "No data for this tab. Open the page, wait for it to load and generate the report again."));
    return;
  }
  const A = analyse(report);
  pausedSite = ((await chrome.storage.local.get("paused")).paused || []).includes(report.site);
  const [jar, id] = await Promise.all([cookieJar(report), reportId(report), loadLogoFont()]);
  sheet.replaceChildren(...build(report, A, jar, id).flat(Infinity).filter(Boolean));
  const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
  document.title = `OSIntInfo-Privacy-Report_${report.host || "page"}_${stamp}`; // default PDF file name
  await document.fonts.ready;
  window.__reportReady = document.title;
  chrome.runtime.sendMessage({ type: "REPORT_READY", title: document.title }).catch(() => {});
}

document.getElementById("btnPdf").addEventListener("click", async (e) => {
  const b = e.currentTarget;
  b.disabled = true;
  b.textContent = "Creating PDF…";
  const res = await chrome.runtime.sendMessage({ type: "PDF_THIS", title: document.title }).catch((err) => ({ ok: false, error: String(err) }));
  b.textContent = res && res.ok ? "✓ Saved to Downloads" : "PDF failed: " + ((res && res.error) || "unknown error");
  setTimeout(() => { b.disabled = false; b.textContent = "⬇ Download PDF"; }, 3000);
});
document.getElementById("btnClose").addEventListener("click", () => window.close());
init();
