// trackers.js — small built-in list of well-known tracking / data-collection domains.
// Each entry: domain -> [owner, category]. A host matches if it equals the domain
// or is a subdomain of it. Used by background.js (importScripts) and popup.js.

const TRACKERS = {
  // Advertising
  "doubleclick.net": ["Google", "Advertising"],
  "googlesyndication.com": ["Google", "Advertising"],
  "googleadservices.com": ["Google", "Advertising"],
  "adservice.google.com": ["Google", "Advertising"],
  "googletagservices.com": ["Google", "Advertising"],
  "adnxs.com": ["Microsoft Xandr", "Advertising"],
  "bat.bing.com": ["Microsoft Ads", "Advertising"],
  "criteo.com": ["Criteo", "Advertising"],
  "criteo.net": ["Criteo", "Advertising"],
  "taboola.com": ["Taboola", "Advertising"],
  "outbrain.com": ["Outbrain", "Advertising"],
  "zemanta.com": ["Outbrain", "Advertising"],
  "rubiconproject.com": ["Magnite", "Advertising"],
  "pubmatic.com": ["PubMatic", "Advertising"],
  "openx.net": ["OpenX", "Advertising"],
  "casalemedia.com": ["Index Exchange", "Advertising"],
  "amazon-adsystem.com": ["Amazon", "Advertising"],
  "adsrvr.org": ["The Trade Desk", "Advertising"],
  "quantserve.com": ["Quantcast", "Advertising"],
  "quantcount.com": ["Quantcast", "Advertising"],
  "moatads.com": ["Oracle Moat", "Advertising"],
  "serving-sys.com": ["Amazon Sizmek", "Advertising"],
  "smartadserver.com": ["Equativ", "Advertising"],
  "teads.tv": ["Teads", "Advertising"],
  "3lift.com": ["TripleLift", "Advertising"],
  "sharethrough.com": ["Sharethrough", "Advertising"],
  "bidswitch.net": ["BidSwitch", "Advertising"],
  "mathtag.com": ["MediaMath", "Advertising"],
  "adform.net": ["Adform", "Advertising"],
  "media.net": ["Media.net", "Advertising"],
  "contextweb.com": ["PulsePoint", "Advertising"],
  "lijit.com": ["Sovrn", "Advertising"],
  "adsafeprotected.com": ["Integral Ad Science", "Advertising"],
  "doubleverify.com": ["DoubleVerify", "Advertising"],
  "adroll.com": ["AdRoll", "Advertising"],
  "yieldmo.com": ["Yieldmo", "Advertising"],
  "ads-twitter.com": ["X (Twitter)", "Advertising"],
  "ads.linkedin.com": ["LinkedIn", "Advertising"],
  "snap.licdn.com": ["LinkedIn", "Advertising"],
  "analytics.tiktok.com": ["TikTok", "Advertising"],
  "ads.tiktok.com": ["TikTok", "Advertising"],
  "sc-static.net": ["Snap", "Advertising"],
  "tr.snapchat.com": ["Snap", "Advertising"],
  "ct.pinterest.com": ["Pinterest", "Advertising"],
  "alb.reddit.com": ["Reddit", "Advertising"],
  "ads.yahoo.com": ["Yahoo", "Advertising"],
  "analytics.yahoo.com": ["Yahoo", "Advertising"],
  // Data brokers / identity
  "demdex.net": ["Adobe Audience Manager", "Data broker"],
  "bluekai.com": ["Oracle BlueKai", "Data broker"],
  "krxd.net": ["Salesforce Krux", "Data broker"],
  "exelator.com": ["Nielsen", "Data broker"],
  "agkn.com": ["Neustar", "Data broker"],
  "tapad.com": ["Tapad", "Data broker"],
  "rlcdn.com": ["LiveRamp", "Data broker"],
  "liadm.com": ["LiveIntent", "Data broker"],
  "id5-sync.com": ["ID5", "Data broker"],
  "crwdcntrl.net": ["Lotame", "Data broker"],
  "everesttech.net": ["Adobe", "Data broker"],
  // Analytics
  "google-analytics.com": ["Google Analytics", "Analytics"],
  "analytics.google.com": ["Google Analytics", "Analytics"],
  "scorecardresearch.com": ["Comscore", "Analytics"],
  "omtrdc.net": ["Adobe Analytics", "Analytics"],
  "2o7.net": ["Adobe Analytics", "Analytics"],
  "segment.com": ["Segment", "Analytics"],
  "segment.io": ["Segment", "Analytics"],
  "mixpanel.com": ["Mixpanel", "Analytics"],
  "amplitude.com": ["Amplitude", "Analytics"],
  "heapanalytics.com": ["Heap", "Analytics"],
  "heap.io": ["Heap", "Analytics"],
  "statcounter.com": ["StatCounter", "Analytics"],
  "chartbeat.com": ["Chartbeat", "Analytics"],
  "chartbeat.net": ["Chartbeat", "Analytics"],
  "parsely.com": ["Parse.ly", "Analytics"],
  "cloudflareinsights.com": ["Cloudflare", "Analytics"],
  "plausible.io": ["Plausible", "Analytics"],
  "mc.yandex.ru": ["Yandex Metrica", "Analytics"],
  "mc.yandex.com": ["Yandex Metrica", "Analytics"],
  "hs-analytics.net": ["HubSpot", "Analytics"],
  "hs-scripts.com": ["HubSpot", "Analytics"],
  "hsadspixel.net": ["HubSpot", "Advertising"],
  "mktoresp.com": ["Adobe Marketo", "Analytics"],
  "optimizely.com": ["Optimizely", "Analytics"],
  "visualwebsiteoptimizer.com": ["VWO", "Analytics"],
  "nr-data.net": ["New Relic", "Monitoring"],
  "newrelic.com": ["New Relic", "Monitoring"],
  "sentry.io": ["Sentry", "Monitoring"],
  "browser-intake-datadoghq.com": ["Datadog", "Monitoring"],
  "browser-intake-datadoghq.eu": ["Datadog", "Monitoring"],
  // Session replay (records clicks, scrolls, typing)
  "clarity.ms": ["Microsoft Clarity", "Session replay"],
  "hotjar.com": ["Hotjar", "Session replay"],
  "hotjar.io": ["Hotjar", "Session replay"],
  "fullstory.com": ["FullStory", "Session replay"],
  "mouseflow.com": ["Mouseflow", "Session replay"],
  "logrocket.io": ["LogRocket", "Session replay"],
  "lr-ingest.io": ["LogRocket", "Session replay"],
  "smartlook.com": ["Smartlook", "Session replay"],
  "smartlook.cloud": ["Smartlook", "Session replay"],
  "luckyorange.com": ["Lucky Orange", "Session replay"],
  "luckyorange.net": ["Lucky Orange", "Session replay"],
  "inspectlet.com": ["Inspectlet", "Session replay"],
  "crazyegg.com": ["Crazy Egg", "Session replay"],
  "contentsquare.net": ["Contentsquare", "Session replay"],
  "quantummetric.com": ["Quantum Metric", "Session replay"],
  // Social
  "facebook.net": ["Meta", "Social"],
  "facebook.com": ["Meta", "Social"],
  "instagram.com": ["Meta", "Social"],
  "platform.twitter.com": ["X (Twitter)", "Social"],
  "linkedin.com": ["LinkedIn", "Social"],
  "addthis.com": ["Oracle AddThis", "Social"],
  "sharethis.com": ["ShareThis", "Social"],
  "tiktok.com": ["TikTok", "Social"],
  "pinterest.com": ["Pinterest", "Social"],
  // Fingerprinting / device identification
  "fpjs.io": ["FingerprintJS", "Fingerprinting"],
  "fpcdn.io": ["FingerprintJS", "Fingerprinting"],
  "iovation.com": ["TransUnion iovation", "Fingerprinting"],
  "online-metrix.net": ["LexisNexis ThreatMetrix", "Fingerprinting"],
  "perimeterx.net": ["HUMAN PerimeterX", "Fingerprinting"],
  "px-cdn.net": ["HUMAN PerimeterX", "Fingerprinting"],
  "px-cloud.net": ["HUMAN PerimeterX", "Fingerprinting"],
  "datadome.co": ["DataDome", "Fingerprinting"],
  "sift.com": ["Sift", "Fingerprinting"],
  "siftscience.com": ["Sift", "Fingerprinting"],
  "forter.com": ["Forter", "Fingerprinting"],
  "kount.net": ["Kount", "Fingerprinting"],
  // Tag managers
  "googletagmanager.com": ["Google Tag Manager", "Tag manager"],
  "tealiumiq.com": ["Tealium", "Tag manager"],
  "tiqcdn.com": ["Tealium", "Tag manager"],
  "ensighten.com": ["Ensighten", "Tag manager"],
  "adobedtm.com": ["Adobe Launch", "Tag manager"],
  // Consent management
  "cookielaw.org": ["OneTrust", "Consent"],
  "onetrust.com": ["OneTrust", "Consent"],
  "cookiebot.com": ["Cookiebot", "Consent"],
  "consensu.org": ["IAB consent", "Consent"],
  "didomi.io": ["Didomi", "Consent"],
  "trustarc.com": ["TrustArc", "Consent"],
  "usercentrics.eu": ["Usercentrics", "Consent"],
  "iubenda.com": ["iubenda", "Consent"]
};

// Categories that count as "tracking" (the rest are informational).
const TRACKING_CATEGORIES = new Set([
  "Advertising", "Data broker", "Analytics", "Session replay", "Social", "Fingerprinting",
]);

function lookupTracker(host) {
  if (!host) return null;
  let h = host.toLowerCase();
  while (h) {
    const t = TRACKERS[h];
    if (t) return { domain: h, owner: t[0], category: t[1], tracking: TRACKING_CATEGORIES.has(t[1]) };
    const i = h.indexOf(".");
    if (i < 0) break;
    h = h.slice(i + 1);
  }
  return null;
}

// Registrable domain ("site"), heuristic: last two labels, or three for common
// two-part public suffixes (co.uk, com.au, ...).
const TWO_PART_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz",
  "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "com.br", "com.mx", "com.ar", "com.tr",
  "co.za", "com.cn", "com.hk", "com.sg", "com.tw", "co.il", "com.pl", "com.es",
  "github.io", "blogspot.com", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev",
  "cloudfront.net", "appspot.com", "azurewebsites.net", "web.app", "firebaseapp.com",
]);

function siteOf(host) {
  if (!host) return "";
  host = host.toLowerCase().replace(/\.$/, "");
  if (/^[\d.]+$/.test(host) || host.includes(":")) return host; // IP address
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  if (TWO_PART_SUFFIXES.has(last2)) return parts.slice(-3).join(".");
  return last2;
}
