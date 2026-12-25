// hook.js — runs in the page itself (MAIN world) at document_start, in every frame.
// It wraps browser APIs that websites use to collect data (fingerprinting, storage,
// cookies, input listeners, sensitive permissions), counts the calls and notes
// which script made them. Batches are handed to bridge.js through a DOM event,
// which forwards them to the service worker. Nothing is blocked or changed:
// every wrapped API returns exactly what the original returns.

(() => {
  const EVENT_NAME = "osintinfo-pm-events";

  // ---- stay out of bot-protection checks ----
  // Anti-bot pages (Cloudflare "Just a moment…", Turnstile, captchas) inspect the
  // browser's APIs and fail when they see them wrapped. On a challenge response
  // (HTTP 403 / 429 / 503, or Cloudflare's __cf_chl_ markers) nothing is touched;
  // the service worker is only told that page monitoring was skipped.
  try {
    const navEntry = performance.getEntriesByType("navigation")[0];
    const status = navEntry && navEntry.responseStatus;
    if (status === 403 || status === 429 || status === 503 || /[?&]__cf_chl_/.test(location.search)) {
      setTimeout(() => {
        document.dispatchEvent(new CustomEvent(EVENT_NAME, { detail: JSON.stringify({ skipped: status || "challenge", origin: location.origin }) }));
      }, 0);
      return;
    }
  } catch (e) {}

  const _JSON = JSON.stringify;
  const _CustomEvent = CustomEvent;
  const _dispatch = EventTarget.prototype.dispatchEvent;
  const _setTimeout = setTimeout;
  const _clearTimeout = clearTimeout;
  const _Error = Error;
  const _addEL = EventTarget.prototype.addEventListener;
  const doc = document;
  const pageUrl = location.href;
  const _key = window.Storage && Storage.prototype.key;
  const _getItem = window.Storage && Storage.prototype.getItem;

  // ---- keep wrapped functions looking native (fn.toString()) ----
  const originals = new WeakMap();
  const nativeToString = Function.prototype.toString;
  const toStringProxy = new Proxy(nativeToString, {
    apply(target, thisArg, args) {
      try {
        return Reflect.apply(target, originals.get(thisArg) || thisArg, args);
      } catch (err) {
        try {
          if (err && typeof err.stack === "string") err.stack = err.stack.split("\n").filter((l) => !l.includes("chrome-extension://")).join("\n");
        } catch (e) {}
        throw err;
      }
    },
  });
  originals.set(toStringProxy, nativeToString);
  try { Function.prototype.toString = toStringProxy; } catch (e) {}

  // ---- which script is calling? (first stack frame outside this extension) ----
  const FRAME_RE = /((?:https?|blob|file):\/\/[^\s()]+?)(?::\d+){1,2}\)?\s*$/;
  function callerScript() {
    const stack = new _Error().stack || "";
    const lines = stack.split("\n");
    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      if (line.includes("chrome-extension://")) continue;
      const m = line.match(FRAME_RE);
      if (!m) continue;
      let url = m[1];
      if (url === pageUrl || url.split("#")[0] === pageUrl.split("#")[0]) return "(inline script)";
      if (url.startsWith("blob:")) return "(blob script)";
      return url.split("?")[0].slice(0, 200);
    }
    return "(unknown)";
  }

  // ---- aggregation + batching ----
  const pending = new Map();
  const stackBudget = new Map(); // api -> stacks still allowed (stacks are expensive)
  const lastSrc = new Map();
  let timer = null;

  function rec(kind, cat, api, detail) {
    let budget = stackBudget.get(api);
    if (budget === undefined) budget = 40;
    let src;
    if (budget > 0) {
      src = callerScript();
      stackBudget.set(api, budget - 1);
      lastSrc.set(api, src);
    } else {
      src = lastSrc.get(api) || "(unknown)";
    }
    detail = detail ? String(detail).slice(0, 120) : "";
    const key = kind + "|" + api + "|" + src + "|" + detail;
    let e = pending.get(key);
    if (!e) {
      if (pending.size > 500) return;
      e = { kind, cat, api, src, detail, n: 0 };
      pending.set(key, e);
    }
    e.n++;
    if (!timer) timer = _setTimeout(flush, 800);
  }

  function send(payload) {
    try {
      _dispatch.call(doc, new _CustomEvent(EVENT_NAME, { detail: _JSON(payload) }));
    } catch (e) {}
  }

  function flush() {
    timer = null;
    if (!pending.size) return;
    const events = Array.from(pending.values());
    pending.clear();
    send({ events, origin: location.origin });
  }

  // ---- wrapping helpers ----
  // Errors thrown by the original API must look as if the wrapper weren't there:
  // remove this extension's frames from their stack trace before rethrowing.
  function clean(err) {
    try {
      if (err && typeof err.stack === "string" && err.stack.includes("chrome-extension://")) {
        err.stack = err.stack.split("\n").filter((l) => !l.includes("chrome-extension://")).join("\n");
      }
    } catch (e) {}
    return err;
  }

  function wrapFn(orig, onCall) {
    const p = new Proxy(orig, {
      apply(target, thisArg, args) {
        try { onCall(thisArg, args); } catch (e) {}
        try {
          return Reflect.apply(target, thisArg, args);
        } catch (err) {
          throw clean(err);
        }
      },
      construct(target, args, newTarget) {
        try { onCall(null, args); } catch (e) {}
        try {
          return Reflect.construct(target, args, newTarget);
        } catch (err) {
          throw clean(err);
        }
      },
    });
    originals.set(p, orig);
    return p;
  }

  function hookMethod(proto, name, kind, cat, label, detailFn) {
    try {
      if (!proto) return;
      const d = Object.getOwnPropertyDescriptor(proto, name);
      if (!d || typeof d.value !== "function") return;
      d.value = wrapFn(d.value, (self, args) => {
        const detail = detailFn ? detailFn(self, args) : "";
        if (detail === null) return; // detailFn can veto recording
        rec(kind, cat, label || name, detail);
      });
      Object.defineProperty(proto, name, d);
    } catch (e) {}
  }

  function hookGetter(proto, name, kind, cat, label, detailFn) {
    try {
      if (!proto) return;
      const d = Object.getOwnPropertyDescriptor(proto, name);
      if (!d || !d.get) return;
      d.get = wrapFn(d.get, (self) => {
        const detail = detailFn ? detailFn(self) : "";
        if (detail === null) return;
        rec(kind, cat, label || name, detail);
      });
      Object.defineProperty(proto, name, d);
    } catch (e) {}
  }

  function hookConstructor(owner, name, kind, cat) {
    try {
      const d = Object.getOwnPropertyDescriptor(owner, name);
      if (!d || typeof d.value !== "function") return;
      d.value = wrapFn(d.value, () => rec(kind, cat, "new " + name, ""));
      Object.defineProperty(owner, name, d);
    } catch (e) {}
  }

  const W = window;
  const FP = "fp";

  // ---- Canvas fingerprinting ----
  hookMethod(W.HTMLCanvasElement && HTMLCanvasElement.prototype, "toDataURL", FP, "Canvas", "canvas.toDataURL",
    (c) => (c && c.width ? c.width + "x" + c.height : ""));
  hookMethod(W.HTMLCanvasElement && HTMLCanvasElement.prototype, "toBlob", FP, "Canvas", "canvas.toBlob",
    (c) => (c && c.width ? c.width + "x" + c.height : ""));
  hookMethod(W.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, "getImageData", FP, "Canvas", "ctx2d.getImageData");
  hookMethod(W.OffscreenCanvas && OffscreenCanvas.prototype, "convertToBlob", FP, "Canvas", "OffscreenCanvas.convertToBlob");
  hookMethod(W.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, "isPointInPath", FP, "Canvas", "ctx2d.isPointInPath");

  // ---- Font enumeration ----
  hookMethod(W.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, "measureText", FP, "Fonts", "ctx2d.measureText");
  hookMethod(W.FontFaceSet && FontFaceSet.prototype, "check", FP, "Fonts", "document.fonts.check",
    (s, a) => (a && a[0] ? String(a[0]).replace(/^[\d.]+px\s*/, "") : ""));
  hookMethod(W, "queryLocalFonts", FP, "Fonts", "queryLocalFonts");

  // ---- WebGL fingerprinting ----
  const GL_NAMES = { 37445: "UNMASKED_VENDOR_WEBGL", 37446: "UNMASKED_RENDERER_WEBGL", 7936: "VENDOR", 7937: "RENDERER", 7938: "VERSION", 35724: "SHADING_LANGUAGE_VERSION" };
  for (const P of [W.WebGLRenderingContext, W.WebGL2RenderingContext]) {
    if (!P) continue;
    const proto = P.prototype;
    hookMethod(proto, "getParameter", FP, "WebGL", "webgl.getParameter", (s, a) => GL_NAMES[a && a[0]] || null);
    hookMethod(proto, "getExtension", FP, "WebGL", "webgl.getExtension",
      (s, a) => (a && /debug_renderer_info|debug_shaders/i.test(String(a[0])) ? String(a[0]) : null));
    hookMethod(proto, "getSupportedExtensions", FP, "WebGL", "webgl.getSupportedExtensions");
    hookMethod(proto, "getShaderPrecisionFormat", FP, "WebGL", "webgl.getShaderPrecisionFormat");
    hookMethod(proto, "readPixels", FP, "WebGL", "webgl.readPixels");
  }
  if (W.GPU) hookMethod(GPU.prototype, "requestAdapter", FP, "WebGL", "navigator.gpu.requestAdapter");

  // ---- Audio fingerprinting ----
  hookConstructor(W, "OfflineAudioContext", FP, "Audio");
  hookMethod(W.AnalyserNode && AnalyserNode.prototype, "getFloatFrequencyData", FP, "Audio", "AnalyserNode.getFloatFrequencyData");
  hookMethod(W.AudioBuffer && AudioBuffer.prototype, "getChannelData", FP, "Audio", "AudioBuffer.getChannelData");
  hookMethod(W.BaseAudioContext && BaseAudioContext.prototype, "createDynamicsCompressor", FP, "Audio", "createDynamicsCompressor");

  // ---- Browser / hardware properties ----
  const NAV = W.Navigator && Navigator.prototype;
  for (const p of ["userAgent", "appVersion", "platform", "vendor", "language", "languages", "hardwareConcurrency",
    "deviceMemory", "maxTouchPoints", "plugins", "mimeTypes", "doNotTrack", "webdriver", "cookieEnabled",
    "pdfViewerEnabled", "connection", "userAgentData", "globalPrivacyControl", "keyboard"]) {
    hookGetter(NAV, p, FP, "Browser & hardware", "navigator." + p);
  }
  hookMethod(NAV, "getBattery", FP, "Browser & hardware", "navigator.getBattery");
  hookMethod(NAV, "getGamepads", FP, "Browser & hardware", "navigator.getGamepads");
  hookMethod(W.NavigatorUAData && NavigatorUAData.prototype, "getHighEntropyValues", FP, "Browser & hardware",
    "userAgentData.getHighEntropyValues", (s, a) => (a && Array.isArray(a[0]) ? a[0].join(", ") : ""));
  hookMethod(W.MediaDevices && MediaDevices.prototype, "enumerateDevices", FP, "Browser & hardware", "mediaDevices.enumerateDevices");
  hookMethod(W.Permissions && Permissions.prototype, "query", FP, "Browser & hardware", "permissions.query",
    (s, a) => (a && a[0] && a[0].name) || "");

  // ---- Screen ----
  const SCR = W.Screen && Screen.prototype;
  for (const p of ["width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth", "availLeft", "availTop"]) {
    hookGetter(SCR, p, FP, "Screen", "screen." + p);
  }
  hookGetter(W, "devicePixelRatio", FP, "Screen", "devicePixelRatio");

  // ---- Time zone / locale ----
  hookMethod(Intl.DateTimeFormat.prototype, "resolvedOptions", FP, "Time zone & locale", "Intl.DateTimeFormat.resolvedOptions");

  // ---- Network / WebRTC (can reveal local IP addresses) ----
  hookConstructor(W, "RTCPeerConnection", FP, "WebRTC");
  hookMethod(W.RTCPeerConnection && RTCPeerConnection.prototype, "createDataChannel", FP, "WebRTC", "RTCPeerConnection.createDataChannel");
  hookMethod(W.RTCPeerConnection && RTCPeerConnection.prototype, "createOffer", FP, "WebRTC", "RTCPeerConnection.createOffer");

  // ---- Sensitive permissions ----
  const PERM = "perm";
  hookMethod(W.Geolocation && Geolocation.prototype, "getCurrentPosition", PERM, "Location", "geolocation.getCurrentPosition");
  hookMethod(W.Geolocation && Geolocation.prototype, "watchPosition", PERM, "Location", "geolocation.watchPosition");
  hookMethod(W.MediaDevices && MediaDevices.prototype, "getUserMedia", PERM, "Camera / microphone", "mediaDevices.getUserMedia",
    (s, a) => (a && a[0] ? Object.keys(a[0]).filter((k) => a[0][k]).join(" + ") : ""));
  hookMethod(W.MediaDevices && MediaDevices.prototype, "getDisplayMedia", PERM, "Screen capture", "mediaDevices.getDisplayMedia");
  hookMethod(W.Clipboard && Clipboard.prototype, "readText", PERM, "Clipboard", "clipboard.readText");
  hookMethod(W.Clipboard && Clipboard.prototype, "read", PERM, "Clipboard", "clipboard.read");
  if (W.Notification) hookMethod(Notification, "requestPermission", PERM, "Notifications", "Notification.requestPermission");
  hookMethod(W.ServiceWorkerContainer && ServiceWorkerContainer.prototype, "register", "store", "Service worker",
    "serviceWorker.register", (s, a) => (a && a[0] ? String(a[0]) : ""));

  // ---- Storage ----
  const STORE = "store";
  let ls = null, ss = null;
  try { ls = W.localStorage; } catch (e) {}
  try { ss = W.sessionStorage; } catch (e) {}
  const whichStorage = (s) => (s === ls ? "localStorage" : s === ss ? "sessionStorage" : "storage");
  const SP = W.Storage && Storage.prototype;
  hookMethod(SP, "setItem", STORE, "Web storage", "setItem", (s, a) => whichStorage(s) + " ← " + (a && a[0]));
  hookMethod(SP, "getItem", STORE, "Web storage", "getItem", (s, a) => whichStorage(s) + " → " + (a && a[0]));
  hookMethod(SP, "removeItem", STORE, "Web storage", "removeItem", (s, a) => whichStorage(s) + " ✕ " + (a && a[0]));
  hookMethod(W.IDBFactory && IDBFactory.prototype, "open", STORE, "IndexedDB", "indexedDB.open", (s, a) => (a && a[0]) || "");
  hookMethod(W.CacheStorage && CacheStorage.prototype, "open", STORE, "Cache storage", "caches.open", (s, a) => (a && a[0]) || "");

  // document.cookie: reads (count) and writes (cookie name)
  try {
    const d = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
    if (d && d.get && d.set) {
      d.get = wrapFn(d.get, () => rec(STORE, "JS cookies", "document.cookie read", ""));
      d.set = wrapFn(d.set, (self, args) => {
        const v = String(args && args[0]);
        const name = v.split("=")[0].trim();
        const expired = /expires=thu, 01 jan 1970|max-age=0\b|max-age=-/i.test(v);
        rec(STORE, "JS cookies", expired ? "document.cookie delete" : "document.cookie write", name);
      });
      Object.defineProperty(Document.prototype, "cookie", d);
    }
  } catch (e) {}

  // ---- Event listeners that observe the user ----
  const LISTEN = "listen";
  const WATCHED = {
    keydown: "Keyboard", keyup: "Keyboard", keypress: "Keyboard",
    input: "Form input", beforeinput: "Form input", change: "Form input", submit: "Form input",
    paste: "Clipboard", copy: "Clipboard", cut: "Clipboard",
    mousemove: "Mouse & touch", pointermove: "Mouse & touch", touchmove: "Mouse & touch", touchstart: "Mouse & touch",
    mousedown: "Mouse & touch", click: "Mouse & touch",
    scroll: "Scroll & focus", wheel: "Scroll & focus", focus: "Scroll & focus", blur: "Scroll & focus",
    focusin: "Scroll & focus", focusout: "Scroll & focus", selectionchange: "Scroll & focus",
    visibilitychange: "Page lifecycle", beforeunload: "Page lifecycle", pagehide: "Page lifecycle", unload: "Page lifecycle",
    devicemotion: "Sensors", deviceorientation: "Sensors",
  };
  function describeTarget(t) {
    if (t === W) return "window";
    if (t === doc) return "document";
    if (t === doc.body) return "body";
    if (t === doc.documentElement) return "html";
    if (t && t.tagName) {
      const tag = t.tagName.toLowerCase();
      if (tag === "input") return "input[" + (t.type || "text") + "]";
      return tag;
    }
    return "other";
  }
  hookMethod(W.EventTarget && EventTarget.prototype, "addEventListener", LISTEN, "", "addEventListener", (self, a) => {
    const type = a && a[0];
    if (!WATCHED[type]) return null;
    return type + " on " + describeTarget(self);
  });

  // Scripts reading the value of sensitive form fields
  const SENSITIVE = /^(password|email|tel)$/;
  hookGetter(W.HTMLInputElement && HTMLInputElement.prototype, "value", LISTEN, "Field read", "input.value read",
    (self) => (self && SENSITIVE.test(self.type) ? "input[" + self.type + "]" : null));

  // Fix the category for listener events after the fact (cat depends on event type).
  const _rec = rec;
  rec = function (kind, cat, api, detail) {
    if (kind === LISTEN && api === "addEventListener") cat = WATCHED[String(detail).split(" ")[0]] || "Other";
    return _rec(kind, cat, api, detail);
  };

  // ---- Inventory of what is actually stored (web storage keys + JS-visible cookies) ----
  let lastInv = "";
  const cookieGet = (() => {
    try { return Object.getOwnPropertyDescriptor(Document.prototype, "cookie").get; } catch (e) { return null; }
  })();
  function inventory() {
    const inv = { local: [], session: [], cookies: [] };
    const dump = (s, out) => {
      try {
        if (!s) return;
        for (let i = 0; i < s.length && i < 300; i++) {
          const k = _key.call(s, i);
          const v = _getItem.call(s, k) || "";
          out.push([k, v.length, v.slice(0, 160)]);
        }
      } catch (e) {}
    };
    dump(ls, inv.local);
    dump(ss, inv.session);
    // NB: calls the wrapped getter's original to avoid counting our own read
    try {
      const raw = cookieGet ? Reflect.apply(originals.get(cookieGet) || cookieGet, doc, []) : "";
      if (raw) inv.cookies = raw.split(/;\s*/).map((c) => c.split("=")[0]).filter(Boolean);
    } catch (e) {}
    const sig = _JSON(inv);
    if (sig === lastInv) return;
    lastInv = sig;
    send({ inventory: inv, origin: location.origin });
  }
  // ---- in-page navigation (single-page apps) ----
  // pushState / back-forward to a different path or query = a new page for the user.
  // Pending events are sent first (they belong to the old page), then "nav" tells
  // the service worker to start a new report. replaceState and #hash changes don't count.
  const isTopFrame = (() => { try { return W.top === W; } catch (e) { return false; } })();
  const pathOf = () => location.pathname + location.search;
  let lastPath = pathOf();
  function navCheck() {
    const p = pathOf();
    if (p === lastPath) return;
    lastPath = p;
    if (!isTopFrame) return;
    if (timer) _clearTimeout(timer);
    flush();
    send({ nav: location.href, origin: location.origin });
    stackBudget.clear();
    lastSrc.clear();
    lastInv = "";
    _setTimeout(inventory, 1500);
  }
  try {
    const HP = History.prototype;
    for (const name of ["pushState", "replaceState"]) {
      const d = Object.getOwnPropertyDescriptor(HP, name);
      if (!d || typeof d.value !== "function") continue;
      const orig = d.value;
      const p = new Proxy(orig, {
        apply(target, thisArg, args) {
          const result = Reflect.apply(target, thisArg, args);
          try {
            if (name === "pushState") navCheck();
            else lastPath = pathOf();
          } catch (e) {}
          return result;
        },
      });
      originals.set(p, orig);
      d.value = p;
      Object.defineProperty(HP, name, d);
    }
    _addEL.call(W, "popstate", () => navCheck());
  } catch (e) {}

  _setTimeout(inventory, 1500);
  _setTimeout(inventory, 5000);
  try { setInterval(inventory, 10000); } catch (e) {}
})();
