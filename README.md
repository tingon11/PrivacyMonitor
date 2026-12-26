# OSIntInfo Privacy Monitor

Chrome extension by **OSIntInfo** — [www.osintinfo.net](https://www.osintinfo.net)

Shows **what a website collects** while you browse it: who it talks to, what it stores
on your computer, how it fingerprints your browser, what it watches you do and what
data it sends out.

## Installation

1. Download `privacy-monitor-<version>.zip` from the latest
   [Release](https://github.com/tingon11/PrivacyMonitor/releases) and extract it: you get the `privacy-monitor` folder.
2. Open `chrome://extensions` and turn on **Developer mode** (top right).
3. Click **Load unpacked** → select the `privacy-monitor` folder.
4. Pin the OSIntInfo icon to the toolbar (puzzle piece → pin).
5. Reload the tabs that were already open (F5).

Full instructions, Edge, permissions and updating: see [INSTALL.md](INSTALL.md).

The report always covers the page currently open in the tab: it starts over on every
new page, including in-page navigation on single-page sites (YouTube, Facebook, X…).

## Usage

- Open any website. The badge on the icon shows the number of **third-party domains**
  (red when known trackers are present, blue otherwise).
- Click the icon for the report of the current tab. An **exposure level**
  (Low / Medium / High) summarises everything.
- **↻ Rescan** reloads the page and collects from the very first request.
- **⤢ Full view** opens the same report in a full tab (stays live while you browse the page).
- **⎙ PDF report** opens a structured, printable report with the OSIntInfo logo (cover with
  exposure level and key figures, key findings, third parties and trackers, data sent, cookies,
  storage, fingerprinting, behaviour monitoring, method and limitations, report ID and timestamp).
  The PDF is saved straight to your Downloads folder. While it is being created Chrome briefly
  shows the bar “OSIntInfo Privacy Monitor started debugging this browser”: that is how the
  extension uses Chrome's own PDF engine; it closes by itself after a second.
- **⬇ JSON** saves the complete raw report.

| Section | What it shows |
|---|---|
| Summary | Plain-language list of everything found, most serious first. |
| Domains | Every domain contacted, first/third party, known trackers with owner and category. |
| Data sent | URL parameters and request bodies sent to other domains, with labels: identifiers, page/URL, device info, personal data (e.g. email), hashed values, location, events. |
| Cookies | Cookies set during the visit (HTTP headers and JavaScript), lifetime and flags; cookies stored in the browser for the site and for the third parties it contacted. |
| Storage | localStorage / sessionStorage content for the page and its iframes, IndexedDB, Cache Storage, service workers, and which scripts write to storage. |
| Fingerprinting | Canvas, WebGL/GPU, audio, font probing, WebRTC, client hints, battery, media devices, browser/hardware/screen properties — with the script that called them. |
| Behaviour | Keyboard, form, clipboard, mouse, scroll and page-lifecycle listeners; scripts reading password/email/phone fields; requests for location, camera, microphone, clipboard and notifications. |

## How it works

- `background.js` watches the network of each tab (`webRequest`): domains, Set-Cookie headers,
  request parameters and bodies. The report resets when the tab loads a new page.
- `hook.js` runs inside the page before its scripts and records calls to fingerprinting,
  storage and listener APIs, plus the script that made each call. It **does not block or
  change anything**: the site works exactly as without the extension.
- Nothing leaves your computer: the report lives in the browser session and is deleted
  when the tab is closed. The only network request the extension itself makes is the
  OSIntInfo logo font in the popup.

## Sites with bot protection (Cloudflare, captchas)

Bot checks inspect the browser and can refuse a browser whose APIs look modified. So:

- On bot check and error pages (HTTP 403/429/503, Cloudflare "Just a moment…") and inside
  captcha widgets (Cloudflare Turnstile, hCaptcha, reCAPTCHA, Arkose, DataDome, PerimeterX, GeeTest)
  the page's scripts are not watched at all. The report says so; network and cookies are still recorded.
- If a site still refuses to load, turn off **Page scripts** in the popup for that site: the page
  reloads and only network activity, cookies and data sent are recorded there. Turn it back on
  the same way.

## Notes and limits

- Tabs that were open before installing (or updating) the extension: reload them (F5).
- Chrome pages (`chrome://`), the Chrome Web Store and PDF viewer can't be monitored.
- Known trackers come from a built-in list (`trackers.js`); unknown third parties are
  still listed as "3rd party".
- Data labels are heuristics based on parameter names and values: check the values in
  **Data sent** before drawing conclusions.
- Third-party cookies may be blocked by Chrome's settings even when a server tries to set them.
- Data sent through WebSocket messages is not inspected (only the connection is shown).

## Disclaimer

Privacy Monitor is provided free of charge, "as is", without warranty of any kind. It is an
informational tool: results are based on what the browser can observe and may be incomplete
or inaccurate, and they do not constitute legal advice or a compliance assessment. Use it only
on sites and for purposes you are authorised for. The author accepts no liability for any use
of the tool or its reports.
