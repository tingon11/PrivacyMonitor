# Installing OSIntInfo Privacy Monitor

Privacy Monitor is not on the Chrome Web Store. It is installed as an unpacked extension
in Developer mode. It works in Google Chrome, Microsoft Edge, Brave and other Chromium browsers
(version 116 or later).

## 1. Download

1. Open the [Releases](https://github.com/tingon11/PrivacyMonitor/releases) page.
2. In the latest release, under **Assets**, download `privacy-monitor-<version>.zip`
   (for example `privacy-monitor-1.4.0.zip`).
   Do not use "Source code (zip)": that is the repository, not the packaged extension.
3. Extract the zip to a folder you will keep, for example `Documents\Extensions\`.
   You get a `privacy-monitor` folder containing `manifest.json`.

> Keep this folder: the browser loads the extension from it. If you move or delete it,
> the extension stops working.

## 2. Load the extension

**Chrome / Brave**

1. Go to `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select the `privacy-monitor` folder (the one with `manifest.json`).

**Microsoft Edge**

1. Go to `edge://extensions`.
2. Turn on **Developer mode** (left panel).
3. Click **Load unpacked** and select the `privacy-monitor` folder.

Then pin the OSIntInfo icon to the toolbar (puzzle-piece icon → pin) and reload the tabs
that were already open (F5).

## 3. Permissions

When loading, the browser lists what the extension can do. Each permission is used only locally:

| Permission | Why |
|---|---|
| Read and change all your data on all websites | Watch the network requests, cookies and page scripts of the tab being analysed. |
| webRequest, webNavigation, tabs | Build a separate report for each tab and reset it on every new page. |
| cookies, storage | List cookies and keep reports while the browser is open. |
| scripting | Register the page monitor, skipping bot checks and sites you paused. |
| debugger | Create the PDF report with the browser's own PDF engine (a bar appears for a second). |
| downloads | Save the PDF report to your Downloads folder. |

Nothing is sent anywhere: reports stay in the browser and are deleted when the tab is closed.

## Updating to a new version

1. Download the new zip from Releases and extract it **over the same folder**
   (replace the files).
2. In `chrome://extensions` click the reload icon (↻) on the Privacy Monitor card.
3. Reload the open tabs (F5).

Your settings (sites where "Page scripts" is off) are kept.

## Uninstalling

Click **Remove** on the Privacy Monitor card in `chrome://extensions`, then delete the folder.

## Troubleshooting

- **"Manifest file is missing or unreadable"**: you selected the wrong folder. Select the
  folder that directly contains `manifest.json`.
- **Warning about Developer mode extensions** when the browser starts: normal for unpacked
  extensions; close it.
- **No data in the popup**: reload the page (F5). Chrome pages and the Web Store can't be monitored.
- **A site refuses to load**: turn off **Page scripts** in the popup for that site.
- **Managed / company PCs**: if Developer mode is disabled by your organisation, ask your
  administrator.
