# Heracles

Chrome / Chromium Manifest V3 extension (minimum Chrome 127) for local website reputation, anti-phishing blocking, and connection/tracker notices.

## What Heracles detects

- **Danger (blocked via interstitial):** Domains and path-specific URLs from Chong Lua Dao (Vietnam phishing) and HaGeZi Threat Intelligence. Clicking **Continue anyway** creates a tab-scoped session exception that is cleared when the tab closes or navigates to another host.
- **Warning (badge `!` + popup):** Gambling/fake threat feeds and heuristic brand lookalikes.
- **Connection & privacy notices (badge `!` + popup):** Unencrypted non-local `http://` pages and pages contacting 10+ distinct third-party tracker domains (`TRACKER_LIMIT = 10`).

No alert means no known signal matched; it does **not** guarantee a site is safe.

## Load unpacked in Chrome

1. Run `npm ci && npm run build` if `vendor/tldts.js` is not already present.
2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select this directory.

Built-in test domains (always active once lists initialize):
- `example.com` — triggers the danger interstitial.
- `example.org` — triggers a warning badge/popup.

## Tests & build

- Unit tests: `npm test` (`node --test`)
- Rebuild bundled PSL (`tldts`): `npm run build`
- End-to-end Chromium test: `python3 test.py` (requires `pip install playwright` and `playwright install chromium`)

## Permissions & privacy

All lookups run locally against downloaded lists; Heracles does not send visited URLs, query strings, or page contents to any remote server.

| Permission | Used in | Why |
|---|---|---|
| `declarativeNetRequest` | `lists.js`, `block.js`, `background.js` | Redirects listed danger sites/URLs to `block.html` before requests are sent, and creates tab-scoped session `allow` rules on Continue. |
| `storage` | `lists.js`, `background.js`, `popup.js` | Stores parsed threat lists (`storage.local`) and transient per-tab tracker counts (`storage.session`). |
| `unlimitedStorage` | `lists.js` | Holds full HaGeZi and Chong Lua Dao domain/URL datasets beyond the default `storage.local` quota. |
| `webNavigation` | `background.js` | Runs page checks on top-level navigation completion and clears stale tab-scoped Continue rules on navigation away. |
| `webRequest` + `<all_urls>` | `background.js` | Observes subresource hostnames per tab to count third-party trackers. |
| `alarms` | `background.js` | Schedules daily (`60 * 24` min) threat-list refreshes. |

## Threat feeds & offline behavior

- **Chong Lua Dao Phishing Blocklist** (`BSD-3-Clause`, data by Chong Lua Dao, packaged by `elliotwutingfeng`)
- **HaGeZi DNS Blocklists** (`GPL-3.0`: Threat Intelligence medium, Gambling medium, Fake, Light)

Updates use `Promise.allSettled()` per source and apply DNR rules before updating storage. If a feed fails or returns truncated data, its previously cached entries and active DNR rules remain intact.

## Reporting false positives

Open an issue in the repository with the affected domain/URL and which signal triggered (`Danger`, `Warning`, `Connection not encrypted`, or `Privacy notice`). Upstream feed errors should also be reported to the corresponding list maintainer.
