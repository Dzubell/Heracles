import { updateLists, warningFor, lookup } from "./lists.js";
import { site, TRACKER_LIMIT } from "./signals.js";

let running;
const refresh = () => running ??= updateLists()
  .then(() => isTracker.clear())
  .catch(e => console.warn("List update failed, keeping old lists:", e))
  .finally(() => { running = null; });

chrome.runtime.onInstalled.addListener(async () => {
  await chrome.alarms.create("update", { periodInMinutes: 60 * 24 });
  await refresh();
});
// Retry at browser start in case the last download failed.
chrome.runtime.onStartup.addListener(refresh);
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === "update") refresh();
});

const pages = new Map(); // tabId -> { url, trackers: Set, navToken: symbol }
const popped = new Set(); // tracker pop-ups already shown by this worker

async function restorePageState() {
  const all = await chrome.storage.session.get(null);
  for (const [key, url] of Object.entries(all)) {
    if (!key.startsWith("u:")) continue;
    const tabId = Number(key.slice(2));
    if (!Number.isInteger(tabId) || tabId < 0 || typeof url !== "string") continue;
    if (pages.has(tabId)) continue;
    const trackers = all[`t:${tabId}`];
    try {
      await chrome.tabs.get(tabId);
      pages.set(tabId, {
        url,
        trackers: new Set(Array.isArray(trackers) ? trackers : []),
        navToken: Symbol()
      });
    } catch {
      await chrome.storage.session.remove([`u:${tabId}`, `t:${tabId}`]);
    }
  }
}

const stateReady = restorePageState();

async function clearTabAllowRules(tabId, keepHost = null) {
  const rules = await chrome.declarativeNetRequest.getSessionRules();
  const removeRuleIds = rules
    .filter(r => r.action?.type === "allow"
      && r.condition?.tabIds?.includes(tabId)
      && (!keepHost || !r.condition.requestDomains?.some(d => keepHost === d || keepHost.endsWith("." + d))))
    .map(r => r.id);
  if (removeRuleIds.length) await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds });
}

async function check(tabId) {
  await stateReady;
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return;
  }
  const page = pages.get(tabId);
  const url = tab.url;
  if (!url) return;
  const trackers = [...(page?.trackers ?? [])];
  const hit = await warningFor(url, trackers);
  if (!hit) return;
  const { allowed = [], shown = [] } = await chrome.storage.session.get(["allowed", "shown"]);
  if (allowed.includes(hit.host)) return;
  await chrome.action.setBadgeText({ tabId, text: "!" });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: "#f2b200" });
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return;
  }
  if (!tab.active) return;
  // A pop-up raised only by trackers opens once per site per browser session.
  if (hit.hits.length === 1 && trackers.length && !await warningFor(url)) {
    if (shown.includes(hit.host) || popped.has(hit.host)) return;
    popped.add(hit.host);
    await chrome.storage.session.set({ shown: [...shown, hit.host] });
  }
  // Fails if the window is not focused; the badge stays as the fallback.
  chrome.action.openPopup({ windowId: tab.windowId }).catch(() => {});
}

const isTracker = new Map(); // host -> lookup promise
chrome.webRequest.onBeforeRequest.addListener(({ tabId, type, url }) => {
  if (tabId < 0) return;
  const host = URL.parse(url)?.hostname;
  if (!host) return;
  if (type === "main_frame") {
    const page = { url, trackers: new Set(), navToken: Symbol() };
    pages.set(tabId, page);
    (async () => {
      await stateReady;
      if (pages.get(tabId) !== page) return;
      await chrome.storage.session.remove(`t:${tabId}`);
      await chrome.storage.session.set({ [`u:${tabId}`]: url });
    })();
    return;
  }
  (async () => {
    if (!pages.has(tabId)) await stateReady;
    const page = pages.get(tabId);
    const pageHost = page && URL.parse(page.url)?.hostname;
    if (!page || !pageHost || site(host) === site(pageHost) || page.trackers.has(site(host))) return;
    if (!isTracker.has(host)) isTracker.set(host, lookup(host).then(h => h.some(x => x.level === "tracker")));
    const yes = await isTracker.get(host);
    if (!yes || pages.get(tabId) !== page || page.trackers.has(site(host))) return;
    page.trackers.add(site(host));
    await chrome.storage.session.set({ [`t:${tabId}`]: [...page.trackers] });
    if (page.trackers.size === TRACKER_LIMIT) await check(tabId);
  })();
}, { urls: ["http://*/*", "https://*/*"] });

chrome.tabs.onRemoved.addListener(async tabId => {
  pages.delete(tabId);
  await stateReady;
  await chrome.storage.session.remove([`u:${tabId}`, `t:${tabId}`]);
  await clearTabAllowRules(tabId);
});

chrome.webNavigation.onCommitted.addListener(async ({ tabId, frameId, url }) => {
  if (frameId !== 0 || url.startsWith(chrome.runtime.getURL(""))) return;
  const host = URL.parse(url)?.hostname;
  if (host) await clearTabAllowRules(tabId, host);
});

chrome.webNavigation.onCompleted.addListener(({ tabId, frameId }) => {
  if (frameId === 0) check(tabId);
});
