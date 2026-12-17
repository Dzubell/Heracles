import { updateLists, blockDomains, warningFor, lookup } from "./lists.js";
import { site, TRACKER_LIMIT } from "./signals.js";

let running;
const refresh = () => running ??= updateLists()
  .then(() => isTracker.clear())
  .catch(e => console.warn("List update failed, keeping old lists:", e))
  .finally(() => { running = null; });

chrome.runtime.onInstalled.addListener(async () => {
  await blockDomains();
  await chrome.alarms.create("update", { periodInMinutes: 60 * 24 });
  await refresh();
});
// Retry at browser start in case the last download failed.
chrome.runtime.onStartup.addListener(refresh);
chrome.alarms.onAlarm.addListener(refresh);

// shortcut: counts live in memory, so a worker restart mid-page starts them again.
const pages = new Map(); // tabId -> { url, trackers: Set }
const popped = new Set(); // tracker pop-ups already shown by this worker

async function check(tabId) {
  const page = pages.get(tabId);
  const url = (await chrome.tabs.get(tabId)).url;
  const trackers = [...(page?.trackers ?? [])];
  const hit = await warningFor(url, trackers);
  if (!hit) return;
  const { allowed = [], shown = [] } = await chrome.storage.session.get(["allowed", "shown"]);
  if (allowed.includes(hit.host)) return;
  await chrome.action.setBadgeText({ tabId, text: "!" });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: "#f2b200" });
  const tab = await chrome.tabs.get(tabId);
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
  const host = new URL(url).hostname;
  if (type === "main_frame") {
    pages.set(tabId, { url, trackers: new Set() });
    chrome.storage.session.remove(`t:${tabId}`);
    return;
  }
  const page = pages.get(tabId);
  if (!page || site(host) === site(new URL(page.url).hostname) || page.trackers.has(site(host))) return;
  if (!isTracker.has(host)) isTracker.set(host, lookup(host).then(h => h.some(x => x.level === "tracker")));
  isTracker.get(host).then(async yes => {
    if (!yes || pages.get(tabId) !== page || page.trackers.has(site(host))) return;
    page.trackers.add(site(host));
    await chrome.storage.session.set({ [`t:${tabId}`]: [...page.trackers] });
    if (page.trackers.size === TRACKER_LIMIT) await check(tabId);
  });
}, { urls: ["http://*/*", "https://*/*"] });

chrome.tabs.onRemoved.addListener(tabId => {
  pages.delete(tabId);
  chrome.storage.session.remove(`t:${tabId}`);
});

chrome.webNavigation.onCompleted.addListener(({ tabId, frameId }) => {
  if (frameId === 0) check(tabId);
});
