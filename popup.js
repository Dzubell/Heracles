import { warningFor, lookup } from "./lists.js";

const $ = id => document.getElementById(id);
const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
const key = `t:${tab?.id}`;
const { [key]: trackers } = await chrome.storage.session.get(key);
const hit = await warningFor(tab?.url ?? "", trackers);
const host = URL.parse(tab?.url ?? "")?.hostname;
// The user may have continued past a block page, so say Danger here too.
const danger = host && (await lookup(tab.url)).find(h => h.level === "danger");

if (tab?.url?.startsWith(chrome.runtime.getURL("block.html"))) {
  $("title").textContent = "Danger";
  $("text").textContent = "This site was blocked. See the page for details.";
} else if (danger) {
  $("title").textContent = "Danger";
  $("text").textContent = "This site is listed as a threat. Leave it.";
  $("detail").textContent = `${host} is on ${danger.name}, list date ${danger.date}.`;
  $("details").hidden = false;
} else if (hit) {
  const hasWarn = hit.hits.some(h => h.severity === "warning");
  $("title").textContent = hasWarn ? "Warning" : hit.hits.some(h => h.category === "insecure") ? "Connection not encrypted" : "Privacy notice";
  $("text").textContent = hit.hits.map(h => h.reason).join(" ") + (hasWarn ? " Are you sure you want to continue?" : "");
  $("detail").textContent = hit.hits.map(h => h.detail).join(" ");
  $("details").hidden = $("buttons").hidden = false;
}
const { "date:d": date } = await chrome.storage.local.get("date:d");
if (!date) $("text").textContent += " Lists are not downloaded yet.";

$("leave").onclick = async () => {
  await chrome.tabs.update(tab.id, { url: "chrome://newtab" });
  window.close();
};
$("go").onclick = async () => {
  const { allowed = [] } = await chrome.storage.session.get("allowed");
  await chrome.storage.session.set({ allowed: [...allowed, hit.host] });
  await chrome.action.setBadgeText({ tabId: tab.id, text: "" });
  window.close();
};
