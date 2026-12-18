import { lookup } from "./lists.js";

const $ = id => document.getElementById(id);
const target = location.hash.slice(1);
const url = URL.parse(target);
const hit = url && (await lookup(url.hostname)).find(h => h.level === "danger");
// Any web page can open or frame this one, so trust neither the address nor a framed click.
const ok = window === window.top && url && /^https?:$/.test(url.protocol) && hit;

$("detail").textContent = ok ? `${url.hostname} is on ${hit.name}, list date ${hit.date}.` : "No listed address.";
$("leave").onclick = () => chrome.tabs.update({ url: "chrome://newtab" });
$("ack").onchange = e => { $("go").disabled = !e.target.checked || !ok; };
$("go").onclick = async () => {
  if (!ok) return;
  const tab = await chrome.tabs.getCurrent();
  if (!Number.isInteger(tab?.id) || tab.id < 0) return;
  // Session rules disappear when the browser closes.
  const rules = await chrome.declarativeNetRequest.getSessionRules();
  const removeRuleIds = rules
    .filter(r => r.action?.type === "allow" && r.condition?.tabIds?.includes(tab.id))
    .map(r => r.id);
  const id = Math.max(0, ...rules.map(r => r.id)) + 1;
  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds,
    addRules: [{
      id,
      priority: 2,
      condition: { requestDomains: [url.hostname], resourceTypes: ["main_frame"], tabIds: [tab.id] },
      action: { type: "allow" }
    }]
  });
  location.replace(target);
};
