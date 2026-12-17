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
  // Session rules disappear when the browser closes.
  const rules = await chrome.declarativeNetRequest.getSessionRules();
  await chrome.declarativeNetRequest.updateSessionRules({
    addRules: [{
      id: Math.max(0, ...rules.map(r => r.id)) + 1,
      priority: 2,
      condition: { requestDomains: [url.hostname], resourceTypes: ["main_frame"] },
      action: { type: "allow" }
    }]
  });
  location.replace(target);
};
