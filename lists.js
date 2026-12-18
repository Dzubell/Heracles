// HaGeZi lists (GPL-3.0): https://github.com/hagezi/dns-blocklists
// Vietnam phishing list: data by Chong Lua Dao, packaged by elliotwutingfeng (BSD-3-Clause).
import { TRACKER_LIMIT, isInsecure, lookalike } from "./signals.js";

const BASE = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/";
const VN = "https://raw.githubusercontent.com/elliotwutingfeng/ChongLuaDao-Phishing-Blocklist/main/";
export const LISTS = {
  p: { level: "danger", name: "Chong Lua Dao phishing (Vietnam)", url: VN + "urls.txt", urls: true },
  d: { level: "danger", name: "HaGeZi Threat Intelligence (medium)", url: BASE + "tif.medium-onlydomains.txt" },
  g: { level: "warning", name: "HaGeZi Gambling (medium)", url: BASE + "gambling.medium-onlydomains.txt", reason: "This is a gambling site." },
  f: { level: "warning", name: "HaGeZi Fake", url: BASE + "fake-onlydomains.txt", reason: "This site is listed as a scam or fake site." },
  t: { level: "tracker", name: "HaGeZi Light (ads and trackers)", url: BASE + "light-onlydomains.txt" }
};
// Harmless reserved domains so the alerts can be tried without visiting a real bad site.
const TEST = { d: "example.com", g: "example.org" };

// One URL or host per line, no header.
function parseUrls(text) {
  const domains = text.split("\n").flatMap(line => {
    const u = line.trim() && URL.parse(line.includes("://") ? line.trim() : "http://" + line.trim());
    // shortcut: single-page entries (facebook.com/x) are skipped so whole platforms are not blocked; match full URLs if needed.
    return u && u.pathname === "/" && !u.search && u.hostname.includes(".") ? u.hostname : [];
  });
  if (domains.length < 10000) throw new Error("incomplete list");
  return domains;
}

function parse(text) {
  const domains = text.split("\n").map(l => l.trim()).filter(l => /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(l));
  const expected = Number(text.match(/^# Number of entries: (\d+)/m)?.[1]);
  // A short count means a cut-off or changed file: keep the old data instead.
  if (!expected || domains.length < expected * 0.99) throw new Error("incomplete list");
  return domains;
}

export async function updateLists() {
  const entries = Object.entries(LISTS);
  const results = await Promise.allSettled(entries.map(async ([kind, { url, urls }]) => {
    const res = await fetch(url, { cache: "no-cache" });
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    const text = await res.text();
    const domains = (urls ? parseUrls : parse)(text);
    const date = text.match(/^# Last modified: (.*)$/m)?.[1] ?? `downloaded ${new Date().toISOString().slice(0, 10)}`;
    return { kind, domains, date };
  }));

  const succeeded = new Map();
  const failed = [];
  results.forEach((result, i) => {
    const [kind] = entries[i];
    if (result.status === "fulfilled") succeeded.set(kind, result.value);
    else failed.push({ kind, error: String(result.reason) });
  });

  const now = new Date().toISOString();
  if (succeeded.size === 0) {
    const { updateStatus = {} } = await chrome.storage.local.get("updateStatus");
    await chrome.storage.local.set({
      updateStatus: { ...updateStatus, lastAttemptAt: now, failedSources: failed.map(f => f.kind) }
    });
    throw new Error(`all list updates failed: ${failed.map(f => `${f.kind} (${f.error})`).join("; ")}`);
  }

  const existing = await chrome.storage.local.get(null);
  const danger = new Set([TEST.d]);
  const toSet = {};
  const toRemove = [];

  for (const [kind, { level }] of entries) {
    const prefix = `${kind}:`;
    const next = succeeded.get(kind);
    if (!next) {
      if (level === "danger") {
        for (const key of Object.keys(existing)) {
          if (key.startsWith(prefix)) danger.add(key.slice(prefix.length));
        }
      }
      continue;
    }

    const nextKeys = new Set();
    for (const domain of next.domains) {
      const key = `${prefix}${domain}`;
      nextKeys.add(key);
      if (!existing[key]) toSet[key] = 1;
      if (level === "danger") danger.add(domain);
    }
    for (const key of Object.keys(existing)) {
      if (key.startsWith(prefix) && !nextKeys.has(key)) toRemove.push(key);
    }
    toSet[`date:${kind}`] = next.date;
  }

  // Apply DNR rules first so a DNR rejection never leaves storage ahead of active rules.
  await blockDomains([...danger]);

  toSet.updateStatus = {
    lastAttemptAt: now,
    lastSuccessAt: now,
    failedSources: failed.map(f => f.kind)
  };
  if (toRemove.length) await chrome.storage.local.remove(toRemove);
  await chrome.storage.local.set(toSet);

  if (failed.length) console.warn("Some list updates failed, kept cached data:", failed);
  return { succeeded: [...succeeded.keys()], failed };
}

// Redirect listed dangerous sites to the block page before any request is sent.
export const blockDomains = domains => {
  if (!domains?.length) throw new Error("blockDomains requires at least one domain");
  return chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [1],
    addRules: [{
      id: 1,
      priority: 1,
      condition: { regexFilter: "^.*$", requestDomains: domains, resourceTypes: ["main_frame"] },
      action: { type: "redirect", redirect: { regexSubstitution: chrome.runtime.getURL("block.html") + "#\\0" } }
    }]
  });
};

// Returns every list the host or a parent domain is on: [{ kind, name, reason, date }].
export async function lookup(host) {
  const parts = host.replace(/\.$/, "").split(".");
  const names = parts.slice(0, -1).map((_, i) => parts.slice(i).join("."));
  const kinds = Object.keys(LISTS);
  const found = await chrome.storage.local.get(kinds.flatMap(k => [`date:${k}`, ...names.map(n => `${k}:${n}`)]));
  return kinds.flatMap(kind => {
    if (names.includes(TEST[kind])) return { kind, ...LISTS[kind], name: "built-in test entry", date: "n/a" };
    return names.some(n => found[`${kind}:${n}`]) ? { kind, ...LISTS[kind], date: found[`date:${kind}`] } : [];
  });
}

// Returns { host, hits: [{ reason, detail }] } when a page deserves a Warning, else null.
export async function warningFor(url, trackers = []) {
  const u = URL.parse(url);
  if (!u || !/^https?:$/.test(u.protocol)) return null;
  const host = u.hostname;
  const hits = (await lookup(host)).filter(h => h.level === "warning")
    .map(h => ({ reason: h.reason, detail: `${host} is on ${h.name}, list date ${h.date}.` }));
  if (isInsecure(u)) hits.push({ reason: "This connection is not encrypted.", detail: "The address uses HTTP, not HTTPS." });
  const brand = lookalike(host);
  if (brand) hits.push({ reason: `This address looks like ${brand} but is not it.`, detail: `${host} resembles ${brand}.` });
  if (trackers.length >= TRACKER_LIMIT)
    hits.push({ reason: "This site uses many trackers.", detail: `${trackers.length} ad or tracker domains: ${trackers.join(", ")}.` });
  return hits.length ? { host, hits } : null;
}
