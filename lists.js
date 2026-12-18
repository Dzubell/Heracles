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

const MAX_URL_RULES = 5000;
const URL_RULE_BASE_ID = 100;

// One URL or host per line, no header.
export function parseUrls(text) {
  const domains = new Set();
  const urlMap = new Map();
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const u = URL.parse(line.includes("://") ? line : "http://" + line);
    if (!u || !u.hostname.includes(".")) continue;
    const hostname = u.hostname.toLowerCase().replace(/\.$/, "");
    if (u.pathname === "/" && !u.search) {
      domains.add(hostname);
    } else {
      const path = u.pathname + u.search;
      if (!urlMap.has(hostname)) urlMap.set(hostname, new Set());
      urlMap.get(hostname).add(path);
    }
  }
  const urlEntries = [];
  for (const [hostname, paths] of urlMap) {
    for (const path of paths) urlEntries.push({ hostname, path });
  }
  if (domains.size + urlEntries.length < 10000) throw new Error("incomplete list");
  return { domains: [...domains], urlEntries };
}

export function parse(text) {
  const domains = text.split("\n").map(l => l.trim().toLowerCase()).filter(l => /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(l));
  const expected = Number(text.match(/^# Number of entries: (\d+)/m)?.[1]);
  // A short count means a cut-off or changed file: keep the old data instead.
  if (!expected || domains.length < expected * 0.99) throw new Error("incomplete list");
  return { domains, urlEntries: [] };
}

export async function updateLists() {
  const entries = Object.entries(LISTS);
  const results = await Promise.allSettled(entries.map(async ([kind, { url, urls }]) => {
    const res = await fetch(url, { cache: "no-cache" });
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    const text = await res.text();
    const { domains, urlEntries } = (urls ? parseUrls : parse)(text);
    const date = text.match(/^# Last modified: (.*)$/m)?.[1] ?? `downloaded ${new Date().toISOString().slice(0, 10)}`;
    return { kind, domains, urlEntries, date };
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
  const dangerUrls = [];
  const toSet = {};
  const toRemove = [];

  for (const [kind, { level }] of entries) {
    const prefix = `${kind}:`;
    const urlPrefix = `u:${kind}:`;
    const next = succeeded.get(kind);
    if (!next) {
      if (level === "danger") {
        for (const [key, val] of Object.entries(existing)) {
          if (key.startsWith(prefix)) danger.add(key.slice(prefix.length));
          else if (key.startsWith(urlPrefix) && Array.isArray(val)) {
            const hostname = key.slice(urlPrefix.length);
            for (const path of val) dangerUrls.push({ hostname, path });
          }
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

    const nextUrlGroups = new Map();
    for (const { hostname, path } of next.urlEntries) {
      if (!nextUrlGroups.has(hostname)) nextUrlGroups.set(hostname, []);
      nextUrlGroups.get(hostname).push(path);
      if (level === "danger") dangerUrls.push({ hostname, path });
    }
    for (const [hostname, paths] of nextUrlGroups) {
      const key = `${urlPrefix}${hostname}`;
      nextKeys.add(key);
      toSet[key] = paths;
    }

    for (const key of Object.keys(existing)) {
      if ((key.startsWith(prefix) || key.startsWith(urlPrefix)) && !nextKeys.has(key)) toRemove.push(key);
    }
    toSet[`date:${kind}`] = next.date;
  }

  const urlRulesTruncated = dangerUrls.length > MAX_URL_RULES;
  const activeUrlRules = urlRulesTruncated ? dangerUrls.slice(0, MAX_URL_RULES) : dangerUrls;
  if (urlRulesTruncated) console.warn(`Truncated URL rules to ${MAX_URL_RULES} of ${dangerUrls.length}`);

  // Apply DNR rules first so a DNR rejection never leaves storage ahead of active rules.
  await blockDomains([...danger], activeUrlRules);

  toSet.updateStatus = {
    lastAttemptAt: now,
    lastSuccessAt: now,
    failedSources: failed.map(f => f.kind),
    urlRulesTruncated
  };
  if (toRemove.length) await chrome.storage.local.remove(toRemove);
  await chrome.storage.local.set(toSet);

  if (failed.length) console.warn("Some list updates failed, kept cached data:", failed);
  return { succeeded: [...succeeded.keys()], failed, urlRulesTruncated };
}

const escRegex = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Redirect listed dangerous sites and URLs to the block page before any request is sent.
export async function blockDomains(domains, urlEntries = []) {
  if (!domains?.length) throw new Error("blockDomains requires at least one domain");
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = [1, ...existing.filter(r => r.id >= URL_RULE_BASE_ID).map(r => r.id)];
  const redirect = { regexSubstitution: chrome.runtime.getURL("block.html") + "#\\0" };
  const addRules = [{
    id: 1,
    priority: 1,
    condition: { regexFilter: "^.*$", requestDomains: domains, resourceTypes: ["main_frame"] },
    action: { type: "redirect", redirect }
  }];
  urlEntries.forEach(({ hostname, path }, i) => {
    addRules.push({
      id: URL_RULE_BASE_ID + i,
      priority: 1,
      condition: { regexFilter: `^https?://([^/]+\\.)?${escRegex(hostname)}${escRegex(path)}`, resourceTypes: ["main_frame"] },
      action: { type: "redirect", redirect }
    });
  });
  return chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

// Returns every list the host, parent domain, or URL path is on: [{ kind, name, reason, date }].
export async function lookup(hostOrUrl) {
  const parsed = hostOrUrl.includes("://") ? URL.parse(hostOrUrl) : null;
  const host = (parsed ? parsed.hostname : hostOrUrl).toLowerCase().replace(/\.$/, "");
  if (!host) return [];
  const path = parsed ? parsed.pathname + parsed.search : null;
  const parts = host.split(".");
  const names = parts.slice(0, -1).map((_, i) => parts.slice(i).join("."));
  const kinds = Object.keys(LISTS);
  const keys = kinds.flatMap(k => [`date:${k}`, ...(path ? [`u:${k}:${host}`] : []), ...names.map(n => `${k}:${n}`)]);
  const found = await chrome.storage.local.get(keys);
  return kinds.flatMap(kind => {
    if (names.includes(TEST[kind])) return { kind, ...LISTS[kind], name: "built-in test entry", date: "n/a" };
    const domainHit = names.some(n => found[`${kind}:${n}`]);
    const paths = path && found[`u:${kind}:${host}`];
    const urlHit = Array.isArray(paths) && paths.some(p => path === p || path.startsWith(p));
    return domainHit || urlHit ? { kind, ...LISTS[kind], date: found[`date:${kind}`] } : [];
  });
}

// Returns { host, hits: [{ category, severity, reason, detail }] } when a page deserves a notice, else null.
export async function warningFor(url, trackers = []) {
  const u = URL.parse(url);
  if (!u || !/^https?:$/.test(u.protocol)) return null;
  const host = u.hostname;
  const hits = (await lookup(url)).filter(h => h.level === "warning")
    .map(h => ({ category: "warning", severity: "warning", reason: h.reason, detail: `${host} is on ${h.name}, list date ${h.date}.` }));
  if (isInsecure(u)) {
    hits.push({ category: "insecure", severity: "info", reason: "This connection is not encrypted.", detail: "The address uses HTTP, not HTTPS." });
  }
  const brand = lookalike(host);
  if (brand) {
    hits.push({ category: "lookalike", severity: "warning", reason: `This address looks like ${brand.brand} but is not it.`, detail: `${host} resembles ${brand.brand} (${brand.reason}).` });
  }
  if (trackers.length >= TRACKER_LIMIT) {
    hits.push({ category: "privacy", severity: "info", reason: "This site uses many trackers.", detail: `${trackers.length} ad or tracker domains: ${trackers.join(", ")}.` });
  }
  return hits.length ? { host, hits } : null;
}
