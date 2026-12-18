// Signals read from the address itself. No browser APIs, so node can test it.
import { getDomain } from "./vendor/tldts.js";

export const TRACKER_LIMIT = 10; // starting guess, tune after real use

export function site(host) {
  const clean = String(host ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!clean) return "";
  if (/^[\d.]+$/.test(clean) || clean.startsWith("[")) return clean;
  return getDomain(clean, { allowPrivateDomains: true, extractHostname: false }) ?? clean;
}

export function siteFromUrl(value) {
  const u = URL.parse(value);
  return u ? site(u.hostname) : null;
}

const isLocal = h => h === "localhost" || h === "[::1]" || h.endsWith(".local") || !/[.:]/.test(h) ||
  /^(127|10|192\.168|169\.254|172\.(1[6-9]|2\d|3[01]))(\.\d+){1,3}$/.test(h);
export const isInsecure = u => u.protocol === "http:" && !isLocal(u.hostname);

const BRANDS = [
  { domain: "vietcombank.com.vn" },
  { domain: "techcombank.com.vn" },
  { domain: "agribank.com.vn" },
  { domain: "vietinbank.vn" },
  { domain: "mbbank.com.vn" },
  { domain: "vpbank.com.vn" },
  { domain: "bidv.com.vn" },
  { domain: "momo.vn" },
  { domain: "zalopay.vn" },
  { domain: "shopee.vn", allow: ["shopee.sg"] },
  { domain: "lazada.vn" },
  { domain: "facebook.com" },
  { domain: "google.com", allow: ["google.com.vn"] },
  { domain: "youtube.com" },
  { domain: "tiktok.com" },
  { domain: "paypal.com" },
  { domain: "microsoft.com" },
  { domain: "apple.com" }
];

const plain = s => s.replaceAll("-", "").replaceAll("rn", "m").replace(/[01l35]/g, c => ({ 0: "o", 1: "i", l: "i", 3: "e", 5: "s" })[c]);

// True if one insert, delete or replace turns a into b.
function oneEdit(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (a[i] === b[i]) i++;
  return [[1, 1], [1, 0], [0, 1]].some(([x, y]) => a.slice(i + x) === b.slice(i + y));
}

// Returns { brand, reason } when host imitates a listed brand, or null.
export function lookalike(host) {
  const own = site(host);
  if (!own) return null;
  const name = own.split(".")[0];
  for (const { domain, allow = [] } of BRANDS) {
    if (own === domain || allow.includes(own)) continue;
    const real = domain.split(".")[0];
    if (name === real) return { brand: domain, reason: "brand-on-unexpected-domain" };
    if (plain(name) === plain(real)) return { brand: domain, reason: "homoglyph-substitution" };
    if (real.length >= 6 && oneEdit(name, real)) return { brand: domain, reason: "one-edit-distance" };
    if (real.length >= 6 && name.split("-").includes(real)) return { brand: domain, reason: "hyphenated-brand-token" };
  }
  return null;
}
