// Signals read from the address itself. No browser APIs, so node can test it.
export const TRACKER_LIMIT = 10; // starting guess, tune after real use

// shortcut: guesses the registrable domain without the Public Suffix List, add it if counts look wrong.
export function site(host) {
  if (/^[\d.]+$/.test(host) || host.startsWith("[")) return host;
  const p = host.split(".");
  const n = p.at(-1).length === 2 && /^(com|net|org|edu|gov|co)$/.test(p.at(-2)) ? 3 : 2;
  return p.slice(-n).join(".");
}

const isLocal = h => h === "localhost" || h === "[::1]" || h.endsWith(".local") || !/[.:]/.test(h) ||
  /^(127|10|192\.168|169\.254|172\.(1[6-9]|2\d|3[01]))(\.\d+){1,3}$/.test(h);
export const isInsecure = u => u.protocol === "http:" && !isLocal(u.hostname);

const BRANDS = ["vietcombank.com.vn", "techcombank.com.vn", "agribank.com.vn", "vietinbank.vn", "mbbank.com.vn",
  "vpbank.com.vn", "bidv.com.vn", "momo.vn", "zalopay.vn", "shopee.vn", "lazada.vn", "facebook.com",
  "google.com", "youtube.com", "tiktok.com", "paypal.com", "microsoft.com", "apple.com"];

const plain = s => s.replaceAll("-", "").replaceAll("rn", "m").replace(/[01l35]/g, c => ({ 0: "o", 1: "i", l: "i", 3: "e", 5: "s" })[c]);

// True if one insert, delete or replace turns a into b.
function oneEdit(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (a[i] === b[i]) i++;
  return [[1, 1], [1, 0], [0, 1]].some(([x, y]) => a.slice(i + x) === b.slice(i + y));
}

// Returns the official domain this host imitates, or null.
export function lookalike(host) {
  const own = site(host), name = own.split(".")[0];
  for (const brand of BRANDS) {
    const real = brand.split(".")[0];
    // Same name on another ending (google.com.vn) is usually the real company.
    if (own === brand || name === real) continue;
    if (plain(name) === plain(real)) return brand;
    if (real.length >= 6 && (oneEdit(name, real) || name.split("-").includes(real))) return brand;
  }
  return null;
}
