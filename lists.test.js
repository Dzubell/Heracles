import test from "node:test";
import assert from "node:assert/strict";

function makeChromeMock(initialLocal = {}, initialRules = []) {
  const local = { ...initialLocal };
  let dynamicRules = [...initialRules];
  let failDnr = false;

  const chrome = {
    runtime: { getURL: path => `chrome-extension://test-id/${path}` },
    storage: {
      local: {
        async get(keys) {
          if (keys === null || keys === undefined) return { ...local };
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of list) if (k in local) out[k] = local[k];
          return out;
        },
        async set(obj) { Object.assign(local, obj); },
        async remove(keys) {
          for (const k of Array.isArray(keys) ? keys : [keys]) delete local[k];
        },
        async clear() { throw new Error("storage.local.clear() must not be called"); }
      }
    },
    declarativeNetRequest: {
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        if (failDnr) throw new Error("DNR rejected");
        dynamicRules = dynamicRules.filter(r => !removeRuleIds.includes(r.id)).concat(addRules);
      },
      async getDynamicRules() { return [...dynamicRules]; }
    }
  };

  return {
    chrome,
    local,
    setFailDnr(v) { failDnr = v; },
    getRules() { return dynamicRules; }
  };
}

function makeFeedResponses(overrides = {}) {
  const filler = Array.from({ length: 10000 }, (_, i) => `x${i}.invalid`).join("\n");
  const defaults = {
    "urls.txt": `vn-phish.com\nfacebook.com/scam-page\n${filler}\n`,
    "tif.medium-onlydomains.txt": "# Last modified: 2026-12-17\n# Number of entries: 1\nbad.com\n",
    "gambling.medium-onlydomains.txt": "# Last modified: 2026-12-17\n# Number of entries: 1\nbet.org\n",
    "fake-onlydomains.txt": "# Last modified: 2026-12-17\n# Number of entries: 1\nscam.org\n",
    "light-onlydomains.txt": "# Last modified: 2026-12-17\n# Number of entries: 1\ntrk0.com\n"
  };
  const map = { ...defaults, ...overrides };
  return async url => {
    const name = url.split("/").pop();
    const val = map[name];
    if (val instanceof Error) throw val;
    if (typeof val === "number") return { ok: false, status: val, async text() { return ""; } };
    return { ok: true, status: 200, async text() { return val; } };
  };
}

test("updateLists updates all feeds and removes stale entries without clear()", async () => {
  const mock = makeChromeMock({ "d:old-bad.com": 1, "date:d": "2026-01-01" });
  globalThis.chrome = mock.chrome;
  globalThis.fetch = makeFeedResponses();
  const { updateLists, lookup, warningFor } = await import("./lists.js");

  const res = await updateLists();
  assert.equal(res.failed.length, 0);
  assert.equal(mock.local["d:bad.com"], 1);
  assert.equal(mock.local["d:old-bad.com"], undefined);
  assert.equal(mock.local["p:vn-phish.com"], 1);
  assert.equal(mock.local["p:facebook.com"], undefined);
  assert.deepEqual(mock.local["u:p:facebook.com"], ["/scam-page"]);
  assert.equal(mock.local["date:d"], "2026-12-17");

  const domains = mock.getRules()[0].condition.requestDomains;
  assert.equal(domains.length, 10003);
  assert.ok(domains.includes("bad.com"));
  assert.ok(domains.includes("example.com"));
  assert.ok(domains.includes("vn-phish.com"));
  assert.ok(!domains.includes("facebook.com"));

  const urlRule = mock.getRules().find(r => r.id >= 100);
  assert.equal(urlRule.condition.regexFilter, "^https?://([^/]+\\.)?facebook\\.com/scam-page");
  assert.equal(urlRule.condition.urlFilter, undefined);

  assert.equal((await lookup("https://facebook.com/scam-page")).length, 1);
  assert.equal((await lookup("https://facebook.com/home")).length, 0);

  const w = await warningFor("http://g00gle.com/", Array.from({ length: 10 }, (_, i) => `t${i}.com`));
  assert.deepEqual(w.hits.map(h => h.category), ["insecure", "lookalike", "privacy"]);
});

test("updateLists preserves cached danger domains when one feed fails", async () => {
  const mock = makeChromeMock({ "p:cached-phish.com": 1, "date:p": "2026-12-01" });
  globalThis.chrome = mock.chrome;
  globalThis.fetch = makeFeedResponses({ "urls.txt": 500 });
  const { updateLists } = await import("./lists.js");

  const res = await updateLists();
  assert.deepEqual(res.failed.map(f => f.kind), ["p"]);
  assert.equal(mock.local["p:cached-phish.com"], 1);
  assert.equal(mock.local["date:p"], "2026-12-01");
  assert.equal(mock.local["d:bad.com"], 1);
  assert.ok(mock.getRules()[0].condition.requestDomains.includes("cached-phish.com"));
  assert.ok(mock.getRules()[0].condition.requestDomains.includes("bad.com"));
});

test("updateLists leaves rules and storage intact when all feeds fail", async () => {
  const prevRule = { id: 1, priority: 1, condition: { requestDomains: ["keep-me.com"] }, action: { type: "redirect" } };
  const mock = makeChromeMock({ "d:keep-me.com": 1, "date:d": "2026-12-01" }, [prevRule]);
  globalThis.chrome = mock.chrome;
  globalThis.fetch = makeFeedResponses({
    "urls.txt": 503,
    "tif.medium-onlydomains.txt": "# Number of entries: 100\ntruncated.com\n",
    "gambling.medium-onlydomains.txt": new Error("network down"),
    "fake-onlydomains.txt": 404,
    "light-onlydomains.txt": 500
  });
  const { updateLists } = await import("./lists.js");

  await assert.rejects(() => updateLists(), /all list updates failed/);
  assert.equal(mock.local["d:keep-me.com"], 1);
  assert.deepEqual(mock.getRules(), [prevRule]);
});

test("updateLists does not overwrite storage if DNR updateDynamicRules rejects", async () => {
  const prevRule = { id: 1, priority: 1, condition: { requestDomains: ["old.com"] }, action: { type: "redirect" } };
  const mock = makeChromeMock({ "d:old.com": 1, "date:d": "2026-12-01" }, [prevRule]);
  mock.setFailDnr(true);
  globalThis.chrome = mock.chrome;
  globalThis.fetch = makeFeedResponses();
  const { updateLists } = await import("./lists.js");

  await assert.rejects(() => updateLists(), /DNR rejected/);
  assert.equal(mock.local["d:old.com"], 1);
  assert.equal(mock.local["d:bad.com"], undefined);
  assert.deepEqual(mock.getRules(), [prevRule]);
});
