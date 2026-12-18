// node signals.test.js
import assert from "node:assert";
import { site, siteFromUrl, isInsecure, lookalike } from "./signals.js";

assert.equal(site("a.b.vietcombank.com.vn"), "vietcombank.com.vn");
assert.equal(site("shop.example.com.au"), "example.com.au");
assert.equal(site("mail.google.co.uk"), "google.co.uk");
assert.equal(site("a.github.io"), "a.github.io");
assert.equal(site("b.github.io"), "b.github.io");
assert.equal(site("example.com."), "example.com");
assert.equal(site("127.0.0.1"), "127.0.0.1");
assert.equal(site("[::1]"), "[::1]");
assert.equal(site("localhost"), "localhost");
assert.equal(siteFromUrl("https://shop.example.com.au/path"), "example.com.au");
assert.equal(siteFromUrl("not a url"), null);

for (const bad of ["vietc0mbank.com", "vietcombank-login.com", "vietcombank.xyz", "google.xyz", "faceb00k.com", "paypa1.com", "rnicrosoft.com", "shoppee.vn", "www.g00gle.com"])
  assert.ok(lookalike(bad), bad);
for (const good of ["vietcombank.com.vn", "www.google.com.vn", "shopee.sg", "apply.com", "apple.com", "momo.vn", "vnexpress.net"])
  assert.equal(lookalike(good), null, good);
assert.ok(isInsecure(new URL("http://example.org/")));
for (const ok of ["https://a.com/", "http://192.168.1.1/", "http://localhost:3000/", "http://pi.hole.local/", "http://nas/"])
  assert.ok(!isInsecure(new URL(ok)), ok);
console.log("signals: ok");
