// node signals.test.js
import assert from "node:assert";
import { site, isInsecure, lookalike } from "./signals.js";

assert.equal(site("a.b.vietcombank.com.vn"), "vietcombank.com.vn");
for (const bad of ["vietc0mbank.com", "vietcombank-login.com", "faceb00k.com", "paypa1.com", "rnicrosoft.com", "shoppee.vn", "www.g00gle.com"])
  assert.ok(lookalike(bad), bad);
for (const good of ["vietcombank.com.vn", "www.google.com.vn", "shopee.sg", "apply.com", "apple.com", "momo.vn", "vnexpress.net"])
  assert.equal(lookalike(good), null, good);
assert.ok(isInsecure(new URL("http://example.org/")));
for (const ok of ["https://a.com/", "http://192.168.1.1/", "http://localhost:3000/", "http://pi.hole.local/", "http://nas/"])
  assert.ok(!isInsecure(new URL(ok)), ok);
console.log("signals: ok");
