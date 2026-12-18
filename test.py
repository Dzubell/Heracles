"""End-to-end check in headless Chromium: python3 test.py"""
import http.server, os, shutil, tempfile, threading, time
from playwright.sync_api import sync_playwright

# LISTS_DIR=<folder of downloaded lists> runs the same checks against the real files.
REAL = os.environ.get("LISTS_DIR")
FAKE = {"tif.medium-onlydomains.txt": "bad.com", "gambling.medium-onlydomains.txt": "bet.org",
        "fake-onlydomains.txt": "scam.org", "urls.txt": "vn-phish.com",
        "light-onlydomains.txt": "trk0.com"}
TRACKERS = [f"trk{i}.com" for i in range(12)]

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.lstrip("/")
        if name == "light-onlydomains.txt" and not REAL:
            self.send_response(200); self.end_headers()
            self.wfile.write(("# Last modified: today\n# Number of entries: 12\n" + "\n".join(TRACKERS)).encode())
            return
        if name in FAKE:
            self.send_response(200); self.end_headers()
            if REAL:
                self.wfile.write(open(os.path.join(REAL, name), "rb").read())
            elif name == "urls.txt":
                filler = "".join(f"x{i}.invalid\n" for i in range(10000))
                self.wfile.write(f"{FAKE[name]}\nfacebook.com/scam-page\n{filler}".encode())
            else:
                self.wfile.write(f"# Last modified: today\n# Number of entries: 1\n{FAKE[name]}\n".encode())
            return
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        many = self.headers["Host"].startswith("many.")
        self.wfile.write(b"<h1>site</h1>" + b"".join(f"<img src='http://{t}/p'>".encode() for t in TRACKERS if many))
    def log_message(self, *a): pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
ext = os.path.join(tempfile.mkdtemp(), "ext")
shutil.copytree(os.path.dirname(os.path.abspath(__file__)), ext)
code = open(os.path.join(ext, "lists.js")).read()
for base in ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/",
             "https://raw.githubusercontent.com/elliotwutingfeng/ChongLuaDao-Phishing-Blocklist/main/"):
    assert base in code
    code = code.replace(base, f"http://127.0.0.1:{srv.server_port}/")
open(os.path.join(ext, "lists.js"), "w").write(code)

with sync_playwright() as p:
    c = p.chromium.launch_persistent_context(tempfile.mkdtemp(), channel="chromium", args=[
        f"--disable-extensions-except={ext}", f"--load-extension={ext}", "--no-proxy-server",
        f"--host-resolver-rules=MAP *.com 127.0.0.1:{srv.server_port}, MAP *.org 127.0.0.1:{srv.server_port}, MAP *.vn 127.0.0.1:{srv.server_port}"])
    sw = c.service_workers[0] if c.service_workers else c.wait_for_event("serviceworker")
    pg = c.new_page()
    start = time.time()
    while not sw.evaluate("async()=>!!(await chrome.storage.local.get('date:t'))['date:t'] && ((await chrome.declarativeNetRequest.getDynamicRules()).find(r=>r.id===1)?.condition.requestDomains.length ?? 0)>1"):
        assert time.time() - start < 240, "lists never loaded"
        time.sleep(1)
    print(f"lists loaded in {time.time() - start:.0f}s")

    def pick(name):
        if not REAL: return FAKE[name]
        return next(l.strip() for l in open(os.path.join(REAL, name)) if l.strip().endswith((".com", ".org")))
    pg.goto(f"http://sub.{pick('tif.medium-onlydomains.txt')}/")
    assert "block.html#" in pg.url, pg.url
    assert "HaGeZi" in pg.text_content("#detail")
    print("downloaded danger list: ok")

    vn = "vn-phish.com" if not REAL else "shopmobạviet.vn".encode("idna").decode()
    if REAL: vn = "www." + vn
    pg.goto(f"http://{vn}/")
    assert "block.html#" in pg.url, pg.url
    assert "Chong Lua Dao" in pg.text_content("#detail")
    assert not sw.evaluate("async()=>(await chrome.declarativeNetRequest.getDynamicRules())[0].condition.requestDomains.includes('facebook.com')")
    print("vietnam phishing list: ok")

    pg.goto("http://example.com/a?b=1"); pg.wait_for_timeout(500)
    assert "block.html#http://example.com/a?b=1" in pg.url, pg.url
    assert pg.is_disabled("#go")
    pg.screenshot(path=os.path.join(tempfile.gettempdir(), "block.png"))
    pg.check("#ack"); pg.click("#go"); pg.wait_for_url("http://example.com/a?b=1")
    pg.goto("http://example.com/next"); assert pg.url == "http://example.com/next", pg.url
    print("danger block + continue: ok")

    pg.goto("http://example.org/"); pg.wait_for_timeout(1000)
    badge = sw.evaluate("async()=>{const [t]=await chrome.tabs.query({url:'http://example.org/*'});return chrome.action.getBadgeText({tabId:t.id})}")
    assert badge == "!", badge
    print("warning badge: ok")
    print("popup auto-opened:", any("popup.html" in x.url for x in c.pages) or sw.evaluate("async()=>(await chrome.runtime.getContexts({contextTypes:['POPUP']})).length>0"))

    badge_of = "async h=>{const [t]=await chrome.tabs.query({url:`*://${h}/*`});return chrome.action.getBadgeText({tabId:t.id})}"
    pg.goto("http://vietc0mbank.com/"); pg.wait_for_timeout(1000)
    assert sw.evaluate(badge_of, "vietc0mbank.com") == "!"
    if not REAL:
        pg.goto("http://many.com/"); pg.wait_for_timeout(2000)
        got = sw.evaluate("async()=>{const a=await chrome.storage.session.get(null);return Object.entries(a).filter(([k])=>k.startsWith('t:')).map(([,v])=>v.length)}")
        assert 12 in got, got
    print("lookalike + tracker count: ok")

    ident = sw.url.split("/")[2]
    fake = c.new_page(); fake.goto(f"chrome-extension://{ident}/block.html#http://unlisted.com/")
    fake.check("#ack"); assert fake.is_disabled("#go")
    print("unlisted address refused: ok")
    c.close()
print("PASS")
