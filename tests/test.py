#!/usr/bin/env python3
"""End-to-end tests for Pulse, run against a throwaway copy. Usage: python3 tests/test.py"""
import http.cookiejar, http.server, json, os, re, shutil, signal, subprocess, tempfile, threading, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

SRC = (Path(__file__).resolve().parent.parent / "pulse.php").read_text()
PORT, SITE, HOOK = 8877, 8878, 8879
BASE = f"http://127.0.0.1:{PORT}/pulse.php"
PW = "a-long-test-password"
failures, hooks = [], []
state = {"code": 200}

def check(name, ok):
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        failures.append(name)

class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(state["code"]); self.end_headers(); self.wfile.write(b"Welcome to the shop")
    def do_POST(self):
        hooks.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))); self.send_response(200); self.end_headers()
    def log_message(self, *a):
        pass
for port in (SITE, HOOK):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", port), Site)
    threading.Thread(target=s.serve_forever, daemon=True).start()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None

class Client:
    def __init__(self):
        self.o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect)
        self.csrf = ""
    def raw(self, url, data=None, headers=None):
        try:
            with self.o.open(urllib.request.Request(url, data=data, headers=headers or {}), timeout=40) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers
    def page(self, query=""):
        html = self.raw(BASE + query)[1].decode()
        m = re.search(r'(?:data-csrf="|name="csrf" value=")([0-9a-f]+)"', html)
        if m:
            self.csrf = m.group(1)
        return html
    def login(self, password):
        self.page("?login")
        data = urllib.parse.urlencode(dict(csrf=self.csrf, do="login", password=password)).encode()
        return self.raw(BASE, data)[0] == 302 and 'id="app"' in self.page()
    def api(self, what, csrf=None, **body):
        s, b, _ = self.raw(f"{BASE}?api={what}", json.dumps(body).encode(), {"X-CSRF-Token": self.csrf if csrf is None else csrf, "Content-Type": "application/json"})
        return s, json.loads(b)

tmp = Path(tempfile.mkdtemp(prefix="pulse-test-"))
script = tmp / "pulse.php"
ready = SRC.replace("const PASSWORD = '';", f"const PASSWORD = '{PW}';", 1).replace("const WEBHOOK = '';", f"const WEBHOOK = 'http://127.0.0.1:{HOOK}/';", 1)
script.write_text(SRC)
srv = subprocess.Popen(["php", "-d", "opcache.enable=0", "-S", f"127.0.0.1:{PORT}", "-t", str(tmp)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ, PHP_CLI_SERVER_WORKERS="4"), start_new_session=True)
data = tmp / "pulse-data" / "monitors.php"
read = lambda: json.loads(data.read_text().split("\n", 1)[1])
cron = lambda: subprocess.run(["php", str(script)], capture_output=True, text=True).stdout
try:
    time.sleep(0.8)
    check("no password: setup screen", "Set a password first" in Client().page())
    script.write_text(ready)
    o = Client()
    check("signed out: api refused", o.api("save", csrf="x", url="a.com")[0] == 401)
    check("wrong password refused", not o.login("password"))
    check("owner signs in", o.login(PW))
    check("csrf token required", o.api("save", csrf="nope", url="a.com")[0] == 403)
    for bad in ["file:///etc/passwd", "gopher://x", "tcp://host", ""]:
        check(f"refused address: {bad!r}", o.api("save", url=bad)[0] == 400)
    s, a = o.api("save", url=f"http://127.0.0.1:{SITE}/", name="Shop <b>", word="shop", public=True)
    m = read()["monitors"][a["id"]]
    check("added and checked at once", s == 200 and m["state"] == "up" and m["recent"])
    s, t = o.api("save", url=f"tcp://127.0.0.1:{SITE}", name="Secret port")
    check("tcp port check", read()["monitors"][t["id"]]["state"] == "up")
    state["code"] = 500
    cron()
    check("one failure is not yet down", read()["monitors"][a["id"]]["state"] == "up" and not hooks)
    cron()
    m = read()["monitors"][a["id"]]
    check("two failures mean down", m["state"] == "down" and m["why"] == "Status 500")
    check("down alert sent once", [h["event"] for h in hooks] == ["down"])
    cron()
    check("no repeat alerts", len(hooks) == 1)
    state["code"] = 200
    cron()
    m = read()["monitors"][a["id"]]
    check("recovery alert and closed outage", [h["event"] for h in hooks] == ["down", "up"] and m["state"] == "up" and m["incidents"][0][1] > 0)
    o.api("save", id=a["id"], url=f"http://127.0.0.1:{SITE}/", name="Shop <b>", word="missing words", public=True)
    check("missing text counts as failure", read()["monitors"][a["id"]]["why"] == "The expected text was missing")
    page = Client().page("?status")
    check("status page is public, without addresses", "Shop &lt;b&gt;" in page and "Secret port" not in page and str(SITE) not in page)
    s, b, h = Client().raw(BASE + "?status")
    check("status page sets no cookie", "Set-Cookie" not in h)
    check("name is escaped", "Shop <b>" not in o.page())
    s, b, h = Client().raw(BASE)
    check("visitors get the public page at the main address, without a cookie", b"Recent outages" in b and b'href="/pulse.php?login"' in b and "Set-Cookie" not in h and b"Secret port" not in b)
    check("sign-in is at ?login", 'name="password"' in Client().page("?login"))
    check("owner still gets the dashboard at the main address", 'id="app"' in o.page())
    o.page()
    check("signed out cannot change visibility", Client().api("page", csrf="x", on=False)[0] == 401)
    o.api("show", id=t["id"], on=True)
    check("a site can be made public", "Secret port" in Client().page("?status"))
    o.api("show", id=t["id"], on=False)
    check("and private again", "Secret port" not in Client().page("?status"))
    o.api("page", on=False)
    check("public page off: sign-in only", all('name="password"' in x and "Shop" not in x for x in (Client().page(), Client().page("?status"))))
    o.api("page", on=True)
    check("public page on again", "Recent outages" in Client().page())
    check("wrong cron key refused", Client().raw(BASE + "?cron=nope")[0] == 403)
    s, b, _ = Client().raw(BASE + "?cron=" + read()["key"])
    check("cron by web address", s == 200 and b.strip() == b"Checked 2")
    check("data file reveals nothing", Client().raw(f"http://127.0.0.1:{PORT}/pulse-data/monitors.php")[1] == b"")
    check("delete", o.api("delete", id=t["id"])[0] == 200 and t["id"] not in read()["monitors"])
    for _ in range(7):
        Client().login("wrong password here")
    check("lockout survives new cookies", not Client().login(PW))
finally:
    os.killpg(srv.pid, signal.SIGTERM)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{len(failures)} failed" + "".join("\n  " + f for f in failures))
raise SystemExit(1 if failures else 0)
