"""Server tests with a fake Splunk REST API.  Run:  python -m unittest discover tests"""
import base64
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import parse_qs
from urllib.request import Request, urlopen

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import server  # noqa: E402

GOOD_AUTH = "Basic " + base64.b64encode(b"alice:s3cret").decode()


class FakeSplunk(BaseHTTPRequestHandler):
    last_form = None

    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        FakeSplunk.last_form = parse_qs(self.rfile.read(length).decode())
        if self.path != "/services/search/jobs":
            return self._reply(404, {"messages": [{"type": "ERROR", "text": "Not found"}]})
        if self.headers.get("Authorization") != GOOD_AUTH:
            return self._reply(401, {"messages": [{"type": "WARN", "text": "call not properly authenticated"}]})
        self._reply(200, {
            "fields": [{"name": "_raw"}, {"name": "_time"}, {"name": "source"}],
            "results": [{"_raw": "line 1", "_time": "2026-12-10T10:00:00", "source": "/var/sg/log/pods/a.log"}],
            "messages": [],
        })

    def _reply(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class FakeSplunkWeb(BaseHTTPRequestHandler):
    """Splunk Web on 8000: cval cookie -> login form -> session + CSRF cookies -> /splunkd/__raw."""
    last_form = None
    logins = 0

    def log_message(self, *a):
        pass

    def _cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def do_GET(self):
        if self.path == "/en-US/account/login":
            return self._reply(200, b"<html>login</html>", "text/html", ["cval=4242; Path=/"])
        self._reply(404, b"not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        cookies = self._cookies()
        if self.path == "/en-US/account/login":
            FakeSplunkWeb.logins += 1
            ok = (form.get("username") == ["alice"] and form.get("password") == ["s3cret"]
                  and form.get("cval") == ["4242"] and cookies.get("cval") == "4242")
            if not ok:
                return self._reply(401, json.dumps({"status": 1}).encode(), "application/json")
            return self._reply(200, json.dumps({"status": 0}).encode(), "application/json",
                               ["splunkd_8000=SESSION; Path=/", "splunkweb_csrf_token_8000=FORMKEY; Path=/"])
        if self.path == "/en-US/splunkd/__raw/services/search/jobs":
            if cookies.get("splunkd_8000") != "SESSION" or self.headers.get("X-Splunk-Form-Key") != "FORMKEY":
                return self._reply(401, json.dumps({"messages": [{"text": "not authenticated"}]}).encode(),
                                   "application/json")
            FakeSplunkWeb.last_form = form
            body = {"fields": [{"name": "_raw"}], "results": [{"_raw": "web line"}, {"_raw": "web line 2"}]}
            return self._reply(200, json.dumps(body).encode(), "application/json")
        self._reply(404, b"not found", "text/plain")

    def _reply(self, status, data, ctype, cookies=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(data)


def start(httpd):
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.splunk = start(ThreadingHTTPServer(("127.0.0.1", 0), FakeSplunk))
        cls.web = start(ThreadingHTTPServer(("127.0.0.1", 0), FakeSplunkWeb))
        cls.app = start(server.make_server("127.0.0.1", 0))
        cls.splunk_url = "http://127.0.0.1:%d" % cls.splunk.server_address[1]
        cls.web_url = "http://127.0.0.1:%d" % cls.web.server_address[1]
        cls.app_url = "http://127.0.0.1:%d" % cls.app.server_address[1]

    @classmethod
    def tearDownClass(cls):
        for s in (cls.splunk, cls.web, cls.app):
            s.shutdown()
            s.server_close()

    def post(self, payload, headers=None):
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        req = Request(self.app_url + "/api/splunk/search", data=json.dumps(payload).encode(), headers=h, method="POST")
        try:
            with urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except HTTPError as e:
            return e.code, json.loads(e.read())

    def payload(self, **kw):
        p = {"url": self.splunk_url, "username": "alice", "password": "s3cret",
             "query": 'source="/var/sg/log/pods/spl-banking-*log" earliest=-24h "ERROR"', "count": 50}
        p.update(kw)
        return p

    def test_search_ok(self):
        status, j = self.post(self.payload())
        self.assertEqual(status, 200)
        self.assertTrue(j["ok"])
        self.assertEqual(j["count"], 1)
        self.assertEqual(j["fields"], ["_raw", "_time", "source"])
        form = FakeSplunk.last_form
        self.assertEqual(form["search"], ['search source="/var/sg/log/pods/spl-banking-*log" earliest=-24h "ERROR"'])
        self.assertEqual(form["exec_mode"], ["oneshot"])
        self.assertEqual(form["output_mode"], ["json"])
        self.assertEqual(form["count"], ["50"])

    def test_count_no_limit_and_caps(self):
        for sent, expected in ((0, "0"), (-5, "0"), (99999, str(server.MAX_RESULTS)), ("x", "100")):
            status, j = self.post(self.payload(count=sent))
            self.assertEqual(status, 200, j)
            self.assertEqual(FakeSplunk.last_form["count"], [expected], sent)

    def test_bad_password(self):
        status, j = self.post(self.payload(password="wrong"))
        self.assertEqual(status, 401)
        self.assertIn("login failed", j["error"])
        self.assertNotIn("wrong", j["error"])

    def test_bad_url(self):
        status, j = self.post(self.payload(url="splunk:8089"))
        self.assertEqual(status, 400)

    def test_unreachable(self):
        status, j = self.post(self.payload(url="http://127.0.0.1:1"))
        self.assertEqual(status, 502)
        self.assertIn("Cannot reach Splunk", j["error"])

    def test_empty_query(self):
        status, j = self.post(self.payload(query="  "))
        self.assertEqual(status, 400)

    def test_other_origin_blocked(self):
        status, _ = self.post(self.payload(), {"Origin": "https://evil.example"})
        self.assertEqual(status, 403)

    def test_other_host_blocked(self):
        status, _ = self.post(self.payload(), {"Host": "evil.example:5190"})
        self.assertEqual(status, 403)

    def test_same_origin_allowed(self):
        status, _ = self.post(self.payload(), {"Origin": self.app_url})
        self.assertEqual(status, 200)

    # --- Splunk Web (8000) with username/password ---

    def test_web_search_ok(self):
        status, j = self.post(self.payload(mode="web", url=self.web_url))
        self.assertEqual(status, 200, j)
        self.assertEqual(j["count"], 2)
        self.assertEqual(j["fields"], ["_raw"])
        form = FakeSplunkWeb.last_form
        self.assertEqual(form["search"], ['search source="/var/sg/log/pods/spl-banking-*log" earliest=-24h "ERROR"'])
        self.assertEqual(form["exec_mode"], ["oneshot"])

    def test_web_url_with_locale_or_page(self):
        for url in (self.web_url + "/en-US", self.web_url + "/en-US/app/search/search?q=x"):
            status, j = self.post(self.payload(mode="web", url=url))
            self.assertEqual(status, 200, (url, j))

    def test_web_bad_password(self):
        status, j = self.post(self.payload(mode="web", url=self.web_url, password="wrong"))
        self.assertEqual(status, 401)
        self.assertIn("login failed", j["error"])
        self.assertNotIn("wrong", j["error"])

    def test_web_mode_on_rest_port(self):
        status, j = self.post(self.payload(mode="web", url=self.splunk_url))
        self.assertEqual(status, 502)
        self.assertIn("login page", j["error"])

    def test_requires_json(self):
        status, _ = self.post(self.payload(), {"Content-Type": "text/plain"})
        self.assertEqual(status, 415)


if __name__ == "__main__":
    unittest.main()
