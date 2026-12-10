"""OAOZline - local web tool.

Standard library only (Python 3.7+). Run:  python server.py [--port 5190]
Then open http://127.0.0.1:5190/

The page talks to this server; for "Run in Splunk" (Splunk Web 8000 or REST API 8089)
the server makes the call, because a browser cannot (CORS, self-signed certs).
Passwords are used for the one request and never stored or logged.
"""
import argparse
import base64
import json
import mimetypes
import os
import re
import socket
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from http.cookiejar import CookieJar
from urllib.request import HTTPCookieProcessor, HTTPSHandler, ProxyHandler, Request, build_opener

APP_NAME = "OAOZline"
VERSION = "0.2.0"
PUBLIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")
MAX_BODY = 1000000
MAX_RESULTS = 10000
SPLUNK_TIMEOUT = 120  # seconds


class SplunkError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, message)
        self.status = status
        self.message = message


def splunk_messages(raw):
    """Pull readable messages out of a Splunk error body (JSON or XML)."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    try:
        data = json.loads(text)
        msgs = [m.get("text", "") for m in data.get("messages", []) if m.get("text")]
        if msgs:
            return "; ".join(msgs)
    except ValueError:
        pass
    msgs = re.findall(r"<msg[^>]*>(.*?)</msg>", text, re.S)
    if msgs:
        return "; ".join(m.strip() for m in msgs)
    return text.strip()[:300]


LOCALE_RE = re.compile(r"/[a-z]{2}-[A-Z]{2}$")


def _clean_base(base_url, example):
    base = (base_url or "").strip().rstrip("/")
    cut = base.find("/app/")
    if cut != -1:  # a full Splunk page URL was pasted
        base = base[:cut]
    parsed = urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SplunkError(400, "Splunk URL must start with https:// (or http://) and include a host, "
                               "e.g. " + example)
    return base


def _search_form(query, count):
    query = (query or "").strip()
    if not query:
        raise SplunkError(400, "The query is empty: select at least one country.")
    if not query.startswith("|") and not query.lower().startswith("search "):
        query = "search " + query
    try:
        count = int(count)
        # 0 = no limit: Splunk returns every result (up to its own server-side cap).
        count = 0 if count <= 0 else min(count, MAX_RESULTS)
    except (TypeError, ValueError):
        count = 100
    form = {"search": query, "exec_mode": "oneshot", "output_mode": "json", "count": count}
    return query, urlencode(form).encode("utf-8")


def _opener(verify_tls, cookies=None):
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    # Splunk is normally on the internal network: connect directly, not via a proxy.
    handlers = [ProxyHandler({}), HTTPSHandler(context=ctx)]
    if cookies is not None:
        handlers.append(HTTPCookieProcessor(cookies))
    return build_opener(*handlers)


def _open(opener, req, base, port_hint):
    """Send a request and turn network/TLS problems into readable SplunkErrors.
    HTTPError is passed through for the caller to interpret."""
    req.add_header("User-Agent", APP_NAME + "/" + VERSION)
    try:
        with opener.open(req, timeout=SPLUNK_TIMEOUT) as resp:
            return resp.read()
    except HTTPError:
        raise
    except URLError as e:
        reason = e.reason
        if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(reason):
            raise SplunkError(502, "Splunk's certificate could not be verified (often a self-signed "
                                   "certificate). Tick \"Accept a self-signed certificate\" if you trust this server.")
        if isinstance(reason, ssl.SSLError):
            raise SplunkError(502, "TLS error talking to Splunk: %s. Check http:// vs https:// and the port (%s)."
                              % (reason, port_hint))
        if isinstance(reason, socket.timeout):
            raise SplunkError(504, "Splunk did not answer within %d seconds." % SPLUNK_TIMEOUT)
        raise SplunkError(502, "Cannot reach Splunk at %s: %s" % (base, reason))
    except socket.timeout:
        raise SplunkError(504, "Splunk did not answer within %d seconds." % SPLUNK_TIMEOUT)
    except ssl.SSLError as e:
        raise SplunkError(502, "TLS error talking to Splunk: %s" % e)


def _search_error(e):
    detail = splunk_messages(e.read())
    if e.code == 401:
        return SplunkError(401, "Splunk login failed: check the username and password." +
                           (" (" + detail + ")" if detail else ""))
    return SplunkError(502, "Splunk returned HTTP %d. %s" % (e.code, detail))


def _parse_results(raw, query, not_json_hint):
    try:
        data = json.loads(raw.decode("utf-8", "replace") or "{}")
    except ValueError:
        raise SplunkError(502, "Splunk's reply was not JSON. " + not_json_hint)
    if not isinstance(data, dict):
        raise SplunkError(502, "Splunk's reply was not a search result. " + not_json_hint)
    results = data.get("results") or []
    fields = [f.get("name") if isinstance(f, dict) else str(f) for f in (data.get("fields") or [])]
    if not fields and results:
        seen = []
        for row in results:
            for k in row:
                if k not in seen:
                    seen.append(k)
        fields = seen
    messages = [m.get("text", "") for m in (data.get("messages") or []) if isinstance(m, dict) and m.get("text")]
    return {"ok": True, "query": query, "count": len(results), "fields": fields,
            "results": results, "messages": messages}


def splunk_search(base_url, username, password, query, count=100, verify_tls=True):
    """REST API (port 8089): oneshot search with HTTP basic auth."""
    base = _clean_base(base_url, "https://splunk.example.com:8089")
    query, body = _search_form(query, count)
    req = Request(base + "/services/search/jobs", data=body, method="POST")
    token = base64.b64encode(("%s:%s" % (username or "", password or "")).encode("utf-8")).decode("ascii")
    req.add_header("Authorization", "Basic " + token)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        raw = _open(_opener(verify_tls), req, base, "8089")
    except HTTPError as e:
        raise _search_error(e)
    return _parse_results(raw, query, "Is the URL the REST port (8089), not Splunk Web (8000)?")


def _web_root(base):
    """Splunk Web root including the locale, e.g. https://host:8000/en-US."""
    return base if LOCALE_RE.search(urlparse(base).path) else base + "/en-US"


def _cookie(jar, prefix):
    for c in jar:
        if c.name.startswith(prefix):
            return c.value
    return None


def splunk_web_search(base_url, username, password, query, count=100, verify_tls=True):
    """Splunk Web (port 8000): log in like the login page, then run the search
    through Splunk Web's REST passthrough (/splunkd/__raw), so port 8089 is not needed."""
    base = _clean_base(base_url, "https://splunk.example.com:8000")
    root = _web_root(base)
    query, body = _search_form(query, count)
    jar = CookieJar()
    opener = _opener(verify_tls, jar)

    # 1. The login page sets a "cval" cookie that must be sent back with the login form.
    try:
        _open(opener, Request(root + "/account/login"), base, "8000")
    except HTTPError as e:
        if e.code == 404:
            raise SplunkError(502, "No Splunk Web login page at %s/account/login. Is this the Splunk Web URL (port 8000)?" % root)
        raise SplunkError(502, "Splunk Web login page returned HTTP %d." % e.code)
    cval = _cookie(jar, "cval")

    # 2. Log in.
    form = {"username": username or "", "password": password or "", "return_to": urlparse(root).path + "/",
            "set_has_logged_in": "false"}
    if cval:
        form["cval"] = cval
    req = Request(root + "/account/login", data=urlencode(form).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("X-Requested-With", "XMLHttpRequest")
    try:
        _open(opener, req, base, "8000")
    except HTTPError as e:
        if e.code in (400, 401, 403):
            raise SplunkError(401, "Splunk Web login failed: check the username and password.")
        raise SplunkError(502, "Splunk Web login returned HTTP %d." % e.code)
    form_key = _cookie(jar, "splunkweb_csrf_token_")
    if not _cookie(jar, "splunkd_") or not form_key:
        raise SplunkError(401, "Splunk Web login failed: check the username and password. "
                               "(Single sign-on / SAML logins can't be used here.)")

    # 3. Search through the passthrough; the CSRF form key goes in a header.
    req = Request(root + "/splunkd/__raw/services/search/jobs", data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("X-Requested-With", "XMLHttpRequest")
    req.add_header("X-Splunk-Form-Key", form_key)
    try:
        raw = _open(opener, req, base, "8000")
    except HTTPError as e:
        raise _search_error(e)
    return _parse_results(raw, query, "Is this the Splunk Web URL (port 8000)?")


class Handler(BaseHTTPRequestHandler):
    server_version = APP_NAME + "/" + VERSION

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))

    def _send(self, status, body, content_type):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj), "application/json; charset=utf-8")

    def _same_origin(self):
        """Only this page may call the API: blocks other websites and DNS rebinding."""
        host = self.headers.get("Host", "")
        hostname = urlparse("//" + host).hostname or ""
        if hostname not in getattr(self.server, "allowed_hosts", ("127.0.0.1", "localhost", "::1")):
            return False
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != host:
            return False
        return True

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            return self._json(200, {"ok": True, "app": APP_NAME, "version": VERSION})
        if path == "/":
            path = "/index.html"
        # Serve static files from public/ only; block path traversal.
        full = os.path.normpath(os.path.join(PUBLIC_DIR, path.lstrip("/")))
        if not full.startswith(PUBLIC_DIR + os.sep) or not os.path.isfile(full):
            return self._json(404, {"ok": False, "error": "not found"})
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        with open(full, "rb") as f:
            self._send(200, f.read(), ctype)

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/api/splunk/search":
            return self._json(404, {"ok": False, "error": "not found"})
        if not self._same_origin():
            return self._json(403, {"ok": False, "error": "forbidden"})
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._json(415, {"ok": False, "error": "send JSON"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._json(413, {"ok": False, "error": "body too large"})
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._json(400, {"ok": False, "error": "invalid JSON"})
        if not isinstance(payload, dict):
            return self._json(400, {"ok": False, "error": "invalid JSON"})
        search = splunk_web_search if payload.get("mode") == "web" else splunk_search
        try:
            result = search(
                payload.get("url"), payload.get("username"), payload.get("password"),
                payload.get("query"), payload.get("count", 100),
                verify_tls=not payload.get("insecure", False))
        except SplunkError as e:
            return self._json(e.status, {"ok": False, "error": e.message})
        return self._json(200, result)


def make_server(host, port):
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.allowed_hosts = ("127.0.0.1", "localhost", "::1", host)
    return httpd


def main():
    ap = argparse.ArgumentParser(description=APP_NAME + " local web tool")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5190)
    args = ap.parse_args()
    httpd = make_server(args.host, args.port)
    print("%s %s running at http://%s:%d/  (Ctrl+C to stop)" % (APP_NAME, VERSION, args.host, args.port))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
