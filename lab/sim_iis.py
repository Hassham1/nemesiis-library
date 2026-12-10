#!/usr/bin/env python3
"""
sim_iis.py — behavioral conformance simulator for CVE-2026-142748 (NemesIIS).

Simulates the DOCUMENTED real-IIS/ASP.NET response behaviors from the Searchlight
Cyber / VulnCheck research and the upstream PoC lab matrix, so our detection and
orchestration tooling can be validated without a Windows VM:

  vulnerable       in-box .NET 4.8 pre-patch: detailed errors leak the build,
                   crafted paths compile (chunked 200, body marker + X-NemesIIS header)
  header_only      same, but the body is rewritten in transit — only the header survives
  patched          December 2026 update: bare 11-byte "Bad Request" (400)
  patched_detailed same, but /a%22b.aspx still leaks the FIXED build (4.8.4813.0)
  targetframework  site declares targetFramework -> 404 on every crafted name
  csharp           defaultLanguage="c#" -> 500 after a compile-time delay (no marker)
  waf              front filter refuses the URL shape -> 403
  cloud400         cloud front end -> 400 with an empty body
  httpsys          http.sys -> 400 "Bad Request - Invalid URL"

This does NOT run ASP.NET. It proves our tooling handles each documented server
behavior correctly; proving the real server behaves this way is upstream's lab
evidence plus your own Windows-VM run (see docs/validation-checklist.md).
"""

import http.server
import os
import re
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pocs"))
import nemesiis_poc as nemesiis  # noqa: E402

KNOWN_WINSXS = set(nemesiis.WINSXS_DIRS)
NONCE_RE = re.compile(r"%E2%80%9CX-NemesIIS%E2%80%9D\)=%E2%80%9C([0-9a-f]{8})%E2%80%9D")
WINSXS_RE = re.compile(r"/Windows/WinSxS/([^/]+)/default\.aspx")
HOME = (b"<html><head><title>Home</title></head><body>"
        b"<input name='__VIEWSTATE' value='x' /><img src='/assets/logo.png'>"
        b"<link href='/assets/style.css' rel='stylesheet'></body>")


class SimHandler(http.server.BaseHTTPRequestHandler):
    mode = "vulnerable"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    # ---------------------------------------------------------- send helpers
    def _send(self, code, body=b"", headers=None, chunked=False):
        self.send_response_only(code)
        hdrs = {"Server": "Microsoft-IIS/10.0", "Connection": "close"}
        if headers:
            hdrs.update(headers)
        if chunked:
            hdrs["Transfer-Encoding"] = "chunked"
        else:
            hdrs["Content-Length"] = str(len(body))
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command == "HEAD":
            self.close_connection = True
            return
        if chunked:
            chunks = [body[i:i + 400] for i in range(0, len(body), 400)] or [b""]
            for c in chunks:
                self.wfile.write(f"{len(c):x}\r\n".encode() + c + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(body)
        self.close_connection = True

    def do_HEAD(self):
        self._route()

    def do_GET(self):
        self._route()

    # -------------------------------------------------------------- routing
    def _route(self):
        p = self.path
        m = self.mode

        if p == "/":
            return self._send(200, HOME, {"X-AspNet-Version": "4.0.30319",
                                          "Accept-Ranges": "bytes"})

        # vehicle asset with multi-range support (range-request handling)
        if p.startswith("/assets/"):
            rng = self.headers.get("Range")
            if rng and "," in rng:                      # multi-range -> multipart 206
                b = b"--SIMB\r\nContent-Range: bytes 0-0/16384\r\n\r\nA\r\n" \
                    b"--SIMB\r\nContent-Range: bytes 5-9/16384\r\n\r\nABCDE\r\n--SIMB--\r\n"
                return self._send(206, b, {"Content-Type": "multipart/byteranges; boundary=SIMB"})
            return self._send(200, b"X" * 16384, {"Accept-Ranges": "bytes"})

        # 8.3 short-name wildcard probes (classic enumeration trick)
        if "*~1*" in p:
            if "zz9xq7" in p:                           # baseline: plain static 404
                return self._send(404, b"<html>404 not found</html>")
            if p.startswith("/WEB"):                    # candidate: ASP.NET handler delta
                return self._send(404, b"<html>Server Error in '/' Application. ASP.NET error page</html>",
                                  {"X-AspNet-Version": "4.0.30319"})
            return self._send(404, b"<html>404 not found</html>")

        # direct short name: IIS caches web.config, then rejects
        if re.match(r"/(WEB|MACHI|CONNE)~\d+\.CON", p, re.I):
            return self._send(404, b"<html>404 - The resource cannot be found.</html>")

        # detailed error page leaks the runtime build (patch triage)
        if p.startswith("/a%22b.aspx"):
            if m in ("vulnerable", "header_only"):
                return self._send(404, b"<html>Server Error in '/' Application.<hr>"
                                       b"ASP.NET Version:4.8.4805.0</html>")
            if m == "patched_detailed":
                return self._send(404, b"<html>Server Error in '/' Application.<hr>"
                                       b"ASP.NET Version:4.8.4813.0</html>")
            return self._send(404, b"<html>404 not found</html>")

        # the crafted NemesIIS path
        if p.startswith("/(X(A))/"):
            nm = nemesiis.WINSXS_DIRS
            wm = WINSXS_RE.search(p)
            if m == "patched" or m == "patched_detailed":
                return self._send(400, b"Bad Request")          # exactly 11 bytes
            if m == "cloud400":
                return self._send(400, b"")
            if m == "httpsys":
                return self._send(400, b"Bad Request - Invalid URL")
            if m == "waf":
                return self._send(403, b"<html>Forbidden</html>", {"Server": "cloudfront"})
            if m == "csharp":
                wm2 = WINSXS_RE.search(p)
                if wm2 and wm2.group(1) in nm[:3]:              # compile-time delay on first names
                    time.sleep(0.45)
                    return self._send(500, b"<html>Runtime Error</html>")
                return self._send(404, b"<html>404 not found</html>")
            if m == "targetframework":
                return self._send(404, b"<html>404 - The resource cannot be found.</html>")

            # vulnerable / header_only
            if not wm or wm.group(1) not in KNOWN_WINSXS:
                return self._send(404, b"<html>404 - The resource cannot be found.</html>")
            nmre = NONCE_RE.search(p)
            nonce = nmre.group(1) if nmre else "00000000"
            body = (b"<html>NEMESIIS-RCE:SIM-LAB-01</html>" if m == "vulnerable"
                    else b"<html>ok</html>")
            return self._send(200, body, {"X-NemesIIS": nonce}, chunked=True)

        return self._send(404, b"<html>404 not found</html>")


def make_server(port, mode):
    handler = type(f"Handler_{mode}_{port}", (SimHandler,), {"mode": mode})
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    ap_port = int(sys.argv[1]) if len(sys.argv) > 1 else 18100
    ap_mode = sys.argv[2] if len(sys.argv) > 2 else "vulnerable"
    make_server(ap_port, ap_mode)
    print(f"sim_iis {ap_mode} on 127.0.0.1:{ap_port}")
    threading.Event().wait()
