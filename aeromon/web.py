"""Tiny JSON API + static dashboard on http.server."""
import json
import logging
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

STATIC = os.path.join(os.path.dirname(__file__), "static")
log = logging.getLogger("aeromon.web")


def make_handler(store, poll_now):
    class H(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            log.debug(fmt, *args)

        def _json(self, obj, code=200):
            body = json.dumps(obj, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            p = u.path
            try:
                if p in ("/", "/index.html"):
                    with open(os.path.join(STATIC, "index.html"), "rb") as f:
                        body = f.read()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif p == "/api/summary":
                    self._json(store.summary())
                elif p == "/api/clients":
                    self._json(store.clients(float(q.get("offline_hours", 24))))
                elif p.startswith("/api/client/"):
                    self._json(store.client_history(p.rsplit("/", 1)[1], float(q.get("hours", 24))))
                elif p == "/api/radios":
                    self._json(store.ap_history(float(q.get("hours", 24))))
                elif p == "/api/neighbors":
                    self._json(store.neighbors(float(q.get("hours", 1))))
                elif p == "/api/heatmap":
                    metric = q.get("metric", "util")
                    if metric not in list(store.HEAT) + ["weak", "snr"]:
                        return self._json({"error": "unknown metric"}, 400)
                    self._json(store.heatmap(metric, q.get("ap") or None, q.get("radio") or None,
                                             float(q.get("days", 7))))
                elif p == "/api/annotations":
                    self._json(store.annotations(float(q.get("hours", 24 * 30))))
                elif p.startswith("/api/compare/"):
                    self._json(store.compare(int(p.rsplit("/", 1)[1]), float(q.get("hours", 24))))
                elif p == "/api/channels":
                    self._json(store.channel_scores(float(q.get("hours", 24))))
                elif p == "/api/util":
                    self._json(store.util_history(float(q.get("hours", 24))))
                elif p == "/api/events":
                    types = q.get("types")
                    self._json(store.events(int(q.get("limit", 300)), types.split(",") if types else None))
                elif p == "/api/syslog":
                    self._json(store.syslog(int(q.get("limit", 300)), q.get("q", "")))
                else:
                    self._json({"error": "not found"}, 404)
            except Exception as e:
                log.exception("request failed")
                self._json({"error": str(e)}, 500)

        def do_POST(self):
            u = urlparse(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(n) or b"{}")
            if u.path == "/api/alias":
                store.set_alias(data["mac"], data.get("alias", "").strip())
                self._json({"ok": True})
            elif u.path == "/api/annotations":
                text = (data.get("text") or "").strip()
                if not text:
                    return self._json({"error": "text required"}, 400)
                self._json({"id": store.add_annotation(text[:500], data.get("ap_ip"), data.get("ts"))})
            elif u.path == "/api/annotations/delete":
                store.delete_annotation(int(data["id"]))
                self._json({"ok": True})
            elif u.path == "/api/poll":
                threading.Thread(target=poll_now, daemon=True).start()
                self._json({"ok": True})
            else:
                self._json({"error": "not found"}, 404)

    return H


def serve(store, poll_now, host, port):
    srv = ThreadingHTTPServer((host, port), make_handler(store, poll_now))
    log.info("dashboard on http://%s:%s", "localhost" if host in ("0.0.0.0", "") else host, port)
    srv.serve_forever()
