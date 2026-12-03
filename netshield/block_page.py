"""Lightweight HTTP server serving a custom 'Blocked by NetShield DNS' landing page.

Maps to DCCN Lab Experiment 16 (Application-Layer HTTP Service).
"""

from __future__ import annotations

import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _NetShieldHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _make_handler(dashboard_url: str) -> type[BaseHTTPRequestHandler]:
    class BlockPageHandler(BaseHTTPRequestHandler):
        def _send_block_page(self, head_only: bool = False) -> None:
            requested_host = html.escape(self.headers.get("Host", "blocked-domain"))
            requested_path = html.escape(self.path or "/")
            client_ip = html.escape(self.client_address[0] if self.client_address else "unknown")

            body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Blocked by NetShield DNS</title>
  <style>
    :root {{
      --ns-bg: #0f172a;
      --ns-surface: #1e293b;
      --ns-border: #334155;
      --ns-text: #f1f5f9;
      --ns-muted: #cbd5e1;
      --ns-accent: #38bdf8;
      --ns-btn: #0369a1;
      --ns-btn-hover: #075985;
    }}
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      background: var(--ns-bg); color: var(--ns-text);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 1rem; line-height: 1.5; padding: 1.5rem;
    }}
    main {{ width: 100%; max-width: 32.5rem; }}
    .card {{
      width: 100%; box-sizing: border-box; background: var(--ns-surface); border: 1px solid var(--ns-border);
      border-radius: 1rem; padding: 2rem; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
      text-align: center;
    }}
    h1 {{
      margin: 0 0 0.5rem; font-size: 1.5rem; line-height: 1.25;
      letter-spacing: -0.015em; color: #f8fafc; text-wrap: balance;
    }}
    p {{ color: var(--ns-muted); font-size: 0.9375rem; line-height: 1.625; text-wrap: pretty; }}
    .meta {{
      margin: 1.25rem 0; padding: 0.875rem; border-radius: 0.625rem; background: var(--ns-bg);
      border: 1px solid rgba(244, 63, 94, 0.4); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-variant-numeric: tabular-nums; font-size: 0.8125rem; line-height: 1.6;
      color: #fda4af; overflow-wrap: anywhere;
    }}
    a.btn {{
      display: inline-flex; align-items: center; justify-content: center; min-height: 44px;
      margin-top: 0.5rem; padding: 0.625rem 1.25rem; border-radius: 0.625rem;
      background: var(--ns-btn); color: #ffffff; text-decoration: none; font-size: 0.875rem; font-weight: 600;
      transition: background-color 150ms ease;
    }}
    a.btn:hover {{ background: var(--ns-btn-hover); }}
    a.btn:focus-visible {{ outline: 2px solid var(--ns-accent); outline-offset: 3px; }}
  </style>
</head>
<body>
  <main>
    <div class="card">
      <h1>Blocked by NetShield DNS</h1>
      <p>Access to this domain was intercepted by your local network policy controller.</p>
      <div class="meta">
        Host: {requested_host}<br/>
        Path: {requested_path}<br/>
        Client IP: {client_ip}
      </div>
      <p>Need temporary access? Whitelist this domain or adjust your device policy in the NetShield console.</p>
      <a class="btn" href="{html.escape(dashboard_url)}">Open NetShield Dashboard</a>
    </div>
  </main>
</body>
</html>""".encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def do_GET(self) -> None:
            self._send_block_page(head_only=False)

        def do_HEAD(self) -> None:
            self._send_block_page(head_only=True)

        def do_POST(self) -> None:
            self._send_block_page(head_only=False)

        def log_message(self, format: str, *args: object) -> None:
            return

    return BlockPageHandler


class BlockPageServer:
    """Optional HTTP block-page server that skips gracefully if port 80 is busy/unprivileged."""

    def __init__(self, host: str = "0.0.0.0", port: int = 80, dashboard_url: str = "http://localhost:8080") -> None:
        self.host = host
        self.port = port
        self.dashboard_url = dashboard_url
        self._server: _NetShieldHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.active: bool = False

    def start(self) -> bool:
        try:
            self._server = _NetShieldHTTPServer(
                (self.host, self.port), _make_handler(self.dashboard_url)
            )
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name="http-block-page",
                daemon=True,
            )
            self._thread.start()
            self.active = True
            print(f"[NetShield] HTTP Block Page active on http://{self.host}:{self.port}")
            return True
        except (PermissionError, OSError) as exc:
            self._server = None
            self.active = False
            print(
                f"[NetShield][WARN] Skipping HTTP Block Page on port {self.port} ({exc}). "
                "DNS sinkholing (0.0.0.0) and Web Dashboard continue normally."
            )
            return False

    def stop(self) -> None:
        self.active = False
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                pass
            self._server = None
