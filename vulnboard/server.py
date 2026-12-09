# SPDX-FileCopyrightText: 2026 Stepan Prikazchikov
# SPDX-License-Identifier: AGPL-3.0-only
#
# Copyright (C) 2026 Stepan Prikazchikov
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, version 3 of the License.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""Localhost-only HTTP server and JSON API for vulnboard (stdlib only).

- Loopback bind only + strict HTTP ``Host`` check against DNS rebinding.
- Per-run random token auth via ``Authorization: Bearer <token>`` (stored by UI
  in port-scoped ``sessionStorage`` from ``#token=...`` fragment — no cookies
  leaking across ports, no token in HTTP request logs).
- Explicit allowlist for static assets (no path traversal) + strict CSP.
- CSRF checks on ``POST /api/scan`` (``X-Vulnboard-Request``, ``Origin``, ``Sec-Fetch-Site``).
"""

from __future__ import annotations

import json
import secrets
import socket
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .scanner import ScanCoordinator

MAX_POST_BYTES = 4096

CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)

STATIC_ROUTES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


class VulnboardHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        addr: tuple[str, int],
        coordinator: ScanCoordinator,
        static_dir: Path,
        quiet: bool = False,
        auth_token: str | None = None,
    ) -> None:
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        self.coordinator = coordinator
        self.static_dir = static_dir
        self.quiet = quiet
        self.auth_token = auth_token or secrets.token_urlsafe(24)
        super().__init__(addr, VulnboardRequestHandler)


class VulnboardRequestHandler(BaseHTTPRequestHandler):
    server: VulnboardHTTPServer  # type: ignore[assignment]

    def log_message(self, fmt: str, *args: Any) -> None:
        if not self.server.quiet:
            super().log_message(fmt, *args)

    def _send(self, body: bytes, content_type: str, status: int = HTTPStatus.OK, no_store: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
        self._send(json.dumps(payload, ensure_ascii=True).encode("ascii"), "application/json; charset=utf-8", status, True)

    def _verify_host(self) -> tuple[bool, str]:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False, "Missing or duplicate Host header"
        host = hosts[0].strip().lower()
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
        if port == 80:
            allowed.update({"127.0.0.1", "localhost", "[::1]"})
        return (True, "") if host in allowed else (False, f"Disallowed Host header: {host}")

    def _is_authenticated(self) -> bool:
        auth = self.headers.get("Authorization", "").strip()
        if not auth.startswith("Bearer "):
            return False
        provided = auth[7:].strip()
        return secrets.compare_digest(
            provided.encode("utf-8"),
            self.server.auth_token.encode("utf-8"),
        )

    def _verify_csrf(self) -> tuple[bool, str]:
        if self.headers.get("X-Vulnboard-Request") != "1":
            return False, "Missing X-Vulnboard-Request header"
        sec_fetch = self.headers.get("Sec-Fetch-Site", "").strip().lower()
        if sec_fetch and sec_fetch not in ("same-origin", "none"):
            return False, f"Cross-site request blocked ({sec_fetch})"
        origin = self.headers.get("Origin", "").strip()
        if origin:
            p = urlparse(origin)
            bind_host, bind_port = self.server.server_address[:2]
            if p.scheme != "http" or (p.hostname or "") not in {"127.0.0.1", "localhost", "::1", str(bind_host)} or p.port != bind_port:
                return False, f"Disallowed Origin: {origin}"
        return True, ""

    def do_GET(self) -> None:  # noqa: N802
        ok, err = self._verify_host()
        if not ok:
            return self._send_json({"error": err}, HTTPStatus.FORBIDDEN)

        path = urlparse(self.path).path

        if path in STATIC_ROUTES:
            fname, ctype = STATIC_ROUTES[path]
            fpath = self.server.static_dir / fname
            if not fpath.is_file():
                return self._send_json({"error": "Asset not found"}, HTTPStatus.NOT_FOUND)
            return self._send(fpath.read_bytes(), ctype)

        if path in ("/api/report", "/api/status"):
            if not self._is_authenticated():
                return self._send_json(
                    {"error": "Требуется авторизация: откройте ссылку с #token=... из терминала."},
                    HTTPStatus.UNAUTHORIZED,
                )
            if path == "/api/report":
                return self._send_json(self.server.coordinator.get_report())
            return self._send_json(self.server.coordinator.get_status())

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        ok, err = self._verify_host()
        if not ok:
            return self._send_json({"error": err}, HTTPStatus.FORBIDDEN)
        if urlparse(self.path).path != "/api/scan":
            return self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
        if not self._is_authenticated():
            return self._send_json(
                {"error": "Требуется авторизация: откройте ссылку с #token=... из терминала."},
                HTTPStatus.UNAUTHORIZED,
            )
        ok, err = self._verify_csrf()
        if not ok:
            return self._send_json({"error": err}, HTTPStatus.FORBIDDEN)

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._send_json({"error": "Invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
        if not (0 <= length <= MAX_POST_BYTES):
            return self._send_json({"error": "Request body too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)

        server_id = None
        if length > 0:
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(body, dict):
                    raise ValueError("JSON object expected")
                if body.get("server_id") is not None:
                    if not isinstance(body["server_id"], str) or not body["server_id"].strip():
                        raise ValueError("Invalid server_id")
                    server_id = body["server_id"].strip()
            except (UnicodeDecodeError, ValueError) as exc:
                return self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

        started, msg = self.server.coordinator.start_scan(server_id=server_id)
        if not started:
            return self._send_json({"error": msg}, HTTPStatus.CONFLICT)
        self._send_json({"ok": True, "status": self.server.coordinator.get_status()}, HTTPStatus.ACCEPTED)


def create_server(
    host: str,
    port: int,
    coordinator: ScanCoordinator,
    static_dir: Path,
    quiet: bool = False,
    auth_token: str | None = None,
) -> VulnboardHTTPServer:
    return VulnboardHTTPServer((host, port), coordinator, static_dir, quiet=quiet, auth_token=auth_token)
