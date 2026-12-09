#!/usr/bin/env python3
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
"""vulnboard — local agentless SSH vulnerability dashboard powered by Trivy."""

from __future__ import annotations

import argparse
import sys
import unicodedata
from pathlib import Path

from vulnboard.config import ConfigError, load_config
from vulnboard.scanner import ScanCoordinator
from vulnboard.server import create_server

ROOT_DIR = Path(__file__).resolve().parent


def escape_for_terminal(text: str, max_len: int | None = 300, keep_tail: bool = False) -> str:
    """Render backslashes and control/format/line-sep chars visibly and mark truncation."""
    parts: list[str] = []
    for ch in text:
        if ch == "\\":
            parts.append("\\\\")
        elif ch == "\n":
            parts.append("\\n")
        elif ch == "\r":
            parts.append("\\r")
        elif ch == "\t":
            parts.append("\\t")
        elif unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            code = ord(ch)
            if code < 0x100:
                parts.append(f"\\x{code:02x}")
            elif code < 0x10000:
                parts.append(f"\\u{code:04x}")
            else:
                parts.append(f"\\U{code:08x}")
        else:
            parts.append(ch)
    escaped = "".join(parts)
    if max_len is None or len(escaped) <= max_len:
        return escaped
    if keep_tail:
        marker = " ... [truncated] ... "
        avail = max(0, max_len - len(marker))
        head = avail * 2 // 5
        tail = avail - head
        return escaped[:head] + marker + (escaped[-tail:] if tail else "")
    marker = " ... [truncated]"
    return escaped[: max(0, max_len - len(marker))] + marker


def _print_cli_summary(report: dict) -> None:
    s = report.get("summary", {})
    ign_total = s.get("ignored_total", 0)
    ign_summary = f" | Скрыто: {ign_total}" if ign_total else ""
    kern_total = s.get("servers_kernel_update", 0)
    kern_summary = f", обновить ядро: {kern_total}" if kern_total else ""
    print(
        f"\nvulnboard scan ({report.get('generated_at', '')})\n"
        f"  Серверы: {s.get('servers_ok', 0)}/{s.get('servers_total', 0)} OK "
        f"(ошибки: {s.get('servers_error', 0)}, ребут: {s.get('servers_reboot', 0)}{kern_summary})\n"
        f"  Эксплойты (KEV): {s.get('kev_total', 0)} | "
        f"Обновить: {s.get('actionable_packages_total', 0)} пак. ({s.get('actionable_total', 0)} CVE, CRITICAL: {s.get('actionable_critical', 0)}) | "
        f"Удалить ненужные: {s.get('obsolete_garbage_packages_total', 0)} пак. | "
        f"Вне репо (вручную): {s.get('obsolete_manual_packages_total', 0)} пак. | "
        f"Нет патча: {s.get('watch_total', 0)} | Фон: {s.get('backlog_total', 0)}{ign_summary}\n"
    )
    for warn in report.get("warnings") or []:
        print(f"  [WARN] {escape_for_terminal(str(warn), 400, keep_tail=True)}")
    if report.get("warnings"):
        print()
    for srv in report.get("servers", []):
        name = escape_for_terminal(str(srv.get("name", "?")), 80)
        if srv.get("status") != "ok":
            err = escape_for_terminal(str(srv.get("error", "unknown error")), 300, keep_tail=True)
            print(f"  [ERR] {name}: {err}")
            continue
        c = srv.get("counts", {})
        os_name = escape_for_terminal(str(srv.get("os", {}).get("pretty_name", "?")), 128)
        reboot = " [REBOOT]" if srv.get("os", {}).get("reboot_required") == "yes" else ""
        k_act = c.get("kernel_actionable", 0)
        k_unf = c.get("kernel_unfixed_important", 0)
        if c.get("kernel_updates", 0) > 0:
            k_upd = f" [ЯДРО: {k_act} CVE]" if k_act else " [ЯДРО УСТАРЕЛО]"
        elif k_unf > 0:
            k_upd = f" [ЯДРО БЕЗ ПАТЧА: {k_unf}]"
        else:
            k_upd = ""
        ignored = c.get("ignored", 0)
        ign_str = f" игнор={ignored}" if ignored else ""
        print(
            f"  [OK]  {name} ({os_name}){reboot}{k_upd}: "
            f"KEV={c.get('kev', 0)} обновить={c.get('actionable_packages', 0)} пак. "
            f"({c.get('actionable', 0)} CVE) удалить={c.get('obsolete_garbage_packages', 0)} пак. "
            f"вне_репо_вручную={c.get('obsolete_manual_packages', 0)} пак. "
            f"нет_патча={c.get('watch', 0)}{ign_str}"
        )
        cmd = escape_for_terminal(
            str(srv.get("remediation", {}).get("high_cmd") or srv.get("remediation", {}).get("all_cmd") or ""),
            max_len=None,
        )
        if cmd:
            print(f"        -> {cmd}")
        k_cmd = escape_for_terminal(
            str(srv.get("remediation", {}).get("kernel_cmd") or ""),
            max_len=None,
        )
        if k_cmd:
            print(f"        -> [обновить ядро] {k_cmd}")
        k_kev_ids = srv.get("kernel_cves", {}).get("kev_ids") or []
        if k_kev_ids:
            k_kev_txt = escape_for_terminal(", ".join(str(x) for x in k_kev_ids), max_len=240)
            print(f"        -> [KEV ядра] {k_kev_txt}")
        obs_cmd = escape_for_terminal(
            str(srv.get("remediation", {}).get("obsolete_check_cmd") or ""),
            max_len=None,
        )
        if obs_cmd:
            print(f"        -> [удалить ненужные, симуляция] {obs_cmd}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vulnboard", description="Local SSH CVE dashboard.")
    parser.add_argument("-c", "--config", type=Path, default=ROOT_DIR / "servers.toml")
    parser.add_argument("--data-dir", type=Path, default=ROOT_DIR / "data")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--scan-once", action="store_true", help="Run one CLI scan and exit")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    try:
        settings, servers = load_config(args.config)
    except ConfigError as exc:
        print(f"Config error: {escape_for_terminal(str(exc), max_len=500)}", file=sys.stderr)
        return 2

    port = args.port if args.port is not None else settings.bind_port
    if not (1 <= port <= 65535):
        print(f"Invalid port: {port}", file=sys.stderr)
        return 2

    coord = ScanCoordinator(settings=settings, servers=servers, data_dir=args.data_dir)
    if args.scan_once:
        try:
            report = coord.run_blocking_scan()
            _print_cli_summary(report)
        except RuntimeError as exc:
            print(
                f"Scan error: {escape_for_terminal(str(exc), max_len=1000, keep_tail=True)}",
                file=sys.stderr,
            )
            return 1
        return 1 if report.get("summary", {}).get("servers_error", 0) > 0 else 0

    srv = create_server(settings.bind_host, port, coord, ROOT_DIR / "static")
    host_str = f"[{settings.bind_host}]" if ":" in settings.bind_host else settings.bind_host
    url = f"http://{host_str}:{port}/#token={srv.auth_token}"
    print(f"vulnboard listening on {url}\nPress Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping vulnboard...")
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
