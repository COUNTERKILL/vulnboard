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
"""Standard-library unit and integration tests for vulnboard."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from vulnboard.config import (
    ConfigError,
    IgnoreRule,
    ServerConfig,
    Settings,
    _HOST_RE,
    _NAME_RE,
    _USER_RE,
    load_config,
)
from vulnboard.scanner import (
    CISA_KEV_URLS,
    ScanCoordinator,
    _clean_docker_env,
    _read_dpkg_installed_packages,
    _rewrite_running_kernel_dpkg_source,
    _safe_url,
    _stage_ephemeral_trivy_db,
    _write_private_file,
    build_trivy_db_argv,
    build_trivy_scan_argv,
    build_upgrade_command,
    load_cisa_kev,
    triage_trivy_report,
)
from vulnboard.server import create_server
from vulnboard.ssh_collect import (
    HostProbe,
    SSHCollectError,
    _run_ssh_bounded,
    build_ssh_argv,
    parse_probe_output,
)

# Load entrypoint helper escape_for_terminal cleanly for unit tests
import importlib.util

_ENTRY_SPEC = importlib.util.spec_from_file_location("vulnboard_cli", Path(__file__).resolve().parent.parent / "vulnboard.py")
assert _ENTRY_SPEC is not None and _ENTRY_SPEC.loader is not None
_ENTRY_MOD = importlib.util.module_from_spec(_ENTRY_SPEC)
_ENTRY_SPEC.loader.exec_module(_ENTRY_MOD)
escape_for_terminal = _ENTRY_MOD.escape_for_terminal
_print_cli_summary = _ENTRY_MOD._print_cli_summary

ROOT_DIR = Path(__file__).resolve().parent.parent


class ConfigTests(unittest.TestCase):
    def _write_cfg(self, tmp: Path, content: str) -> Path:
        p = tmp / "servers.toml"
        p.write_text(content, encoding="utf-8")
        return p

    def test_valid_config_loads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_cfg(
                Path(td),
                """
[settings]
bind_host = "127.0.0.1"
bind_port = 8765
strict_host_key_checking = "accept-new"
trivy_image = "aquasec/trivy:0.77.0"

[[servers]]
name = "web-1"
host = "web-1.internal"
tags = ["prod", "web"]

[[servers]]
name = "БД основная"
host = "2001:db8::1"
user = "vulnscan"
port = 2222

[[servers]]
host = "2001:db8::2"
""",
            )
            settings, servers = load_config(p)
            self.assertEqual(settings.bind_host, "127.0.0.1")
            self.assertEqual(settings.strict_host_key_checking, "accept-new")
            self.assertEqual(len(servers), 3)
            self.assertEqual(servers[1].name, "БД основная")
            self.assertEqual(servers[1].port, 2222)
            self.assertEqual(servers[1].user, "vulnscan")
            self.assertEqual(servers[2].name, "2001:db8::2")
            # Valid IPv6 link-local with interface zone is accepted (with and without explicit name)
            p_ll = self._write_cfg(
                Path(td),
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n'
                '[[servers]]\nname = "ll"\nhost = "fe80::1%eth0"\n'
                '[[servers]]\nhost = "fe80::2%eth0"\n',
            )
            _, srvs_ll = load_config(p_ll)
            self.assertEqual(srvs_ll[0].host, "fe80::1%eth0")
            self.assertEqual(srvs_ll[1].name, "fe80::2%eth0")
            self.assertEqual(srvs_ll[1].host, "fe80::2%eth0")

    def test_rejects_non_loopback_bind(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_cfg(Path(td), '[settings]\nbind_host = "0.0.0.0"\n')
            with self.assertRaises(ConfigError):
                load_config(p)

    def test_rejects_strict_host_key_no(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_cfg(Path(td), '[settings]\nstrict_host_key_checking = "no"\n')
            with self.assertRaises(ConfigError):
                load_config(p)

    def test_rejects_ssh_option_injection_in_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_cfg(Path(td), '[[servers]]\nname = "bad"\nhost = "-oProxyCommand=id"\n')
            with self.assertRaises(ConfigError):
                load_config(p)

    def test_rejects_shell_chars_and_trailing_newline_in_host_and_user(self) -> None:
        self.assertIsNone(_HOST_RE.match("box\n"))
        self.assertIsNone(_USER_RE.match("root\n"))
        self.assertIsNone(_NAME_RE.match("web\n"))
        with tempfile.TemporaryDirectory() as td:
            for bad in (
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nname = "bad"\nhost = "box;id"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nname = "bad"\nhost = "fe80::1%eth0;id"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nname = "bad"\nhost = "127.0.0.1%eth0"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nname = "bad"\nhost = "fe80::1%"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nname = "bad"\nhost = "box"\nuser = "root;id"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nname = "bad"\nhost = "box\\nother"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nname = "bad"\nhost = "box"\nuser = "root\\nother"\n',
            ):
                p = self._write_cfg(Path(td), bad)
                with self.assertRaises(ConfigError):
                    load_config(p)

    def test_rejects_unpinned_and_floating_trivy_images(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for bad_cfg in (
                '[settings]\ntrivy_image = "-v /:/host"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:latest"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:canary"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:main"\n',
                '[settings]\ntrivy_image = "aquasec/trivy"\n',
                '[settings]\ntrivy_image = "aquasec/trivy@sha256:tooshort"\n',
                '[settings]\n',
            ):
                p = self._write_cfg(Path(td), bad_cfg)
                with self.assertRaises(ConfigError):
                    load_config(p)

            digest = "0" * 64
            p_ok = self._write_cfg(
                Path(td),
                f'[settings]\ntrivy_image = "aquasec/trivy@sha256:{digest}"\n',
            )
            settings, _ = load_config(p_ok)
            self.assertEqual(settings.trivy_image, f"aquasec/trivy@sha256:{digest}")

    def test_ignore_cves_config_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_cfg(
                Path(td),
                """
[settings]
trivy_image = "aquasec/trivy:0.77.0"
ignore_cves = ["cve-2026-123158", { id = "CVE-2026-123158", reason = "Debian glibc+PAM" }]

[[servers]]
name = "vpn"
host = "vpn"
ignore_cves = [{ id = "CVE-2026-115490", reason = "unused lib" }]
""",
            )
            settings, servers = load_config(p)
            self.assertEqual(len(settings.ignore_cves), 1)
            self.assertEqual(settings.ignore_cves[0].id, "CVE-2026-123158")
            self.assertEqual(settings.ignore_cves[0].reason, "Debian glibc+PAM")
            self.assertEqual(servers[0].ignore_cves[0].id, "CVE-2026-115490")
            self.assertEqual(servers[0].ignore_cves[0].reason, "unused lib")

            for bad in (
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\nignore_cves = "CVE-2026-1"\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\nignore_cves = ["CVE-2026-1;id"]\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\nignore_cves = [{ reason = "missing id" }]\n',
                '[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nhost = "vpn"\nignore_cves = ["bad cve"]\n',
            ):
                p_bad = self._write_cfg(Path(td), bad)
                with self.assertRaises(ConfigError):
                    load_config(p_bad)


class SSHCollectTests(unittest.TestCase):
    def test_ssh_argv_is_hardened(self) -> None:
        srv = ServerConfig(
            id="s1", name="prod-1", host="prod-1.internal",
            user="vulnscan", port=2202, identity_file="/home/me/.ssh/id_scan",
        )
        argv = build_ssh_argv(srv, Settings(), "cat /var/lib/dpkg/status")
        for flag in (
            "-x", "BatchMode=yes", "ForwardAgent=no", "ForwardX11=no", "ForwardX11Trusted=no",
            "ClearAllForwardings=yes", "PermitLocalCommand=no", "ControlMaster=no", "ControlPath=none",
            "StrictHostKeyChecking=yes", "IdentitiesOnly=yes",
        ):
            self.assertIn(flag, argv)
        sep = argv.index("--")
        self.assertEqual(argv[sep + 1], "prod-1.internal")
        self.assertEqual(argv[sep + 2], "cat /var/lib/dpkg/status")

    def test_parse_probe_output_with_reboot_pkgs(self) -> None:
        raw = (
            "MOTD noise\n"
            "__VULNBOARD_META__\n"
            "KERNEL=6.1.0-25-amd64\n"
            "DEBIAN_VERSION=12.7\n"
            "PKGDB=dpkg\n"
            "OBSOLETE_PKGS=libssl1.1,libapt-pkg5.0,libssl1.1,\n"
            "OBSOLETE_GARBAGE_PKGS=libapt-pkg5.0,libapt-pkg5.0,\n"
            "KERNEL_UPGRADABLE=linux-image-amd64=6.12.121-1,\n"
            "REBOOT_REQUIRED=yes\n"
            "REBOOT_PKGS=linux-image-6.1.0-26-amd64,libc6,linux-image-6.1.0-26-amd64,\n"
            "__VULNBOARD_OS_RELEASE__\n"
            'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
            "ID=debian\n"
            'VERSION_ID="12"\n'
        )
        probe = parse_probe_output(raw)
        self.assertEqual(probe.kernel, "6.1.0-25-amd64")
        self.assertEqual(probe.debian_version, "12.7")
        self.assertEqual(probe.obsolete_pkgs, ("libssl1.1", "libapt-pkg5.0"))
        self.assertEqual(probe.obsolete_garbage_pkgs, ("libapt-pkg5.0",))
        self.assertEqual(probe.kernel_upgradable, (("linux-image-amd64", "6.12.121-1"),))
        self.assertEqual(probe.pkgdb_type, "dpkg")
        self.assertEqual(probe.reboot_required, "yes")
        self.assertEqual(probe.reboot_pkgs, ("linux-image-6.1.0-26-amd64", "libc6"))
        self.assertEqual(probe.os_id, "debian")
        self.assertEqual(probe.os_version_id, "12")

    def test_escapes_control_and_unicode_chars_visibly_for_terminal(self) -> None:
        spoofed = "Ubuntu\x1b[2K\r\x1b[32m[OK] fake\u202e\u200b\u2028\u2029 KEV=0\x1b[0m\nnext\x07"
        escaped = escape_for_terminal(spoofed)
        # Raw control/format/line-sep chars must not survive into terminal output
        for raw_bad in ("\x1b", "\r", "\n", "\x07", "\u202e", "\u200b", "\u2028", "\u2029"):
            self.assertNotIn(raw_bad, escaped)
        # Suspicious sequences must remain visibly represented, not silently deleted
        for visible in ("\\x1b", "\\r", "\\n", "\\x07", "\\u202e", "\\u200b", "\\u2028", "\\u2029"):
            self.assertIn(visible, escaped)

        # Backslashes are escaped so literal "\x1b" is distinct from real ESC byte
        self.assertEqual(escape_for_terminal(r"\x1b"), r"\\x1b")
        self.assertEqual(escape_for_terminal("\x1b"), r"\x1b")
        self.assertNotEqual(escape_for_terminal(r"\x1b"), escape_for_terminal("\x1b"))

        # Truncation is marked explicitly and keep_tail preserves trailing SSH error reason
        long_err = ("BANNER " * 70) + "Permission denied (publickey)."
        short = escape_for_terminal(long_err, max_len=120, keep_tail=True)
        self.assertIn("[truncated]", short)
        self.assertIn("Permission denied (publickey).", short)
        self.assertLessEqual(len(short), 120)

        # CLI summary prints warnings and does NOT truncate long upgrade commands
        long_cmd = "sudo apt-get update && sudo apt-get install --only-upgrade -y " + " ".join(
            f"pkg-{i:03d}" for i in range(100)
        )
        self.assertGreater(len(long_cmd), 800)
        buf = io.StringIO()
        with redirect_stdout(buf):
            _print_cli_summary({
                "generated_at": "2026-12-09T00:00:00+00:00",
                "warnings": ["Не удалось обновить базу Trivy"],
                "summary": {"servers_ok": 1, "servers_total": 1},
                "servers": [{
                    "name": "srv-1",
                    "status": "ok",
                    "os": {"pretty_name": "Debian 12", "reboot_required": "no"},
                    "counts": {"kev": 0, "actionable_packages": 100, "actionable": 100, "watch": 0},
                    "remediation": {"high_cmd": long_cmd, "all_cmd": long_cmd},
                }],
            })
        cli_out = buf.getvalue()
        self.assertIn("[WARN] Не удалось обновить базу Trivy", cli_out)
        self.assertIn("pkg-099", cli_out)
        self.assertNotIn("[truncated]", cli_out)

        # MOTD banner before __VULNBOARD_META__ may contain ANSI escapes without failing
        raw_motd = (
            "\x1b[32mWelcome banner\x1b[0m\n"
            "__VULNBOARD_META__\n"
            "KERNEL=6.1.0\n"
            "PKGDB=dpkg\n"
            "REBOOT_REQUIRED=no\n"
            "__VULNBOARD_OS_RELEASE__\n"
            'PRETTY_NAME="Debian 12"\n'
            "ID=debian\n"
            'VERSION_ID="12"\n'
        )
        self.assertEqual(parse_probe_output(raw_motd).os_pretty_name, "Debian 12")

        # Control/format/line-sep chars (including \r, \x0b, \x0c, \x1c, \x85, U+2028, U+2029)
        # in probe fields reject the server with an explicit field error
        for field_name, snippet in (
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\x1b[2K"\nID=debian\n'),
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\u202e12"\nID=debian\n'),
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\rEvil"\nID=debian\n'),
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\x0bEvil"\nID=debian\n'),
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\x0cEvil"\nID=debian\n'),
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\x1cEvil"\nID=debian\n'),
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\x85Evil"\nID=debian\n'),
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\u2028Evil"\nID=debian\n'),
            ("PRETTY_NAME", 'PRETTY_NAME="Debian\u2029Evil"\nID=debian\n'),
            ("ID", 'PRETTY_NAME="Debian"\nID=deb\x07ian\n'),
            ("VERSION_ID", 'PRETTY_NAME="Debian"\nID=debian\nVERSION_ID="12\u200b"\n'),
        ):
            bad_raw = (
                "__VULNBOARD_META__\nKERNEL=6.1.0\nPKGDB=dpkg\nREBOOT_REQUIRED=no\n"
                f"__VULNBOARD_OS_RELEASE__\n{snippet}"
            )
            with self.assertRaises(SSHCollectError) as ctx:
                parse_probe_output(bad_raw)
            self.assertIn(f"(поле {field_name})", str(ctx.exception))

        bad_kernel = (
            "__VULNBOARD_META__\nKERNEL=6.1.0\x1b[31m\nPKGDB=dpkg\nREBOOT_REQUIRED=no\n"
            '__VULNBOARD_OS_RELEASE__\nPRETTY_NAME="Debian"\nID=debian\n'
        )
        with self.assertRaises(SSHCollectError) as ctx_k:
            parse_probe_output(bad_kernel)
        self.assertIn("(поле KERNEL)", str(ctx_k.exception))

        bad_rpkgs = (
            "__VULNBOARD_META__\nKERNEL=6.1.0\nPKGDB=dpkg\nREBOOT_REQUIRED=yes\n"
            "REBOOT_PKGS=libc6\u202e\n"
            '__VULNBOARD_OS_RELEASE__\nPRETTY_NAME="Debian"\nID=debian\n'
        )
        with self.assertRaises(SSHCollectError) as ctx_r:
            parse_probe_output(bad_rpkgs)
        self.assertIn("(поле REBOOT_PKGS)", str(ctx_r.exception))

        bad_debver = (
            "__VULNBOARD_META__\nKERNEL=6.1.0\nDEBIAN_VERSION=12.7\x1b[0m\nPKGDB=dpkg\nREBOOT_REQUIRED=no\n"
            '__VULNBOARD_OS_RELEASE__\nPRETTY_NAME="Debian"\nID=debian\n'
        )
        with self.assertRaises(SSHCollectError) as ctx_dv:
            parse_probe_output(bad_debver)
        self.assertIn("(поле DEBIAN_VERSION)", str(ctx_dv.exception))

        bad_obs = (
            "__VULNBOARD_META__\nKERNEL=6.1.0\nOBSOLETE_PKGS=libssl1.1\x1b[0m\nPKGDB=dpkg\nREBOOT_REQUIRED=no\n"
            '__VULNBOARD_OS_RELEASE__\nPRETTY_NAME="Debian"\nID=debian\n'
        )
        with self.assertRaises(SSHCollectError) as ctx_obs:
            parse_probe_output(bad_obs)
        self.assertIn("(поле OBSOLETE_PKGS)", str(ctx_obs.exception))

        bad_obsg = (
            "__VULNBOARD_META__\nKERNEL=6.1.0\nOBSOLETE_GARBAGE_PKGS=libapt-pkg5.0\x1b[0m\nPKGDB=dpkg\nREBOOT_REQUIRED=no\n"
            '__VULNBOARD_OS_RELEASE__\nPRETTY_NAME="Debian"\nID=debian\n'
        )
        with self.assertRaises(SSHCollectError) as ctx_obsg:
            parse_probe_output(bad_obsg)
        self.assertIn("(поле OBSOLETE_GARBAGE_PKGS)", str(ctx_obsg.exception))

        # Reversed markers must raise SSHCollectError (never unhandled ValueError)
        reversed_markers = "__VULNBOARD_OS_RELEASE__\nID=debian\n__VULNBOARD_META__\nKERNEL=6.1\n"
        with self.assertRaises(SSHCollectError):
            parse_probe_output(reversed_markers)

    def test_bounded_reader_streams_to_file_and_cleans_up_on_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok_file = Path(td) / "out.bin"
            ret = _run_ssh_bounded(
                [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'hello' * 100)"],
                timeout_sec=5, max_bytes=1024, dest_path=ok_file,
            )
            self.assertEqual(ret, b"")
            self.assertEqual(ok_file.read_bytes(), b"hello" * 100)

            bad_file = Path(td) / "overflow.bin"
            with self.assertRaises(SSHCollectError):
                _run_ssh_bounded(
                    [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 5000)"],
                    timeout_sec=5, max_bytes=1024, dest_path=bad_file,
                )
            self.assertFalse(bad_file.exists())

    def test_bounded_reader_enforces_size_and_timeout(self) -> None:
        with self.assertRaises(SSHCollectError):
            _run_ssh_bounded(
                [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 5000)"],
                timeout_sec=5, max_bytes=1024,
            )
        with self.assertRaises(SSHCollectError):
            _run_ssh_bounded(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                timeout_sec=1, max_bytes=1024,
            )


class TriageTests(unittest.TestCase):
    def test_triage_buckets_and_remediation(self) -> None:
        probe = HostProbe(
            kernel="6.8.0", pkgdb_type="dpkg", reboot_required="no", reboot_pkgs=(),
            os_release_text="ID=ubuntu\n", os_pretty_name="Ubuntu 24.04", os_id="ubuntu", os_version_id="24.04",
        )
        now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        trivy_json = {
            "Results": [{
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-0001", "PkgName": "openssh-server",
                        "InstalledVersion": "1:9.6p1-1", "FixedVersion": "1:9.6p1-2",
                        "Severity": "CRITICAL", "Status": "fixed",
                        "PublishedDate": "2026-11-01T00:00:00Z",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2026-0001",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-0002", "PkgName": "libfoo",
                        "InstalledVersion": "1.0", "FixedVersion": "",
                        "Severity": "CRITICAL", "Status": "affected",
                        "PublishedDate": "2026-12-01T00:00:00Z",
                        "PrimaryURL": "javascript:alert(1)",
                    },
                    {
                        "VulnerabilityID": "CVE-2022-9999", "PkgName": "zlib1g",
                        "InstalledVersion": "1.2", "FixedVersion": "",
                        "Severity": "CRITICAL", "Status": "will_not_fix",
                        "PublishedDate": "2022-01-01T00:00:00Z",
                    },
                    {
                        "VulnerabilityID": "CVE-2025-7777", "PkgName": "legacy-pkg",
                        "InstalledVersion": "0.1", "FixedVersion": "",
                        "Severity": "HIGH", "Status": "end_of_life",
                        "PublishedDate": "2025-01-01T00:00:00Z",
                    },
                    {
                        "VulnerabilityID": "CVE-2025-8888", "PkgName": "old-kev-pkg",
                        "InstalledVersion": "2.0", "FixedVersion": "",
                        "Severity": "MEDIUM", "Status": "affected",
                        "PublishedDate": "2025-01-01T00:00:00Z",
                    },
                ],
            }]
        }
        res = triage_trivy_report(trivy_json, probe, {"CVE-2025-8888"}, fresh_unfixed_days=60, now=now)
        self.assertEqual([v["id"] for v in res["actionable"]], ["CVE-2026-0001"])
        self.assertEqual([v["id"] for v in res["watch"]], ["CVE-2025-8888", "CVE-2026-0002", "CVE-2025-7777"])
        fresh_crit = [v for v in res["watch"] if v["id"] == "CVE-2026-0002"][0]
        self.assertEqual(fresh_crit["url"], "")
        self.assertEqual([v["id"] for v in res["backlog"]], ["CVE-2022-9999"])
        self.assertEqual(
            res["remediation"]["urgent_cmd"],
            "sudo apt-get update && sudo apt-get install --only-upgrade --no-remove -y openssh-server",
        )

    def test_obsolete_packages_split_into_garbage_and_manual_tabs_with_all_severities(self) -> None:
        probe = HostProbe(
            kernel="6.12.0", pkgdb_type="dpkg", reboot_required="no", reboot_pkgs=(),
            os_release_text="ID=debian\n", os_pretty_name="Debian 13", os_id="debian", os_version_id="13",
            debian_version="13.1",
            obsolete_pkgs=("libapt-pkg5.0", "libavcodec58", "postgresql-11", "libidn11"),
            obsolete_garbage_pkgs=("libapt-pkg5.0", "libavcodec58"),
        )
        trivy_json = {
            "Results": [{
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-0010", "PkgName": "libapt-pkg5.0",
                        "InstalledVersion": "1.8.2.2", "FixedVersion": "1.8.2.3",
                        "Severity": "CRITICAL", "Status": "fixed",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-0012", "PkgName": "libavcodec58",
                        "InstalledVersion": "7:4.1.6", "FixedVersion": "7:4.1.9",
                        "Severity": "LOW", "Status": "fixed",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-0011", "PkgName": "postgresql-11",
                        "InstalledVersion": "11.10-0+deb10u1", "FixedVersion": "11.22",
                        "Severity": "HIGH", "Status": "fixed",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-0014", "PkgName": "libidn11",
                        "InstalledVersion": "1.33-3", "FixedVersion": "",
                        "Severity": "LOW", "Status": "affected",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-0013", "PkgName": "openssh-server",
                        "InstalledVersion": "1:9.9p1-1", "FixedVersion": "1:9.9p1-2",
                        "Severity": "HIGH", "Status": "fixed",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-0015", "PkgName": "openssh-client",
                        "InstalledVersion": "1:9.9p1-1", "FixedVersion": "",
                        "Severity": "LOW", "Status": "affected",
                    },
                ],
            }]
        }
        res = triage_trivy_report(
            trivy_json, probe, {"CVE-2026-0015"},
            installed_pkgs={"libapt-pkg5.0", "libavcodec58", "postgresql-11", "libidn11", "openssh-server", "openssh-client"},
        )
        # Normal upgradable package -> actionable; real unfixed KEV -> watch (NOT polluted by obsolete!)
        self.assertEqual([v["pkg"] for v in res["actionable"]], ["openssh-server"])
        self.assertEqual([v["pkg"] for v in res["watch"]], ["openssh-client"])
        self.assertEqual(res["backlog"], [])
        # ?obsolete ?garbage (all severities including LOW) -> obsolete_garbage + safe dry-run purge cmd
        self.assertEqual(
            [p["pkg"] for p in res["obsolete_garbage_packages"]],
            ["libapt-pkg5.0", "libavcodec58"],
        )
        self.assertEqual(res["counts"]["obsolete_garbage_packages"], 2)
        # Manual/depended-on ?obsolete (all severities including LOW) -> obsolete_manual, NEVER in purge cmd!
        self.assertEqual(
            [p["pkg"] for p in res["obsolete_manual_packages"]],
            ["postgresql-11", "libidn11"],
        )
        self.assertEqual(
            res["obsolete_manual_packages"][0]["rdepends_cmd"],
            "apt-cache rdepends --installed postgresql-11",
        )
        self.assertEqual(
            res["obsolete_manual_packages"][1]["rdepends_cmd"],
            "apt-cache rdepends --installed libidn11",
        )
        self.assertEqual(res["counts"]["obsolete_manual_packages"], 2)
        self.assertEqual(
            res["remediation"]["obsolete_check_cmd"],
            "apt-get -s purge libapt-pkg5.0 libavcodec58",
        )
        self.assertNotIn("postgresql-11", res["remediation"]["obsolete_check_cmd"])
        self.assertNotIn("libidn11", res["remediation"]["obsolete_check_cmd"])
        self.assertNotIn("libapt-pkg5.0", res["remediation"]["all_cmd"])

        # Ignored CVEs ONLY suppress unfixed repo CVEs (watch/backlog) — NEVER hide actionable patched CVEs!
        res_ign = triage_trivy_report(
            trivy_json, probe, {"CVE-2026-0015"},
            installed_pkgs={"libapt-pkg5.0", "libavcodec58", "postgresql-11", "libidn11", "openssh-server", "openssh-client"},
            ignore_cves={
                "CVE-2026-0015": "Debian glibc+PAM",
                "CVE-2026-0013": "patched CVE must NOT be hidden",
            },
        )
        # Patched CVE-2026-0013 stays in actionable and upgrade command!
        self.assertEqual([v["pkg"] for v in res_ign["actionable"]], ["openssh-server"])
        self.assertIn("openssh-server", res_ign["remediation"]["all_cmd"])
        # Unfixed CVE-2026-0015 is moved to ignored with its reason and removed from watch/KEV
        self.assertEqual(res_ign["watch"], [])
        self.assertEqual(res_ign["counts"]["kev"], 0)
        self.assertEqual(res_ign["counts"]["ignored"], 1)
        self.assertEqual(res_ign["ignored_cves"], ["CVE-2026-0015"])
        self.assertEqual(res_ign["ignored"][0]["ignore_reason"], "Debian glibc+PAM")

    def test_upgrade_command_sanitizes_package_names(self) -> None:
        self.assertEqual(
            build_upgrade_command(
                "dpkg", "ubuntu", "24.04",
                ["openssl", "openssl\n", "curl-", "g++", "foo.", "bad;rm -rf /", "$(whoami)", "nginx"],
            ),
            "sudo apt-get update && sudo apt-get install --only-upgrade --no-remove -y nginx openssl",
        )
        # With installed_pkgs from dpkg/status, non-existent regex-like names like 'a.b' are blocked
        with tempfile.TemporaryDirectory() as td:
            status_path = Path(td) / "var" / "lib" / "dpkg" / "status"
            status_path.parent.mkdir(parents=True)
            status_path.write_text(
                "Package: python3.11\nStatus: install ok installed\n\n"
                "Package: removed-pkg\nStatus: deinstall ok config-files\n\n",
                encoding="utf-8",
            )
            installed = _read_dpkg_installed_packages(Path(td))
            self.assertEqual(installed, {"python3.11"})
            self.assertEqual(
                build_upgrade_command("dpkg", "debian", "12", ["python3.11", "a.b", "removed-pkg"], installed_pkgs=installed),
                "sudo apt-get update && sudo apt-get install --only-upgrade --no-remove -y python3.11",
            )
        self.assertEqual(build_upgrade_command("rpm_sqlite", "centos", "7", ["glibc"]), "sudo yum update -y glibc")
        self.assertEqual(build_upgrade_command("rpm_sqlite", "rocky", "9.4", ["glibc"]), "sudo dnf upgrade -y glibc")
        self.assertEqual(build_upgrade_command("apk", "alpine", "3.20", ["musl"]), "sudo apk update && sudo apk upgrade musl")

    def test_safe_url_allowlists_advisory_domains_without_query(self) -> None:
        self.assertEqual(_safe_url("https://avd.aquasec.com/nvd/cve-2026-0001"), "https://avd.aquasec.com/nvd/cve-2026-0001")
        self.assertEqual(_safe_url("https://nvd.nist.gov/vuln/detail/CVE-2026-0001"), "https://nvd.nist.gov/vuln/detail/CVE-2026-0001")
        self.assertEqual(_safe_url("https://linux.oracle.com/cve/CVE-2026-0001.html"), "https://linux.oracle.com/cve/CVE-2026-0001.html")
        self.assertEqual(_safe_url("https://security.suse.com/cve/CVE-2026-0001"), "https://security.suse.com/cve/CVE-2026-0001")
        for bad in (
            "http://avd.aquasec.com/nvd/cve-2026-0001",
            "https://[::1",
            "https://evil.example/steal?k=SECRET",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-0001?exfil=SECRET",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-0001#SECRET",
            "javascript:alert(1)",
        ):
            self.assertEqual(_safe_url(bad), "", f"should reject {bad}")

    def test_private_file_permissions_and_symlink_resistance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Newly created dir gets 0700 and file gets 0600
            new_target = Path(td) / "new_data" / "latest_report.json"
            _write_private_file(new_target, b'{"ok":true}')
            self.assertEqual(stat.S_IMODE(os.stat(new_target.parent).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(new_target).st_mode), 0o600)

            # Pre-existing dir keeps its original mode; pre-placed .tmp symlink is NOT followed
            shared_dir = Path(td) / "shared"
            shared_dir.mkdir(mode=0o755)
            os.chmod(shared_dir, 0o755)
            bait = Path(td) / "bait.txt"
            bait.write_text("untouched", encoding="utf-8")
            (shared_dir / "latest_report.tmp").symlink_to(bait)

            shared_file = shared_dir / "latest_report.json"
            _write_private_file(shared_file, b'{"secret":1}')
            self.assertEqual(stat.S_IMODE(os.stat(shared_dir).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(shared_file).st_mode), 0o600)
            self.assertFalse(shared_file.is_symlink())
            self.assertEqual(bait.read_text(encoding="utf-8"), "untouched")

    def test_corrupt_list_json_does_not_crash_report_or_kev(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "latest_report.json").write_text("[]", encoding="utf-8")
            (d / "cisa_kev.json").write_text("[]", encoding="utf-8")
            coord = ScanCoordinator(Settings(), (), d)
            self.assertEqual(coord.get_report()["servers"], [])
            ids, meta = load_cisa_kev(d, enabled=True)
            self.assertEqual(ids, set())
            self.assertEqual(meta["status"], "error")

    def test_cisa_kev_falls_back_to_github_and_reports_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            seen_urls: list[str] = []

            class _FakeResp:
                def __init__(self, payload: bytes) -> None:
                    self._payload = payload

                def read(self, n: int = -1) -> bytes:
                    return self._payload if n < 0 else self._payload[:n]

                def __enter__(self) -> "_FakeResp":
                    return self

                def __exit__(self, *args) -> None:
                    return None

            def fake_urlopen(req, timeout=15):
                seen_urls.append(req.full_url)
                if "cisa.gov" in req.full_url:
                    raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)
                body = json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-9999"}]}).encode("utf-8")
                return _FakeResp(body)

            with mock.patch("vulnboard.scanner.urllib.request.urlopen", side_effect=fake_urlopen):
                ids, meta = load_cisa_kev(d, enabled=True)

            self.assertEqual(seen_urls, list(CISA_KEV_URLS))
            self.assertEqual(ids, {"CVE-2026-9999"})
            self.assertEqual(meta["status"], "fallback")
            self.assertEqual(meta["source"], CISA_KEV_URLS[1])
            self.assertIn("403", meta["warning"])
            self.assertIn("cisagov/kev-data", meta["warning"])
            self.assertEqual(stat.S_IMODE(os.stat(d / "cisa_kev.json").st_mode), 0o600)

    def test_trivy_timeout_isolates_single_server_and_saves_ascii_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "shared_data"
            d.mkdir(mode=0o755)
            os.chmod(d, 0o755)
            (d / "trivy-cache" / "db").mkdir(parents=True)
            (d / "trivy-cache" / "db" / "trivy.db").write_bytes(b"db")

            srvs = (
                ServerConfig(id="ok-srv", name="ok-srv", host="ok.internal"),
                ServerConfig(id="hung-srv", name="hung-srv", host="hung.internal"),
            )
            settings = Settings(
                trivy_image="aquasec/trivy:0.77.0",
                docker_bin=sys.executable,
                enable_cisa_kev=False,
            )

            def fake_collect(srv, _settings, target_dir):
                (target_dir / "marker").write_text(srv.id, encoding="utf-8")
                return HostProbe(
                    kernel="6.1.0", pkgdb_type="dpkg", reboot_required="no", reboot_pkgs=(),
                    os_release_text="ID=debian\n",
                    os_pretty_name=f"Debian\x9b\u202e-{srv.id}",
                    os_id="debian", os_version_id="12",
                )

            removed_containers: list[str] = []

            def fake_subproc_run(argv, **kwargs):
                if len(argv) >= 4 and argv[1] == "rm" and argv[2] == "-f":
                    removed_containers.append(argv[3])
                    return subprocess.CompletedProcess(argv, 1, stdout="", stderr="permission denied removing container")
                if "--download-db-only" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
                # Identify which server snapshot is mounted via /scan:ro
                scan_arg = [a for a in argv if a.endswith(":/scan:ro")][0]
                snap_dir = Path(scan_arg.rsplit(":/scan:ro", 1)[0])
                if (snap_dir / "marker").read_text(encoding="utf-8") == "hung-srv":
                    raise subprocess.TimeoutExpired(argv, 120)
                return subprocess.CompletedProcess(
                    argv, 0,
                    stdout='{"Metadata": {"OS": {"Family": "debian", "Name": "12"}}, "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "bash"}]}]}',
                    stderr="",
                )

            coord = ScanCoordinator(settings, srvs, d)
            with (
                mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=fake_collect),
                mock.patch("vulnboard.scanner.subprocess.run", side_effect=fake_subproc_run),
                mock.patch("vulnboard.scanner._stage_ephemeral_trivy_db", wraps=_stage_ephemeral_trivy_db) as stage_spy,
            ):
                report = coord.run_blocking_scan()

            # DB must be staged ONCE for the whole 2-server scan, not per server
            self.assertEqual(stage_spy.call_count, 1)

            # Permissive existing data_dir (0755) is warned about without silently chmodding it
            self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o755)
            self.assertTrue(any("chmod 700" in w for w in report["warnings"]))

            by_id = {s["id"]: s for s in report["servers"]}
            self.assertEqual(by_id["ok-srv"]["status"], "ok")
            self.assertEqual(by_id["hung-srv"]["status"], "error")
            self.assertIn("таймаут", by_id["hung-srv"]["error"])
            # Timed-out container must be explicitly removed, and rm failure surfaced
            self.assertEqual(len(removed_containers), 1)
            self.assertTrue(removed_containers[0].startswith("vulnboard-scan-"))
            self.assertIn(removed_containers[0], by_id["hung-srv"]["error"])
            self.assertIn("permission denied removing container", by_id["hung-srv"]["error"])

            # Persisted report must exist and be strictly ASCII (ensure_ascii=True)
            raw_bytes = (d / "latest_report.json").read_bytes()
            self.assertTrue(all(b < 128 for b in raw_bytes))
            self.assertIn(b"\\u009b\\u202e", raw_bytes)

    def test_partial_scan_survives_incomplete_saved_server_record(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "trivy-cache" / "db").mkdir(parents=True)
            (d / "trivy-cache" / "db" / "trivy.db").write_bytes(b"db")
            # Simulate a corrupt/incomplete record for srv-b (missing counts/os)
            (d / "latest_report.json").write_text(
                json.dumps({"servers": [{"id": "srv-b", "name": "srv-b"}]}),
                encoding="utf-8",
            )
            srvs = (
                ServerConfig(id="srv-a", name="srv-a", host="a.internal"),
                ServerConfig(id="srv-b", name="srv-b", host="b.internal"),
            )
            settings = Settings(trivy_image="aquasec/trivy:0.77.0", docker_bin=sys.executable, enable_cisa_kev=False)
            coord = ScanCoordinator(settings, srvs, d)

            def fake_collect(srv, _s, _dir):
                return HostProbe("6.1", "dpkg", "no", (), "ID=debian\n", "Debian 12", "debian", "12")

            def fake_run(argv, **kwargs):
                out = (
                    '{"Metadata": {"OS": {"Family": "debian", "Name": "12"}}, "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "bash"}]}]}'
                    if "rootfs" in argv else ""
                )
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

            with (
                mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=fake_collect),
                mock.patch("vulnboard.scanner.subprocess.run", side_effect=fake_run),
            ):
                report = coord.run_blocking_scan(server_id="srv-a")

            by_id = {s["id"]: s for s in report["servers"]}
            self.assertEqual(by_id["srv-a"]["status"], "ok")
            self.assertEqual(by_id["srv-b"]["status"], "pending")

    def test_unexpected_exception_on_one_server_does_not_abort_fleet_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "trivy-cache" / "db").mkdir(parents=True)
            (d / "trivy-cache" / "db" / "trivy.db").write_bytes(b"db")
            srvs = (
                ServerConfig(id="good", name="good", host="good.internal"),
                ServerConfig(id="boom", name="boom", host="boom.internal"),
            )
            settings = Settings(trivy_image="aquasec/trivy:0.77.0", docker_bin=sys.executable, enable_cisa_kev=False)
            coord = ScanCoordinator(settings, srvs, d)

            def fake_collect(srv, _s, _dir):
                if srv.id == "boom":
                    raise ValueError("unexpected parser crash")
                return HostProbe("6.1", "dpkg", "no", (), "ID=debian\n", "Debian 12", "debian", "12")

            def fake_run(argv, **kwargs):
                out = (
                    '{"Metadata": {"OS": {"Family": "debian", "Name": "12"}}, "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "bash"}]}]}'
                    if "rootfs" in argv else ""
                )
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

            with (
                mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=fake_collect),
                mock.patch("vulnboard.scanner.subprocess.run", side_effect=fake_run),
            ):
                report = coord.run_blocking_scan()

            by_id = {s["id"]: s for s in report["servers"]}
            self.assertEqual(by_id["good"]["status"], "ok")
            self.assertEqual(by_id["boom"]["status"], "error")
            self.assertIn("unexpected parser crash", by_id["boom"]["error"])

    def test_false_clean_guards_os_unknown_unsupported_and_no_packages_read(self) -> None:
        cases = (
            (
                "missing-os",
                '{"Metadata": {}, "Results": []}',
                "",
                "Trivy не определил ОС сервера",
            ),
            (
                "none-os",
                '{"Metadata": {"OS": {"Family": "none", "Name": ""}}, "Results": []}',
                "",
                "Trivy не определил ОС сервера",
            ),
            (
                "unsupported-os",
                '{"Metadata": {"OS": {"Family": "arch", "Name": "rolling"}}, "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "bash"}]}]}',
                "WARN unsupported os: arch",
                "не поддерживается базой Trivy",
            ),
            (
                "unknown-os-ver",
                '{"Metadata": {"OS": {"Family": "debian", "Name": "99"}}, "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "bash"}]}]}',
                "WARN This OS version is not on the EOL list: debian 99",
                "неизвестна базе уязвимостей Trivy",
            ),
            (
                "empty-results-no-pkgs",
                '{"Metadata": {"OS": {"Family": "debian", "Name": "12"}}, "Results": []}',
                "",
                "не прочитал ни одного пакета ОС",
            ),
            (
                "os-pkgs-zero-packages",
                '{"Metadata": {"OS": {"Family": "debian", "Name": "12"}}, "Results": [{"Class": "os-pkgs", "Packages": []}]}',
                "",
                "не прочитал ни одного пакета ОС",
            ),
        )
        for case_name, out_json, err_txt, expected_msg in cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as td:
                d = Path(td)
                (d / "trivy-cache" / "db").mkdir(parents=True)
                (d / "trivy-cache" / "db" / "trivy.db").write_bytes(b"db")
                srvs = (ServerConfig(id="deb", name="deb", host="deb.internal"),)
                settings = Settings(trivy_image="aquasec/trivy:0.77.0", docker_bin=sys.executable, enable_cisa_kev=False)
                coord = ScanCoordinator(settings, srvs, d)

                def fake_collect(srv, _s, _dir):
                    return HostProbe("6.1", "dpkg", "no", (), "ID=debian\n", "Debian 12", "debian", "12", "12.7")

                def fake_run(argv, **kwargs):
                    if "rootfs" in argv:
                        self.assertIn("--list-all-pkgs", argv)
                        self.assertNotIn("--quiet", argv)
                        return subprocess.CompletedProcess(argv, 0, stdout=out_json, stderr=err_txt)
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

                with (
                    mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=fake_collect),
                    mock.patch("vulnboard.scanner.subprocess.run", side_effect=fake_run),
                ):
                    report = coord.run_blocking_scan()

                srv = report["servers"][0]
                self.assertEqual(srv["status"], "error", f"{case_name} must not report clean")
                self.assertIn(expected_msg, srv["error"])

    def test_unmatched_ignore_cve_typo_produces_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "trivy-cache" / "db").mkdir(parents=True)
            (d / "trivy-cache" / "db" / "trivy.db").write_bytes(b"db")
            srvs = (
                ServerConfig(
                    id="vpn", name="vpn", host="vpn.internal",
                    ignore_cves=(IgnoreRule("CVE-2026-12315", "typo missing last digit"),),
                ),
            )
            settings = Settings(
                trivy_image="aquasec/trivy:0.77.0",
                docker_bin=sys.executable,
                enable_cisa_kev=False,
                ignore_cves=(IgnoreRule("CVE-2026-999999", "global typo"),),
            )
            coord = ScanCoordinator(settings, srvs, d)

            def fake_collect(srv, _s, _dir):
                return HostProbe("6.1", "dpkg", "no", (), "ID=debian\n", "Debian 13", "debian", "13", "13.1")

            def fake_run(argv, **kwargs):
                out = (
                    '{"Metadata": {"OS": {"Family": "debian", "Name": "13"}}, '
                    '"Results": [{"Class": "os-pkgs", "Packages": [{"Name": "openssh-server"}], '
                    '"Vulnerabilities": [{"VulnerabilityID": "CVE-2026-123158", "PkgName": "openssh-server", '
                    '"InstalledVersion": "1:10.0p1", "Severity": "LOW", "Status": "affected"}]}]}'
                    if "rootfs" in argv else ""
                )
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

            with (
                mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=fake_collect),
                mock.patch("vulnboard.scanner.subprocess.run", side_effect=fake_run),
            ):
                report = coord.run_blocking_scan()

            warns = "\n".join(report["warnings"])
            self.assertIn("CVE-2026-12315", warns)
            self.assertIn("на сервере vpn", warns)
            self.assertIn("CVE-2026-999999", warns)
            self.assertIn("в [settings]", warns)

    def test_kernel_upgrade_detection_reboot_mismatch_and_old_schema_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "trivy-cache" / "db").mkdir(parents=True)
            (d / "trivy-cache" / "db" / "trivy.db").write_bytes(b"db")
            # Legacy or corrupt schema_version (missing, string, null, list) must not crash on load
            for bad_sv in (None, "2", [], True):
                (d / "latest_report.json").write_text(
                    json.dumps({
                        "schema_version": bad_sv,
                        "generated_at": "2026-12-01T00:00:00+00:00",
                        "servers": [{
                            "id": "lb0", "name": "lb0", "status": "ok",
                            "os": {"pretty_name": "Debian 13", "kernel": "6.12.48+deb13-amd64", "reboot_required": "unknown"},
                            "counts": {"actionable": 0, "watch": 0, "backlog": 0, "kev": 0},
                        }],
                    }),
                    encoding="utf-8",
                )
                c_bad = ScanCoordinator(
                    Settings(trivy_image="aquasec/trivy:0.77.0", docker_bin=sys.executable, enable_cisa_kev=False),
                    (ServerConfig(id="lb0", name="lb0", host="lb0.internal"),),
                    d,
                )
                self.assertIn("старой версией vulnboard", "\n".join(c_bad.get_report()["warnings"]))
            srvs = (
                ServerConfig(id="lb0", name="lb0", host="lb0.internal"),
                ServerConfig(id="k0", name="k0", host="k0.internal"),
            )
            settings = Settings(trivy_image="aquasec/trivy:0.77.0", docker_bin=sys.executable, enable_cisa_kev=False)
            coord = ScanCoordinator(settings, srvs, d)
            loaded_warns = "\n".join(coord.get_report()["warnings"])
            self.assertIn("старой версией vulnboard", loaded_warns)

            def fake_collect(srv, _s, snap_dir):
                dpkg = snap_dir / "var" / "lib" / "dpkg" / "status"
                dpkg.parent.mkdir(parents=True, exist_ok=True)
                if srv.id == "lb0":
                    dpkg.write_text(
                        "Package: linux-image-amd64\nStatus: install ok installed\nVersion: 6.12.48-1\n\n"
                        "Package: linux-image-6.12.48+deb13-amd64\nStatus: install ok installed\nVersion: 6.12.48-1\n\n",
                        encoding="utf-8",
                    )
                    return HostProbe(
                        "6.12.48+deb13-amd64", "dpkg", "unknown", (), "ID=debian\n", "Debian 13",
                        "debian", "13", "13.2", kernel_upgradable=(("linux-image-amd64", "6.12.121-1"),),
                    )
                dpkg.write_text(
                    "Package: linux-image-6.12.113+deb13-rt-amd64\nStatus: install ok installed\nVersion: 6.12.113-1\n\n"
                    "Package: linux-image-6.12.121+deb13-rt-amd64\nStatus: install ok installed\nVersion: 6.12.121-1\n\n",
                    encoding="utf-8",
                )
                return HostProbe(
                    "6.12.113+deb13-rt-amd64", "dpkg", "unknown", (), "ID=debian\n", "Debian 13",
                    "debian", "13", "13.2",
                )

            def fake_run(argv, **kwargs):
                out = (
                    '{"Metadata": {"OS": {"Family": "debian", "Name": "13"}}, '
                    '"Results": [{"Class": "os-pkgs", "Packages": [{"Name": "bash"}]}]}'
                    if "rootfs" in argv else ""
                )
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

            with (
                mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=fake_collect),
                mock.patch("vulnboard.scanner.subprocess.run", side_effect=fake_run),
            ):
                report = coord.run_blocking_scan()

            by_id = {s["id"]: s for s in report["servers"]}
            self.assertEqual(by_id["lb0"]["counts"]["kernel_updates"], 1)
            self.assertEqual(
                by_id["lb0"]["remediation"]["kernel_cmd"],
                "sudo apt-get update && sudo apt-get install --no-remove -y linux-image-amd64",
            )
            self.assertEqual(by_id["lb0"]["os"]["reboot_required"], "no")
            self.assertFalse(by_id["lb0"]["os"]["kernel_reboot_pending"])
            self.assertEqual(by_id["k0"]["os"]["reboot_required"], "yes")
            self.assertTrue(by_id["k0"]["os"]["kernel_reboot_pending"])
            self.assertIn("linux-image-6.12.121+deb13-rt-amd64", by_id["k0"]["os"]["reboot_pkgs"])
            self.assertEqual(report["summary"]["servers_kernel_update"], 1)
            self.assertEqual(report["summary"]["servers_reboot"], 1)

            # Unrelated reboot (e.g. dbus) with outdated kernel and no metapackage must NOT set kernel_reboot_pending
            coord_dbus = ScanCoordinator(
                settings, (ServerConfig(id="dbu", name="dbu", host="dbu.internal"),), d
            )

            def fake_collect_dbus(srv, _s, snap_dir):
                dpkg = snap_dir / "var" / "lib" / "dpkg" / "status"
                dpkg.parent.mkdir(parents=True, exist_ok=True)
                dpkg.write_text(
                    "Package: linux-image-6.12.48+deb13-amd64\nStatus: install ok installed\nVersion: 6.12.48-1\n\n",
                    encoding="utf-8",
                )
                return HostProbe("6.12.48+deb13-amd64", "dpkg", "yes", ("dbus",), "ID=debian\n", "Debian 13", "debian", "13", "13.2")

            def fake_run_dbus(argv, **kwargs):
                out = (
                    '{"Metadata": {"OS": {"Family": "debian", "Name": "13"}}, '
                    '"Results": [{"Class": "os-pkgs", "Packages": [{"Name": "linux-image-6.12.48+deb13-amd64"}], '
                    '"Vulnerabilities": [{"VulnerabilityID": "CVE-2026-10001", "PkgName": "linux-image-6.12.48+deb13-amd64", '
                    '"InstalledVersion": "6.12.48-1", "FixedVersion": "6.12.121-1", "Severity": "HIGH", "Status": "fixed"}]}]}'
                    if "rootfs" in argv else ""
                )
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

            with (
                mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=fake_collect_dbus),
                mock.patch("vulnboard.scanner.subprocess.run", side_effect=fake_run_dbus),
            ):
                rep_dbus = coord_dbus.run_blocking_scan()
            srv_d = rep_dbus["servers"][0]
            self.assertEqual(srv_d["os"]["reboot_required"], "yes")
            self.assertFalse(srv_d["os"]["kernel_reboot_pending"])
            self.assertEqual(srv_d["counts"]["kernel_updates"], 1)

            # Inside a container (in_container=True), installed kernel pkg newer than host uname -r must NOT trigger reboot
            coord_ct = ScanCoordinator(
                settings, (ServerConfig(id="ct", name="ct", host="ct.internal"),), d
            )

            def fake_collect_ct(srv, _s, snap_dir):
                dpkg = snap_dir / "var" / "lib" / "dpkg" / "status"
                dpkg.parent.mkdir(parents=True, exist_ok=True)
                dpkg.write_text(
                    "Package: linux-image-6.12.121+deb13-amd64\nStatus: install ok installed\nVersion: 6.12.121-1\n\n",
                    encoding="utf-8",
                )
                return HostProbe(
                    "6.12.48+deb13-amd64", "dpkg", "unknown", (), "ID=debian\n", "Debian 13",
                    "debian", "13", "13.2", in_container=True,
                )

            with (
                mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=fake_collect_ct),
                mock.patch("vulnboard.scanner.subprocess.run", side_effect=fake_run),
            ):
                rep_ct = coord_ct.run_blocking_scan()
            self.assertEqual(rep_ct["servers"][0]["os"]["reboot_required"], "unknown")
            self.assertFalse(rep_ct["servers"][0]["os"]["kernel_reboot_pending"])

    def test_running_kernel_source_rewrite_and_compact_cve_counters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            status = d / "var" / "lib" / "dpkg" / "status"
            status.parent.mkdir(parents=True)
            status.write_text(
                "Package: linux-image-6.12.48+deb13-amd64\n"
                "Status: install ok installed\n"
                "Source: linux-signed-amd64 (6.12.48+1)\n"
                "Version: 6.12.48-1\n\n"
                "Package: linux-image-6.12.121+deb13-amd64\n"
                "Status: install ok installed\n"
                "Source: linux-signed-amd64 (6.12.121+1)\n"
                "Version: 6.12.121-1\n",
                encoding="utf-8",
            )
            kpkg = _rewrite_running_kernel_dpkg_source(d, "6.12.48+deb13-amd64")
            self.assertEqual(kpkg, "linux-image-6.12.48+deb13-amd64")
            rewritten = status.read_text(encoding="utf-8")
            # Only the running kernel stanza is rewritten to Source: linux
            self.assertIn("Package: linux-image-6.12.48+deb13-amd64\nStatus: install ok installed\nSource: linux\n", rewritten)
            self.assertIn("Source: linux-signed-amd64 (6.12.121+1)", rewritten)

        probe = HostProbe("6.12.48+deb13-amd64", "dpkg", "no", (), "ID=debian\n", "Debian 13", "debian", "13", "13.2")
        now = datetime(2026, 12, 9, tzinfo=timezone.utc)
        # 1) Outdated kernel with patched KEV + CRITICAL + LOW backlog -> compact counters, zero table bloat
        trivy_outdated = {
            "Results": [{
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-10001", "PkgName": "linux-image-6.12.48+deb13-amd64",
                        "InstalledVersion": "6.12.48-1", "FixedVersion": "6.12.121-1",
                        "Severity": "CRITICAL", "Status": "fixed",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-10002", "PkgName": "linux-image-6.12.48+deb13-amd64",
                        "InstalledVersion": "6.12.48-1", "FixedVersion": "6.12.121-1",
                        "Severity": "HIGH", "Status": "fixed",
                    },
                    {
                        "VulnerabilityID": "CVE-2020-0001", "PkgName": "linux-image-6.12.48+deb13-amd64",
                        "InstalledVersion": "6.12.48-1", "FixedVersion": "",
                        "Severity": "LOW", "Status": "affected", "PublishedDate": "2020-01-01T00:00:00Z",
                    },
                ],
            }]
        }
        res1 = triage_trivy_report(
            trivy_outdated, probe, {"CVE-2026-10001"}, now=now, running_kernel_pkg="linux-image-6.12.48+deb13-amd64"
        )
        self.assertEqual(res1["actionable"], [])
        self.assertEqual(res1["backlog"], [])
        self.assertEqual(res1["kernel_cves"]["actionable"], 2)
        self.assertEqual(res1["kernel_cves"]["actionable_kev"], 1)
        self.assertEqual(res1["kernel_cves"]["actionable_critical"], 1)
        self.assertEqual(res1["kernel_cves"]["actionable_high"], 1)
        self.assertEqual(res1["kernel_cves"]["fixed_version"], "6.12.121-1")
        self.assertEqual(res1["kernel_cves"]["backlog"], 1)
        self.assertEqual(res1["counts"]["kev"], 1)

        # 2) Up-to-date kernel with ONLY backlog LOW + ignored unfixed CRITICAL -> stays green (0 actionable, 0 unfixed_important)
        trivy_current = {
            "Results": [{
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-143060", "PkgName": "linux-image-6.12.121+deb13-amd64",
                        "InstalledVersion": "6.12.121-1", "FixedVersion": "",
                        "Severity": "CRITICAL", "Status": "affected", "PublishedDate": "2026-12-01T00:00:00Z",
                    },
                    {
                        "VulnerabilityID": "CVE-2020-0001", "PkgName": "linux-image-6.12.121+deb13-amd64",
                        "InstalledVersion": "6.12.121-1", "FixedVersion": "",
                        "Severity": "LOW", "Status": "affected", "PublishedDate": "2020-01-01T00:00:00Z",
                    },
                ],
            }]
        }
        res_clean = triage_trivy_report(
            trivy_current, probe, set(), now=now,
            ignore_cves={"CVE-2026-143060": "ksmbd unused"},
            running_kernel_pkg="linux-image-6.12.121+deb13-amd64",
        )
        self.assertEqual(res_clean["kernel_cves"]["actionable"], 0)
        self.assertEqual(res_clean["kernel_cves"]["unfixed_important"], 0)
        self.assertEqual(res_clean["kernel_cves"]["backlog"], 1)
        self.assertEqual(res_clean["counts"]["ignored"], 1)

        # 3) Up-to-date kernel with a REAL unfixed fresh CRITICAL/KEV (NOT ignored) -> alerts red!
        res_alert = triage_trivy_report(
            trivy_current, probe, {"CVE-2026-143060"}, now=now,
            running_kernel_pkg="linux-image-6.12.121+deb13-amd64",
        )
        self.assertEqual(res_alert["kernel_cves"]["unfixed_important"], 1)
        self.assertEqual(res_alert["kernel_cves"]["unfixed_kev"], 1)
        self.assertEqual(res_alert["kernel_cves"]["unfixed_ids"], ["CVE-2026-143060"])
        self.assertEqual(res_alert["counts"]["kev"], 1)
        self.assertEqual(res_alert["counts"]["kernel_unfixed_important"], 1)

    def test_scan_once_returns_nonzero_when_any_server_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "data" / "trivy-cache" / "db").mkdir(parents=True)
            (d / "data" / "trivy-cache" / "db" / "trivy.db").write_bytes(b"db")
            cfg = d / "servers.toml"
            cfg.write_text(
                f'[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\ndocker_bin = "{sys.executable}"\n'
                'enable_cisa_kev = false\n[[servers]]\nhost = "bad-srv"\n',
                encoding="utf-8",
            )
            out_buf = io.StringIO()
            with (
                mock.patch("vulnboard.scanner.collect_host_snapshot", side_effect=SSHCollectError("refused")),
                mock.patch("vulnboard.scanner.subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout="", stderr="")),
                redirect_stdout(out_buf),
            ):
                rc = _ENTRY_MOD.main(["--config", str(cfg), "--data-dir", str(d / "data"), "--scan-once"])
            self.assertEqual(rc, 1)

    def test_cli_scan_error_escapes_terminal_controls_and_omits_cache_note_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            cfg = d / "servers.toml"
            cfg.write_text(
                f'[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\ndocker_bin = "{sys.executable}"\n'
                'enable_cisa_kev = false\n[[servers]]\nhost = "srv1"\n',
                encoding="utf-8",
            )
            fake_err = subprocess.CompletedProcess([], 1, stdout="", stderr="\x1b[31mFAKE\x1b[0m\x1b]0;pwn\x07")
            err_buf = io.StringIO()
            with (
                mock.patch("vulnboard.scanner.subprocess.run", return_value=fake_err),
                mock.patch("sys.stderr", err_buf),
            ):
                rc = _ENTRY_MOD.main(["--config", str(cfg), "--data-dir", str(d / "data"), "--scan-once"])
            self.assertEqual(rc, 1)
            out = err_buf.getvalue()
            self.assertNotIn("\x1b", out)
            self.assertIn("\\x1b", out)
            self.assertNotIn("используется локальный кэш", out)

    def test_ephemeral_trivy_db_staging_isolates_cache_and_blocks_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            persistent = Path(td) / "persistent"
            ephemeral = Path(td) / "ephemeral"
            (persistent / "db").mkdir(parents=True)
            (persistent / "db" / "trivy.db").write_bytes(b"db-bytes")
            (persistent / "db" / "metadata.json").write_text("{}", encoding="utf-8")
            (persistent / "extra.bin").write_bytes(b"ignored")

            _stage_ephemeral_trivy_db(persistent, ephemeral)
            self.assertEqual((ephemeral / "db" / "trivy.db").read_bytes(), b"db-bytes")
            self.assertEqual((ephemeral / "db" / "metadata.json").read_text(encoding="utf-8"), "{}")
            self.assertFalse((ephemeral / "extra.bin").exists())

            # Hostile symlink planted inside trivy-cache/db/trivy.db -> private key MUST be rejected
            secret_key = Path(td) / "fake_id_ed25519"
            secret_key.write_text("PRIVATE-KEY-MATERIAL", encoding="utf-8")
            (persistent / "db" / "trivy.db").unlink()
            (persistent / "db" / "trivy.db").symlink_to(secret_key)
            ephemeral2 = Path(td) / "ephemeral2"
            with self.assertRaises(RuntimeError) as ctx_f:
                _stage_ephemeral_trivy_db(persistent, ephemeral2)
            self.assertIn("символическая ссылка", str(ctx_f.exception))
            self.assertFalse((ephemeral2 / "db" / "trivy.db").exists())

            # Hostile symlink replacing trivy-cache/db itself -> ~/.ssh MUST be rejected
            shutil_dir = Path(td) / "persistent_symdir"
            shutil_dir.mkdir()
            (shutil_dir / "db").symlink_to(Path(td))
            with self.assertRaises(RuntimeError) as ctx_d:
                _stage_ephemeral_trivy_db(shutil_dir, Path(td) / "ephemeral3")
            self.assertIn("символическая ссылка", str(ctx_d.exception))

            # FIFO planted instead of trivy.db must fail immediately without blocking
            (persistent / "db" / "trivy.db").unlink()
            os.mkfifo(persistent / "db" / "trivy.db")
            with self.assertRaises(RuntimeError) as ctx_fifo:
                _stage_ephemeral_trivy_db(persistent, Path(td) / "ephemeral_fifo")
            self.assertIn("не является обычным файлом", str(ctx_fifo.exception))

    def test_docker_trivy_argv_least_privilege_and_clean_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / "cache"
            snap_dir = Path(td) / "snap"
            cache_dir.mkdir()
            snap_dir.mkdir()
            settings = Settings(
                trivy_image="aquasec/trivy:0.77.0",
                docker_bin=sys.executable,
            )

            db_argv = build_trivy_db_argv(settings, cache_dir)
            for flag in (
                "--rm", "--init", "--cap-drop=ALL", "no-new-privileges:true",
                "--read-only", "--pids-limit=128", "--memory=2g",
                "/tmp:rw,noexec,nosuid,size=512m", f"{os.getuid()}:{os.getgid()}",
                "TRIVY_DISABLE_TELEMETRY=true", "TRIVY_SKIP_VERSION_CHECK=true",
                "--disable-telemetry", "--skip-version-check",
            ):
                self.assertIn(flag, db_argv)
            self.assertNotIn("--network=none", db_argv)
            self.assertFalse(any(":/scan" in a for a in db_argv))
            self.assertFalse(any(".ssh" in a for a in db_argv))

            scan_argv = build_trivy_scan_argv(settings, cache_dir, snap_dir)
            for flag in (
                "--network=none", "--cap-drop=ALL", "no-new-privileges:true",
                "--read-only", "--offline-scan", "--skip-db-update",
                "--disable-telemetry", "--skip-version-check",
                f"{snap_dir.resolve()}:/scan:ro",
            ):
                self.assertIn(flag, scan_argv)
            self.assertFalse(any(".ssh" in a for a in scan_argv))

            old_sock = os.environ.get("SSH_AUTH_SOCK")
            os.environ["SSH_AUTH_SOCK"] = "/tmp/fake-agent.sock"
            try:
                env = _clean_docker_env()
                self.assertNotIn("SSH_AUTH_SOCK", env)
            finally:
                if old_sock is None:
                    os.environ.pop("SSH_AUTH_SOCK", None)
                else:
                    os.environ["SSH_AUTH_SOCK"] = old_sock


class ServerSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.coord = ScanCoordinator(Settings(), (), Path(self.tmp.name))
        self.token = "test-secret-token-12345"
        self.srv = create_server(
            "127.0.0.1", 0, self.coord, ROOT_DIR / "static", quiet=True, auth_token=self.token
        )
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def test_static_and_api_auth_headers(self) -> None:
        with urllib.request.urlopen(self._url("/")) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("default-src 'self'", resp.headers["Content-Security-Policy"])
            self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
            self.assertIn(b"vulnboard", resp.read())

        # Unauthenticated API must return 401
        for path in ("/api/report", "/api/status"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(self._url(path))
            self.assertEqual(ctx.exception.code, 401)

        # Bearer token succeeds (and lone surrogates in report do not crash JSON encoding)
        self.coord._report["warnings"] = ["bad\ud800surrogate"]
        req = urllib.request.Request(self._url("/api/report"), headers=self._auth_headers())
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            raw = resp.read()
            self.assertTrue(all(b < 128 for b in raw))
            data = json.loads(raw.decode("ascii"))
            self.assertEqual(data["servers"], [])
            self.assertEqual(data["warnings"], ["bad\ud800surrogate"])

    def test_no_cookies_and_handles_non_ascii_token(self) -> None:
        # Never sets cookies even if ?token= is passed
        with urllib.request.urlopen(self._url(f"/?token={self.token}")) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIsNone(resp.headers.get("Set-Cookie"))

        # Cookie header must NOT authenticate /api/report
        req_cookie = urllib.request.Request(
            self._url("/api/report"),
            headers={"Cookie": f"vulnboard_session={self.token}"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_c:
            urllib.request.urlopen(req_cookie)
        self.assertEqual(ctx_c.exception.code, 401)

        # Non-ASCII Bearer token must return clean 401 (no TypeError crash)
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.putrequest("GET", "/api/report")
            conn.putheader("Authorization", "Bearer токен-привет".encode("utf-8"))
            conn.endheaders()
            r = conn.getresponse()
            self.assertEqual(r.status, 401)
            r.read()
        finally:
            conn.close()

    def test_blocks_path_traversal(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self._url("/../vulnboard.py"))
        self.assertEqual(ctx.exception.code, 404)

    def test_blocks_dns_rebinding_host_header(self) -> None:
        for path in ("/", "/api/report"):
            req = urllib.request.Request(
                self._url(path),
                headers={"Host": f"evil.example:{self.port}", **self._auth_headers()},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 403)

    def test_blocks_csrf_and_unauth_on_scan_endpoint(self) -> None:
        # Unauthenticated POST -> 401
        req0 = urllib.request.Request(
            self._url("/api/scan"), data=b"{}", method="POST",
            headers={"X-Vulnboard-Request": "1"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx0:
            urllib.request.urlopen(req0)
        self.assertEqual(ctx0.exception.code, 401)

        # Authenticated but missing custom header -> 403
        req = urllib.request.Request(
            self._url("/api/scan"), data=b"{}", method="POST", headers=self._auth_headers()
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 403)

        # Authenticated with cross-origin Origin -> 403
        req2 = urllib.request.Request(
            self._url("/api/scan"), data=b"{}", method="POST",
            headers={**self._auth_headers(), "X-Vulnboard-Request": "1", "Origin": "https://evil.example"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(req2)
        self.assertEqual(ctx2.exception.code, 403)

        # Valid auth + valid CSRF headers with empty server list -> 409 Conflict
        req3 = urllib.request.Request(
            self._url("/api/scan"), data=b"{}", method="POST",
            headers={
                **self._auth_headers(),
                "X-Vulnboard-Request": "1",
                "Origin": f"http://127.0.0.1:{self.port}",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx3:
            urllib.request.urlopen(req3)
        self.assertEqual(ctx3.exception.code, 409)


if __name__ == "__main__":
    unittest.main()
