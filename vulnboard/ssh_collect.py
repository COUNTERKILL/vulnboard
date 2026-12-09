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
"""Hardened read-only SSH collector using the system ``ssh`` binary.

- Uses system ``ssh`` (supports ``~/.ssh/config``, keys, ProxyJump, ``ssh-agent``).
- Enforces ``BatchMode=yes``, ``ForwardAgent=no``, ``ForwardX11=no``,
  ``ForwardX11Trusted=no``, ``ClearAllForwardings=yes``, and ``shell=False``.
- No remote ``tar`` extraction: fetches only one hardcoded allowlisted package
  DB path via ``cat`` with strict byte and timeout limits.
"""

from __future__ import annotations

import os
import selectors
import shutil
import subprocess
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from .config import ServerConfig, Settings

MAX_PROBE_BYTES = 128 * 1024
MAX_PKGDB_BYTES = 64 * 1024 * 1024


def _contains_control_chars(text: str) -> bool:
    return any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in text)

ALLOWED_PKGDB_SPECS: dict[str, tuple[str, str]] = {
    "dpkg": ("/var/lib/dpkg/status", "var/lib/dpkg/status"),
    "apk": ("/lib/apk/db/installed", "lib/apk/db/installed"),
    "rpm_sqlite": ("/var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"),
    "rpm_sysimage_sqlite": (
        "/usr/lib/sysimage/rpm/rpmdb.sqlite",
        "usr/lib/sysimage/rpm/rpmdb.sqlite",
    ),
    "rpm_bdb": ("/var/lib/rpm/Packages", "var/lib/rpm/Packages"),
}

# Fixed read-only POSIX shell probe — zero user input is ever interpolated here.
REMOTE_PROBE_SCRIPT = (
    'echo "__VULNBOARD_META__"; '
    'printf "KERNEL=%s\\n" "$(uname -r 2>/dev/null || true)"; '
    'if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || [ -f /run/systemd/container ]; then echo IN_CONTAINER=yes; else echo IN_CONTAINER=no; fi; '
    'if [ -r /etc/debian_version ]; then printf "DEBIAN_VERSION=%s\\n" "$(head -n 1 /etc/debian_version 2>/dev/null || true)"; fi; '
    "if [ -r /var/lib/dpkg/status ]; then "
    "  echo PKGDB=dpkg; "
    "  if command -v apt >/dev/null 2>&1 && ls /var/lib/apt/lists/*_Packages* >/dev/null 2>&1; then "
    '    printf "OBSOLETE_PKGS=%s\\n" "$(apt -o Quiet=2 list \'?obsolete\' 2>/dev/null | cut -d/ -f1 | tr "\\n" ",")"; '
    '    printf "OBSOLETE_GARBAGE_PKGS=%s\\n" "$(apt -o Quiet=2 list \'?obsolete ?garbage\' 2>/dev/null | cut -d/ -f1 | tr "\\n" ",")"; '
    '    printf "KERNEL_UPGRADABLE=%s\\n" "$(apt -o Quiet=2 list --upgradable \'linux-image-*\' 2>/dev/null | awk \'{sub(/\\/.*/, "", $1); if ($1 != "" && $2 != "") print $1 "=" $2}\' | tr "\\n" ",")"; '
    "  fi; "
    "elif [ -r /lib/apk/db/installed ]; then echo PKGDB=apk; "
    "elif [ -r /var/lib/rpm/rpmdb.sqlite ]; then echo PKGDB=rpm_sqlite; "
    "elif [ -r /usr/lib/sysimage/rpm/rpmdb.sqlite ]; then echo PKGDB=rpm_sysimage_sqlite; "
    "elif [ -r /var/lib/rpm/Packages ]; then echo PKGDB=rpm_bdb; "
    "else echo PKGDB=unknown; fi; "
    "if [ -f /var/run/reboot-required ]; then "
    "  echo REBOOT_REQUIRED=yes; "
    '  if [ -r /var/run/reboot-required.pkgs ]; then printf "REBOOT_PKGS=%s\\n" "$(tr "\\n" "," < /var/run/reboot-required.pkgs)"; fi; '
    "elif command -v needs-restarting >/dev/null 2>&1; then "
    "  if needs-restarting -r >/dev/null 2>&1; then echo REBOOT_REQUIRED=no; else echo REBOOT_REQUIRED=yes; fi; "
    "else echo REBOOT_REQUIRED=unknown; fi; "
    'echo "__VULNBOARD_OS_RELEASE__"; '
    "if [ -r /etc/os-release ]; then cat /etc/os-release; "
    "elif [ -r /usr/lib/os-release ]; then cat /usr/lib/os-release; fi"
)


class SSHCollectError(RuntimeError):
    """Raised when collecting OS metadata or package DB over SSH fails."""


@dataclass(frozen=True)
class HostProbe:
    kernel: str
    pkgdb_type: str
    reboot_required: str  # "yes", "no", or "unknown"
    reboot_pkgs: tuple[str, ...]
    os_release_text: str
    os_pretty_name: str
    os_id: str
    os_version_id: str
    debian_version: str = ""
    obsolete_pkgs: tuple[str, ...] = ()
    obsolete_garbage_pkgs: tuple[str, ...] = ()
    kernel_upgradable: tuple[tuple[str, str], ...] = ()
    in_container: bool = False


def build_ssh_argv(server: ServerConfig, settings: Settings, remote_cmd: str) -> list[str]:
    """Build an explicit, hardened ``ssh`` argv (never shell=True)."""
    ssh_exe = shutil.which(settings.ssh_bin) or settings.ssh_bin
    argv = [
        ssh_exe, "-n", "-T", "-x",
        "-o", "BatchMode=yes",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ForwardX11Trusted=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "PermitLocalCommand=no",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", f"StrictHostKeyChecking={settings.strict_host_key_checking}",
        "-o", f"ConnectTimeout={settings.ssh_timeout}",
        "-o", "ServerAliveInterval=5",
        "-o", "ServerAliveCountMax=2",
    ]
    if server.port is not None:
        argv.extend(["-p", str(server.port)])
    if server.identity_file is not None:
        argv.extend(["-i", server.identity_file, "-o", "IdentitiesOnly=yes"])
    if server.user is not None:
        argv.extend(["-l", server.user])
    argv.extend(["--", server.host, remote_cmd])
    return argv


def _run_ssh_bounded(
    argv: list[str], timeout_sec: int, max_bytes: int, dest_path: Path | None = None
) -> bytes:
    """Run ``ssh`` and stream stdout/stderr with strict byte and timeout caps.

    When ``dest_path`` is set, stdout chunks are written directly to disk (keeping
    peak RAM at ~64 KiB instead of buffering up to ``max_bytes`` in memory) and
    ``b""`` is returned.
    """
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False
        )
    except OSError as exc:
        raise SSHCollectError(f"Failed to launch ssh: {exc}") from exc

    assert proc.stdout is not None and proc.stderr is not None
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_len = err_len = 0
    deadline = time.monotonic() + timeout_sec
    sel = selectors.DefaultSelector()
    out_file = None
    succeeded = False

    try:
        if dest_path is not None:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            out_file = dest_path.open("wb")

        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, "out")
        sel.register(proc.stderr, selectors.EVENT_READ, "err")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait()
                raise SSHCollectError(f"SSH timed out after {timeout_sec}s")
            for key, _ in sel.select(timeout=min(remaining, 0.5)):
                try:
                    chunk = os.read(key.fileobj.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if key.data == "out":
                    out_len += len(chunk)
                    if out_len > max_bytes:
                        proc.kill()
                        proc.wait()
                        raise SSHCollectError(f"Remote output exceeded cap ({max_bytes} bytes)")
                    if out_file is not None:
                        out_file.write(chunk)
                    else:
                        out_chunks.append(chunk)
                elif err_len < 8192:
                    take = chunk[: 8192 - err_len]
                    err_chunks.append(take)
                    err_len += len(take)

        try:
            rc = proc.wait(timeout=max(0.5, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            raise SSHCollectError(f"SSH timed out after {timeout_sec}s") from exc

        if rc != 0:
            err_msg = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
            raise SSHCollectError(err_msg or f"ssh exited with status {rc}")
        succeeded = True
        return b"" if out_file is not None else b"".join(out_chunks)
    finally:
        sel.close()
        proc.stdout.close()
        proc.stderr.close()
        if out_file is not None:
            out_file.close()
            if not succeeded and dest_path is not None:
                dest_path.unlink(missing_ok=True)


def parse_probe_output(raw_text: str) -> HostProbe:
    """Parse stdout from ``REMOTE_PROBE_SCRIPT`` into structured host metadata."""
    meta_marker = "__VULNBOARD_META__"
    os_marker = "__VULNBOARD_OS_RELEASE__"
    meta_idx = raw_text.find(meta_marker)
    if meta_idx == -1:
        raise SSHCollectError("Unexpected probe output (check remote shell / MOTD banner)")
    os_idx = raw_text.find(os_marker, meta_idx + len(meta_marker))
    if os_idx == -1:
        raise SSHCollectError("Unexpected probe output (missing or misordered os-release marker)")

    meta_part = raw_text[meta_idx + len(meta_marker) : os_idx]
    os_release = raw_text[os_idx + len(os_marker) :]
    # Split strictly on LF and strip only ASCII spaces so \r, \x0b, \x0c, \x1c,
    # \x85, U+2028, U+2029 stay visible to the control-character check below.
    meta = {}
    for line in meta_part.split("\n"):
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip(" ")] = v.strip(" ")

    os_fields: dict[str, str] = {}
    for line in os_release.split("\n"):
        trimmed = line.strip(" ")
        if trimmed and not trimmed.startswith("#") and "=" in trimmed:
            k, v = trimmed.split("=", 1)
            v = v.strip(" ")
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                v = v[1:-1]
            os_fields[k.strip(" ")] = v

    reboot = meta.get("REBOOT_REQUIRED", "unknown")
    if reboot not in ("yes", "no", "unknown"):
        reboot = "unknown"

    raw_kernel = meta.get("KERNEL", "unknown")
    raw_debian_ver = meta.get("DEBIAN_VERSION", "")
    raw_reboot_pkgs = meta.get("REBOOT_PKGS", "")
    raw_obsolete_pkgs = meta.get("OBSOLETE_PKGS", "")
    raw_obsolete_garbage = meta.get("OBSOLETE_GARBAGE_PKGS", "")
    raw_kernel_upgradable = meta.get("KERNEL_UPGRADABLE", "")
    raw_os_id = os_fields.get("ID", "linux")
    raw_os_ver = os_fields.get("VERSION_ID", "")
    raw_pretty = os_fields.get("PRETTY_NAME") or f"{raw_os_id} {raw_os_ver}".strip()

    for field_name, field_val in (
        ("KERNEL", raw_kernel),
        ("DEBIAN_VERSION", raw_debian_ver),
        ("REBOOT_PKGS", raw_reboot_pkgs),
        ("OBSOLETE_PKGS", raw_obsolete_pkgs),
        ("OBSOLETE_GARBAGE_PKGS", raw_obsolete_garbage),
        ("KERNEL_UPGRADABLE", raw_kernel_upgradable),
        ("ID", raw_os_id),
        ("VERSION_ID", raw_os_ver),
        ("PRETTY_NAME", raw_pretty),
    ):
        if _contains_control_chars(field_val):
            raise SSHCollectError(
                f"В ответе сервера управляющие символы (поле {field_name})"
            )

    reboot_pkgs = tuple(
        dict.fromkeys(p.strip()[:64] for p in raw_reboot_pkgs.split(",") if p.strip())
    )[:10]
    obsolete_pkgs = tuple(
        dict.fromkeys(p.strip()[:128] for p in raw_obsolete_pkgs.split(",") if p.strip())
    )[:2000]
    obsolete_garbage_pkgs = tuple(
        dict.fromkeys(p.strip()[:128] for p in raw_obsolete_garbage.split(",") if p.strip())
    )[:2000]
    kernel_upgradable_map: dict[str, str] = {}
    for entry in raw_kernel_upgradable.split(","):
        if "=" in entry:
            kpkg, kver = entry.split("=", 1)
            kpkg, kver = kpkg.strip()[:128], kver.strip()[:64]
            if kpkg and kver and kpkg not in kernel_upgradable_map:
                kernel_upgradable_map[kpkg] = kver
    kernel_upgradable = tuple(list(kernel_upgradable_map.items())[:16])

    os_id = raw_os_id[:64] or "linux"
    os_ver = raw_os_ver[:64]
    pretty = raw_pretty[:128]

    return HostProbe(
        kernel=(raw_kernel[:128]) or "unknown",
        pkgdb_type=meta.get("PKGDB", "unknown"),
        reboot_required=reboot,
        reboot_pkgs=reboot_pkgs,
        os_release_text=os_release.strip() + "\n",
        os_pretty_name=pretty,
        os_id=os_id,
        os_version_id=os_ver,
        debian_version=raw_debian_ver[:64],
        obsolete_pkgs=obsolete_pkgs,
        obsolete_garbage_pkgs=obsolete_garbage_pkgs,
        kernel_upgradable=kernel_upgradable,
        in_container=(meta.get("IN_CONTAINER") == "yes"),
    )


def collect_host_snapshot(server: ServerConfig, settings: Settings, target_dir: Path) -> HostProbe:
    """Fetch ``/etc/os-release`` and the allowlisted package DB into ``target_dir``."""
    probe_raw = _run_ssh_bounded(
        build_ssh_argv(server, settings, REMOTE_PROBE_SCRIPT),
        timeout_sec=settings.ssh_timeout,
        max_bytes=MAX_PROBE_BYTES,
    )
    probe = parse_probe_output(probe_raw.decode("utf-8", errors="replace"))

    if probe.pkgdb_type not in ALLOWED_PKGDB_SPECS:
        raise SSHCollectError(
            f"Unsupported or unreadable package DB on {server.host} "
            f"(OS: {probe.os_pretty_name}). Supported: dpkg, rpm, apk."
        )

    remote_path, local_rel = ALLOWED_PKGDB_SPECS[probe.pkgdb_type]
    pkg_dst = target_dir / local_rel
    _run_ssh_bounded(
        build_ssh_argv(server, settings, f"cat {remote_path}"),
        timeout_sec=max(settings.ssh_timeout * 2, 30),
        max_bytes=MAX_PKGDB_BYTES,
        dest_path=pkg_dst,
    )
    if not pkg_dst.is_file() or pkg_dst.stat().st_size == 0:
        raise SSHCollectError(f"Empty package database received from {remote_path}")

    os_dst = target_dir / "etc" / "os-release"
    os_dst.parent.mkdir(parents=True, exist_ok=True)
    os_dst.write_text(probe.os_release_text, encoding="utf-8")
    if probe.debian_version:
        (target_dir / "etc" / "debian_version").write_text(
            probe.debian_version + "\n", encoding="utf-8"
        )
    return probe
