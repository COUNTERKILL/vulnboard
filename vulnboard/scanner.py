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
"""Trivy runner, CISA KEV cache, triage engine, and scan coordinator (stdlib only)."""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import ServerConfig, Settings
from .ssh_collect import HostProbe, SSHCollectError, collect_host_snapshot

CISA_KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)
KEV_TTL_SEC = 24 * 3600
MAX_KEV_BYTES = 16 * 1024 * 1024
MAX_TRIVY_DB_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB hard cap on trivy.db copy

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
# Must start AND end with alphanumeric so apt-get modifiers like `curl-` / `curl+` cannot pass.
_SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.+:@_-]{0,126}[A-Za-z0-9])?\Z")

REPORT_SCHEMA_VERSION = 2

ALLOWED_ADVISORY_HOSTS = frozenset({
    "avd.aquasec.com",
    "nvd.nist.gov",
    "security-tracker.debian.org",
    "lists.debian.org",
    "ubuntu.com",
    "people.canonical.com",
    "access.redhat.com",
    "bugzilla.redhat.com",
    "cve.org",
    "www.cve.org",
    "cve.mitre.org",
    "github.com",
    "cisa.gov",
    "www.cisa.gov",
    "errata.almalinux.org",
    "errata.rockylinux.org",
    "security.alpinelinux.org",
    "linux.oracle.com",
    "www.suse.com",
    "security.suse.com",
})


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _safe_url(raw: Any) -> str:
    """Allow only clean https:// links to known advisory hosts (no query/fragment)."""
    if not isinstance(raw, str):
        return ""
    url = raw.strip()
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return ""
    try:
        parsed = urlparse(url)
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https"
        or host not in ALLOWED_ADVISORY_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        return ""
    return url


def _parse_iso_date(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _cvss_score(vuln: dict[str, Any]) -> float | None:
    cvss = vuln.get("CVSS")
    if not isinstance(cvss, dict):
        return None
    scores = [
        float(entry[k])
        for entry in cvss.values()
        if isinstance(entry, dict)
        for k in ("V3Score", "V2Score")
        if isinstance(entry.get(k), (int, float))
    ]
    return round(max(scores), 1) if scores else None


def _check_data_dir_permissions(data_dir: Path) -> str:
    """Warn (without chmodding) if an existing data_dir is accessible to other users."""
    try:
        mode = stat.S_IMODE(os.stat(data_dir).st_mode)
    except OSError:
        return ""
    if mode & 0o077:
        return (
            f"Каталог данных {data_dir} доступен другим пользователям (права {mode:04o}); "
            f"рекомендуется: chmod 700 {data_dir}"
        )
    return ""


def _ensure_private_dir(path: Path) -> None:
    """Create ``path`` with 0700 if missing; never alter permissions of existing dirs."""
    if path.exists():
        return
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def _write_private_file(path: Path, data: bytes) -> None:
    """Atomically write ``data`` to ``path`` with 0600 mode using a non-predictable temp file."""
    _ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def load_cisa_kev(data_dir: Path, enabled: bool = True) -> tuple[set[str], dict[str, Any]]:
    """Load CISA KEV CVE IDs with a 24h local cache. Never fails a scan if offline."""
    if not enabled:
        return set(), {"enabled": False, "count": 0, "status": "disabled"}

    cache = data_dir / "cisa_kev.json"
    warning = ""

    stale = not cache.is_file() or (time.time() - cache.stat().st_mtime) >= KEV_TTL_SEC
    used_fallback = False
    primary_err: Exception | None = None
    used_url = ""
    if stale:
        last_exc: Exception | None = None
        for idx, url in enumerate(CISA_KEV_URLS):
            req = urllib.request.Request(url, headers={"Accept": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = resp.read(MAX_KEV_BYTES + 1)
                    if len(data) > MAX_KEV_BYTES:
                        raise ValueError("CISA KEV feed exceeded size limit")
                    parsed_dl = json.loads(data.decode("utf-8"))
                    if not isinstance(parsed_dl, dict):
                        raise ValueError("CISA KEV feed must be a JSON object")
                    _write_private_file(cache, data)
                    last_exc = None
                    used_url = url
                    used_fallback = idx > 0
                    break
            except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as exc:
                if idx == 0:
                    primary_err = exc
                last_exc = exc
        if last_exc is not None:
            warning = f"Не удалось обновить CISA KEV ({last_exc})"
        elif used_fallback:
            warning = (
                f"www.cisa.gov недоступен ({primary_err}); "
                "CISA KEV загружен с зеркала GitHub (cisagov/kev-data)"
            )

    if not cache.is_file():
        return set(), {"enabled": True, "count": 0, "status": "unavailable", "warning": warning}

    try:
        parsed = json.loads(cache.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("CISA KEV cache is not a JSON object")
        vulns = parsed.get("vulnerabilities", [])
        if not isinstance(vulns, list):
            raise ValueError("CISA KEV 'vulnerabilities' is not a list")
        ids = {
            str(item.get("cveID", "")).strip().upper()
            for item in vulns
            if isinstance(item, dict) and item.get("cveID")
        }
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return set(), {"enabled": True, "count": 0, "status": "error", "warning": str(exc)}

    status = "fallback" if used_fallback else ("cached" if warning else "ok")
    return ids, {
        "enabled": True,
        "count": len(ids),
        "status": status,
        "source": used_url,
        "warning": warning,
    }


def _find_binary(name_or_path: str, hint: str) -> str:
    exe = shutil.which(name_or_path) or (name_or_path if Path(name_or_path).is_file() else None)
    if not exe:
        raise RuntimeError(f"Бинарник '{name_or_path}' не найден в PATH. {hint}")
    return exe


def _clean_docker_env() -> dict[str, str]:
    """Strip SSH_* variables before invoking the container runtime CLI."""
    return {k: v for k, v in os.environ.items() if not k.startswith("SSH_")}


def _docker_hardened_prefix(
    docker_exe: str,
    cache_dir: Path,
    rootfs_dir: Path | None,
    network_none: bool,
    container_name: str | None = None,
) -> list[str]:
    """Least-privilege Docker/Podman invocation for Trivy (non-root, read-only, no caps)."""
    argv = [docker_exe, "run", "--rm", "--init"]
    if container_name:
        argv.extend(["--name", container_name])
    argv.extend([
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--cap-drop=ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--pids-limit=128",
        "--memory=2g",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m",
        "-e", "HOME=/tmp",
        "-e", "XDG_CACHE_HOME=/cache",
        "-e", "TRIVY_DISABLE_TELEMETRY=true",
        "-e", "TRIVY_SKIP_VERSION_CHECK=true",
        "-v", f"{cache_dir.resolve()}:/cache:rw",
    ])
    if network_none:
        argv.append("--network=none")
    if rootfs_dir is not None:
        argv.extend(["-v", f"{rootfs_dir.resolve()}:/scan:ro"])
    return argv


def _force_remove_container(docker_exe: str, container_name: str) -> str:
    """Remove a timed-out container; returns an error message if cleanup failed."""
    try:
        proc = subprocess.run(
            [docker_exe, "rm", "-f", container_name],
            stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", errors="replace",
            timeout=15, shell=False, check=False, env=_clean_docker_env(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return err or f"exit status {proc.returncode}"
    return ""


def build_trivy_db_argv(
    settings: Settings, cache_dir: Path, container_name: str | None = None
) -> list[str]:
    """Build Docker argv to refresh Trivy DB (no server snapshots mounted)."""
    docker_exe = _find_binary(
        settings.docker_bin, "Установите docker.io или podman из официального репозитория ОС."
    )
    argv = [
        *_docker_hardened_prefix(
            docker_exe, cache_dir, rootfs_dir=None, network_none=False, container_name=container_name
        ),
        settings.trivy_image,
        "image", "--download-db-only", "--disable-telemetry", "--skip-version-check",
        "--cache-dir", "/cache", "--quiet",
    ]
    if settings.trivy_db_repository:
        argv.extend(["--db-repository", settings.trivy_db_repository])
    return argv


def build_trivy_scan_argv(
    settings: Settings, cache_dir: Path, rootfs_dir: Path, container_name: str | None = None
) -> list[str]:
    """Build Docker argv to scan a snapshot strictly offline (--network=none)."""
    docker_exe = _find_binary(
        settings.docker_bin, "Установите docker.io или podman из официального репозитория ОС."
    )
    return [
        *_docker_hardened_prefix(
            docker_exe, cache_dir, rootfs_dir=rootfs_dir, network_none=True, container_name=container_name
        ),
        settings.trivy_image,
        "rootfs", "--scanners", "vuln", "--list-all-pkgs", "--skip-db-update", "--offline-scan",
        "--disable-telemetry", "--skip-version-check",
        "--cache-dir", "/cache", "--format", "json", "/scan",
    ]


def _ensure_trivy_cache_dir(data_dir: Path) -> Path:
    _ensure_private_dir(data_dir)
    cache_dir = data_dir / "trivy-cache"
    _ensure_private_dir(cache_dir)
    return cache_dir


def _copy_regular_nofollow(dir_fd: int, filename: str, dst_path: Path) -> bool:
    """Copy a regular file relative to ``dir_fd`` without ever following symlinks or blocking on FIFOs."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        src_fd = os.open(filename, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise RuntimeError(
                f"Обнаружена символическая ссылка вместо файла {filename} в кэше Trivy"
            ) from exc
        raise

    dst_fd = -1
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Файл {filename} в кэше Trivy не является обычным файлом")
        if st.st_size > MAX_TRIVY_DB_BYTES:
            raise RuntimeError(
                f"Файл {filename} в кэше Trivy превышает лимит размера "
                f"({st.st_size // (1024 * 1024)} МиБ > {MAX_TRIVY_DB_BYTES // (1024 * 1024)} МиБ)"
            )
        dst_fd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(src_fd, "rb") as src_f, os.fdopen(dst_fd, "wb") as dst_f:
            src_fd = -1
            dst_fd = -1
            written = 0
            while True:
                chunk = src_f.read(256 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_TRIVY_DB_BYTES:
                    raise RuntimeError(f"Файл {filename} в кэше Trivy превышает лимит размера")
                dst_f.write(chunk)
        return True
    finally:
        if src_fd >= 0:
            os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)


def _stage_ephemeral_trivy_db(persistent_cache: Path, ephemeral_cache: Path) -> None:
    """Copy ONLY known regular Trivy DB files using O_NOFOLLOW into an ephemeral dir.

    - Uses ``O_NOFOLLOW | O_DIRECTORY`` + ``dir_fd`` so a malicious Trivy image
      cannot plant a symlink inside ``data/trivy-cache`` to exfiltrate host files.
    - Prevents a scan container from ever writing back to the persistent cache.
    """
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        cache_fd = os.open(persistent_cache, dir_flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise RuntimeError("Каталог кэша Trivy не должен быть символической ссылкой") from exc
        raise RuntimeError(f"Не удалось открыть кэш Trivy {persistent_cache}: {exc}") from exc

    db_fd = -1
    try:
        try:
            db_fd = os.open("db", dir_flags, dir_fd=cache_fd)
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"Локальная база Trivy не найдена в {persistent_cache / 'db'}. "
                "Проверьте доступность сети/образа на шаге обновления базы."
            ) from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise RuntimeError("Обнаружена символическая ссылка вместо каталога db в кэше Trivy") from exc
            raise

        dst_db = ephemeral_cache / "db"
        dst_db.mkdir(parents=True, exist_ok=True, mode=0o700)
        copied_db = _copy_regular_nofollow(db_fd, "trivy.db", dst_db / "trivy.db")
        _copy_regular_nofollow(db_fd, "metadata.json", dst_db / "metadata.json")
        if not copied_db:
            raise RuntimeError(
                f"Локальная база Trivy не найдена в {persistent_cache / 'db'}. "
                "Проверьте доступность сети/образа на шаге обновления базы."
            )
    finally:
        if db_fd >= 0:
            os.close(db_fd)
        os.close(cache_fd)


def update_trivy_db(settings: Settings, data_dir: Path) -> str:
    """Update local Trivy DB once before scanning; returns a warning on failure."""
    cache_dir = _ensure_trivy_cache_dir(data_dir)
    cname = f"vulnboard-db-{secrets.token_hex(6)}"
    argv = build_trivy_db_argv(settings, cache_dir, container_name=cname)
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", errors="replace",
            timeout=240, shell=False, check=False, env=_clean_docker_env(),
        )
    except subprocess.TimeoutExpired:
        rm_err = _force_remove_container(argv[0], cname)
        suffix = f"; не удалось удалить контейнер {cname}: {rm_err[:200]}" if rm_err else ""
        return f"Таймаут обновления базы Trivy (240s){suffix}"
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return f"Не удалось обновить базу Trivy: {err[-1000:]}"
    return ""


def run_trivy_rootfs(
    rootfs_dir: Path,
    settings: Settings,
    data_dir: Path,
    ephemeral_cache_dir: Path | None = None,
) -> dict[str, Any]:
    """Scan a collected minimal rootfs directory inside an offline Trivy container."""
    cname = f"vulnboard-scan-{secrets.token_hex(6)}"

    def _exec(cache_path: Path) -> subprocess.CompletedProcess[str]:
        argv = build_trivy_scan_argv(settings, cache_path, rootfs_dir, container_name=cname)
        try:
            return subprocess.run(
                argv, stdin=subprocess.DEVNULL, capture_output=True,
                encoding="utf-8", errors="replace",
                timeout=120, shell=False, check=False, env=_clean_docker_env(),
            )
        except subprocess.TimeoutExpired as exc:
            rm_err = _force_remove_container(argv[0], cname)
            suffix = f"; не удалось удалить контейнер {cname}: {rm_err[:200]}" if rm_err else ""
            raise RuntimeError(f"Trivy превысил таймаут (120s){suffix}") from exc

    if ephemeral_cache_dir is not None:
        proc = _exec(ephemeral_cache_dir)
    else:
        persistent_cache = _ensure_trivy_cache_dir(data_dir)
        with tempfile.TemporaryDirectory(prefix=".scan_db_", dir=data_dir) as tmp_cache:
            _stage_ephemeral_trivy_db(persistent_cache, Path(tmp_cache))
            proc = _exec(Path(tmp_cache))

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Trivy вернул ошибку ({proc.returncode}): {err[:300]}")
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Trivy вернул некорректный JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("Trivy вернул неожиданный JSON (ожидался объект)")
    meta = parsed.get("Metadata")
    meta_os = meta.get("OS") if isinstance(meta, dict) else None
    family = str(meta_os.get("Family", "") or "").strip().lower() if isinstance(meta_os, dict) else ""
    os_name = str(meta_os.get("Name", "") or "").strip() if isinstance(meta_os, dict) else ""
    if not family or family == "none":
        raise RuntimeError("Trivy не определил ОС сервера, пакеты не проверялись")

    results = parsed.get("Results")
    os_results = (
        [r for r in results if isinstance(r, dict) and r.get("Class") == "os-pkgs"]
        if isinstance(results, list)
        else []
    )
    pkg_count = sum(len(r.get("Packages") or []) for r in os_results if isinstance(r.get("Packages"), list))
    vuln_count = sum(
        len(r.get("Vulnerabilities") or []) for r in os_results if isinstance(r.get("Vulnerabilities"), list)
    )
    os_label = f"{family} {os_name}".strip()
    stderr_low = (proc.stderr or "").lower()
    if "unsupported os" in stderr_low or "os is not supported" in stderr_low:
        raise RuntimeError(
            f"ОС сервера ({os_label}) не поддерживается базой Trivy, пакеты не проверялись"
        )
    if "not on the eol list" in stderr_low and vuln_count == 0:
        raise RuntimeError(
            f"Версия ОС ({os_label}) неизвестна базе уязвимостей Trivy, проверка не выполнена"
        )
    if not os_results or (pkg_count == 0 and vuln_count == 0):
        raise RuntimeError("Trivy не прочитал ни одного пакета ОС из базы пакетов, проверка не выполнена")
    return parsed


_KERNEL_REL_RE = re.compile(
    r"^(\d+(?:\.\d+)*(?:-\d+)?(?:\+[A-Za-z0-9.]+)?)(?:-([A-Za-z][A-Za-z0-9._-]*))?\Z"
)


def _read_dpkg_installed_packages(rootfs_dir: Path) -> set[str]:
    """Parse exact installed package names from collected ``var/lib/dpkg/status``."""
    return set(_read_dpkg_installed_versions(rootfs_dir).keys())


def _read_dpkg_installed_versions(rootfs_dir: Path) -> dict[str, str]:
    """Parse ``Package -> Version`` for installed packages from ``var/lib/dpkg/status``."""
    status_file = rootfs_dir / "var" / "lib" / "dpkg" / "status"
    if not status_file.is_file():
        return {}
    installed: dict[str, str] = {}
    cur_pkg = ""
    cur_ver = ""
    cur_installed = False
    with status_file.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line == "\n" or line == "\r\n":
                if cur_pkg and cur_installed:
                    installed[cur_pkg] = cur_ver
                cur_pkg = ""
                cur_ver = ""
                cur_installed = False
            elif line.startswith("Package:"):
                cur_pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                cur_ver = line.split(":", 1)[1].strip()
            elif line.startswith("Status:"):
                cur_installed = "installed" in line.split(":", 1)[1].split()
    if cur_pkg and cur_installed:
        installed[cur_pkg] = cur_ver
    return installed


def _ver_nums(text: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", text))


def _detect_newer_installed_kernel(running_kernel: str, installed_versions: dict[str, str]) -> tuple[str, bool]:
    """Compare running ``uname -r`` against installed ``linux-image-*`` packages of the same flavour.

    Returns ``(newer_pkg_name_or_empty, has_installed_kernel_images)``.
    """
    m_run = _KERNEL_REL_RE.match(running_kernel.strip())
    if not m_run:
        return "", False
    run_ver_str, run_flavour = m_run.group(1), m_run.group(2) or ""
    run_nums = _ver_nums(run_ver_str)

    same_flavour: list[tuple[tuple[int, ...], str]] = []
    any_kernel_imgs = False
    for pkg in installed_versions:
        if not pkg.startswith("linux-image-") or pkg.endswith(("-dbg", "-unsigned")):
            continue
        rel = pkg[len("linux-image-") :]
        m_pkg = _KERNEL_REL_RE.match(rel)
        if not m_pkg:
            continue
        any_kernel_imgs = True
        p_ver_str, p_flavour = m_pkg.group(1), m_pkg.group(2) or ""
        if p_flavour == run_flavour:
            same_flavour.append((_ver_nums(p_ver_str), pkg))

    if not same_flavour:
        return "", any_kernel_imgs
    best_nums, best_pkg = max(same_flavour, key=lambda x: (x[0], x[1]))
    running_pkg = f"linux-image-{running_kernel.strip()}"
    if best_nums > run_nums or (running_pkg not in installed_versions and best_pkg != running_pkg):
        return best_pkg, True
    return "", True


_LINUX_SIGNED_SOURCE_RE = re.compile(
    r"^Source:\s*linux-signed-[A-Za-z0-9._-]+(?:\s*\([^)]*\))?\s*\Z"
)


def _rewrite_running_kernel_dpkg_source(rootfs_dir: Path, running_kernel: str) -> str:
    """In the ephemeral rootfs copy, rewrite ``Source: linux-signed-*`` -> ``Source: linux``
    for the currently running ``linux-image-<uname -r>`` package so Trivy matches Debian
    kernel advisories without altering anything on the target server.
    """
    rk = running_kernel.strip()
    if not rk or rk == "unknown":
        return ""
    target_pkg = f"linux-image-{rk}"
    status_file = rootfs_dir / "var" / "lib" / "dpkg" / "status"
    if not status_file.is_file():
        return target_pkg

    text = status_file.read_text(encoding="utf-8", errors="replace")
    stanzas = text.split("\n\n")
    changed = False
    for idx, stanza in enumerate(stanzas):
        if f"Package: {target_pkg}" not in stanza:
            continue
        lines = stanza.split("\n")
        pkg_match = any(ln.strip() == f"Package: {target_pkg}" for ln in lines)
        inst_match = any(
            ln.startswith("Status:") and "installed" in ln.split(":", 1)[1].split()
            for ln in lines
        )
        if not (pkg_match and inst_match):
            continue
        new_lines = []
        for ln in lines:
            if _LINUX_SIGNED_SOURCE_RE.match(ln):
                new_lines.append("Source: linux")
                changed = True
            else:
                new_lines.append(ln)
        if changed:
            stanzas[idx] = "\n".join(new_lines)
        break

    if changed:
        status_file.write_text("\n\n".join(stanzas), encoding="utf-8")
    return target_pkg


def build_kernel_upgrade_command(
    pkgdb_type: str, packages: list[str], installed_pkgs: set[str] | None = None
) -> str:
    """Build a safe kernel upgrade command (strictly installed linux-image-* packages, --no-remove)."""
    if pkgdb_type != "dpkg":
        return ""
    safe = sorted({
        p for p in packages
        if p.startswith("linux-image-") and _is_safe_upgrade_pkg(p, pkgdb_type, installed_pkgs)
    })
    if not safe:
        return ""
    return f"sudo apt-get update && sudo apt-get install --no-remove -y {' '.join(safe)}"


def _is_safe_upgrade_pkg(pkg: str, pkgdb_type: str, installed_pkgs: set[str] | None) -> bool:
    if not _SAFE_PKG_RE.match(pkg):
        return False
    # For dpkg/apt-get, require an exact match against installed packages so a
    # hostile Trivy image cannot smuggle a non-existent name with '.' that
    # triggers apt-get POSIX regex matching across dozens of packages.
    if pkgdb_type == "dpkg" and installed_pkgs is not None and pkg not in installed_pkgs:
        return False
    return True


def build_upgrade_command(
    pkgdb_type: str,
    os_id: str,
    os_version: str,
    packages: list[str],
    installed_pkgs: set[str] | None = None,
) -> str:
    """Build a safe, copy-pasteable OS package upgrade command."""
    safe = sorted({p for p in packages if _is_safe_upgrade_pkg(p, pkgdb_type, installed_pkgs)})
    if not safe:
        return ""
    joined = " ".join(safe)
    if pkgdb_type == "dpkg":
        return f"sudo apt-get update && sudo apt-get install --only-upgrade --no-remove -y {joined}"
    if pkgdb_type == "apk":
        return f"sudo apk update && sudo apk upgrade {joined}"
    if pkgdb_type.startswith("rpm"):
        if os_id.lower() in ("centos", "rhel", "ol") and os_version.startswith("7"):
            return f"sudo yum update -y {joined}"
        return f"sudo dnf upgrade -y {joined}"
    return ""


def build_obsolete_check_command(
    pkgdb_type: str, packages: list[str], installed_pkgs: set[str] | None = None
) -> str:
    """Build a safe dry-run (`-s`) purge check command for obsolete dpkg packages."""
    if pkgdb_type != "dpkg":
        return ""
    safe = sorted({p for p in packages if _is_safe_upgrade_pkg(p, pkgdb_type, installed_pkgs)})
    if not safe:
        return ""
    return f"apt-get -s purge {' '.join(safe)}"


def build_rdepends_command(
    pkgdb_type: str, pkg: str, installed_pkgs: set[str] | None = None
) -> str:
    """Build a safe read-only reverse-dependency check command for a dpkg package."""
    if pkgdb_type != "dpkg" or not _is_safe_upgrade_pkg(pkg, pkgdb_type, installed_pkgs):
        return ""
    return f"apt-cache rdepends --installed {pkg}"


def triage_trivy_report(
    trivy_data: dict[str, Any],
    probe: HostProbe,
    kev_ids: set[str],
    fresh_unfixed_days: int = 60,
    now: datetime | None = None,
    installed_pkgs: set[str] | None = None,
    ignore_cves: dict[str, str] | set[str] | frozenset[str] = frozenset(),
    running_kernel_pkg: str = "",
) -> dict[str, Any]:
    """Classify vulnerabilities into actionable / obsolete_garbage / obsolete_manual / watch / backlog
    plus compact ``kernel_cves`` counters for the currently running kernel package.
    """
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=fresh_unfixed_days)
    obsolete_set = set(probe.obsolete_pkgs)
    obsolete_garbage_set = set(probe.obsolete_garbage_pkgs)
    ignore_map: dict[str, str] = (
        {k.upper(): v for k, v in ignore_cves.items()}
        if isinstance(ignore_cves, dict)
        else {c.upper(): "" for c in ignore_cves}
    )
    buckets: dict[str, list[dict[str, Any]]] = {
        "actionable": [], "obsolete_garbage": [], "obsolete_manual": [], "watch": [], "backlog": [],
    }
    ignored_items: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    kernel_cves: dict[str, Any] = {
        "pkg": running_kernel_pkg,
        "actionable": 0,
        "actionable_kev": 0,
        "actionable_critical": 0,
        "actionable_high": 0,
        "fixed_version": "",
        "unfixed_important": 0,
        "unfixed_kev": 0,
        "unfixed_critical": 0,
        "backlog": 0,
        "kev_ids": [],
        "unfixed_ids": [],
    }
    kernel_kev_ids: set[str] = set()
    kernel_unfixed_ids: set[str] = set()

    for res in trivy_data.get("Results") or []:
        if not isinstance(res, dict):
            continue
        for v in res.get("Vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            cve_id = str(v.get("VulnerabilityID", "")).strip()
            pkg = str(v.get("PkgName", "")).strip()
            installed = str(v.get("InstalledVersion", "")).strip()
            if not cve_id or not pkg or (cve_id, pkg, installed) in seen:
                continue
            seen.add((cve_id, pkg, installed))

            fixed = str(v.get("FixedVersion", "") or "").strip()
            sev = str(v.get("Severity", "UNKNOWN") or "UNKNOWN").upper()
            if sev not in SEVERITY_RANK:
                sev = "UNKNOWN"
            status = str(v.get("Status", "") or "").strip().lower()
            pub_dt = _parse_iso_date(v.get("PublishedDate"))
            in_kev = cve_id.upper() in kev_ids

            if running_kernel_pkg and pkg == running_kernel_pkg:
                # Aggregate running kernel CVEs into compact summary counters so thousands
                # of kernel advisories never flood the report or package tables.
                if fixed:
                    kernel_cves["actionable"] += 1
                    if in_kev:
                        kernel_cves["actionable_kev"] += 1
                        kernel_kev_ids.add(cve_id)
                    if sev == "CRITICAL":
                        kernel_cves["actionable_critical"] += 1
                    elif sev == "HIGH":
                        kernel_cves["actionable_high"] += 1
                    if not kernel_cves["fixed_version"] or _ver_nums(fixed) > _ver_nums(kernel_cves["fixed_version"]):
                        kernel_cves["fixed_version"] = fixed
                else:
                    is_important = (
                        in_kev
                        or (status == "end_of_life" and sev in ("CRITICAL", "HIGH"))
                        or (
                            sev == "CRITICAL"
                            and status not in ("will_not_fix", "fix_deferred", "not_affected")
                            and (pub_dt is None or pub_dt >= cutoff)
                        )
                    )
                    if cve_id.upper() in ignore_map:
                        ignored_items.append({
                            "id": cve_id, "pkg": pkg, "installed": installed, "fixed": "",
                            "severity": sev, "status": status or "affected", "watch_reason": "",
                            "in_kev": in_kev, "cvss": _cvss_score(v),
                            "title": str(v.get("Title", "") or "").strip()[:200],
                            "published": pub_dt.date().isoformat() if pub_dt else "",
                            "url": _safe_url(v.get("PrimaryURL")),
                            "ignore_reason": ignore_map[cve_id.upper()],
                            "original_bucket": "watch" if is_important else "backlog",
                        })
                    elif is_important:
                        kernel_cves["unfixed_important"] += 1
                        if in_kev:
                            kernel_cves["unfixed_kev"] += 1
                            kernel_kev_ids.add(cve_id)
                        if sev == "CRITICAL":
                            kernel_cves["unfixed_critical"] += 1
                        kernel_unfixed_ids.add(cve_id)
                    else:
                        kernel_cves["backlog"] += 1
                continue

            is_obsolete = pkg in obsolete_set

            watch_reason = ""
            if is_obsolete:
                # Split obsolete packages strictly into two distinct action groups:
                # - obsolete_garbage (?obsolete ?garbage): auto-installed with zero reverse deps,
                #   safe to dry-run purge in one command.
                # - obsolete_manual (?obsolete without ?garbage): manually installed or depended on,
                #   never placed into any purge command — requires manual review.
                bucket = "obsolete_garbage" if pkg in obsolete_garbage_set else "obsolete_manual"
            elif fixed:
                bucket = "actionable"
            elif in_kev:
                bucket, watch_reason = "watch", "Активно эксплуатируется (CISA KEV), патча пока нет"
            elif status == "end_of_life" and sev in ("CRITICAL", "HIGH"):
                bucket, watch_reason = "watch", "Пакет или ОС в EOL — патчей больше не будет"
            elif (
                sev == "CRITICAL"
                and status not in ("will_not_fix", "fix_deferred", "not_affected")
                and (pub_dt is None or pub_dt >= cutoff)
            ):
                bucket, watch_reason = "watch", f"Свежая CRITICAL (<= {fresh_unfixed_days} дн.) без патча"
            else:
                bucket = "backlog"

            item = {
                "id": cve_id,
                "pkg": pkg,
                "installed": installed,
                "fixed": "" if is_obsolete else fixed,
                "severity": sev,
                "status": "obsolete" if is_obsolete else (status or ("fixed" if fixed else "affected")),
                "watch_reason": watch_reason,
                "in_kev": in_kev,
                "cvss": _cvss_score(v),
                "title": str(v.get("Title", "") or "").strip()[:200],
                "published": pub_dt.date().isoformat() if pub_dt else "",
                "url": _safe_url(v.get("PrimaryURL")),
            }
            # ignore_cves only suppresses unfixed repo vulnerabilities (watch/backlog) —
            # never hides packages that already have an available patch ("actionable") or obsolete packages.
            if bucket in ("watch", "backlog") and cve_id.upper() in ignore_map:
                item["ignore_reason"] = ignore_map[cve_id.upper()]
                item["original_bucket"] = bucket
                ignored_items.append(item)
            else:
                buckets[bucket].append(item)

    sort_key = lambda x: (0 if x["in_kev"] else 1, -SEVERITY_RANK[x["severity"]], -(x["cvss"] or -1.0), x["pkg"], x["id"])
    for items in buckets.values():
        items.sort(key=sort_key)
    ignored_items.sort(key=sort_key)

    def _group_packages(items: list[dict[str, Any]], include_fixed: bool = False) -> list[dict[str, Any]]:
        pmap: dict[str, dict[str, Any]] = {}
        for v in items:
            p = pmap.get(v["pkg"])
            if p is None:
                entry: dict[str, Any] = {
                    "pkg": v["pkg"], "installed": v["installed"],
                    "max_severity": v["severity"], "has_kev": v["in_kev"],
                    "cve_count": 1, "cves": [v["id"]],
                }
                if include_fixed:
                    entry["fixed"] = v["fixed"]
                pmap[v["pkg"]] = entry
            else:
                p["cve_count"] += 1
                if v["id"] not in p["cves"]:
                    p["cves"].append(v["id"])
                p["has_kev"] = p["has_kev"] or v["in_kev"]
                if SEVERITY_RANK[v["severity"]] > SEVERITY_RANK[p["max_severity"]]:
                    p["max_severity"] = v["severity"]
                    if include_fixed:
                        p["fixed"] = v["fixed"] or p["fixed"]
        return sorted(
            pmap.values(),
            key=lambda p: (0 if p["has_kev"] else 1, -SEVERITY_RANK[p["max_severity"]], -p["cve_count"], p["pkg"]),
        )

    packages = _group_packages(buckets["actionable"], include_fixed=True)
    obsolete_garbage_packages = _group_packages(buckets["obsolete_garbage"])
    obsolete_manual_packages = _group_packages(buckets["obsolete_manual"])
    for p in obsolete_manual_packages:
        p["rdepends_cmd"] = build_rdepends_command(probe.pkgdb_type, p["pkg"], installed_pkgs)

    urgent_pkgs = [p["pkg"] for p in packages if p["has_kev"] or p["max_severity"] == "CRITICAL"]
    high_pkgs = [p["pkg"] for p in packages if p["has_kev"] or p["max_severity"] in ("CRITICAL", "HIGH")]
    all_pkgs = [p["pkg"] for p in packages]
    obsolete_garbage_pkgs = [p["pkg"] for p in obsolete_garbage_packages]

    skipped_pkgs = sorted({
        p for p in (all_pkgs + obsolete_garbage_pkgs) if not _is_safe_upgrade_pkg(p, probe.pkgdb_type, installed_pkgs)
    })
    all_items = (
        buckets["actionable"]
        + buckets["obsolete_garbage"]
        + buckets["obsolete_manual"]
        + buckets["watch"]
        + buckets["backlog"]
    )
    kernel_cves["kev_ids"] = sorted(kernel_kev_ids)[:12]
    kernel_cves["unfixed_ids"] = sorted(kernel_unfixed_ids)[:12]
    return {
        "counts": {
            "actionable": len(buckets["actionable"]),
            "actionable_packages": len(packages),
            "actionable_critical": sum(1 for v in buckets["actionable"] if v["severity"] == "CRITICAL"),
            "obsolete_garbage": len(buckets["obsolete_garbage"]),
            "obsolete_garbage_packages": len(obsolete_garbage_packages),
            "obsolete_manual": len(buckets["obsolete_manual"]),
            "obsolete_manual_packages": len(obsolete_manual_packages),
            "watch": len(buckets["watch"]),
            "backlog": len(buckets["backlog"]),
            "kev": sum(1 for v in all_items if v["in_kev"]) + kernel_cves["actionable_kev"] + kernel_cves["unfixed_kev"],
            "ignored": len(ignored_items),
            "kernel_actionable": kernel_cves["actionable"],
            "kernel_unfixed_important": kernel_cves["unfixed_important"],
        },
        "remediation": {
            "urgent_cmd": build_upgrade_command(probe.pkgdb_type, probe.os_id, probe.os_version_id, urgent_pkgs, installed_pkgs),
            "high_cmd": build_upgrade_command(probe.pkgdb_type, probe.os_id, probe.os_version_id, high_pkgs, installed_pkgs),
            "all_cmd": build_upgrade_command(probe.pkgdb_type, probe.os_id, probe.os_version_id, all_pkgs, installed_pkgs),
            "obsolete_check_cmd": build_obsolete_check_command(probe.pkgdb_type, obsolete_garbage_pkgs, installed_pkgs),
            "skipped_packages": skipped_pkgs,
        },
        "kernel_cves": kernel_cves,
        "ignored_cves": sorted({v["id"].upper() for v in ignored_items}),
        "ignored": ignored_items,
        "packages": packages,
        "obsolete_garbage_packages": obsolete_garbage_packages,
        "obsolete_manual_packages": obsolete_manual_packages,
        **buckets,
    }


def _empty_server(srv: ServerConfig, status: str = "pending", error: str = "", scanned_at: str = "") -> dict[str, Any]:
    return {
        "id": srv.id, "name": srv.name, "host": srv.host, "tags": list(srv.tags),
        "status": status, "error": error, "scanned_at": scanned_at,
        "os": {
            "pretty_name": "", "kernel": "", "reboot_required": "unknown",
            "reboot_pkgs": [], "kernel_updates": [], "kernel_reboot_pending": False,
        },
        "counts": {
            "actionable": 0, "actionable_packages": 0, "actionable_critical": 0,
            "obsolete_garbage": 0, "obsolete_garbage_packages": 0,
            "obsolete_manual": 0, "obsolete_manual_packages": 0,
            "watch": 0, "backlog": 0, "kev": 0, "ignored": 0,
            "kernel_updates": 0, "kernel_actionable": 0, "kernel_unfixed_important": 0,
        },
        "remediation": {
            "urgent_cmd": "", "high_cmd": "", "all_cmd": "", "kernel_cmd": "",
            "obsolete_check_cmd": "", "skipped_packages": [],
        },
        "kernel_cves": {
            "pkg": "", "actionable": 0, "actionable_kev": 0, "actionable_critical": 0,
            "actionable_high": 0, "fixed_version": "", "unfixed_important": 0,
            "unfixed_kev": 0, "unfixed_critical": 0, "backlog": 0, "kev_ids": [], "unfixed_ids": [],
        },
        "ignored_cves": [], "ignored": [],
        "packages": [], "obsolete_garbage_packages": [], "obsolete_manual_packages": [],
        "actionable": [], "obsolete_garbage": [], "obsolete_manual": [], "watch": [], "backlog": [],
    }


def _is_valid_server_record(rec: Any) -> bool:
    return (
        isinstance(rec, dict)
        and isinstance(rec.get("id"), str)
        and isinstance(rec.get("counts"), dict)
        and isinstance(rec.get("os"), dict)
    )


def compute_summary(servers: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "servers_total": len(servers),
        "servers_ok": sum(1 for s in servers if s.get("status") == "ok"),
        "servers_error": sum(1 for s in servers if s.get("status") == "error"),
        "servers_reboot": sum(1 for s in servers if s.get("os", {}).get("reboot_required") == "yes"),
        "servers_kernel_update": sum(1 for s in servers if s.get("counts", {}).get("kernel_updates", 0) > 0),
        "kev_total": sum(s.get("counts", {}).get("kev", 0) for s in servers),
        "actionable_total": sum(s.get("counts", {}).get("actionable", 0) for s in servers),
        "actionable_packages_total": sum(s.get("counts", {}).get("actionable_packages", 0) for s in servers),
        "actionable_critical": sum(s.get("counts", {}).get("actionable_critical", 0) for s in servers),
        "obsolete_garbage_packages_total": sum(s.get("counts", {}).get("obsolete_garbage_packages", 0) for s in servers),
        "obsolete_manual_packages_total": sum(s.get("counts", {}).get("obsolete_manual_packages", 0) for s in servers),
        "watch_total": sum(s.get("counts", {}).get("watch", 0) for s in servers),
        "backlog_total": sum(s.get("counts", {}).get("backlog", 0) for s in servers),
        "ignored_total": sum(s.get("counts", {}).get("ignored", 0) for s in servers),
    }


def _scan_one(
    srv: ServerConfig,
    settings: Settings,
    data_dir: Path,
    kev_ids: set[str],
    trivy_lock: threading.Lock,
    ephemeral_cache_dir: Path | None = None,
) -> dict[str, Any]:
    scanned_at = utc_now_iso()
    try:
        with tempfile.TemporaryDirectory(prefix="vulnboard_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            probe = collect_host_snapshot(srv, settings, tmp_path)
            installed_versions = (
                _read_dpkg_installed_versions(tmp_path) if probe.pkgdb_type == "dpkg" else {}
            )
            installed_pkgs = set(installed_versions.keys()) if probe.pkgdb_type == "dpkg" else None
            running_kernel_pkg = (
                _rewrite_running_kernel_dpkg_source(tmp_path, probe.kernel)
                if probe.pkgdb_type == "dpkg"
                else ""
            )
            with trivy_lock:
                trivy_data = run_trivy_rootfs(
                    tmp_path, settings, data_dir, ephemeral_cache_dir=ephemeral_cache_dir
                )
            ignore_map = {r.id.upper(): r.reason for r in settings.ignore_cves}
            for r in srv.ignore_cves:
                ignore_map[r.id.upper()] = r.reason or ignore_map.get(r.id.upper(), "")
            triaged = triage_trivy_report(
                trivy_data,
                probe,
                kev_ids,
                settings.fresh_unfixed_days,
                installed_pkgs=installed_pkgs,
                ignore_cves=ignore_map,
                running_kernel_pkg=running_kernel_pkg,
            )

            reboot_required = probe.reboot_required
            reboot_pkgs = list(probe.reboot_pkgs)
            kernel_updates: list[dict[str, str]] = []
            kernel_cmd = ""
            kernel_reboot_pending = False
            if probe.pkgdb_type == "dpkg":
                newer_kpkg, has_kimgs = (
                    ("", False)
                    if probe.in_container
                    else _detect_newer_installed_kernel(probe.kernel, installed_versions)
                )
                if newer_kpkg:
                    kernel_reboot_pending = True
                    reboot_required = "yes"
                    if newer_kpkg not in reboot_pkgs:
                        reboot_pkgs.insert(0, newer_kpkg)
                elif reboot_required == "unknown" and has_kimgs:
                    reboot_required = "no"

                safe_kpkgs: list[str] = []
                for kpkg, kcand in probe.kernel_upgradable:
                    if kpkg.startswith("linux-image-") and _is_safe_upgrade_pkg(kpkg, probe.pkgdb_type, installed_pkgs):
                        safe_kpkgs.append(kpkg)
                        kernel_updates.append({
                            "pkg": kpkg,
                            "installed": installed_versions.get(kpkg, ""),
                            "candidate": kcand,
                        })
                # Fallback if apt cache on the server was stale, but Trivy found fixed CVEs in running kernel
                kc = triaged["kernel_cves"]
                if not safe_kpkgs and kc["actionable"] > 0 and not kernel_reboot_pending:
                    m_run = _KERNEL_REL_RE.match(probe.kernel.strip())
                    flavour = (m_run.group(2) or "") if m_run else ""
                    meta_pkg = f"linux-image-{flavour}" if flavour else ""
                    if meta_pkg and meta_pkg in installed_versions and _is_safe_upgrade_pkg(meta_pkg, probe.pkgdb_type, installed_pkgs):
                        safe_kpkgs.append(meta_pkg)
                        kernel_updates.append({
                            "pkg": meta_pkg,
                            "installed": installed_versions.get(meta_pkg, ""),
                            "candidate": kc["fixed_version"] or "новее в репозитории",
                        })
                kernel_cmd = build_kernel_upgrade_command(probe.pkgdb_type, safe_kpkgs, installed_pkgs)

            kc = triaged["kernel_cves"]
            triaged["counts"]["kernel_updates"] = (
                len(kernel_updates) if kernel_updates else (1 if kc["actionable"] > 0 and not kernel_reboot_pending else 0)
            )
            triaged["remediation"]["kernel_cmd"] = kernel_cmd

            return {
                "id": srv.id, "name": srv.name, "host": srv.host, "tags": list(srv.tags),
                "status": "ok", "error": "", "scanned_at": scanned_at,
                "os": {
                    "pretty_name": probe.os_pretty_name,
                    "kernel": probe.kernel,
                    "reboot_required": reboot_required,
                    "reboot_pkgs": reboot_pkgs,
                    "kernel_updates": kernel_updates,
                    "kernel_reboot_pending": kernel_reboot_pending,
                },
                **triaged,
            }
    except Exception as exc:  # noqa: BLE001 — isolate any single-server failure from the fleet scan
        return _empty_server(srv, status="error", error=str(exc), scanned_at=scanned_at)


class ScanCoordinator:
    """Thread-safe scan runner and atomic JSON report store."""

    def __init__(self, settings: Settings, servers: tuple[ServerConfig, ...], data_dir: Path) -> None:
        self.settings = settings
        self.servers = servers
        self.data_dir = data_dir
        self.report_path = data_dir / "latest_report.json"
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._state: dict[str, Any] = {
            "running": False, "stage": "idle", "completed": 0, "total": 0, "last_error": "",
        }
        self._report = self._load_report()

    def _load_report(self) -> dict[str, Any]:
        saved_by_id: dict[str, dict[str, Any]] = {}
        saved: dict[str, Any] = {}
        if self.report_path.is_file():
            try:
                loaded = json.loads(self.report_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    saved = loaded
                    raw_srvs = saved.get("servers", [])
                    if isinstance(raw_srvs, list):
                        saved_by_id = {s["id"]: s for s in raw_srvs if _is_valid_server_record(s)}
            except (OSError, json.JSONDecodeError, TypeError):
                saved = {}
        merged = [saved_by_id.get(srv.id) or _empty_server(srv) for srv in self.servers]
        warnings = list(saved.get("warnings", [])) if isinstance(saved.get("warnings"), list) else []
        raw_sv = saved.get("schema_version", 1)
        schema_ver = raw_sv if isinstance(raw_sv, int) and not isinstance(raw_sv, bool) else 0
        if saved_by_id and schema_ver < REPORT_SCHEMA_VERSION:
            stale_note = (
                "Сохранённый отчёт создан старой версией vulnboard (новые поля ядра/скрытых CVE "
                "могут быть пустыми) — нажмите «Просканировать все», чтобы обновить."
            )
            if stale_note not in warnings:
                warnings.append(stale_note)
        return {
            "schema_version": schema_ver if saved_by_id else REPORT_SCHEMA_VERSION,
            "generated_at": saved.get("generated_at", ""),
            "warnings": warnings,
            "kev": saved.get("kev", {"enabled": self.settings.enable_cisa_kev, "count": 0, "status": "idle"}),
            "summary": compute_summary(merged),
            "servers": merged,
        }

    def get_report(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._report))

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def start_scan(self, server_id: str | None = None) -> tuple[bool, str]:
        targets = [s for s in self.servers if server_id is None or s.id == server_id]
        if not targets:
            return False, "Сервер не найден в servers.toml." if server_id else "В servers.toml нет серверов."

        with self._lock:
            if self._state["running"]:
                return False, "Сканирование уже выполняется."
            self._state = {
                "running": True, "stage": "Обновление баз Trivy и CISA KEV…",
                "completed": 0, "total": len(targets), "last_error": "",
            }

        self._thread = threading.Thread(target=self._run_scan, args=(targets, server_id is not None), daemon=True)
        self._thread.start()
        return True, "started"

    def run_blocking_scan(self, server_id: str | None = None) -> dict[str, Any]:
        ok, msg = self.start_scan(server_id=server_id)
        if not ok:
            raise RuntimeError(msg)
        if self._thread is not None:
            self._thread.join()
        err = self.get_status().get("last_error", "")
        if err:
            raise RuntimeError(err)
        return self.get_report()

    def _run_scan(self, targets: list[ServerConfig], partial: bool) -> None:
        warnings: list[str] = []
        try:
            _ensure_private_dir(self.data_dir)
            perm_warn = _check_data_dir_permissions(self.data_dir)
            if perm_warn:
                warnings.append(perm_warn)

            kev_ids, kev_meta = load_cisa_kev(self.data_dir, self.settings.enable_cisa_kev)
            if kev_meta.get("warning"):
                warnings.append(kev_meta["warning"])
            trivy_warn = update_trivy_db(self.settings, self.data_dir)

            with self._lock:
                self._state["stage"] = f"Сканирование серверов (0/{len(targets)})…"

            # Stage db/trivy.db + db/metadata.json ONCE per scan run so scan containers
            # never get write access to persistent data/trivy-cache and we avoid N copies.
            persistent_cache = _ensure_trivy_cache_dir(self.data_dir)
            trivy_lock = threading.Lock()
            results: dict[str, dict[str, Any]] = {}
            with tempfile.TemporaryDirectory(prefix=".scan_db_", dir=self.data_dir) as tmp_cache:
                try:
                    _stage_ephemeral_trivy_db(persistent_cache, Path(tmp_cache))
                except RuntimeError as exc:
                    if trivy_warn:
                        raise RuntimeError(f"{exc} ({trivy_warn})") from exc
                    raise
                if trivy_warn:
                    warnings.append(f"{trivy_warn} (используется локальный кэш)")
                with ThreadPoolExecutor(max_workers=min(self.settings.max_parallel_ssh, len(targets))) as pool:
                    futs = [
                        pool.submit(_scan_one, srv, self.settings, self.data_dir, kev_ids, trivy_lock, Path(tmp_cache))
                        for srv in targets
                    ]
                    for done, fut in enumerate(as_completed(futs), start=1):
                        res = fut.result()
                        results[res["id"]] = res
                        with self._lock:
                            self._state["completed"] = done
                            self._state["stage"] = f"Сканирование серверов ({done}/{len(targets)})…"

            # Warn about unmatched ignore_cves (catches typos, released patches, or removed packages).
            for srv in targets:
                res = results.get(srv.id)
                if not res or res.get("status") != "ok":
                    continue
                matched = {c.upper() for c in res.get("ignored_cves") or []}
                for rule in srv.ignore_cves:
                    if rule.id.upper() not in matched:
                        warnings.append(
                            f"ignore_cves на сервере {srv.name}: {rule.id} не совпала со скрываемыми "
                            "уязвимостями (возможна опечатка, вышел патч или пакет удалён)"
                        )
            if not partial and self.settings.ignore_cves:
                if all(results.get(s.id, {}).get("status") == "ok" for s in targets):
                    all_matched = {
                        c.upper()
                        for r in results.values()
                        for c in (r.get("ignored_cves") or [])
                    }
                    for rule in self.settings.ignore_cves:
                        if rule.id.upper() not in all_matched:
                            warnings.append(
                                f"ignore_cves в [settings]: {rule.id} не совпала ни на одном сервере "
                                "(возможна опечатка, вышел патч или пакет удалён)"
                            )

            with self._lock:
                existing = {s["id"]: s for s in self._report.get("servers", []) if _is_valid_server_record(s)}
                merged = [
                    results[s.id] if s.id in results else (existing[s.id] if partial and s.id in existing else _empty_server(s))
                    for s in self.servers
                ]
                merged.sort(key=lambda s: (
                    0 if s.get("counts", {}).get("kev", 0) > 0 else 1,
                    0 if s.get("status") == "error" else 1,
                    -s.get("counts", {}).get("actionable_critical", 0),
                    -s.get("counts", {}).get("watch", 0),
                    -s.get("counts", {}).get("actionable", 0),
                    str(s.get("name", "")),
                ))
                report = {
                    "schema_version": REPORT_SCHEMA_VERSION,
                    "generated_at": utc_now_iso(),
                    "warnings": warnings,
                    "kev": kev_meta,
                    "summary": compute_summary(merged),
                    "servers": merged,
                }
                self._report = report
                _write_private_file(
                    self.report_path,
                    json.dumps(report, ensure_ascii=True, indent=2).encode("ascii"),
                )
                self._state["stage"] = "Готово"
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._state["last_error"] = str(exc)
                self._state["stage"] = "Ошибка"
        finally:
            with self._lock:
                self._state["running"] = False
