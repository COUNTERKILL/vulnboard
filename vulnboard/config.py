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
"""TOML configuration loader and strict input validation (stdlib only)."""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}\Z")
_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}\Z")
_NAME_RE = re.compile(r"^[\w][\w.: -]{0,63}\Z")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,200}\Z")
_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\Z")
_SEMVER_TAG_RE = re.compile(r":v?\d+\.\d+\.\d+(?:[.-][A-Za-z0-9._-]+)?\Z")
_CVE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}\Z")
_IPV6_ZONE_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}\Z")

ALLOWED_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
ALLOWED_HOST_KEY_MODES = frozenset({"yes", "accept-new"})


class ConfigError(ValueError):
    """Raised when servers.toml is missing or invalid."""


@dataclass(frozen=True)
class IgnoreRule:
    id: str
    reason: str = ""


@dataclass(frozen=True)
class Settings:
    bind_host: str = "127.0.0.1"
    bind_port: int = 8765
    ssh_timeout: int = 15
    max_parallel_ssh: int = 6
    fresh_unfixed_days: int = 60
    strict_host_key_checking: str = "yes"
    enable_cisa_kev: bool = True
    trivy_image: str = ""
    trivy_db_repository: str = ""
    docker_bin: str = "docker"
    ssh_bin: str = "ssh"
    ignore_cves: tuple[IgnoreRule, ...] = ()


@dataclass(frozen=True)
class ServerConfig:
    id: str
    name: str
    host: str
    user: str | None = None
    port: int | None = None
    identity_file: str | None = None
    tags: tuple[str, ...] = ()
    ignore_cves: tuple[IgnoreRule, ...] = ()


def _int_in(val: object, name: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
        raise ConfigError(f"{name} must be an integer between {lo} and {hi}")
    return val


def _validate_host(raw: object, ctx: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigError(f"{ctx}: host must be a non-empty string")
    host = raw.strip()
    if host.startswith("-"):
        raise ConfigError(f"{ctx}: invalid host '{host}'")
    if _HOST_RE.match(host):
        return host
    if "%" in host:
        addr, zone = host.split("%", 1)
        if not _IPV6_ZONE_RE.match(zone):
            raise ConfigError(f"{ctx}: invalid IPv6 zone in host '{host}'")
        try:
            ipaddress.IPv6Address(addr)
            return host
        except ValueError as exc:
            raise ConfigError(f"{ctx}: invalid host '{host}'") from exc
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError as exc:
        raise ConfigError(f"{ctx}: invalid host '{host}'") from exc


def _unique_id(name: str, seen: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "server"
    cid, n = base, 2
    while cid in seen:
        cid, n = f"{base}-{n}", n + 1
    seen.add(cid)
    return cid


def _parse_ignore_cves(raw: object, ctx: str) -> tuple[IgnoreRule, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigError(f"{ctx}: ignore_cves must be a list of CVE IDs or {{id, reason}} tables")
    out: list[IgnoreRule] = []
    seen: dict[str, int] = {}
    for item in raw:
        if isinstance(item, str):
            raw_id, raw_reason = item, ""
        elif isinstance(item, dict):
            if not isinstance(item.get("id"), str):
                raise ConfigError(f"{ctx}: ignore_cves table must contain string 'id'")
            raw_id = item["id"]
            if item.get("reason") is not None and not isinstance(item.get("reason"), str):
                raise ConfigError(f"{ctx}: ignore_cves 'reason' must be a string")
            raw_reason = str(item.get("reason") or "")
        else:
            raise ConfigError(f"{ctx}: ignore_cves entries must be strings or {{id, reason}} tables")
        cid = raw_id.strip().upper()
        if not _CVE_ID_RE.match(cid):
            raise ConfigError(f"{ctx}: invalid CVE ID in ignore_cves: '{raw_id}'")
        reason = " ".join(raw_reason.split())[:200]
        rule = IgnoreRule(id=cid, reason=reason)
        if cid in seen:
            if reason:
                out[seen[cid]] = rule
        else:
            seen[cid] = len(out)
            out.append(rule)
    return tuple(out)


def load_config(path: Path) -> tuple[Settings, tuple[ServerConfig, ...]]:
    """Load and strictly validate ``servers.toml``."""
    if not path.is_file():
        raise ConfigError(
            f"Config file not found: {path}. Copy servers.example.toml to {path.name}."
        )
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Failed to parse {path}: {exc}") from exc

    s = raw.get("settings", {})
    if not isinstance(s, dict):
        raise ConfigError("[settings] must be a table")

    bind_host = str(s.get("bind_host", "127.0.0.1")).strip()
    if bind_host not in ALLOWED_LOOPBACK:
        raise ConfigError(f"bind_host='{bind_host}' is not allowed; loopback only")

    hkc = str(s.get("strict_host_key_checking", "yes")).strip()
    if hkc not in ALLOWED_HOST_KEY_MODES:
        raise ConfigError("strict_host_key_checking must be 'yes' or 'accept-new'")

    enable_kev = s.get("enable_cisa_kev", True)
    if not isinstance(enable_kev, bool):
        raise ConfigError("enable_cisa_kev must be true or false")

    trivy_image = str(s.get("trivy_image", "")).strip()
    if not trivy_image or not _IMAGE_RE.match(trivy_image):
        raise ConfigError(
            "trivy_image must be set to a pinned semver tag (e.g. aquasec/trivy:0.77.0) or @sha256:<64-hex> digest"
        )
    last_part = trivy_image.rsplit("/", 1)[-1]
    if not (_DIGEST_RE.search(trivy_image) or _SEMVER_TAG_RE.search(last_part)):
        raise ConfigError(
            f"trivy_image='{trivy_image}' is not pinned; use an explicit semver tag or @sha256:<64-hex> digest (floating tags like latest/canary are forbidden)"
        )

    trivy_db_repository = str(s.get("trivy_db_repository", "")).strip()
    if trivy_db_repository and not _IMAGE_RE.match(trivy_db_repository):
        raise ConfigError(f"invalid trivy_db_repository '{trivy_db_repository}'")

    docker_bin = str(s.get("docker_bin", "docker")).strip()
    ssh_bin = str(s.get("ssh_bin", "ssh")).strip()
    if any(not b or "\x00" in b or "\n" in b for b in (docker_bin, ssh_bin)):
        raise ConfigError("docker_bin and ssh_bin must be valid non-empty strings")

    settings = Settings(
        bind_host=bind_host,
        bind_port=_int_in(s.get("bind_port", 8765), "bind_port", 1, 65535),
        ssh_timeout=_int_in(s.get("ssh_timeout", 15), "ssh_timeout", 3, 120),
        max_parallel_ssh=_int_in(s.get("max_parallel_ssh", 6), "max_parallel_ssh", 1, 32),
        fresh_unfixed_days=_int_in(s.get("fresh_unfixed_days", 60), "fresh_unfixed_days", 1, 365),
        strict_host_key_checking=hkc,
        enable_cisa_kev=enable_kev,
        trivy_image=trivy_image,
        trivy_db_repository=trivy_db_repository,
        docker_bin=docker_bin,
        ssh_bin=ssh_bin,
        ignore_cves=_parse_ignore_cves(s.get("ignore_cves"), "[settings]"),
    )

    raw_servers = raw.get("servers", [])
    if not isinstance(raw_servers, list):
        raise ConfigError("[[servers]] must be a list of tables")

    servers: list[ServerConfig] = []
    seen_ids: set[str] = set()
    for i, entry in enumerate(raw_servers, start=1):
        ctx = f"servers[{i}]"
        if not isinstance(entry, dict):
            raise ConfigError(f"{ctx} must be a table")

        host = _validate_host(entry.get("host", ""), ctx)
        raw_name = entry.get("name")
        if raw_name is not None and str(raw_name).strip():
            name = str(raw_name).strip()
            if not _NAME_RE.match(name):
                raise ConfigError(f"{ctx}: invalid name '{name}'")
        else:
            name = host

        user = None
        if entry.get("user") is not None:
            user = str(entry["user"]).strip()
            if not _USER_RE.match(user):
                raise ConfigError(f"{ctx}: invalid SSH user '{user}'")

        port = None
        if entry.get("port") is not None:
            port = _int_in(entry["port"], f"{ctx}.port", 1, 65535)

        identity_file = None
        if entry.get("identity_file") is not None:
            raw_id = str(entry["identity_file"]).strip()
            if not raw_id or "\x00" in raw_id:
                raise ConfigError(f"{ctx}: invalid identity_file")
            identity_file = str(Path(raw_id).expanduser())
            if identity_file.startswith("-"):
                raise ConfigError(f"{ctx}: identity_file must not start with '-'")

        raw_tags = entry.get("tags", [])
        if not isinstance(raw_tags, list) or not all(isinstance(t, str) and t.strip() for t in raw_tags):
            raise ConfigError(f"{ctx}: tags must be a list of non-empty strings")

        servers.append(
            ServerConfig(
                id=_unique_id(name, seen_ids),
                name=name,
                host=host,
                user=user,
                port=port,
                identity_file=identity_file,
                tags=tuple(t.strip()[:24] for t in raw_tags[:8]),
                ignore_cves=_parse_ignore_cves(entry.get("ignore_cves"), ctx),
            )
        )

    return settings, tuple(servers)
