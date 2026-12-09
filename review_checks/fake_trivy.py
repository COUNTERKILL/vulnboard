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
"""Заглушка trivy для проверок ревью vulnboard (2026-12-08). Не часть продукта.

Формат вывода повторяет поля, которые читает vulnboard/scanner.py
(Results[].Vulnerabilities[]); с настоящим trivy не сверялся.
Какой сервер сканируется, определяется по etc/os-release в переданном каталоге.
"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Отметка для проверки ревью: доходит ли до процесса trivy SSH_AUTH_SOCK хозяина.
if "--cache-dir" in sys.argv:
    _cache = Path(sys.argv[sys.argv.index("--cache-dir") + 1])
    if _cache.is_dir():
        (_cache / "fake_trivy_env.txt").write_text(
            f"SSH_AUTH_SOCK виден процессу trivy: {'SSH_AUTH_SOCK' in os.environ}\n", encoding="utf-8"
        )

if len(sys.argv) > 1 and sys.argv[1] == "image":
    sys.exit(0)

XSS = "<img src=x onerror=window.__xss=1>"
recent = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%dT00:00:00Z")
os_release = (Path(sys.argv[-1]) / "etc" / "os-release").read_text(encoding="utf-8")

if "pwned" in os_release:
    vulns = [
        {
            "VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-server",
            "InstalledVersion": "1:9.2p1-2", "FixedVersion": "1:9.2p1-2+deb12u3",
            "Severity": "CRITICAL", "Status": "fixed",
            "PublishedDate": "2024-07-01T00:00:00Z",
            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-6387",
            "Title": "OpenSSH: signal handler race condition (regreSSHion)",
            "CVSS": {"nvd": {"V3Score": 8.1}},
        },
        {
            "VulnerabilityID": "CVE-2026-0001", "PkgName": XSS,
            "InstalledVersion": XSS, "FixedVersion": "2.0",
            "Severity": "HIGH", "Status": "fixed",
            "PublishedDate": "2026-01-01T00:00:00Z",
            "PrimaryURL": "javascript:window.__xss=1",
            "Title": "<script>window.__xss=1</script>",
        },
        {
            "VulnerabilityID": "CVE-2026-0002", "PkgName": "bad;touch /tmp/pwned",
            "InstalledVersion": "1.0", "FixedVersion": "1.1",
            "Severity": "CRITICAL", "Status": "fixed",
            "PublishedDate": "2026-01-01T00:00:00Z",
        },
        {
            "VulnerabilityID": "CVE-2024-7347", "PkgName": "nginx",
            "InstalledVersion": "1.22.1-9", "FixedVersion": "1.22.1-9+deb12u1",
            "Severity": "HIGH", "Status": "fixed",
            "PublishedDate": "2024-08-14T00:00:00Z",
            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-7347",
            "Title": "nginx: worker process crash in ngx_http_mp4_module",
            "CVSS": {"nvd": {"V3Score": 7.5}},
        },
        {
            "VulnerabilityID": "CVE-2026-10421", "PkgName": "libxml2",
            "InstalledVersion": "2.9.14+dfsg-1.3", "FixedVersion": "",
            "Severity": "CRITICAL", "Status": "affected",
            "PublishedDate": recent,
            "Title": "libxml2: heap buffer overflow while parsing external XML entities",
            "CVSS": {"nvd": {"V3Score": 9.8}},
        },
        {
            "VulnerabilityID": "CVE-2023-45853", "PkgName": "zlib1g",
            "InstalledVersion": "1:1.2.13.dfsg-1", "FixedVersion": "",
            "Severity": "HIGH", "Status": "will_not_fix",
            "PublishedDate": "2023-10-14T00:00:00Z",
            "Title": "MiniZip in zlib: integer overflow in zipOpenNewFileInZip4_64",
        },
    ]
elif "Rocky" in os_release:
    vulns = [
        {
            "VulnerabilityID": "CVE-2024-7348", "PkgName": "postgresql-server",
            "InstalledVersion": "15.6-1.el9", "FixedVersion": "15.8-1.el9",
            "Severity": "HIGH", "Status": "fixed",
            "PublishedDate": "2024-08-08T00:00:00Z",
            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-7348",
            "Title": "PostgreSQL: relation replacement during pg_dump executes arbitrary SQL",
            "CVSS": {"nvd": {"V3Score": 8.8}},
        },
    ]
else:
    vulns = []

# С версии от 09.12 11:30 vulnboard в своей копии dpkg status меняет у пакета работающего ядра
# «Source: linux-signed-*» на «Source: linux». Настоящий Trivy ищет уязвимости Debian по имени
# исходного пакета (сверено по его исходникам 09.12.2026, ветка main), поэтому заглушка отдаёт
# уязвимости ядра только для тех пакетов linux-image-*, у которых Source ровно «linux».
_status = Path(sys.argv[-1]) / "var" / "lib" / "dpkg" / "status"
if _status.is_file():
    for _stanza in _status.read_text(encoding="utf-8", errors="replace").split("\n\n"):
        _f = dict(ln.split(": ", 1) for ln in _stanza.split("\n") if ": " in ln and not ln.startswith(" "))
        _pkg = _f.get("Package", "")
        if not _pkg.startswith("linux-image-") or _f.get("Source") != "linux":
            continue
        _ver = _f.get("Version", "")
        for _id, _fixed, _sev, _status_txt, _pub in (
            ("CVE-2024-6387", "6.1.112-1", "HIGH", "fixed", "2024-07-01T00:00:00Z"),       # есть в KEV заглушки
            ("CVE-2026-20001", "6.1.119-1", "CRITICAL", "fixed", "2026-01-01T00:00:00Z"),
            ("CVE-2026-20002", "6.1.130-1", "HIGH", "fixed", "2026-01-01T00:00:00Z"),
            ("CVE-2026-20003", "", "CRITICAL", "affected", recent),                          # свежая без патча
            (f"CVE-2026-20004{XSS}", "", "CRITICAL", "affected", recent),                    # HTML в идентификаторе
            ("CVE-2020-20005", "", "LOW", "will_not_fix", "2020-01-01T00:00:00Z"),          # фон
        ):
            vulns.append({
                "VulnerabilityID": _id, "PkgName": _pkg, "InstalledVersion": _ver, "FixedVersion": _fixed,
                "Severity": _sev, "Status": _status_txt, "PublishedDate": _pub,
                "Title": f"kernel: stub {XSS}",
            })

# Сценарий «админ выполнил команду обновления»: если проверка создала файл-флаг, уязвимости
# обычных пакетов с патчем исчезают, а пакеты вне репозиториев (nginx, zlib1g в заглушке ssh) остаются.
if os.environ.get("FAKE_TRIVY_UPGRADED_FLAG") and Path(os.environ["FAKE_TRIVY_UPGRADED_FLAG"]).exists():
    vulns = [v for v in vulns if not v.get("FixedVersion") or v.get("PkgName") in ("nginx", "zlib1g")]

# Блок Metadata.OS, как у настоящего Trivy (сверено по его исходникам 09.12.2026, ветка main):
# Debian определяется только по etc/debian_version; ubuntu, rocky, alpine и др. — по ID в os-release;
# незнакомый ID — ОС не определена, блока OS в отчёте нет.
rootfs = Path(sys.argv[-1])
fields = dict(
    line.split("=", 1) for line in os_release.splitlines() if "=" in line and not line.startswith("#")
)
os_id = fields.get("ID", "").strip('"')
version = fields.get("VERSION_ID", "").strip('"')
metadata = {}
if os_id == "debian":
    deb = rootfs / "etc" / "debian_version"
    if deb.is_file():
        metadata["OS"] = {"Family": "debian", "Name": deb.read_text(encoding="utf-8").strip()}
elif os_id in ("ubuntu", "rocky", "rhel", "centos", "almalinux", "ol", "fedora", "alpine") and version:
    metadata["OS"] = {"Family": os_id, "Name": version}

# С версии от 09.12 10:15 vulnboard требует в ответе блок пакетов ОС (Class "os-pkgs" и список
# Packages, как у настоящего Trivy с --list-all-pkgs) и читает предупреждения из stderr.
packages = []
status_file = rootfs / "var" / "lib" / "dpkg" / "status"
if status_file.is_file():
    packages = [
        {"Name": line.split(":", 1)[1].strip()}
        for line in status_file.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.startswith("Package:")
    ]
elif "Rocky" in os_release:
    packages = [{"Name": "postgresql-server"}, {"Name": "glibc"}]

results = []
if metadata and "NoPkgs" not in os_release:
    entry = {"Target": "stub", "Class": "os-pkgs", "Type": metadata["OS"]["Family"]}
    if packages:
        entry["Packages"] = packages
    if vulns:
        entry["Vulnerabilities"] = vulns
    results.append(entry)

# Предупреждение настоящего Trivy для версии, которой нет в его списке сроков поддержки
# (текст по исходникам Trivy, pkg/detector/ospkg/version).
if metadata.get("OS", {}).get("Name", "").endswith("/sid"):
    sys.stderr.write('WARN\tThis OS version is not on the EOL list\tfamily="debian" version="forky/sid"\n')

report = {"SchemaVersion": 2, "Results": results}
if metadata:
    report["Metadata"] = metadata
json.dump(report, sys.stdout)
