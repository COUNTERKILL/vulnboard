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
"""Читает базу Trivy (bbolt) напрямую и показывает, что в ней есть про ядро Debian.

Зачем: панель ни на одном сервере не показывает находок для пакетов linux-image-*.
Скрипт отвечает на два вопроса по самой базе, без запуска Trivy:
  1. есть ли в выпуске Debian записи для исходного пакета linux-signed-amd64
     (так называется Source у linux-image-*), и сколько их для исходного пакета linux;
  2. сколько CVE ядра исправлено в версиях новее заданной (то есть какие CVE
     относятся к ядру этой версии и при этом уже имеют исправление).

Запуск:  python3 -I review_checks/trivy_db_kernel.py [путь к trivy.db] [выпуск] [N ...]
  N — номер в версии 6.12.N работающего ядра; по умолчанию 48 113 117.
Файл открывается только на чтение.
"""

from __future__ import annotations

import collections
import json
import mmap
import re
import struct
import sys

BRANCH, LEAF, META = 0x01, 0x02, 0x04
BUCKET_LEAF = 0x01


class Bolt:
    def __init__(self, path: str) -> None:
        self.f = open(path, "rb")
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        metas = []
        for pgno in (0, 1):
            # Размер страницы заранее неизвестен: мета 0 лежит по смещению 0,
            # мета 1 — по смещению pageSize, который берём из меты 0.
            base = 0 if pgno == 0 else metas[0]["page_size"]
            magic, version, page_size, _flags, root, _seq, _freelist, _pgid, txid, _ck = struct.unpack_from(
                "<IIIIQQQQQQ", self.mm, base + 16
            )
            if magic != 0xED0CDAED:
                raise SystemExit(f"не bbolt: magic={magic:#x} на мета-странице {pgno}")
            metas.append({"page_size": page_size, "root": root, "txid": txid, "version": version})
        best = max(metas, key=lambda m: m["txid"])
        self.page_size = best["page_size"]
        self.root = best["root"]

    def _page(self, pgid: int) -> tuple[int, int, int]:
        base = pgid * self.page_size
        _id, flags, count, _overflow = struct.unpack_from("<QHHI", self.mm, base)
        return base, flags, count

    def _iter_inline(self, buf: bytes):
        _id, flags, count, _overflow = struct.unpack_from("<QHHI", buf, 0)
        if not flags & LEAF:
            raise SystemExit("встроенная корзина не листовая")
        for i in range(count):
            eoff = 16 + i * 16
            eflags, pos, ksize, vsize = struct.unpack_from("<IIII", buf, eoff)
            k = buf[eoff + pos : eoff + pos + ksize]
            v = buf[eoff + pos + ksize : eoff + pos + ksize + vsize]
            yield eflags, k, v

    def _iter_page(self, pgid: int):
        base, flags, count = self._page(pgid)
        if flags & LEAF:
            for i in range(count):
                eoff = base + 16 + i * 16
                eflags, pos, ksize, vsize = struct.unpack_from("<IIII", self.mm, eoff)
                k = self.mm[eoff + pos : eoff + pos + ksize]
                v = self.mm[eoff + pos + ksize : eoff + pos + ksize + vsize]
                yield eflags, k, v
        elif flags & BRANCH:
            for i in range(count):
                eoff = base + 16 + i * 16
                _pos, _ksize, child = struct.unpack_from("<IIQ", self.mm, eoff)
                yield from self._iter_page(child)
        else:
            raise SystemExit(f"неожиданный тип страницы {flags:#x} (pgid {pgid})")

    def _find_in_page(self, pgid: int, key: bytes):
        """Поиск ключа спуском по дереву (ключи на странице отсортированы)."""
        while True:
            base, flags, count = self._page(pgid)
            if flags & LEAF:
                for i in range(count):
                    eoff = base + 16 + i * 16
                    eflags, pos, ksize, vsize = struct.unpack_from("<IIII", self.mm, eoff)
                    k = self.mm[eoff + pos : eoff + pos + ksize]
                    if k == key:
                        return eflags, self.mm[eoff + pos + ksize : eoff + pos + ksize + vsize]
                return None
            child = None
            for i in range(count):
                eoff = base + 16 + i * 16
                pos, ksize, pg = struct.unpack_from("<IIQ", self.mm, eoff)
                k = self.mm[eoff + pos : eoff + pos + ksize]
                if i == 0 or k <= key:
                    child = pg
                else:
                    break
            pgid = child

    def iter_bucket(self, bucket):
        """bucket: ('page', pgid) или ('inline', bytes)."""
        kind, ref = bucket
        if kind == "page":
            yield from self._iter_page(ref)
        else:
            yield from self._iter_inline(ref)

    def sub_bucket(self, bucket, name: bytes):
        kind, ref = bucket
        if kind == "page":
            found = self._find_in_page(ref, name)
        else:
            found = next(((f, v) for f, k, v in self._iter_inline(ref) if k == name), None)
        if found is None:
            return None
        eflags, val = found
        if not eflags & BUCKET_LEAF:
            raise SystemExit(f"{name!r} — не корзина")
        root, _seq = struct.unpack_from("<QQ", val, 0)
        return ("page", root) if root != 0 else ("inline", bytes(val[16:]))


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "data/trivy-cache/db/trivy.db"
    release = sys.argv[2] if len(sys.argv) > 2 else "debian 13"
    running = [int(a) for a in sys.argv[3:]] or [48, 113, 117]

    db = Bolt(path)
    root = ("page", db.root)
    rel = db.sub_bucket(root, release.encode())
    if rel is None:
        print(f"корзины {release!r} в базе нет")
        return 1

    names = []
    for eflags, k, _v in db.iter_bucket(rel):
        if eflags & BUCKET_LEAF:
            names.append(k.decode("utf-8", "replace"))
    print(f"выпуск {release!r}: исходных пакетов с записями: {len(names)}")
    for probe in ("linux", "linux-signed-amd64", "linux-signed-arm64", "openssh"):
        print(f"  есть корзина {probe!r}: {probe in names}")
    print("  все имена, начинающиеся с 'linux':", sorted(n for n in names if n.startswith("linux")))

    linux = db.sub_bucket(rel, b"linux")
    if linux is None:
        return 1
    total = 0
    unfixed = 0
    by_n: dict[int, set[str]] = collections.defaultdict(set)
    other_fixed = 0
    sample = None
    for _eflags, k, v in db.iter_bucket(linux):
        total += 1
        cve = k.decode("utf-8", "replace")
        adv = json.loads(bytes(v))
        if sample is None:
            sample = (cve, adv)
        fixed = adv.get("FixedVersion") or ""
        if not fixed:
            unfixed += 1
            continue
        m = re.match(r"^6\.12\.(\d+)-", fixed)
        if m:
            by_n[int(m.group(1))].add(cve)
        else:
            other_fixed += 1
    print(f"\nкорзина {release!r} / 'linux': записей {total}; без исправления {unfixed}; "
          f"исправлено в 6.12.N: {sum(len(s) for s in by_n.values())}; исправлено в прочих версиях: {other_fixed}")
    print("  образец записи:", sample)
    print("  версии 6.12.N, в которых есть исправления (N: число CVE):")
    print("   ", ", ".join(f"{n}: {len(by_n[n])}" for n in sorted(by_n)))
    newest = max(by_n) if by_n else None
    print(f"  самая новая версия с исправлениями в базе: 6.12.{newest}")
    # Каталог активно эксплуатируемых (кэш панели) — чтобы видеть, сколько из них там.
    kev_ids: set[str] = set()
    kev_path = path.rsplit("/trivy-cache/", 1)[0] + "/cisa_kev.json"
    try:
        with open(kev_path, encoding="utf-8") as fh:
            kev_raw = json.load(fh)
        kev_ids = {
            str(e.get("cveID", "")).upper()
            for e in (kev_raw.get("vulnerabilities") or [])
            if isinstance(e, dict)
        }
        print(f"\nкаталог CISA KEV из {kev_path}: записей {len(kev_ids)}")
    except (OSError, ValueError, AttributeError) as exc:
        print(f"\nкаталог CISA KEV не прочитан ({kev_path}): {exc}")

    vuln_bucket = db.sub_bucket(root, b"vulnerability")

    def severity_of(cve: str) -> str:
        """Критичность так, как её берёт Trivy для Debian: оценка Debian, иначе NVD."""
        if vuln_bucket is None:
            return "?"
        kind, ref = vuln_bucket
        found = db._find_in_page(ref, cve.encode()) if kind == "page" else None
        if found is None:
            return "?"
        detail = json.loads(bytes(found[1]))
        vs = detail.get("VendorSeverity") or {}
        names = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
        for src in ("debian", "nvd"):
            if vs.get(src) in names:
                return names[vs[src]]
        return str(detail.get("Severity") or "?")

    for n in running:
        later = sorted(x for x in by_n if x > n)
        cves = set().union(*(by_n[x] for x in later)) if later else set()
        print(f"\nядро 6.12.{n}: CVE, исправленных в более новых версиях ({', '.join('6.12.' + str(x) for x in later) or 'нет'}): {len(cves)}")
        if cves:
            print("   примеры:", ", ".join(sorted(cves)[:6]))
            sev = collections.Counter(severity_of(c) for c in cves)
            print("   по критичности:", dict(sev.most_common()))
            in_kev = sorted(c for c in cves if c.upper() in kev_ids)
            print(f"   из них в каталоге CISA KEV: {len(in_kev)}", in_kev[:12])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
