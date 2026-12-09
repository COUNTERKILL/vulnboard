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
"""Проверка интерфейса vulnboard в headless Chromium (ревью 2026-12-08).

Сначала:  python3 -B review_checks/run_checks.py   (создаёт review_checks/data/)
Запуск из корня проекта:
  LD_LIBRARY_PATH=<каталог с .so> python3 -B review_checks/ui_check.py
В контейнере ревью Chromium не стартовал без системных библиотек. 2026-12-08
понадобились NSS из бандла Firefox (~/.cache/ms-playwright/firefox-1538/firefox)
и пакеты, скачанные без root через `apt-get download` + `dpkg -x <deb> <каталог>`:
libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 libxcomposite1 libxdamage1
libxfixes3 libxrandr2 libxi6 libgbm1 libdrm2 libxkbcommon0 libasound2t64.
На обычной машине с установленным Chromium переменная не нужна.
Снимки экрана: review_checks/data/shots/

Что проверяется: вход по токену из ссылки, отрисовка враждебных строк (XSS),
подмена имени хоста (DNS rebinding) и уходит ли cookie с токеном на ДРУГОЙ порт
127.0.0.1 (для этого поднимается посторонний сервер-ловушка на порту 18766).
"""
from __future__ import annotations

import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "review_checks" / "data" / "shots"
PORT = 18765
TRAP_PORT = 18766
BASE = f"http://127.0.0.1:{PORT}"

trap_log: list[tuple[str, str, str]] = []


class Trap(BaseHTTPRequestHandler):
    """Посторонний локальный сервис: записывает, какие cookie ему прислал браузер."""

    def log_message(self, fmt: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        trap_log.append((self.headers.get("Host", ""), self.path, self.headers.get("Cookie", "")))
        if self.path == "/go":
            body = f"<script>location='http://127.0.0.1:{TRAP_PORT}/landing'</script>".encode()
        elif self.path in ("/landing", "/direct"):
            body = b"<img src='/pixel'>trap"
        else:
            body = b""
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def wait_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"порт {port} не открылся")


def main() -> int:
    SHOTS.mkdir(parents=True, exist_ok=True)
    import os
    flag = ROOT / "review_checks" / "data" / "flag_upgraded"
    flag.unlink(missing_ok=True)
    server = subprocess.Popen(
        [sys.executable, "-u", "-B", "vulnboard.py", "-c", "review_checks/servers.review.toml",
         "--data-dir", "review_checks/data"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ, "FAKE_TRIVY_UPGRADED_FLAG": str(flag)},
    )
    trap = ThreadingHTTPServer(("127.0.0.1", TRAP_PORT), Trap)
    threading.Thread(target=trap.serve_forever, daemon=True).start()
    token = ""
    try:
        assert server.stdout is not None
        first = server.stdout.readline().strip()
        url = first.split(" on ", 1)[1]
        token = url.split("token=", 1)[1]
        print("сервер напечатал ссылку с токеном длиной", len(token))
        wait_port(PORT)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(args=["--host-resolver-rules=MAP evil.example 127.0.0.1"])
            ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=BASE)
            page = ctx.new_page()
            problems: list[str] = []
            page.on("console", lambda m: problems.append(f"console.{m.type}: {m.text}") if m.type in ("error", "warning") else None)
            page.on("pageerror", lambda e: problems.append(f"pageerror: {e}"))
            page.on("dialog", lambda d: (problems.append(f"dialog: {d.message}"), d.dismiss()))

            print("--- вход:")
            page.goto(BASE + "/")
            page.wait_for_selector(".callout-error")
            print("без токена:", page.locator(".callout-error").inner_text(),
                  "| поле для токена:", page.locator("input[type=password]").count())
            page.screenshot(path=str(SHOTS / "0_no_token.png"))

            # Пользователь сначала открыл адрес без токена, потом вставил в ту же вкладку ссылку с #token=
            page.goto(url)
            try:
                page.wait_for_selector(".data-table", timeout=2000)
                print("ссылка с #token в уже открытой вкладке: вошёл без перезагрузки")
            except Exception:  # noqa: BLE001
                print("ссылка с #token в уже открытой вкладке: НЕ вошёл, адрес остался", page.url.replace(token, "<токен>"))
                page.reload()
                page.wait_for_selector(".data-table")
                print("после перезагрузки страницы: вошёл")
            problems.clear()  # 401 на /api/* без токена — ожидаемая ошибка консоли

            print("после входа адрес:", page.url.replace(token, "<токен>"))
            print("cookie у браузера:", [c["name"] for c in ctx.cookies()] or "нет")
            print("токен в sessionStorage:", page.evaluate("sessionStorage.getItem('vulnboard_token')") == token)

            # Вход вручную через поле: сначала неверный токен, потом верный (чистая вкладка в новом контексте)
            ctx2 = browser.new_context()
            pm = ctx2.new_page()
            pm.goto(BASE + "/")
            pm.wait_for_selector("input[type=password]")
            pm.fill("input[type=password]", "wrong-token")
            pm.click("button[type=submit]")
            pm.wait_for_timeout(500)
            print("ручной ввод неверного токена: таблица есть:", pm.locator(".data-table").count() > 0,
                  "| поле снова показано:", pm.locator("input[type=password]").count() > 0)
            pm.fill("input[type=password]", token)
            pm.click("button[type=submit]")
            pm.wait_for_selector(".data-table")
            print("ручной ввод верного токена: вошёл")
            ctx2.close()
            page.screenshot(path=str(SHOTS / "1_overview.png"))
            print("сводка: строк в таблице:", page.locator(".data-table tbody tr").count())
            print("шапка:", page.locator("#fleet-ledger").inner_text().replace("\n", " | "))
            print("бейджи взломанного сервера:", page.locator(".server-item", has_text="prod-edge-01").locator(".badge").all_inner_texts())
            page.locator(".server-item", has_text="ctl-chars-01").click()
            page.wait_for_selector(".callout-error")
            print("сервер с управляющими символами:", page.locator(".callout-error").inner_text())

            for kname, ktitle in (("kernel-01", "новое ядро на диске, apt видит обновление"),
                                  ("kernel-02", "мета-пакета нет, apt обновлений не видит"),
                                  ("kernel-03", "новое ядро уже на диске, нужен только ребут"),
                                  ("kernel-04", "нового ядра на диске нет, ребут просит dbus")):
                print(f"--- сервер с отставшим ядром {kname} ({ktitle}):")
                kitem = page.locator(".server-item", has_text=kname)
                print("бейджи:", kitem.locator(".badge").all_inner_texts())
                print("подсказки значков:", [b.get_attribute("title") for b in kitem.locator(".badge").all()])
                kitem.click()
                page.wait_for_selector(".detail-title")
                page.screenshot(path=str(SHOTS / f"7_{kname}.png"), full_page=True)
                reb = page.locator(".callout-reboot")
                print("блок про ребут:", reb.inner_text()[:160] if reb.count() else "нет")
                kbox = page.locator(".remediation-box")
                print("блоков с командами:", kbox.count())
                if kbox.count():
                    print("заголовок:", kbox.first.locator(".remediation-title").inner_text())
                    print("пояснение:", kbox.first.locator(".tab-hint").inner_text()[:520])
                    kcmd = kbox.first.locator(".cmd-code")
                    print("команда:", kcmd.inner_text() if kcmd.count() else "нет")
                    if kcmd.count():
                        kbox.first.locator(".btn-primary").click()
                        page.wait_for_timeout(200)
                        try:
                            print("в буфере обмена:", repr(page.evaluate("navigator.clipboard.readText()")))
                        except Exception as exc:  # noqa: BLE001
                            print("буфер обмена прочитать не удалось:", type(exc).__name__, str(exc)[:120])
                ok_note = page.locator(".callout-ok")
                print("зелёная плашка «уязвимостей нет»:", ok_note.inner_text() if ok_note.count() else "нет")
                print("вкладки:", [t.replace("\n", " ") for t in page.locator(".tab-btn").all_inner_texts()] or "нет")
                ign = page.locator(".ignored-section summary")
                print("блок скрытых:", ign.inner_text() if ign.count() else "нет")

            page.locator(".server-item", has_text="prod-edge-01").click()
            page.wait_for_selector(".remediation-box")
            page.screenshot(path=str(SHOTS / "2_evil_packages.png"), full_page=True)
            print("команда на экране:", page.locator(".cmd-code").first.inner_text())
            obs = page.locator(".remediation-obsolete .cmd-code")
            print("блок устаревших пакетов:", obs.inner_text() if obs.count() else "нет")
            note = page.locator(".remediation-box .watch-note")
            print("пометка о пропущенных пакетах:", note.inner_text() if note.count() else "нет")
            page.locator(".remediation-box .btn-primary").click()
            page.wait_for_timeout(200)
            try:
                print("в буфере обмена:", repr(page.evaluate("navigator.clipboard.readText()")))
            except Exception as exc:  # noqa: BLE001
                print("буфер обмена прочитать не удалось:", type(exc).__name__, str(exc)[:120])
            page.locator(".scope-btn", has_text="По CVE").click()
            page.screenshot(path=str(SHOTS / "3_evil_cves.png"), full_page=True)
            page.locator(".tab-btn", has_text="Нет патча").click()
            page.screenshot(path=str(SHOTS / "4_evil_watch.png"), full_page=True)
            note_loc = page.locator(".data-table .watch-note")
            print("русский текст из ответа API (причина в таблице):",
                  note_loc.first.inner_text() if note_loc.count() else "вкладка пуста (запись скрыта списком ignore_cves)")
            page.locator(".tab-btn", has_text="Не чинят").click()
            page.screenshot(path=str(SHOTS / "5_evil_backlog.png"), full_page=True)
            page.locator(".server-item", has_text="backup-eu-01").click()
            page.wait_for_selector(".callout-error")
            page.screenshot(path=str(SHOTS / "6_error.png"))
            page.locator(".server-item", has_text="prod-edge-01").click()
            page.wait_for_selector(".remediation-box")

            print("--- скрытые по ignore_cves:")
            print("шапка:", page.locator("#fleet-ledger").inner_text().replace("\n", " | "))
            sec = page.locator(".ignored-section")
            if sec.count():
                print("заголовок блока:", sec.locator("summary").inner_text())
                sec.locator("summary").click()
                print("строки блока:", [r.inner_text().replace("\n", " | ").replace("\t", " | ")[:200] for r in sec.locator("tbody tr").all()])
            else:
                print("блока скрытых на странице сервера нет")

            print("--- вкладки пакетов вне репозиториев:")
            print("вкладки сервера:", [t.replace("\n", " ") for t in page.locator(".tab-btn").all_inner_texts()])
            for tab in ("Удалить ненужные", "Вне репо"):
                btn = page.locator(".tab-btn", has_text=tab)
                if not btn.count():
                    print(f"вкладки «{tab}» нет")
                    continue
                btn.click()
                by_pkg = page.locator(".scope-btn", has_text="По пакетам")
                if by_pkg.count():
                    by_pkg.click()
                rows = page.locator(".data-table tbody tr")
                pk = [r.locator("td").nth(1).inner_text() for r in rows.all()] if rows.count() else []
                cmds = page.locator(".cmd-code").all_inner_texts()
                print(f"«{tab}»: пакеты {pk}; команды на экране {cmds}; подсказка: {page.locator('.tab-hint').first.inner_text()[:140]}")
                dep_btn = page.locator(".data-table button", has_text="Кто от него зависит")
                if dep_btn.count():
                    dep_btn.first.click()
                    page.wait_for_timeout(200)
                    try:
                        print(f"   кнопка «Кто от него зависит»: в буфере {page.evaluate('navigator.clipboard.readText()')!r}")
                    except Exception as exc:  # noqa: BLE001
                        print("   буфер обмена прочитать не удалось:", type(exc).__name__)
                by_cve = page.locator(".scope-btn", has_text="По CVE")
                if by_cve.count():
                    by_cve.click()
                    print(f"   вид «По CVE»: строк {page.locator('.data-table tbody tr').count()}, переключатель: {page.locator('.scope-btn').all_inner_texts()}")
                    page.locator(".scope-btn", has_text="По пакетам").click()
            page.screenshot(path=str(SHOTS / "7_out_of_repo.png"), full_page=True)

            print("--- сценарий: стою на «Обновить», выполнил обновление, пересканировал сервер:")
            page.locator(".tab-btn", has_text="Обновить").click()
            print("до: активная вкладка", repr(page.locator(".tab-btn.active").inner_text().replace("\n", " ")),
                  "| бейджи", page.locator(".server-item.active .badge").all_inner_texts())
            flag.write_text("1", encoding="utf-8")
            page.locator("button", has_text="Пересканировать сервер").click()
            page.wait_for_selector("#progress-bar-wrap:not(.hidden)", timeout=5000)
            page.wait_for_selector("#progress-bar-wrap.hidden", state="attached", timeout=30000)
            page.wait_for_timeout(1500)
            print("после: активная вкладка", repr(page.locator(".tab-btn.active").inner_text().replace("\n", " ")),
                  "| бейджи", page.locator(".server-item.active .badge").all_inner_texts())
            print("после: вкладки", [t.replace("\n", " ") for t in page.locator(".tab-btn").all_inner_texts()])
            empty = page.locator(".empty-state")
            print("после: на экране пустая таблица:", empty.count() > 0 and empty.first.is_visible())
            page.screenshot(path=str(SHOTS / "8_after_upgrade_rescan.png"), full_page=True)
            flag.unlink(missing_ok=True)

            print("--- XSS:")
            print("window.__xss:", page.evaluate("window.__xss === undefined ? 'не выставлен' : window.__xss"))
            print("img в DOM:", page.locator("img").count(), "| script в DOM:", page.locator("script").count())
            print("ссылок javascript:", page.locator('a[href^="javascript:"]').count())
            print("проблемы консоли:", problems or "нет")

            print("--- DNS rebinding в браузере (evil.example -> 127.0.0.1):")
            p2 = ctx.new_page()
            resp = p2.goto(f"http://evil.example:{PORT}/api/report")
            print("GET /api/report с чужого имени:", resp.status, p2.inner_text("body")[:80])

            print("--- cookie с токеном и посторонний сервис на другом порту:")
            p3 = ctx.new_page()
            p3.goto(f"http://127.0.0.1:{TRAP_PORT}/direct")
            p3.wait_for_timeout(300)
            p3.goto(f"http://localhost:{TRAP_PORT}/go")
            p3.wait_for_url(f"http://127.0.0.1:{TRAP_PORT}/landing")
            p3.wait_for_timeout(300)
            print("  sessionStorage на странице ловушки видит токен:",
                  p3.evaluate("sessionStorage.getItem('vulnboard_token')") is not None)
            for host, path, cookie in trap_log:
                got = "ТОКЕН ПОЛУЧЕН" if token and token in cookie else ("cookie нет" if not cookie else "другая cookie")
                print(f"  ловушка {host}{path}: {got}")
            browser.close()
    finally:
        trap.shutdown()
        trap.server_close()
        server.terminate()
        err = server.stderr.read() if server.stderr else ""
        server.wait(timeout=5)
        tail = [line for line in err.splitlines() if "Traceback" in line or "Error" in line]
        print("ошибки сервера в stderr:", tail or "нет")
        if token:
            print("строк журнала запросов (stderr) с токеном:", sum(1 for line in err.splitlines() if token in line))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
