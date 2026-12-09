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
"""Проверки ревью безопасности vulnboard (2026-12-08).

Запуск из корня проекта:  python3 -B review_checks/run_checks.py
Сеть не нужна: ssh и trivy подменены заглушками, кэш CISA KEV кладётся заранее.
Результаты пишутся в review_checks/data/ (каталог data/ в .gitignore).
"""
from __future__ import annotations

import http.client
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "review_checks"
DATA = HERE / "data"
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

from vulnboard.config import ServerConfig, Settings, load_config  # noqa: E402
from vulnboard.config import ConfigError  # noqa: E402
from vulnboard.scanner import (  # noqa: E402
    _SAFE_PKG_RE,
    ScanCoordinator,
    _write_private_file,
    build_trivy_db_argv,
    build_trivy_scan_argv,
    build_upgrade_command,
    load_cisa_kev,
    run_trivy_rootfs,
    update_trivy_db,
)
from vulnboard.server import create_server  # noqa: E402
from vulnboard.ssh_collect import build_ssh_argv  # noqa: E402

# Точка входа vulnboard.py носит то же имя, что и пакет, поэтому грузится по пути.
import contextlib  # noqa: E402
import importlib.util  # noqa: E402
import io  # noqa: E402
from unittest import mock  # noqa: E402

import vulnboard.scanner as scanner_mod  # noqa: E402

_spec = importlib.util.spec_from_file_location("vulnboard_cli", ROOT / "vulnboard.py")
cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cli)

TOKEN = "review-token-0123456789"


def mode(path: Path) -> str:
    return oct(stat.S_IMODE(os.stat(path).st_mode))


def section(title: str) -> None:
    print(f"\n=== {title}")


def prepare_data_dir() -> None:
    shutil.rmtree(DATA, ignore_errors=True)
    DATA.mkdir(parents=True)
    kev = {"vulnerabilities": [{"cveID": "CVE-2024-6387"}]}
    (DATA / "cisa_kev.json").write_text(json.dumps(kev), encoding="utf-8")


def check_scan_once() -> None:
    section("1. Сквозной --scan-once с заглушками (вывод через repr: ESC виден как \\x1b)")
    proc = subprocess.run(
        [sys.executable, "-B", "vulnboard.py", "-c", "review_checks/servers.review.toml",
         "--data-dir", "review_checks/data", "--scan-once"],
        cwd=ROOT, capture_output=True, text=True, check=False,
        env={**os.environ, "SSH_AUTH_SOCK": "/tmp/review-fake-agent.sock",
             "FAKE_DOCKER_LOG": str(DATA / "fake_docker_scan_once.log")},
    )
    print("код возврата:", proc.returncode)
    for line in proc.stdout.splitlines():
        print("  stdout:", repr(line))
    for line in proc.stderr.splitlines():
        print("  stderr:", repr(line))

    section("2. Права на файлы отчёта (umask %s)" % oct(os.umask(0o022)))
    for p in (DATA, DATA / "latest_report.json", DATA / "cisa_kev.json", DATA / "trivy-cache"):
        print(f"  {p.relative_to(ROOT)}: {mode(p) if p.exists() else 'нет'}")
    scan_log = DATA / "fake_docker_scan_once.log"
    lines = scan_log.read_text(encoding="utf-8").splitlines() if scan_log.exists() else []
    print("  запусков docker за скан:", len(lines), "| SSH_* видны процессу docker:",
          sorted({ln.rsplit("SSH_* в окружении docker: ", 1)[1] for ln in lines}) or "журнала нет")
    print("  остатки временных копий базы в каталоге данных:", sorted(p.name for p in DATA.glob(".scan_db_*")) or "нет")
    raw = (DATA / "latest_report.json").read_bytes()
    print("  файл отчёта: байтов вне ASCII:", sum(1 for b in raw if b >= 128), "| сырых управляющих (кроме перевода строки):",
          sum(1 for b in raw if b < 32 and b != 10))
    scan_lines = [ln for ln in lines if ln.startswith("скан")]
    copies = sorted({part.split(":/cache")[0].rsplit("/", 1)[-1] for ln in scan_lines
                     for part in ln.split("'") if ".scan_db_" in part})
    print(f"  сканов в контейнере: {len(scan_lines)}, разных временных копий базы на них: {len(copies)}")
    print("  предупреждения в отчёте:", [w[:70] for w in json.loads(raw).get("warnings", [])])

    section("3. Что попало в отчёт от взломанного сервера")
    report = json.loads((DATA / "latest_report.json").read_text(encoding="utf-8"))
    evil = next(s for s in report["servers"] if s["host"] == "evil")
    print("  os:", repr(evil["os"]))
    for key, cmd in evil["remediation"].items():
        print(f"  {key}: {cmd!r}")
    print("  пакеты в таблице:", [p["pkg"] for p in evil["packages"]])
    print("  url у CVE:", {v["id"]: v["url"] for v in evil["actionable"]})
    down = next(s for s in report["servers"] if s["host"] == "down")
    print("  error у упавшего:", repr(down["error"]))


def check_http() -> None:
    section("4. HTTP: токен, проверка Host и CSRF")
    settings, servers = load_config(HERE / "servers.review.toml")
    coord = ScanCoordinator(settings, servers, DATA)
    srv = create_server("127.0.0.1", 0, coord, ROOT / "static", quiet=True, auth_token=TOKEN)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def req(method: str, path: str, headers: list[tuple[str, str]], body: bytes | None = None) -> str:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest(method, path, skip_host=True)
        for k, v in headers:
            conn.putheader(k, v)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        data = resp.read()
        extra = "".join(
            f" [{h}: {resp.getheader(h)}]" for h in ("Location", "Set-Cookie") if resp.getheader(h)
        )
        conn.close()
        return f"{resp.status} ({len(data)} байт){extra} {data[:70].decode('utf-8', 'replace')}"

    ok = ("Host", f"127.0.0.1:{port}")
    evil = ("Host", f"evil.example:{port}")
    bearer = ("Authorization", f"Bearer {TOKEN}")
    cookie = ("Cookie", f"vulnboard_session={TOKEN}")
    xreq = ("X-Vulnboard-Request", "1")
    cases = [
        ("GET report без токена", "GET", "/api/report", [ok], None),
        ("GET status без токена", "GET", "/api/status", [ok], None),
        ("GET report, Bearer", "GET", "/api/report", [ok, bearer], None),
        ("GET report, cookie", "GET", "/api/report", [ok, cookie], None),
        ("GET report, чужой Bearer", "GET", "/api/report", [ok, ("Authorization", "Bearer wrong")], None),
        ("GET report, чужая cookie", "GET", "/api/report", [ok, ("Cookie", "vulnboard_session=wrong")], None),
        ("GET report, токен в query", "GET", f"/api/report?token={TOKEN}", [ok], None),
        ("GET report, Bearer не-ASCII", "GET", "/api/report", [ok, ("Authorization", "Bearer é")], None),
        ("GET report, cookie не-ASCII", "GET", "/api/report", [ok, ("Cookie", "vulnboard_session=é")], None),
        ("GET /?token=верный", "GET", f"/?token={TOKEN}", [ok], None),
        ("GET /?token=чужой", "GET", "/?token=wrong", [ok], None),
        ("GET /?token=не-ASCII", "GET", "/?token=%D0%B9", [ok], None),
        ("GET / без токена (статика)", "GET", "/", [ok], None),
        ("GET /app.js без токена", "GET", "/app.js", [ok], None),
        ("GET report, Host evil + Bearer", "GET", "/api/report", [evil, bearer], None),
        ("GET /?token=верный, Host evil", "GET", f"/?token={TOKEN}", [evil], None),
        ("GET report, без Host + Bearer", "GET", "/api/report", [bearer], None),
        ("GET report, два Host + Bearer", "GET", "/api/report", [ok, evil, bearer], None),
        ("HEAD report + Bearer", "HEAD", "/api/report", [ok, bearer], None),
        ("OPTIONS scan (preflight)", "OPTIONS", "/api/scan", [ok, ("Origin", "https://evil.example")], None),
        ("POST scan без токена", "POST", "/api/scan", [ok, xreq], b"{}"),
        ("POST scan, Bearer, без X-заголовка", "POST", "/api/scan", [ok, bearer], b"{}"),
        ("POST scan, Bearer, Origin evil", "POST", "/api/scan", [ok, bearer, xreq, ("Origin", "https://evil.example")], b"{}"),
        ("POST scan, cookie, с другого порта (same-site)", "POST", "/api/scan",
         [ok, cookie, xreq, ("Origin", "http://127.0.0.1:9000"), ("Sec-Fetch-Site", "same-site")], b"{}"),
        ("POST scan, Bearer, Host evil", "POST", "/api/scan", [evil, bearer, xreq], b"{}"),
        ("POST scan, Bearer, чужой server_id", "POST", "/api/scan", [ok, bearer, xreq], b'{"server_id": "evil.example"}'),
        ("POST scan, Bearer, битый JSON", "POST", "/api/scan", [ok, bearer, xreq], b"{"),
    ]
    for title, method, path, headers, body in cases:
        try:
            print(f"  {title}: {req(method, path, headers, body)}")
        except Exception as exc:  # noqa: BLE001
            print(f"  {title}: исключение {type(exc).__name__}: {exc}")
    srv.shutdown()
    srv.server_close()


def check_ssh_options() -> None:
    section("5. Итоговые опции ssh при враждебном ~/.ssh/config (ssh -G, без соединения)")
    cfg = DATA / "ssh_hostile.conf"
    cfg.write_text(
        "Host *\n  ForwardX11 yes\n  ForwardX11Trusted yes\n  ForwardAgent yes\n"
        "  PermitLocalCommand yes\n  ControlMaster auto\n  LocalForward 9999 127.0.0.1:22\n",
        encoding="utf-8",
    )
    argv = build_ssh_argv(ServerConfig(id="x", name="x", host="testhost"), Settings(), "true")
    print("  argv сканера:", " ".join(argv[1:]))
    real_ssh = shutil.which("ssh")
    if not real_ssh:
        print("  ssh не найден, пропуск")
        return
    proc = subprocess.run([real_ssh, "-F", str(cfg), "-G", *argv[1:]], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        print("  ssh -G упал:", proc.stderr.strip())
        return
    want = ("forwardagent", "forwardx11", "forwardx11trusted", "clearallforwardings", "permitlocalcommand",
            "controlmaster", "controlpath", "localforward", "batchmode", "stricthostkeychecking", "identitiesonly")
    for line in proc.stdout.splitlines():
        if line.split(" ", 1)[0] in want:
            print("  ", line)


def check_robustness() -> None:
    section("6. Устойчивость к неожиданному содержимому файлов и строк")
    tmp = DATA / "robust"
    tmp.mkdir()
    (tmp / "latest_report.json").write_text("[]", encoding="utf-8")
    try:
        ScanCoordinator(Settings(), (), tmp)
        print("  latest_report.json = []: старт прошёл")
    except Exception as exc:  # noqa: BLE001
        print(f"  latest_report.json = []: старт падает -> {type(exc).__name__}: {exc}")

    (tmp / "cisa_kev.json").write_text("[]", encoding="utf-8")
    try:
        print("  cisa_kev.json = []:", load_cisa_kev(tmp, True)[1])
    except Exception as exc:  # noqa: BLE001
        print(f"  cisa_kev.json = []: load_cisa_kev падает -> {type(exc).__name__}: {exc}")

    (tmp / "cisa_kev.json").write_text('{"vulnerabilities": null}', encoding="utf-8")
    try:
        print("  cisa_kev.json vulnerabilities=null:", load_cisa_kev(tmp, True)[1])
    except Exception as exc:  # noqa: BLE001
        print(f"  cisa_kev.json vulnerabilities=null: падает -> {type(exc).__name__}: {exc}")

    # Запись сервера в сохранённом отчёте без поля counts (старый формат / ручная правка),
    # затем пересканирование ДРУГОГО сервера: чужая запись попадает в сортировку.
    part = DATA / "partial"
    part.mkdir()
    settings, servers = load_config(HERE / "servers.review.toml")
    (part / "cisa_kev.json").write_text('{"vulnerabilities": []}', encoding="utf-8")
    (part / "latest_report.json").write_text(
        json.dumps({"servers": [{"id": "cache-02", "name": "cache-02", "status": "ok"}]}), encoding="utf-8"
    )
    coord = ScanCoordinator(settings, servers, part)
    try:
        coord.run_blocking_scan(server_id="db-primary-01")
        print("  отчёт с неполной записью + частичный скан: прошёл")
    except Exception as exc:  # noqa: BLE001
        saved = json.loads((part / "latest_report.json").read_text(encoding="utf-8"))
        print(f"  отчёт с неполной записью + частичный скан: падает -> {type(exc).__name__}: {exc};",
              "результат скана сохранён:", "generated_at" in saved)

    print("  _SAFE_PKG_RE.match('nginx\\n'):", bool(_SAFE_PKG_RE.match("nginx\n")),
          "| команда:", repr(build_upgrade_command("dpkg", "debian", "12", ["nginx\n"])))


def check_sanitize() -> None:
    import unicodedata

    section("7. Экранирование строк при печати в терминал (escape_for_terminal)")
    samples = {
        "CSI": "a\x1b[2Kb",
        "OSC с BEL": "a\x1b]0;title\x07b",
        "8-битный CSI": "a\x9b2Kb",
        "CR/LF/TAB": "a\r\nb\tc",
        "смена направления U+202E": "abc‮def",
        "нулевой ширины U+200B": "a​b",
        "разделитель строк U+2028": "a b",
        "буквальный текст \\x1b от сервера": "a\\x1bb",
    }
    for title, raw in samples.items():
        out = cli.escape_for_terminal(raw)
        leftover = [hex(ord(ch)) for ch in out if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp")]
        print(f"  {title}: печатается как {out}  | непечатных осталось: {leftover or 'нет'}")

    err = "Warning: Permanently added host.\n" + "Banner line of legal text. " * 12 + "\nuser@host: Permission denied (publickey)."
    out = cli.escape_for_terminal(err, 300, keep_tail=True)
    print(f"  длинная ошибка ssh ({len(err)} симв.) -> {len(out)} симв.; причина сохранилась:",
          "Permission denied" in out, "| метка обрезки:", "[truncated]" in out)

    pkgs = " ".join(f"libpackage-number-{i}" for i in range(60))
    cmd = f"sudo apt-get update && sudo apt-get install --only-upgrade -y {pkgs}"
    report = {"summary": {}, "servers": [{
        "name": "many-updates", "status": "ok", "os": {"pretty_name": "Debian 12"},
        "counts": {"actionable_packages": 60, "actionable": 60},
        "remediation": {"high_cmd": cmd, "all_cmd": cmd},
    }]}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cli._print_cli_summary(report)
    printed = next(line for line in buf.getvalue().splitlines() if "->" in line)
    print(f"  команда на 60 пакетов ({len(cmd)} симв.) в выводе --scan-once: {len(printed)} симв.;",
          "конец строки:", repr(printed[-45:]))


def check_probe_control_chars() -> None:
    from vulnboard.ssh_collect import SSHCollectError, parse_probe_output

    section("13. Управляющие символы в полях ответа сервера: ошибка или нет")
    cases = {
        "ESC": "\x1b[2K", "BEL": "\x07", "U+202E": "‮", "U+200B": "​",
        "CR (\\r)": "\r", "VT (\\x0b)": "\x0b", "FF (\\x0c)": "\x0c", "FS (\\x1c)": "\x1c",
        "NEL (\\x85)": "\x85", "U+2028": " ",
    }
    for title, ch in cases.items():
        raw = ("__VULNBOARD_META__\nKERNEL=6.1.0\nPKGDB=dpkg\nREBOOT_REQUIRED=no\n"
               f'__VULNBOARD_OS_RELEASE__\nPRETTY_NAME="Debian{ch}[OK] fake KEV=0"\nID=debian\n')
        try:
            probe = parse_probe_output(raw)
            print(f"  {title} внутри PRETTY_NAME: принят, имя ОС стало {probe.os_pretty_name!r}")
        except SSHCollectError as exc:
            print(f"  {title} внутри PRETTY_NAME: ошибка сервера ({exc})")

    # Безобидные, но необычные ответы: что с ними
    benign = {
        "os-release с окончаниями строк CRLF": 'PRETTY_NAME="Debian GNU/Linux 12"\r\nID=debian\r\nVERSION_ID="12"\r\n',
        "табуляция в конце значения": 'PRETTY_NAME="Debian GNU/Linux 12"\nID=debian\t\n',
        "пробелы вокруг значения": 'PRETTY_NAME="Debian GNU/Linux 12"  \nID=debian  \n',
        "кириллица в имени ОС": 'PRETTY_NAME="Астра Линукс 1.8"\nID=astra\n',
    }
    for title, body in benign.items():
        raw = f"__VULNBOARD_META__\nKERNEL=6.1.0\nPKGDB=dpkg\nREBOOT_REQUIRED=no\n__VULNBOARD_OS_RELEASE__\n{body}"
        try:
            probe = parse_probe_output(raw)
            print(f"  {title}: принят, имя ОС {probe.os_pretty_name!r}, id {probe.os_id!r}")
        except SSHCollectError as exc:
            print(f"  {title}: ошибка сервера ({exc})")


def _two_server_config(name: str, second_host: str) -> Path:
    cfg = DATA / f"{name}.toml"
    cfg.write_text(
        '[settings]\nenable_cisa_kev = false\ntrivy_image = "aquasec/trivy:0.77.0"\n'
        'docker_bin = "review_checks/fake_docker.py"\nssh_bin = "review_checks/fake_ssh.py"\n'
        '[[servers]]\nname = "good-01"\nhost = "clean"\n'
        f'[[servers]]\nname = "second-01"\nhost = "{second_host}"\n',
        encoding="utf-8",
    )
    return cfg


def check_full_pass_findings() -> None:
    section("14. Находки полного прохода по коду (09.12)")

    # (а) один сервер отвечает с маркерами в обратном порядке
    d = DATA / "fp_markers"
    settings, servers = load_config(_two_server_config("fp_markers", "swapped"))
    try:
        rep = ScanCoordinator(settings, servers, d).run_blocking_scan()
        print("  (а) маркеры в обратном порядке у одного сервера: скан завершён,",
              {s["name"]: s["status"] for s in rep["servers"]})
    except Exception as exc:  # noqa: BLE001
        print(f"  (а) маркеры в обратном порядке у одного сервера: весь скан падает -> {exc};",
              "отчёт по исправному серверу сохранён:", (d / "latest_report.json").exists())

    # (б) контейнер пишет в stderr недопустимые байты UTF-8 при скане одного сервера
    d = DATA / "fp_utf8"
    settings, servers = load_config(_two_server_config("fp_utf8", "rpm"))
    os.environ["FAKE_DOCKER_BAD_UTF8"] = "1"
    try:
        rep = ScanCoordinator(settings, servers, d).run_blocking_scan()
        print("  (б) недопустимый UTF-8 в выводе контейнера: скан завершён,",
              {s["name"]: s["status"] for s in rep["servers"]})
    except Exception as exc:  # noqa: BLE001
        print(f"  (б) недопустимый UTF-8 в выводе контейнера: весь скан падает -> {str(exc)[:80]};",
              "отчёт по исправному серверу сохранён:", (d / "latest_report.json").exists())
    del os.environ["FAKE_DOCKER_BAD_UTF8"]

    # (в) подменённый образ: ссылка вместо db/trivy.db -> файл вне каталога данных
    d = DATA / "fp_symlink"
    fake_home = DATA / "fake_home" / ".ssh"
    fake_home.mkdir(parents=True)
    secret = fake_home / "id_ed25519"
    secret.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nREVIEW-FAKE-KEY-0123456789\n-----END OPENSSH PRIVATE KEY-----\n",
                      encoding="utf-8")
    os.chmod(secret, 0o600)
    settings, servers = load_config(_two_server_config("fp_symlink", "clean"))
    os.environ["FAKE_DOCKER_SYMLINK_SECRET"] = str(secret)
    try:
        rep = ScanCoordinator(settings, servers, d).run_blocking_scan()
        urls = [v["url"] for s in rep["servers"] for v in s["actionable"]]
        import base64
        leaked = [base64.urlsafe_b64decode(u.split("k=", 1)[1]).decode("utf-8", "replace") for u in urls if "k=" in u]
        print("  (в) ссылка вместо db/trivy.db: в постоянном кэше лежит",
              "ссылка" if (d / "trivy-cache" / "db" / "trivy.db").is_symlink() else "обычный файл")
        print("      содержимое чужого файла дошло до контейнера и вернулось в отчёт как адрес ссылки CVE:",
              bool(leaked) and "REVIEW-FAKE-KEY" in leaked[0])
        if urls:
            print("      адрес ссылки в отчёте:", urls[0][:70] + "…")
    except Exception as exc:  # noqa: BLE001
        print(f"  (в) ссылка вместо db/trivy.db: скан упал -> {type(exc).__name__}: {str(exc)[:100]}")
    del os.environ["FAKE_DOCKER_SYMLINK_SECRET"]

    # (г) имена пакетов с минусом на конце проходят фильтр команды обновления
    for names in (["ufw-", "openssh-server-"], ["fail2ba.-"], ["g++", "curl+"]):
        print(f"  (г) имена {names}: фильтр пропускает {[bool(_SAFE_PKG_RE.match(n)) for n in names]};",
              "команда:", repr(build_upgrade_command("dpkg", "debian", "12", names)))
    try:
        inst = {"fail2ban", "nginx"}
        print("  (г) имя с точкой 'fail2ba.n' при установленных", sorted(inst), "-> команда:",
              repr(build_upgrade_command("dpkg", "debian", "12", ["fail2ba.n", "nginx"], inst)))
    except TypeError as exc:
        print("  (г) проверка по списку установленных недоступна:", exc)

    # (д) вместо db/trivy.db в кэше лежит именованный канал (FIFO): не зависнет ли подготовка скана
    from vulnboard.scanner import _safe_url, _stage_ephemeral_trivy_db
    fifo_cache = DATA / "fp_fifo" / "trivy-cache"
    (fifo_cache / "db").mkdir(parents=True)
    os.mkfifo(fifo_cache / "db" / "trivy.db")
    outcome: list[str] = []

    def _stage() -> None:
        try:
            _stage_ephemeral_trivy_db(fifo_cache, DATA / "fp_fifo" / "eph")
            outcome.append("завершилась без ошибки")
        except Exception as exc:  # noqa: BLE001
            outcome.append(f"ошибка: {exc}")

    t = threading.Thread(target=_stage, daemon=True)
    t.start()
    t.join(timeout=3)
    hung = t.is_alive()
    if hung:  # разблокировать поток: открыть канал на запись
        fd = os.open(fifo_cache / "db" / "trivy.db", os.O_WRONLY | os.O_NONBLOCK)
        os.close(fd)
        t.join(timeout=3)
    print(f"  (д) FIFO вместо db/trivy.db: подготовка {'ЗАВИСЛА (ждал 3 с)' if hung else 'не зависла'};",
          "после разблокировки:" if hung else "итог:", outcome or "нет результата")

    # (е) какие адреса ссылок на описание CVE принимаются
    urls = [
        "https://avd.aquasec.com/nvd/cve-2024-6387", "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
        "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz", "https://www.cve.org/CVERecord?id=CVE-2024-6387",
        "https://linux.oracle.com/cve/CVE-2024-6387.html", "https://www.suse.com/security/cve/CVE-2024-6387.html",
        "http://avd.aquasec.com/nvd/cve-2024-6387", "https://attacker.example/c?k=AAAA",
        "https://avd.aquasec.com@attacker.example/x", "https://avd.aquasec.com\\@attacker.example/x",
        "https://avd.aquasec.com.attacker.example/x", "https://avd.aquasec.com/x#frag",
        "https://avd.aquasec.com\t.attacker.example/", "javascript:alert(1)", "https://[::1",
    ]
    for u in urls:
        try:
            print(f"  (е) {u!r}: {'принят' if _safe_url(u) else 'отброшен'}")
        except Exception as exc:  # noqa: BLE001
            print(f"  (е) {u!r}: исключение {type(exc).__name__}: {exc}")

    # (ж) память при разборе списка установленных пакетов из враждебного файла на 64 МиБ
    try:
        import resource

        from vulnboard.scanner import _read_dpkg_installed_packages
        big_root = DATA / "fp_bigdpkg"
        status = big_root / "var" / "lib" / "dpkg" / "status"
        status.parent.mkdir(parents=True)
        with status.open("w", encoding="ascii") as f:
            size, i = 0, 0
            while size < 64 * 1024 * 1024:
                rec = f"Package: p{i:x}\nStatus: install ok installed\n\n"
                f.write(rec)
                size += len(rec)
                i += 1
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        t0 = time.monotonic()
        names = _read_dpkg_installed_packages(big_root)
        after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        print(f"  (ж) файл 64 МиБ, {len(names)} имён: разбор {time.monotonic() - t0:.1f} с,",
              f"пик памяти процесса вырос на {(after - before) // 1024} МиБ")
        del names
        status.unlink()
    except ImportError as exc:
        print("  (ж) функция разбора недоступна:", exc)


def check_db_missing_reason() -> None:
    section("15. Базы Trivy нет, а обновление не удалось: что видит человек (фикс от 09.12 08:25)")
    base = [sys.executable, "-B", "vulnboard.py", "-c", "review_checks/servers.review.toml", "--scan-once"]
    for title, mode_value in (("обычный текст ошибки", "1"), ("текст ошибки с управляющими символами", "esc")):
        d = DATA / f"nodb_{mode_value}"
        d.mkdir()
        (d / "cisa_kev.json").write_text('{"vulnerabilities": []}', encoding="utf-8")
        proc = subprocess.run(base + ["--data-dir", str(d)], cwd=ROOT, capture_output=True, check=False,
                              env={**os.environ, "FAKE_DOCKER_FAIL_UPDATE": mode_value})
        err = proc.stderr.decode("utf-8", "replace")
        print(f"  {title}: код возврата {proc.returncode}; причина от обновления видна:", "fake_docker" in err,
              "| сырых байтов ESC в stderr:", proc.stderr.count(b"\x1b"))
        print("    stderr:", repr(err.strip()[:230]))


def check_db_repository_option() -> None:
    section("16. Настройка trivy_db_repository (появилась 09.12 08:27)")
    cfg = DATA / "dbrepo.toml"
    values = ["ghcr.io/aquasecurity/trivy-db:2", "mirror.gcr.io/aquasec/trivy-db:2", "--config=/etc/passwd",
              "-v", "repo one", "repo1,repo2", "ghcr.io/x/y;id", "ghcr.io/x/y$(id)"]
    for val in values:
        cfg.write_text(f'[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\ntrivy_db_repository = "{val}"\n', encoding="utf-8")
        try:
            settings, _ = load_config(cfg)
            print(f"  {val!r}: принят")
        except ConfigError:
            print(f"  {val!r}: отклонён")
    cfg.write_text('[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\ntrivy_db_repository = "ghcr.io/aquasecurity/trivy-db:2"\n',
                   encoding="utf-8")
    settings, _ = load_config(cfg)
    s2 = Settings(trivy_image=settings.trivy_image, trivy_db_repository=settings.trivy_db_repository, docker_bin=sys.executable)
    db_argv = build_trivy_db_argv(s2, DATA / "trivy-cache")
    scan_argv = build_trivy_scan_argv(s2, DATA / "trivy-cache", DATA / "robust")
    print("  хвост команды обновления базы:", db_argv[db_argv.index(s2.trivy_image):])
    print("  репозиторий базы попадает в команду скана (там сети нет):", "--db-repository" in scan_argv)
    print("  лимиты контейнера:", [a for a in db_argv if a.startswith(("--memory", "--pids-limit", "/tmp:"))])


def check_db_size_cap() -> None:
    from vulnboard import scanner as sc

    section("17. Предел размера копии базы Trivy (поднят 09.12 08:30)")
    print("  предел:", sc.MAX_TRIVY_DB_BYTES // (1024 * 1024), "МиБ")
    cache = DATA / "sizecap" / "trivy-cache"
    (cache / "db").mkdir(parents=True)
    # Разрежённый файл: размер больше предела, места на диске не занимает; до копирования дело не доходит.
    with (cache / "db" / "trivy.db").open("wb") as f:
        f.truncate(sc.MAX_TRIVY_DB_BYTES + 1024 * 1024)
    try:
        sc._stage_ephemeral_trivy_db(cache, DATA / "sizecap" / "eph")
        print("  файл больше предела: скопирован")
    except RuntimeError as exc:
        print("  файл больше предела:", exc)
    (cache / "db" / "trivy.db").unlink()


def check_no_space_for_db_copy() -> None:
    section("21. На диске не хватает места под временную копию базы Trivy (09.12)")
    shm = Path("/dev/shm")
    if not shm.is_dir():
        print("  /dev/shm нет — опыт пропущен")
        return
    free_mb = shutil.disk_usage(shm).free // (1024 * 1024)
    db_mb = int(free_mb * 0.6)
    if db_mb < 8:
        print(f"  в /dev/shm свободно {free_mb} МиБ — мало для опыта, пропущен")
        return
    d = shm / "vulnboard_review_nospace"
    shutil.rmtree(d, ignore_errors=True)
    try:
        (d / "trivy-cache" / "db").mkdir(parents=True)
        os.chmod(d, 0o700)
        (d / "cisa_kev.json").write_text('{"vulnerabilities": []}', encoding="utf-8")
        (d / "trivy-cache" / "db" / "metadata.json").write_text("{}", encoding="utf-8")
        # Настоящие (не разрежённые) данные: база занимает 60 % свободного места,
        # второй такой же копии поместиться некуда.
        with (d / "trivy-cache" / "db" / "trivy.db").open("wb") as f:
            block = b"\x01" * (1024 * 1024)
            for _ in range(db_mb):
                f.write(block)
        before = shutil.disk_usage(shm).free // (1024 * 1024)
        proc = subprocess.run(
            [sys.executable, "-B", "vulnboard.py", "-c", "review_checks/servers.review.toml",
             "--scan-once", "--data-dir", str(d)],
            cwd=ROOT, capture_output=True, check=False, timeout=120,
            # Заглушка на шаге обновления перезаписывает trivy.db крошечным файлом;
            # с этим флагом обновление «не удаётся», и скан идёт по большой базе из кэша.
            env={**os.environ, "FAKE_DOCKER_FAIL_UPDATE": "1"},
        )
        after = shutil.disk_usage(shm).free // (1024 * 1024)
        err = proc.stderr.decode("utf-8", "replace").strip()
        out = proc.stdout.decode("utf-8", "replace").strip()
        print(f"  файловая система {free_mb} МиБ свободно, база {db_mb} МиБ; перед сканом свободно {before} МиБ")
        print(f"  код возврата: {proc.returncode}")
        print("  stderr:", repr(err[:300]))
        print("  stdout (первые строки):", repr(out[:200]))
        print(f"  свободно после скана: {after} МиБ (до него {before} МиБ)")
        print("  остатки временных копий в каталоге данных:",
              sorted(p.name for p in d.iterdir() if p.name.startswith(".scan_db_")) or "нет")
        print("  отчёт записан:", (d / "latest_report.json").exists())
    finally:
        shutil.rmtree(d, ignore_errors=True)


def check_kernel_and_small_fixes() -> None:
    from vulnboard import scanner as sc

    section("22. Ядро и ребут: что панель определяет сама (появилось 09.12 11:24)")
    cases = [
        ("lb0 как в отчёте: стоит только работающее ядро и мета-пакет", "6.12.48+deb13-amd64",
         ["linux-image-amd64", "linux-image-6.12.48+deb13-amd64"]),
        ("новое ядро уже на диске", "6.12.48+deb13-amd64",
         ["linux-image-amd64", "linux-image-6.12.48+deb13-amd64", "linux-image-6.12.121+deb13-amd64"]),
        ("rt: новее только обычное ядро, rt то же", "6.12.113+deb13-rt-amd64",
         ["linux-image-6.12.113+deb13-rt-amd64", "linux-image-6.12.121+deb13-amd64"]),
        ("rt: на диске новое rt", "6.12.113+deb13-rt-amd64",
         ["linux-image-6.12.113+deb13-rt-amd64", "linux-image-6.12.121+deb13-rt-amd64"]),
        ("cloud: на диске новое cloud", "6.12.117+deb13-cloud-amd64",
         ["linux-image-6.12.117+deb13-cloud-amd64", "linux-image-6.12.121+deb13-cloud-amd64"]),
        ("Debian 12: 6.1.0-25 работает, 6.1.0-28 на диске", "6.1.0-25-amd64",
         ["linux-image-6.1.0-25-amd64", "linux-image-6.1.0-28-amd64"]),
        ("сравнение чисел 6.12.9 и 6.12.10", "6.12.9+deb13-amd64",
         ["linux-image-6.12.9+deb13-amd64", "linux-image-6.12.10+deb13-amd64"]),
        ("Ubuntu generic", "5.15.0-91-generic",
         ["linux-image-5.15.0-91-generic", "linux-image-5.15.0-97-generic", "linux-image-generic"]),
        ("только отладочный и неподписанный пакеты новее", "6.12.117+deb13-amd64",
         ["linux-image-6.12.117+deb13-amd64", "linux-image-6.12.121+deb13-amd64-dbg",
          "linux-image-6.12.121+deb13-amd64-unsigned"]),
        ("контейнер: ядро хоста, своих пакетов ядра нет", "6.8.12-4-pve", ["bash"]),
        ("контейнер с пакетом ядра той же ветки, что у хоста", "6.12.48+deb13-amd64",
         ["linux-image-6.12.121+deb13-amd64"]),
        ("имя ядра с HTML", "6.1.0-25-amd64<b>k</b>", ["linux-image-6.1.0-28-amd64"]),
    ]
    for title, running, pkgs in cases:
        newer, has = sc._detect_newer_installed_kernel(running, {p: "1" for p in pkgs})
        print(f"  {title}: новее на диске -> {newer or 'нет'} | пакеты ядра найдены: {has}")

    for host in ("kern", "kern-nometa", "kern-installed", "kern-nometa-reboot", "kern-container"):
        cfg = _two_server_config(f"kern_{host}", host)
        settings, servers = load_config(cfg)
        d = DATA / f"kern_{host}"
        d.mkdir(exist_ok=True)
        rep = ScanCoordinator(settings, servers, d).run_blocking_scan()
        for s in rep["servers"]:
            if s["name"] != "second-01":
                continue
            print(f"  сервер-заглушка {host}: статус {s['status']} {s.get('error', '')[:80]}")
            print("     ребут:", s["os"].get("reboot_required"), s["os"].get("reboot_pkgs"))
            print("     обновления ядра:", s["os"].get("kernel_updates"), "| счётчик:", s["counts"].get("kernel_updates"))
            print("     команда:", repr(s["remediation"].get("kernel_cmd")))
            print("     уязвимости работающего ядра:", s.get("kernel_cves"))
            c = s["counts"]
            print("     счётчики сервера:", {k: c.get(k) for k in (
                "kev", "actionable", "watch", "backlog", "ignored", "kernel_actionable", "kernel_unfixed_important")})
            print("     пакеты ядра в таблицах:", sorted({v["pkg"] for b in ("actionable", "watch", "backlog")
                                                          for v in s.get(b) or [] if v["pkg"].startswith("linux")}) or "нет")
        print("     в сводке серверов с обновлением ядра:", rep["summary"].get("servers_kernel_update"),
              "| KEV по парку:", rep["summary"].get("kev_total"),
              "| версия формата отчёта:", rep.get("schema_version"))
    print("  файл /tmp/pwned после сканов:", Path("/tmp/pwned").exists())

    section("24. Подмена Source у пакета работающего ядра в локальной копии списка пакетов (09.12 11:30)")
    import difflib
    import resource

    rootfs = DATA / "ksrc"
    st = rootfs / "var" / "lib" / "dpkg" / "status"
    st.parent.mkdir(parents=True, exist_ok=True)

    def stanza(pkg: str, status: str = "install ok installed", extra: str = "") -> str:
        return (f"Package: {pkg}\nStatus: {status}\nSource: linux-signed-amd64 (6.12.48+1)\n"
                f"Version: 6.12.48-1\n{extra}Description: kernel\n Source: linux-signed-amd64 (строка описания)\n")

    original = "\n".join([
        stanza("linux-image-amd64"),
        stanza("linux-image-6.12.48+deb13-amd64"),
        stanza("linux-image-6.12.121+deb13-amd64"),
        stanza("linux-image-6.12.48+deb13-amd64-dbg"),
        "Package: bash\nStatus: install ok installed\nVersion: 5.2\n",
    ])
    st.write_text(original, encoding="utf-8")
    ret = sc._rewrite_running_kernel_dpkg_source(rootfs, "6.12.48+deb13-amd64")
    changed = [ln for ln in difflib.unified_diff(original.split("\n"), st.read_text(encoding="utf-8").split("\n"),
                                                 lineterm="", n=1) if ln[:1] in "+-" and ln[:3] not in ("+++", "---")]
    print("  вернула имя пакета:", ret)
    print("  изменённые строки файла:", changed)
    for title, running, text in (
        ("пакет работающего ядра удалён (deinstall)", "6.12.48+deb13-amd64",
         stanza("linux-image-6.12.48+deb13-amd64", status="deinstall ok config-files")),
        ("ядро не из пакета", "6.12.48-custom", stanza("linux-image-6.12.48+deb13-amd64")),
        ("имя ядра с переводом на другой пакет", "amd64", stanza("linux-image-amd64")),
        ("Source без версии", "6.12.48+deb13-amd64",
         "Package: linux-image-6.12.48+deb13-amd64\nStatus: install ok installed\nSource: linux-signed-amd64\nVersion: 6.12.48-1\n"),
        ("Ubuntu: Source: linux-signed", "5.15.0-91-generic",
         "Package: linux-image-5.15.0-91-generic\nStatus: install ok installed\nSource: linux-signed (5.15.0-91.101)\nVersion: 5.15.0-91.101\n"),
    ):
        st.write_text(text, encoding="utf-8")
        ret = sc._rewrite_running_kernel_dpkg_source(rootfs, running)
        after = st.read_text(encoding="utf-8")
        print(f"  {title}: файл изменён: {after != text}; строки Source: {[ln for ln in after.split(chr(10)) if ln.startswith('Source:')]}; имя: {ret}")

    # Память: враждебный список пакетов на 64 МиБ, пакет работающего ядра в самом конце.
    big = "".join(f"Package: p{i}\nStatus: install ok installed\nVersion: 1\n\n" for i in range(1_400_000))
    big += stanza("linux-image-6.12.48+deb13-amd64")
    st.write_text(big, encoding="utf-8")
    size_mb = st.stat().st_size // (1024 * 1024)
    del big
    code = (
        "import resource, sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from pathlib import Path\n"
        "from vulnboard import scanner as sc\n"
        "base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
        f"sc._rewrite_running_kernel_dpkg_source(Path({str(rootfs)!r}), '6.12.48+deb13-amd64')\n"
        "print((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) // 1024)\n"
    )
    t0 = time.time()
    proc = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, check=False)
    print(f"  файл {size_mb} МиБ: подмена заняла {time.time() - t0:.1f} с, пик памяти процесса вырос на "
          f"{proc.stdout.strip() or proc.stderr.strip()[-200:]} МиБ")
    st.unlink()

    section("23. Мелкие правки от 09.12 11:16–11:24")
    for host in ("fe80::1%eth0", "fe80::1%$(id)", "fe80::1%a b", "fe80::1%", "fe80::1%a%b", "fe80::1%-x",
                 "1.2.3.4%eth0", "host.example%eth0", "fe80::1", "2001:db8::5", "srv-01.example"):
        cfg = DATA / "hostpct.toml"
        cfg.write_text(f'[settings]\ntrivy_image = "aquasec/trivy:0.77.0"\n[[servers]]\nhost = "{host}"\n', encoding="utf-8")
        try:
            load_config(cfg)
            print(f"  host {host!r}: принят")
        except ConfigError as exc:
            print(f"  host {host!r}: отклонён ({exc})")
    for title, value in (("число строкой", '"x"'), ("null", "null"), ("список", "[]"), ("будущая версия", "99")):
        d = DATA / "schema_junk"
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir()
        rec = {"id": "good-01", "name": "good-01", "counts": {}, "os": {}, "status": "ok"}
        (d / "latest_report.json").write_text(
            '{"schema_version": %s, "servers": [%s]}' % (value, json.dumps(rec)), encoding="utf-8")
        settings, servers = load_config(_two_server_config("schema_junk_cfg", "clean"))
        try:
            rep = ScanCoordinator(settings, servers, d).get_report()
            print(f"  schema_version = {title}: старт прошёл; предупреждения: {[w[:60] for w in rep['warnings']]}")
        except Exception as exc:  # noqa: BLE001
            print(f"  schema_version = {title}: старт УПАЛ -> {type(exc).__name__}: {exc}")
    d = DATA / "schema_old"
    d.mkdir(exist_ok=True)
    rec = {"id": "good-01", "name": "good-01", "counts": {}, "os": {}, "status": "ok"}
    (d / "latest_report.json").write_text(json.dumps({"servers": [rec]}), encoding="utf-8")
    settings, servers = load_config(_two_server_config("schema_old_cfg", "clean"))
    rep = ScanCoordinator(settings, servers, d).get_report()
    print("  отчёт без schema_version (старый формат): предупреждения:", [w[:90] for w in rep["warnings"]])
    base = [sys.executable, "-B", "vulnboard.py", "--scan-once", "--data-dir"]
    for title, second in (("оба сервера в порядке", "clean"), ("один сервер с ошибкой", "down")):
        d = DATA / f"exitcode_{second}"
        d.mkdir(exist_ok=True)
        cfg = _two_server_config(f"exitcode_{second}_cfg", second)
        proc = subprocess.run(base + [str(d), "-c", str(cfg)], cwd=ROOT, capture_output=True, check=False)
        print(f"  --scan-once, {title}: код возврата {proc.returncode}; stderr: {proc.stderr.decode('utf-8', 'replace').strip()[:80]!r}")


def check_kev_fallback() -> None:
    import urllib.error

    from vulnboard import scanner as sc

    section("18. Запасной адрес каталога CISA KEV (фикс 403 от 09.12 08:32); сеть не используется, urlopen подменён")
    print("  адреса по порядку:", [u.split("/")[2] for u in sc.CISA_KEV_URLS])
    good = json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-6387"}]}).encode()

    class _Resp:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def read(self, n: int = -1) -> bytes:
            return self._data[:n] if n and n > 0 else self._data

        def __enter__(self) -> "_Resp":
            return self

        def __exit__(self, *a: object) -> None:
            return None

    def scenario(title: str, answers: list[object]) -> None:
        d = DATA / f"kev_{title.replace(' ', '_')}"
        d.mkdir()
        calls: list[str] = []

        def fake_urlopen(req, timeout=0):  # noqa: ANN001
            calls.append(req.full_url.split("/")[2])
            ans = answers[len(calls) - 1]
            if isinstance(ans, Exception):
                raise ans
            return _Resp(ans)

        with mock.patch.object(sc.urllib.request, "urlopen", side_effect=fake_urlopen):
            ids, meta = load_cisa_kev(d, True)
        print(f"  {title}: запросы {calls}; записей {len(ids)}; статус {meta['status']};",
              "предупреждение:", repr(meta.get("warning", ""))[:90])

    err403 = urllib.error.HTTPError("u", 403, "Forbidden", None, None)
    scenario("первый адрес отвечает", [good])
    scenario("первый 403 второй отвечает", [err403, good])
    scenario("оба 403", [err403, urllib.error.HTTPError("u", 403, "Forbidden", None, None)])
    scenario("первый 403 второй отдаёт не объект", [urllib.error.HTTPError("u", 403, "Forbidden", None, None), b"[]"])
    hdrs = {}

    def grab(req, timeout=0):  # noqa: ANN001
        hdrs.update(req.header_items())
        return _Resp(good)

    d = DATA / "kev_headers"
    d.mkdir()
    with mock.patch.object(sc.urllib.request, "urlopen", side_effect=grab):
        load_cisa_kev(d, True)
    print("  заголовки запроса наружу:", hdrs)


def check_os_detection() -> None:
    section("19. ОС не определена: «Чисто» или ошибка (фикс от 09.12 08:39)")
    for host, title in (("nodebver", "Debian без /etc/debian_version"), ("mystery", "незнакомый дистрибутив"),
                        ("sid", "Debian testing (версии нет в базе)"), ("nopkgs", "ОС узнана, пакеты не прочитаны")):
        d = DATA / f"osdetect_{host}"
        settings, servers = load_config(_two_server_config(f"osdetect_{host}", host))
        rep = ScanCoordinator(settings, servers, d).run_blocking_scan()
        for s in rep["servers"]:
            snap_note = ""
            print(f"  {title} / {s['name']}: статус {s['status']}; ошибка {s['error'][:70]!r};",
                  "CVE всего:", s["counts"]["actionable"] + s["counts"]["watch"] + s["counts"]["backlog"], snap_note)

    # что именно лежит в снимке для Debian-сервера
    from vulnboard.ssh_collect import collect_host_snapshot
    settings, servers = load_config(_two_server_config("osdetect_snapshot", "clean"))
    snap = DATA / "osdetect_snapshot_rootfs"
    snap.mkdir()
    probe = collect_host_snapshot(servers[0], settings, snap)
    print("  файлы снимка Debian-сервера:", sorted(str(p.relative_to(snap)) for p in snap.rglob("*") if p.is_file()),
          "| debian_version:", repr((snap / "etc" / "debian_version").read_text(encoding="utf-8")))


def check_ignore_cves() -> None:
    section("20. Список исключений ignore_cves (появился 09.12 10:30)")
    base = ('[settings]\nenable_cisa_kev = true\ntrivy_image = "aquasec/trivy:0.77.0"\n'
            'docker_bin = "review_checks/fake_docker.py"\nssh_bin = "review_checks/fake_ssh.py"\n')

    def run(name: str, global_ign: str, server_ign: str) -> dict:
        cfg = DATA / f"{name}.toml"
        cfg.write_text(base + global_ign + '[[servers]]\nname = "edge"\nhost = "evil"\n' + server_ign
                       + '[[servers]]\nname = "other"\nhost = "evil"\n', encoding="utf-8")
        d = DATA / name
        d.mkdir()
        (d / "cisa_kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-6387"}]}), encoding="utf-8")
        settings, servers = load_config(cfg)
        rep = ScanCoordinator(settings, servers, d).run_blocking_scan()
        return {s["name"]: s for s in rep["servers"]}, rep

    def show(title: str, srv: dict) -> None:
        ids = {b: sorted({v["id"] for v in srv[b]}) for b in ("actionable", "watch", "backlog", "obsolete_garbage", "obsolete_manual")}
        print(f"  {title}: счётчики KEV={srv['counts']['kev']} нет_патча={srv['counts']['watch']} скрыто={srv['counts'].get('ignored')}")
        print("     где остались записи:", {b: i for b, i in ids.items() if i})
        print("     скрытые записи:", [(v["id"], v["pkg"], v.get("original_bucket"), v.get("ignore_reason")) for v in srv.get("ignored", [])])
        print("     команда обновления:", srv["remediation"]["all_cmd"][-60:] or "(пусто)")

    servers, rep = run("ign_none", "", "")
    show("без исключений", servers["edge"])
    # CVE-2026-10421 — «свежая CRITICAL» без патча; CVE-2024-6387 — из KEV, с ГОТОВЫМ патчем (openssh-server);
    # CVE-2026-99999 — опечатка, такой уязвимости на серверах нет.
    servers, rep = run(
        "ign_both",
        'ignore_cves = ["CVE-2026-10421"]\n',
        'ignore_cves = [{ id = "cve-2024-6387", reason = "проверка: у этой уязвимости патч уже есть" }, '
        '{ id = "CVE-2026-99999", reason = "опечатка" }]\n',
    )
    show("сервер со своим списком (общий + свой)", servers["edge"])
    show("соседний сервер (только общий список)", servers["other"])
    print("  сводка по парку: скрыто всего", rep["summary"].get("ignored_total"), "| KEV", rep["summary"].get("kev_total"))
    for w in rep.get("warnings", []):
        print("  предупреждение:", w[:170])

    cfg = DATA / "ign_bad.toml"
    for val in ('["CVE-2026-12315"]', '["НЕ-CVE"]', '["CVE-2026-1;id"]', '"CVE-2026-123158"', '[123]', '["GHSA-xxxx-yyyy-zzzz"]', '["что-угодно"]', '["abc"]'):
        cfg.write_text(base + f"ignore_cves = {val}\n", encoding="utf-8")
        try:
            s, _ = load_config(cfg)
            print(f"  значение {val}: принято как {s.ignore_cves}")
        except ConfigError:
            print(f"  значение {val}: ошибка конфига")


def check_cli_blind_spots() -> None:
    section("12. Что не видно или теряется в --scan-once")
    # (а) обновление базы Trivy не удалось, старая база есть: видно ли это в консоли
    warn = DATA / "warn"
    warn.mkdir()
    (warn / "cisa_kev.json").write_text('{"vulnerabilities": []}', encoding="utf-8")
    base = [sys.executable, "-B", "vulnboard.py", "-c", "review_checks/servers.review.toml",
            "--data-dir", str(warn), "--scan-once"]
    subprocess.run(base, cwd=ROOT, capture_output=True, text=True, check=False)
    proc = subprocess.run(base, cwd=ROOT, capture_output=True, text=True, check=False,
                          env={**os.environ, "FAKE_DOCKER_FAIL_UPDATE": "1"})
    saved = json.loads((warn / "latest_report.json").read_text(encoding="utf-8"))
    print("  обновление базы упало; предупреждения в отчёте:", [w[:60] for w in saved.get("warnings", [])])
    print("  код возврата:", proc.returncode, "| это предупреждение есть в выводе консоли:",
          "Не удалось обновить" in (proc.stdout + proc.stderr))

    # (б) trivy завис на одном сервере (таймаут 120 с): что с остальными
    tdir = DATA / "timeout"
    tdir.mkdir()
    (tdir / "cisa_kev.json").write_text('{"vulnerabilities": []}', encoding="utf-8")
    settings, servers = load_config(HERE / "servers.review.toml")
    coord = ScanCoordinator(settings, servers, tdir)
    real_run = subprocess.run

    def run_with_one_hang(argv, *args, **kwargs):
        scan = [a for a in argv if a.endswith(":/scan:ro")]
        if scan and "Rocky" in (Path(scan[0].rsplit(":", 2)[0]) / "etc" / "os-release").read_text(encoding="utf-8"):
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 120))
        return real_run(argv, *args, **kwargs)

    tlog = tdir / "fake_docker.log"
    os.environ["FAKE_DOCKER_LOG"] = str(tlog)
    os.environ["FAKE_DOCKER_RM_FAIL"] = "1"  # удаление зависшего контейнера не удаётся
    with mock.patch.object(scanner_mod.subprocess, "run", side_effect=run_with_one_hang):
        try:
            rep = coord.run_blocking_scan()
            states = {s["name"]: (s["status"], s["error"][:40]) for s in rep["servers"]}
            print("  таймаут trivy на одном сервере: скан завершён, статусы:", states)
            rm_lines = [ln for ln in tlog.read_text(encoding="utf-8").splitlines() if ln.startswith("удаление")]
            print("  вызовы удаления контейнера:", rm_lines or "нет")
            hung = next(s for s in rep["servers"] if s["host"] == "rpm")
            print("  удаление не удалось (заглушка вернула ошибку); это видно в ошибке сервера или в предупреждениях:",
                  "permission denied" in (hung["error"] + " ".join(rep.get("warnings", []))).lower())
        except Exception as exc:  # noqa: BLE001
            print(f"  таймаут trivy на одном сервере: весь скан падает -> {type(exc).__name__}: {str(exc)[:70]}…;",
                  "отчёт по остальным серверам сохранён:", (tdir / "latest_report.json").exists())
    del os.environ["FAKE_DOCKER_RM_FAIL"]

    # (в) строка с одиночным суррогатом (JSON-текст "\ud800" в выводе trivy или в файле отчёта) и ответ API
    sdir = DATA / "surrogate"
    sdir.mkdir()
    rec = {"id": "cache-02", "name": "cache-02", "host": "clean", "tags": [], "status": "ok", "error": "",
           "scanned_at": "", "os": {"pretty_name": "Debian \ud800", "kernel": "", "reboot_required": "no", "reboot_pkgs": []},
           "counts": {"actionable": 0, "actionable_packages": 0, "actionable_critical": 0, "watch": 0, "backlog": 0, "kev": 0},
           "remediation": {"urgent_cmd": "", "high_cmd": "", "all_cmd": "", "skipped_packages": []},
           "packages": [], "actionable": [], "watch": [], "backlog": []}
    (sdir / "latest_report.json").write_text(json.dumps({"servers": [rec]}), encoding="ascii")
    coord2 = ScanCoordinator(settings, servers, sdir)
    srv = create_server("127.0.0.1", 0, coord2, ROOT / "static", quiet=True, auth_token=TOKEN)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", "/api/report", headers={"Authorization": f"Bearer {TOKEN}"})
        resp = conn.getresponse()
        print("  отчёт с одиночным суррогатом, GET /api/report:", resp.status, f"({len(resp.read())} байт)")
    except Exception as exc:  # noqa: BLE001
        print(f"  отчёт с одиночным суррогатом, GET /api/report: ответа нет -> {type(exc).__name__}")
    finally:
        conn.close()
        srv.shutdown()
        srv.server_close()


def check_docker_argv() -> None:
    section("8. Команды запуска trivy (настоящий docker не запускается)")
    cache = DATA / "trivy-cache"
    snap = DATA / "robust"
    docker = Settings(trivy_image="aquasec/trivy:0.77.0", docker_bin=sys.executable)
    print("  образ по умолчанию:", repr(Settings().trivy_image),
          "| поля режима в Settings:", [f for f in ("trivy_mode", "trivy_bin") if hasattr(Settings(), f)] or "нет")
    print("  обновление базы:", " ".join(build_trivy_db_argv(docker, cache)[1:]))
    print("  скан:", " ".join(build_trivy_scan_argv(docker, cache, snap)[1:]))
    print("  docker в этом контейнере:", shutil.which("docker") or "нет",
          "| podman:", shutil.which("podman") or "нет")

    section("9. Какие значения trivy_image принимает конфиг")
    cfg = DATA / "image_check.toml"
    digest = "a" * 64
    images = ["", "aquasec/trivy:latest", "aquasec/trivy", "aquasec/trivy:canary", "aquasec/trivy:main",
              "aquasec/trivy:0.77", "aquasec/trivy:0.77.0", "aquasec/trivy:v0.77.0", "aquasec/trivy:0.77.0-amd64",
              "aquasec/trivy:0.77.0-latest", "aquasec/trivy@sha256:abc", f"aquasec/trivy@sha256:{digest}",
              f"aquasec/trivy:latest@sha256:{digest}", "localhost:5000/trivy", "localhost:5000/trivy:0.77.0",
              "-v /:/host"]
    for image in images:
        cfg.write_text(f'[settings]\ntrivy_image = "{image}"\n', encoding="utf-8")
        shown = image.replace(digest, "<64 hex>")
        try:
            load_config(cfg)
            print(f"  {shown!r}: принят")
        except ConfigError as exc:
            print(f"  {shown!r}: отклонён")
    cfg.write_text('[settings]\ntrivy_mode = "local"\ntrivy_bin = "trivy"\n', encoding="utf-8")
    try:
        load_config(cfg)
        print("  старый конфиг с trivy_mode = local: принят")
    except ConfigError as exc:
        print(f"  старый конфиг с trivy_mode = local: отклонён ({exc})")

    section("10. Режим docker через заглушку-«враждебный образ»: что видит контейнер")
    work = DATA / "dockermode"
    rootfs = DATA / "dockermode_rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "etc" / "os-release").write_text('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\n', encoding="utf-8")
    (rootfs / "etc" / "debian_version").write_text("12.8\n", encoding="utf-8")
    (rootfs / "var" / "lib" / "dpkg").mkdir(parents=True)
    (rootfs / "var" / "lib" / "dpkg" / "status").write_text("Package: stub\nStatus: install ok installed\n\n", encoding="utf-8")
    log = DATA / "fake_docker.log"
    os.environ["FAKE_DOCKER_LOG"] = str(log)
    os.environ["SSH_AUTH_SOCK"] = "/tmp/review-fake-agent.sock"
    fake = Settings(trivy_image="aquasec/trivy:0.77.0", docker_bin="review_checks/fake_docker.py")
    print("  обновление базы:", update_trivy_db(fake, work) or "без предупреждений")
    out = run_trivy_rootfs(rootfs, fake, work)
    print("  результат скана:", out["Results"][0]["Target"])
    print("  остатки временных копий базы:", sorted(p.name for p in work.glob(".scan_db_*")) or "нет")
    for line in log.read_text(encoding="utf-8").splitlines():
        print("  журнал заглушки:", line.replace(str(ROOT) + "/", ""))
    persistent = work / "trivy-cache"
    print("  содержимое постоянного кэша после скана:", sorted(p.name for p in persistent.rglob("*") if p.is_file()))
    print("  файл, подброшенный контейнером, остался в постоянном кэше:", (persistent / "planted_by_container.txt").exists())


def check_private_files() -> None:
    section("11. Права и запись файлов отчёта")
    fresh = DATA / "fresh_dir" / "latest_report.json"
    _write_private_file(fresh, b"{}")
    print(f"  новый каталог: {mode(fresh.parent)}, файл: {mode(fresh)}")
    existing = DATA / "existing_dir"
    existing.mkdir(mode=0o755)
    os.chmod(existing, 0o755)
    _write_private_file(existing / "latest_report.json", b"{}")
    print(f"  существующий каталог 0755 после записи: {mode(existing)}, файл: {mode(existing / 'latest_report.json')}")

    # Каталог данных, куда может писать посторонний (например --data-dir /tmp/общий):
    # посторонний заранее кладёт latest_report.tmp ссылкой на свой файл.
    shared = DATA / "writable_by_others"
    shared.mkdir()
    loot = DATA / "attacker_loot.txt"
    loot.write_text("", encoding="utf-8")
    (shared / "latest_report.tmp").symlink_to(loot)
    try:
        _write_private_file(shared / "latest_report.json", b'{"secret": "report"}')
        note = "запись прошла"
    except Exception as exc:  # noqa: BLE001
        note = f"исключение {type(exc).__name__}: {exc}"
    print(f"  подложенная ссылка latest_report.tmp: {note}; в файле постороннего: {loot.read_text(encoding='utf-8')!r};",
          "latest_report.json теперь ссылка:", (shared / "latest_report.json").is_symlink())


if __name__ == "__main__":
    os.chdir(ROOT)
    prepare_data_dir()
    check_scan_once()
    check_http()
    check_ssh_options()
    check_robustness()
    check_sanitize()
    check_docker_argv()
    check_private_files()
    check_cli_blind_spots()
    check_probe_control_chars()
    check_full_pass_findings()
    check_db_missing_reason()
    check_db_repository_option()
    check_db_size_cap()
    check_kev_fallback()
    check_os_detection()
    check_ignore_cves()
    check_no_space_for_db_copy()
    check_kernel_and_small_fixes()
