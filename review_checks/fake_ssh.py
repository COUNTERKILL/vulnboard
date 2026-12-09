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
"""Заглушка ssh для проверок ревью vulnboard (2026-12-08). Не часть продукта.

Играет четыре сервера, хост берётся из argv (аргумент перед удалённой командой):
  evil  — взломанный сервер: управляющие символы и HTML в ядре, имени ОС,
          списке пакетов для ребута
  rpm   — обычный Rocky Linux
  clean — обычный Debian без уязвимостей
  down  — ssh падает, в stderr управляющие символы и поддельная строка [OK]
"""
import sys

ESC = "\x1b"
BEL = "\x07"
XSS = "<img src=x onerror=window.__xss=1>"

host, cmd = sys.argv[-2], sys.argv[-1]

if host == "down":
    sys.stderr.write(
        f"{ESC}[1A{ESC}[2K  [OK]  backup-eu-01 (Debian 12): "
        "KEV=0 обновить=0 пак. (0 CVE) без_патча=0\n"
    )
    sys.exit(255)

if cmd.startswith("cat "):
    # С версии от 09.12 08:13 в команду apt попадают только пакеты, которые числятся
    # установленными в этом файле, поэтому здесь перечислены пакеты из fake_trivy.py.
    for pkg in ("stub", "openssh-server", "nginx", "libxml2", "zlib1g"):
        sys.stdout.write(f"Package: {pkg}\nStatus: install ok installed\nVersion: 1\n\n")
    sys.stdout.write("Package: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1\n\n")
    # С версии от 09.12 11:24 панель сама сравнивает работающее ядро с установленными linux-image-*.
    kernel_pkgs = {
        # Мета-пакет, работающее ядро и более новое, уже лежащее на диске.
        "kern": (("linux-image-amd64", "6.1.115-1"), ("linux-image-6.1.0-25-amd64", "6.1.106-3"),
                 ("linux-image-6.1.0-28-amd64", "6.1.119-1")),
        # Мета-пакета нет: стоит только то ядро, которое работает.
        "kern-nometa": (("linux-image-6.1.0-25-amd64", "6.1.106-3"),),
        # Обновление ядра уже поставлено (мета-пакет свежий, 6.1.0-28 на диске), осталось перезагрузиться.
        "kern-installed": (("linux-image-amd64", "6.1.119-1"), ("linux-image-6.1.0-25-amd64", "6.1.106-3"),
                           ("linux-image-6.1.0-28-amd64", "6.1.119-1")),
        # Мета-пакета нет, нового ядра на диске нет, а ребут просит посторонний пакет (dbus).
        "kern-nometa-reboot": (("linux-image-6.1.0-25-amd64", "6.1.106-3"),),
        # Контейнер: ядро хоста 6.1.0-25, внутри зачем-то стоит пакет ядра той же ветки новее.
        "kern-container": (("linux-image-6.1.0-28-amd64", "6.1.119-1"),),
    }
    for pkg, ver in kernel_pkgs.get(host, ()):
        # Source как у настоящих пакетов ядра Debian: linux-signed-amd64 (версия с «+»).
        src_ver = ver.replace("-", "+")
        sys.stdout.write(
            f"Package: {pkg}\nStatus: install ok installed\nSource: linux-signed-amd64 ({src_ver})\n"
            f"Version: {ver}\nDescription: Linux for 64-bit PCs\n Source: linux-signed-amd64 (в описании)\n\n"
        )
    sys.exit(0)

PROBES = {
    # С версии от 09.12 07:55 сервер с управляющими символами отклоняется целиком,
    # поэтому HTML-нагрузка (evil) и управляющие символы (ctrl) разнесены по разным серверам.
    "evil": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64<b>k</b>\n"
        "DEBIAN_VERSION=12.8\n"
        "PKGDB=dpkg\n"
        # С версии от 09.12 09:18: список пакетов, которых нет в репозиториях (по словам сервера).
        # nginx — с патчем (HIGH), zlib1g — «не чинят», openssh-server- и bad;pkg — попытка подсунуть имена в команду.
        "OBSOLETE_PKGS=nginx,zlib1g,openssh-server-,bad;touch /tmp/pwned,not-installed-pkg,\n"
        # С версии от 09.12 09:22: из них «ненужные авто-зависимости» — только nginx;
        # openssh-server (без минуса) в общем списке устаревших нет, сюда подложен как попытка обмана.
        "OBSOLETE_GARBAGE_PKGS=nginx,openssh-server,openssh-server-,bad;touch /tmp/pwned,\n"
        "REBOOT_REQUIRED=yes\n"
        f"REBOOT_PKGS=linux-image-6.1.0-26-amd64,{XSS},libc6,\n"
        "__VULNBOARD_OS_RELEASE__\n"
        f'PRETTY_NAME="Debian pwned 12 {XSS}"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # Маркеры пробы в обратном порядке: достаточно, чтобы сломать разбор ответа.
    "swapped": (
        "__VULNBOARD_OS_RELEASE__\n"
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "PKGDB=dpkg\n"
    ),
    "ctrl": (
        f"{ESC}[32mцветной баннер до маркера{ESC}[0m\n"
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "PKGDB=dpkg\n"
        "REBOOT_REQUIRED=no\n"
        "__VULNBOARD_OS_RELEASE__\n"
        f'PRETTY_NAME="Debian{ESC}]0;title{BEL} 12"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    "rpm": (
        "__VULNBOARD_META__\n"
        "KERNEL=5.14.0-427.28.1.el9_4.x86_64\n"
        "PKGDB=rpm_sqlite\n"
        "REBOOT_REQUIRED=no\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\n'
        "ID=rocky\n"
        'VERSION_ID="9.4"\n'
    ),
    "clean": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "DEBIAN_VERSION=12.8\n"
        "PKGDB=dpkg\n"
        "REBOOT_REQUIRED=no\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # Ядро: работает 6.1.0-25, на диске уже лежит 6.1.0-28, в репозитории есть обновление мета-пакета.
    # В списке обновлений ядра сервер заодно подсовывает HTML в версии, чужой пакет (nginx),
    # имя с командой и пакет, который не установлен.
    "kern": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "DEBIAN_VERSION=12.8\n"
        "PKGDB=dpkg\n"
        f"KERNEL_UPGRADABLE=linux-image-amd64=6.1.130-1{XSS},nginx=9.9,"
        "linux-image-x;touch /tmp/pwned=1,linux-image-not-installed=2,\n"
        "REBOOT_REQUIRED=unknown\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # Мета-пакета ядра нет, поэтому apt обновлений для linux-image-* не показывает.
    "kern-nometa": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "DEBIAN_VERSION=12.8\n"
        "PKGDB=dpkg\n"
        "KERNEL_UPGRADABLE=\n"
        "REBOOT_REQUIRED=unknown\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # Новое ядро уже на диске, apt обновлений не показывает: остаётся только ребут.
    "kern-installed": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "DEBIAN_VERSION=12.8\n"
        "PKGDB=dpkg\n"
        "KERNEL_UPGRADABLE=\n"
        "REBOOT_REQUIRED=unknown\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # Мета-пакета нет и нового ядра на диске нет; файл reboot-required создан из-за dbus.
    "kern-nometa-reboot": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "DEBIAN_VERSION=12.8\n"
        "PKGDB=dpkg\n"
        "KERNEL_UPGRADABLE=\n"
        "REBOOT_REQUIRED=yes\n"
        "REBOOT_PKGS=dbus,\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # С версии от 09.12 11:45 проба сообщает, что это контейнер; сравнение ядер для него отключено.
    "kern-container": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "IN_CONTAINER=yes\n"
        "DEBIAN_VERSION=12.8\n"
        "PKGDB=dpkg\n"
        "KERNEL_UPGRADABLE=\n"
        "REBOOT_REQUIRED=unknown\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # Debian, на котором /etc/debian_version не прочитался: Trivy не узнает ОС.
    "nodebver": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "PKGDB=dpkg\n"
        "REBOOT_REQUIRED=no\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # Дистрибутив с незнакомым Trivy идентификатором.
    "mystery": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "PKGDB=dpkg\n"
        "REBOOT_REQUIRED=no\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Mystery Linux 1.0"\n'
        "ID=mysteryos\n"
        'VERSION_ID="1.0"\n'
    ),
    # Debian, у которого Trivy узнал ОС, но не прочитал ни одного пакета (заглушка trivy смотрит на «NoPkgs»).
    "nopkgs": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.1.0-25-amd64\n"
        "DEBIAN_VERSION=12.8\n"
        "PKGDB=dpkg\n"
        "REBOOT_REQUIRED=no\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian NoPkgs 12"\n'
        "ID=debian\n"
        'VERSION_ID="12"\n'
    ),
    # Debian testing: семейство узнаётся, но версии в базе уязвимостей нет.
    "sid": (
        "__VULNBOARD_META__\n"
        "KERNEL=6.17.0-1-amd64\n"
        "DEBIAN_VERSION=forky/sid\n"
        "PKGDB=dpkg\n"
        "REBOOT_REQUIRED=no\n"
        "__VULNBOARD_OS_RELEASE__\n"
        'PRETTY_NAME="Debian GNU/Linux forky/sid"\n'
        "ID=debian\n"
    ),
}

if host not in PROBES:
    sys.stderr.write(f"fake_ssh: unknown host {host}\n")
    sys.exit(255)

sys.stdout.write(PROBES[host])
