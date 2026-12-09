/*
 * SPDX-FileCopyrightText: 2026 Stepan Prikazchikov
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Copyright (C) 2026 Stepan Prikazchikov
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

"use strict";

/**
 * vulnboard frontend — zero dependencies, safe DOM construction (no innerHTML).
 */

const KEV_TIP = "Активно эксплуатируется в дикой природе (каталог CISA KEV) — чинить в первую очередь";
const WATCH_TIP = "Пакеты в текущих репозиториях, но патча от дистрибутива пока нет (свежая CRITICAL, эксплойт KEV или EOL) — проверьте, нужен ли обходной путь";
const OBS_GARBAGE_TIP = "Авто-зависимости без обратных ссылок по данным apt, которых нет в текущих репозиториях — проверьте симуляцией (-s)";
const OBS_MANUAL_TIP = "Пакетов нет в текущих репозиториях, но они установлены вручную или от них что-то зависит — проверьте вручную";

const TAB_INFO = {
  actionable: {
    label: "Обновить",
    hint: "Для этих пакетов в текущих репозиториях уже вышло исправление — обновите их командой ниже.",
  },
  obsolete_garbage: {
    label: "Удалить ненужные",
    hint: "Авто-зависимости без обратных ссылок по данным apt, которых нет в текущих репозиториях. Программы, поставленные мимо apt, могут всё же использовать эти библиотеки — сначала проверьте симуляцией (-s).",
  },
  obsolete_manual: {
    label: "Вне репо (вручную)",
    hint: "Пакетов нет в текущих репозиториях, но они установлены вручную или используются другими пакетами. В авто-удаление не попадают — проверьте и удалите или замените вручную.",
  },
  watch: {
    label: "Нет патча",
    hint: "Пакеты в текущих репозиториях, но исправления от дистрибутива пока нет (свежие CRITICAL, активные эксплойты KEV или EOL). Проверьте, затронут ли сервис и нужен ли обходной путь.",
  },
  backlog: {
    label: "Не чинят / фон",
    hint: "Помечены дистрибутивом как won't fix / отложенные или старые некритичные уязвимости в пакетах из репозиториев.",
  },
};

const state = {
  report: null,
  status: null,
  selectedId: "__overview__",
  activeTab: "actionable",
  actionableView: "packages",
  cmdScope: "high",
  serverFilter: "",
  vulnSearch: "",
  severityFilter: "ALL",
  pollTimer: null,
};

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "className") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, String(v));
    }
  }
  if (children !== undefined) {
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined || child === false) continue;
      node.appendChild(typeof child === "string" || typeof child === "number" ? document.createTextNode(String(child)) : child);
    }
  }
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function fmtTime(iso) {
  if (!iso) return "ещё не сканировалось";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function sevBadge(sev) {
  const s = (sev || "UNKNOWN").toUpperCase();
  const map = { CRITICAL: "badge-critical", HIGH: "badge-high", MEDIUM: "badge-medium" };
  return el("span", { className: `badge ${map[s] || "badge-low"}`, text: s });
}

function rebootTip(osInfo) {
  const pkgs = (osInfo && osInfo.reboot_pkgs) || [];
  const suffix = pkgs.length ? ` (${pkgs.join(", ")})` : "";
  return `Обновления уже стоят на диске${suffix}, но без ребута в памяти работает старая уязвимая версия`;
}

function serverStatusBadges(srv) {
  const c = srv.counts || {};
  if (srv.status === "error") return [el("span", { className: "badge badge-err", text: "Ошибка проверки" })];
  if (srv.status === "pending") return [el("span", { className: "badge badge-low", text: "Не проверен" })];

  const out = [];
  if (c.kev > 0) out.push(el("span", { className: "badge badge-kev", text: `Эксплойт (KEV): ${c.kev}`, title: KEV_TIP }));
  if ((c.kernel_updates || 0) > 0) {
    const kc = srv.kernel_cves || {};
    const kinfo = (srv.os?.kernel_updates || []).map((k) => `${k.pkg} → ${k.candidate}`).join(", ");
    const kCls = (kc.actionable_kev || 0) > 0 || (kc.actionable_critical || 0) > 0 ? "badge-critical" : "badge-high";
    const kText = (kc.actionable || 0) > 0 ? `Обновить ядро (${kc.actionable} CVE)` : "Обновить ядро";
    const kTip = kinfo
      ? `Доступно обновление ядра: ${kinfo}`
      : (kc.fixed_version ? `В текущем ядре есть исправленные CVE (исправлено в ${kc.fixed_version})` : "В репозитории доступно обновление ядра");
    out.push(el("span", { className: `badge ${kCls}`, text: kText, title: kTip }));
  }
  if ((c.kernel_unfixed_important || 0) > 0) {
    const kc = srv.kernel_cves || {};
    const uCls = (kc.unfixed_kev || 0) > 0 || (kc.unfixed_critical || 0) > 0 ? "badge-critical" : "badge-high";
    const uTip = (kc.unfixed_ids || []).length
      ? `Важные CVE работающего ядра без патча: ${kc.unfixed_ids.join(", ")}`
      : "В работающем ядре есть важные CVE без патча";
    out.push(el("span", { className: `badge ${uCls}`, text: `Ядро без патча: ${c.kernel_unfixed_important}`, title: uTip }));
  }
  if (c.actionable > 0) {
    const cls = c.actionable_critical > 0 ? "badge-critical" : "badge-high";
    out.push(el("span", {
      className: `badge ${cls}`,
      text: `Обновить: ${c.actionable_packages} пак. (${c.actionable} CVE)`,
      title: `Есть исправления для ${c.actionable_packages} пакетов (${c.actionable} CVE)`,
    }));
  }
  if ((c.obsolete_garbage_packages || 0) > 0) {
    out.push(el("span", {
      className: "badge badge-medium",
      text: `Удалить: ${c.obsolete_garbage_packages} пак.`,
      title: OBS_GARBAGE_TIP,
    }));
  }
  if ((c.obsolete_manual_packages || 0) > 0) {
    out.push(el("span", {
      className: "badge badge-high",
      text: `Вне репо: ${c.obsolete_manual_packages} пак.`,
      title: OBS_MANUAL_TIP,
    }));
  }
  if (c.watch > 0) out.push(el("span", { className: "badge badge-high", text: `Нет патча: ${c.watch}`, title: WATCH_TIP }));
  if (srv.os?.reboot_required === "yes") {
    out.push(el("span", { className: "badge badge-reboot", text: "Нужен ребут", title: rebootTip(srv.os) }));
  }
  if (!out.length) {
    const kc = srv.kernel_cves || {};
    const hasBgOrIgn = (c.backlog || 0) > 0 || (c.ignored || 0) > 0 || (kc.backlog || 0) > 0;
    out.push(el("span", {
      className: "badge badge-ok",
      text: hasBgOrIgn ? "Нет действий" : "Чисто",
      title: hasBgOrIgn
        ? "Действий не требуется (остались только фоновые или скрытые по ignore_cves записи)"
        : "Уязвимостей не обнаружено",
    }));
  }
  if ((c.ignored || 0) > 0) {
    out.push(el("span", {
      className: "badge badge-low",
      text: `Скрыто: ${c.ignored}`,
      title: "Скрыто по ignore_cves в servers.toml (только среди CVE без патча)",
    }));
  }
  return out;
}

function buildTable(headers, rows, emptyText) {
  if (!rows.length) return el("div", { className: "empty-state", text: emptyText });
  return el("div", { className: "table-wrap" }, [
    el("table", { className: "data-table" }, [
      el("thead", null, [el("tr", null, headers.map((h) => el("th", { text: h })))]),
      el("tbody", null, rows),
    ]),
  ]);
}

function copyText(text, btn) {
  if (!text) return;
  const orig = btn.textContent;
  const done = () => {
    btn.textContent = "Скопировано";
    setTimeout(() => { btn.textContent = orig; }, 1500);
  };
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
  } else {
    fallbackCopy(text, done);
  }
}

function fallbackCopy(text, done) {
  const ta = el("textarea", { value: text });
  ta.value = text;
  ta.style.cssText = "position:fixed;opacity:0";
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand("copy"); done(); } finally { document.body.removeChild(ta); }
}

const TOKEN_KEY = "vulnboard_token";

function getAuthToken() {
  return sessionStorage.getItem(TOKEN_KEY) || "";
}

function captureHashToken() {
  const hash = window.location.hash || "";
  if (!hash.startsWith("#")) return false;
  const params = new URLSearchParams(hash.slice(1));
  const tok = (params.get("token") || "").trim();
  if (!tok) return false;
  sessionStorage.setItem(TOKEN_KEY, tok);
  if (window.history && window.history.replaceState) {
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  } else {
    window.location.hash = "";
  }
  return true;
}

async function fetchJson(url, opts) {
  const headers = Object.assign({}, (opts && opts.headers) || {});
  const tok = getAuthToken();
  if (tok) headers.Authorization = `Bearer ${tok}`;
  const resp = await fetch(url, Object.assign({}, opts, { headers }));
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const err = new Error(data.error || `HTTP ${resp.status}`);
    err.status = resp.status;
    throw err;
  }
  return data;
}

function renderAuthPrompt(message) {
  const pane = document.getElementById("detail-pane");
  clear(pane);
  const input = el("input", {
    type: "password",
    className: "input-search",
    placeholder: "Вставьте токен из терминала…",
    autocomplete: "off",
  });
  const form = el("form", {
    className: "filter-bar",
    onSubmit: (e) => {
      e.preventDefault();
      const val = input.value.trim();
      if (!val) return;
      sessionStorage.setItem(TOKEN_KEY, val);
      loadAll();
    },
  }, [
    input,
    el("button", { type: "submit", className: "btn btn-primary", text: "Войти" }),
  ]);

  pane.appendChild(el("div", { className: "callout callout-error", text: message }));
  pane.appendChild(form);
}

async function loadAll() {
  try {
    [state.report, state.status] = await Promise.all([fetchJson("/api/report"), fetchJson("/api/status")]);
    renderAll();
    syncPolling();
  } catch (err) {
    if (err.status === 401) {
      sessionStorage.removeItem(TOKEN_KEY);
      renderAuthPrompt("Требуется авторизация: откройте ссылку с #token=... из терминала или введите токен ниже.");
      return;
    }
    const pane = document.getElementById("detail-pane");
    clear(pane);
    pane.appendChild(el("div", { className: "callout callout-error", text: `Ошибка связи с сервером: ${err.message}` }));
  }
}

async function triggerScan(serverId) {
  try {
    await fetchJson("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Vulnboard-Request": "1" },
      body: serverId ? JSON.stringify({ server_id: serverId }) : "{}",
    });
    state.status = await fetchJson("/api/status");
    renderProgress();
    renderTopbar();
    syncPolling();
  } catch (err) {
    renderWarnings(`Не удалось запустить сканирование: ${err.message}`);
  }
}

function syncPolling() {
  const running = Boolean(state.status?.running);
  if (running && !state.pollTimer) {
    state.pollTimer = setInterval(async () => {
      try {
        const next = await fetchJson("/api/status");
        const was = Boolean(state.status?.running);
        state.status = next;
        renderProgress();
        renderTopbar();
        if (was && !next.running) {
          clearInterval(state.pollTimer);
          state.pollTimer = null;
          state.report = await fetchJson("/api/report");
          if (state.selectedId !== "__overview__") {
            const curSrv = (state.report.servers || []).find((s) => s.id === state.selectedId);
            if (curSrv && tabItemCount(curSrv, state.activeTab) === 0) {
              state.activeTab = firstNonEmptyTab(curSrv);
            }
          }
          renderAll();
        }
      } catch {
        clearInterval(state.pollTimer);
        state.pollTimer = null;
      }
    }, 900);
  } else if (!running && state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function tabItemCount(srv, tabId) {
  const c = srv.counts || {};
  if (tabId === "obsolete_garbage") return c.obsolete_garbage_packages || 0;
  if (tabId === "obsolete_manual") return c.obsolete_manual_packages || 0;
  return c[tabId] || 0;
}

function firstNonEmptyTab(srv) {
  for (const id of ["actionable", "obsolete_garbage", "obsolete_manual", "watch", "backlog"]) {
    if (tabItemCount(srv, id) > 0) return id;
  }
  return "actionable";
}

function selectServer(srv) {
  state.selectedId = srv.id;
  state.vulnSearch = "";
  state.severityFilter = "ALL";
  state.activeTab = firstNonEmptyTab(srv);
  renderServerRail();
  renderDetailPane();
}

function renderWarnings(extra) {
  const bar = document.getElementById("warnings-bar");
  const msgs = [...(state.report?.warnings || [])];
  if (state.status?.last_error) msgs.push(`Ошибка сканирования: ${state.status.last_error}`);
  if (extra) msgs.push(extra);
  clear(bar);
  bar.classList.toggle("hidden", !msgs.length);
  for (const m of msgs) bar.appendChild(el("div", { text: m }));
}

function renderProgress() {
  const wrap = document.getElementById("progress-bar-wrap");
  const st = state.status;
  if (!st?.running) { wrap.classList.add("hidden"); return; }
  wrap.classList.remove("hidden");
  document.getElementById("progress-stage").textContent = st.stage || "Сканирование…";
  const total = st.total || 0;
  const done = st.completed || 0;
  document.getElementById("progress-count").textContent = total ? `${done} / ${total}` : "";
  document.getElementById("progress-fill").style.width = `${total ? Math.max(8, Math.round((done / total) * 100)) : 15}%`;
}

function renderTopbar() {
  const report = state.report;
  const scanBtn = document.getElementById("btn-scan-all");
  const running = Boolean(state.status?.running);
  scanBtn.disabled = running;
  scanBtn.textContent = running ? "Сканируется…" : "Просканировать все";
  if (!report) return;

  const kev = report.kev || {};
  const kevLabel = kev.status === "ok" || kev.status === "cached" || kev.status === "fallback"
    ? `База эксплойтов CISA KEV: ${kev.count}${kev.status === "fallback" ? " (зеркало GitHub)" : ""}`
    : kev.enabled ? "CISA KEV: недоступна" : "CISA KEV: выкл";
  document.getElementById("scan-meta").textContent = `Обновлено: ${fmtTime(report.generated_at)}   ${kevLabel}`;

  const s = report.summary || {};
  const ledger = document.getElementById("fleet-ledger");
  clear(ledger);
  const stat = (label, val, cls, title) => el("span", { className: `ledger-stat ${cls || ""}`, title }, [label, el("strong", { text: val })]);

  ledger.appendChild(stat("Серверы ", `${s.servers_ok || 0}/${s.servers_total || 0}`));
  if (s.kev_total > 0) ledger.appendChild(stat("Эксплойты (KEV) ", s.kev_total, "stat-danger", KEV_TIP));
  const fixCls = s.actionable_critical > 0 ? "stat-danger" : s.actionable_total > 0 ? "stat-warn" : "stat-ok";
  const fixLabel = s.actionable_total > 0
    ? `${s.actionable_packages_total || 0} пак. (${s.actionable_total} CVE)`
    : "0";
  ledger.appendChild(stat("Обновить ", fixLabel, fixCls));
  if ((s.obsolete_garbage_packages_total || 0) > 0) {
    ledger.appendChild(stat("Удалить ненужные ", `${s.obsolete_garbage_packages_total} пак.`, "", OBS_GARBAGE_TIP));
  }
  if ((s.obsolete_manual_packages_total || 0) > 0) {
    ledger.appendChild(stat("Вне репо (вручную) ", `${s.obsolete_manual_packages_total} пак.`, "stat-warn", OBS_MANUAL_TIP));
  }
  if ((s.servers_kernel_update || 0) > 0) {
    ledger.appendChild(stat("Обновить ядро ", s.servers_kernel_update, "stat-warn", "Серверы, на которых ядро отстало от текущего репозитория"));
  }
  if (s.watch_total > 0) ledger.appendChild(stat("Нет патча ", s.watch_total, "stat-warn", WATCH_TIP));
  if ((s.ignored_total || 0) > 0) ledger.appendChild(stat("Скрыто ", s.ignored_total, "", "Скрыто по ignore_cves в servers.toml"));
  if (s.servers_reboot > 0) ledger.appendChild(stat("Нужен ребут ", s.servers_reboot));
}

function renderServerRail() {
  const list = document.getElementById("server-list");
  clear(list);
  const servers = state.report?.servers || [];
  const q = state.serverFilter.trim().toLowerCase();

  list.appendChild(el("button", {
    type: "button",
    className: "server-item" + (state.selectedId === "__overview__" ? " active" : ""),
    onClick: () => { state.selectedId = "__overview__"; renderServerRail(); renderDetailPane(); },
  }, [
    el("div", { className: "server-item-top" }, [
      el("span", { className: "server-item-name", text: "Сводка по парку" }),
      el("span", { className: "tab-count", text: servers.length }),
    ]),
    el("div", { className: "server-item-sub", text: "Общий статус и команды обновления" }),
  ]));

  for (const srv of servers) {
    if (q && ![srv.name, srv.host, ...(srv.tags || []), srv.os?.pretty_name || ""].join(" ").toLowerCase().includes(q)) continue;
    list.appendChild(el("button", {
      type: "button",
      className: "server-item" + (state.selectedId === srv.id ? " active" : ""),
      onClick: () => selectServer(srv),
    }, [
      el("div", { className: "server-item-top" }, [el("span", { className: "server-item-name", text: srv.name })]),
      el("div", { className: "server-item-sub", text: srv.os?.pretty_name || srv.host }),
      el("div", { className: "badge-stack" }, serverStatusBadges(srv)),
    ]));
  }
}

function renderOverview(pane) {
  const servers = state.report.servers || [];
  pane.appendChild(el("div", { className: "detail-header" }, [
    el("div", null, [
      el("h2", { className: "detail-title", text: "Сводка по парку серверов" }),
      el("div", { className: "detail-meta", text: "Нажмите на сервер для списка CVE или скопируйте готовую команду обновления." }),
    ]),
  ]));

  const rows = servers.map((srv) => {
    const cmd = srv.remediation?.high_cmd || srv.remediation?.all_cmd || "";
    const kCmd = srv.remediation?.kernel_cmd || "";
    const obsCmd = srv.remediation?.obsolete_check_cmd || "";
    let action;
    if (srv.status === "error") action = el("span", { className: "mono", text: srv.error || "Ошибка проверки" });
    else if (cmd) action = el("button", { type: "button", className: "btn btn-sm", text: "Скопировать обновление", onClick: (e) => copyText(cmd, e.currentTarget) });
    else if (kCmd) action = el("button", { type: "button", className: "btn btn-sm", text: "Обновить ядро", onClick: (e) => copyText(kCmd, e.currentTarget) });
    else if (obsCmd) action = el("button", { type: "button", className: "btn btn-sm", text: "Симуляция удаления (-s)", onClick: (e) => copyText(obsCmd, e.currentTarget) });
    else if ((srv.counts?.obsolete_manual_packages || 0) > 0) action = el("span", { text: "Проверить пакеты вне репо" });
    else if (srv.counts?.watch > 0) action = el("span", { text: "Проверить CVE без патча" });
    else action = el("span", { text: srv.status === "ok" ? "Действий не требуется" : "Нажмите «Просканировать все»" });

    return el("tr", { className: srv.counts?.kev > 0 ? "row-kev" : "" }, [
      el("td", null, [
        el("strong", null, [el("a", { href: "#", text: srv.name, onClick: (e) => { e.preventDefault(); selectServer(srv); } })]),
        el("div", { className: "server-item-sub mono", text: srv.host }),
      ]),
      el("td", null, [
        el("div", { text: srv.os?.pretty_name || "—" }),
        srv.os?.kernel ? el("div", { className: "server-item-sub mono", text: srv.os.kernel }) : null,
      ]),
      el("td", null, [el("div", { className: "badge-stack" }, serverStatusBadges(srv))]),
      el("td", null, [action]),
    ]);
  });

  pane.appendChild(buildTable(["Сервер", "ОС и ядро", "Что требуется", "Действие"], rows, "В servers.toml не добавлено ни одного сервера."));
}

function renderRemediationBox(srv) {
  const rem = srv.remediation || {};
  const scopes = [
    { key: "urgent", label: "Эксплойт + Critical", cmd: rem.urgent_cmd || "" },
    { key: "high", label: "Critical + High", cmd: rem.high_cmd || "" },
    { key: "all", label: "Все с патчем", cmd: rem.all_cmd || "" },
  ];
  let sel = scopes.find((s) => s.key === state.cmdScope && s.cmd) || scopes.find((s) => s.cmd);
  if (!sel) return null;
  state.cmdScope = sel.key;

  const btns = scopes.filter((s) => s.cmd).map((s) => el("button", {
    type: "button",
    className: "scope-btn" + (s.key === state.cmdScope ? " active" : ""),
    text: s.label,
    onClick: () => { state.cmdScope = s.key; renderDetailPane(); },
  }));

  const skipped = rem.skipped_packages || [];
  return el("section", { className: "remediation-box" }, [
    el("div", { className: "remediation-head" }, [
      el("h3", { className: "remediation-title", text: "Команда для обновления пакетов" }),
      btns.length > 1 ? el("div", { className: "scope-group" }, btns) : null,
    ]),
    el("div", { className: "cmd-row" }, [
      el("pre", { className: "cmd-code", text: sel.cmd }),
      el("button", { type: "button", className: "btn btn-primary", text: "Скопировать команду", onClick: (e) => copyText(sel.cmd, e.currentTarget) }),
    ]),
    skipped.length
      ? el("div", {
          className: "watch-note",
          text: `Пропущены пакеты с нестандартными именами (обновите вручную): ${skipped.join(", ")}`,
        })
      : null,
  ]);
}

function renderKernelUpdateBox(srv) {
  const kCmd = srv.remediation?.kernel_cmd || "";
  const updates = srv.os?.kernel_updates || [];
  const kc = srv.kernel_cves || {};
  const hasActionable = updates.length > 0 || (kc.actionable || 0) > 0;
  const hasUnfixed = (kc.unfixed_important || 0) > 0;
  if (!hasActionable && !hasUnfixed) return null;

  const waitingReboot = hasActionable && !kCmd && !updates.length && Boolean(srv.os?.kernel_reboot_pending);
  const summary = updates
    .map((u) => (u.installed ? `${u.pkg}: ${u.installed} → ${u.candidate}` : `${u.pkg} → ${u.candidate}`))
    .join("; ");
  const parts = [`Работает ядро ${srv.os?.kernel || "—"}.`];
  if (waitingReboot) {
    parts.push("Новое ядро уже установлено на диск — перезагрузите сервер, чтобы переключиться на него.");
  } else if (summary) {
    parts.push(`Доступно обновление: ${summary}.`);
  } else if (kc.fixed_version) {
    parts.push(`Исправления доступны в версии ${kc.fixed_version}.`);
  }
  if ((kc.actionable || 0) > 0) {
    const sevBits = [];
    if (kc.actionable_kev) sevBits.push(`KEV: ${kc.actionable_kev}`);
    if (kc.actionable_critical) sevBits.push(`CRITICAL: ${kc.actionable_critical}`);
    if (kc.actionable_high) sevBits.push(`HIGH: ${kc.actionable_high}`);
    const detail = sevBits.length ? ` (${sevBits.join(", ")})` : "";
    parts.push(`В текущем ядре: ${kc.actionable} CVE с патчем${detail}.`);
  }
  if ((kc.kev_ids || []).length) {
    parts.push(`Эксплойты (KEV) ядра: ${kc.kev_ids.join(", ")}.`);
  }
  if (hasUnfixed) {
    const ids = (kc.unfixed_ids || []).length ? ` (${kc.unfixed_ids.join(", ")})` : "";
    parts.push(`Важные CVE ядра без патча: ${kc.unfixed_important}${ids}.`);
  }
  if (hasActionable && !waitingReboot) {
    parts.push("После установки нового ядра понадобится перезагрузка.");
  }

  const title = waitingReboot
    ? "Ядро обновлено на диске — нужна перезагрузка"
    : hasActionable
      ? "Обновление ядра"
      : "Важные уязвимости ядра без патча";
  return el("section", { className: "remediation-box remediation-obsolete" }, [
    el("div", { className: "remediation-head" }, [
      el("h3", { className: "remediation-title", text: title }),
    ]),
    el("p", { className: "tab-hint", text: parts.join(" ") }),
    kCmd
      ? el("div", { className: "cmd-row" }, [
          el("pre", { className: "cmd-code", text: kCmd }),
          el("button", { type: "button", className: "btn btn-primary", text: "Скопировать команду", onClick: (e) => copyText(kCmd, e.currentTarget) }),
        ])
      : null,
  ]);
}

function renderObsoleteBox(srv) {
  const obsCmd = srv.remediation?.obsolete_check_cmd || "";
  if (!obsCmd) return null;
  const skipped = srv.remediation?.skipped_packages || [];
  return el("section", { className: "remediation-box remediation-obsolete" }, [
    el("div", { className: "remediation-head" }, [
      el("h3", { className: "remediation-title", text: "Показать, что удалится (симуляция -s)" }),
    ]),
    el("p", {
      className: "tab-hint",
      text: "Сюда включены только авто-установленные пакеты без обратных ссылок (пакеты из «Вне репо (вручную)» сюда не попадают). Флаг -s ничего не удаляет — проверьте вывод; для удаления уберите -s и выполните команду с sudo.",
    }),
    el("div", { className: "cmd-row" }, [
      el("pre", { className: "cmd-code", text: obsCmd }),
      el("button", { type: "button", className: "btn btn-primary", text: "Скопировать симуляцию (-s)", onClick: (e) => copyText(obsCmd, e.currentTarget) }),
    ]),
    skipped.length
      ? el("div", {
          className: "watch-note",
          text: `Пропущены пакеты с нестандартными именами: ${skipped.join(", ")}`,
        })
      : null,
  ]);
}

function renderVulnTable(srv) {
  const host = document.getElementById("vuln-table-host");
  if (!host) return;
  clear(host);

  const q = state.vulnSearch.trim().toLowerCase();
  const sev = state.severityFilter;

  if (state.activeTab === "actionable" && state.actionableView === "packages") {
    const pkgs = (srv.packages || []).filter((p) => {
      if (sev !== "ALL" && p.max_severity !== sev) return false;
      return !q || [p.pkg, p.installed, p.fixed, ...(p.cves || [])].join(" ").toLowerCase().includes(q);
    });
    const rows = pkgs.map((p) => el("tr", { className: p.has_kev ? "row-kev" : "" }, [
      el("td", null, [el("div", { className: "badge-stack" }, [
        p.has_kev ? el("span", { className: "badge badge-kev", text: "Эксплойт (KEV)", title: KEV_TIP }) : null,
        sevBadge(p.max_severity),
      ])]),
      el("td", null, [el("strong", { className: "mono", text: p.pkg })]),
      el("td", { className: "mono", text: p.installed }),
      el("td", { className: "mono", text: p.fixed }),
      el("td", null, [
        el("div", { className: "mono", text: (p.cves || []).slice(0, 5).join(", ") }),
        (p.cves || []).length > 5 ? el("div", { className: "server-item-sub", text: `и ещё ${p.cves.length - 5}` }) : null,
      ]),
    ]));
    host.appendChild(buildTable(["Приоритет", "Пакет", "Установлено", "Исправлено в", "CVE"], rows, "Нет пакетов под текущий фильтр."));
    return;
  }

  if ((state.activeTab === "obsolete_garbage" || state.activeTab === "obsolete_manual") && state.actionableView === "packages") {
    const isManual = state.activeTab === "obsolete_manual";
    const listKey = isManual ? "obsolete_manual_packages" : "obsolete_garbage_packages";
    const pkgs = (srv[listKey] || []).filter((p) => {
      if (sev !== "ALL" && p.max_severity !== sev) return false;
      return !q || [p.pkg, p.installed, ...(p.cves || [])].join(" ").toLowerCase().includes(q);
    });
    const rows = pkgs.map((p) => {
      const cells = [
        el("td", null, [el("div", { className: "badge-stack" }, [
          p.has_kev ? el("span", { className: "badge badge-kev", text: "Эксплойт (KEV)", title: KEV_TIP }) : null,
          sevBadge(p.max_severity),
        ])]),
        el("td", null, [el("strong", { className: "mono", text: p.pkg })]),
        el("td", { className: "mono", text: p.installed }),
        el("td", null, [
          el("div", { className: "mono", text: `${p.cve_count || (p.cves || []).length} CVE: ${(p.cves || []).slice(0, 5).join(", ")}` }),
          (p.cves || []).length > 5 ? el("div", { className: "server-item-sub", text: `и ещё ${p.cves.length - 5} (переключитесь на «По CVE»)` }) : null,
        ]),
      ];
      if (isManual) {
        cells.push(el("td", null, [
          p.rdepends_cmd
            ? el("button", {
                type: "button",
                className: "btn btn-sm",
                text: "Кто от него зависит",
                title: p.rdepends_cmd,
                onClick: (e) => copyText(p.rdepends_cmd, e.currentTarget),
              })
            : el("span", { className: "server-item-sub", text: "—" }),
        ]));
      }
      return el("tr", { className: p.has_kev ? "row-kev" : "" }, cells);
    });
    const headers = isManual
      ? ["Приоритет", "Пакет", "Установлено", "CVE", "Проверка"]
      : ["Приоритет", "Пакет", "Установлено", "CVE"];
    host.appendChild(buildTable(
      headers,
      rows,
      isManual ? "Нет ручных пакетов вне репозиториев с CVE." : "Нет ненужных авто-зависимостей с CVE."
    ));
    return;
  }

  const list = (srv[state.activeTab] || []).filter((v) => {
    if (sev !== "ALL" && v.severity !== sev) return false;
    return !q || [v.id, v.pkg, v.installed, v.fixed, v.title, v.status, v.watch_reason].join(" ").toLowerCase().includes(q);
  });
  const showReason = state.activeTab === "watch";
  const rows = list.map((v) => {
    const idNode = v.url
      ? el("a", { href: v.url, target: "_blank", rel: "noopener noreferrer", className: "mono", text: v.id })
      : el("span", { className: "mono", text: v.id });
    return el("tr", { className: v.in_kev ? "row-kev" : "" }, [
      el("td", null, [el("div", { className: "badge-stack" }, [
        v.in_kev ? el("span", { className: "badge badge-kev", text: "Эксплойт (KEV)", title: KEV_TIP }) : null,
        sevBadge(v.severity),
      ])]),
      el("td", null, [
        el("div", null, [
          idNode,
          v.cvss != null ? el("span", { className: "server-item-sub mono", text: `  CVSS ${v.cvss}` }) : null,
          v.published ? el("span", { className: "server-item-sub", text: `  ${v.published}` }) : null,
        ]),
        v.title ? el("div", { className: "cve-title", text: v.title }) : null,
        showReason && v.watch_reason ? el("div", { className: "watch-note", text: v.watch_reason }) : null,
      ]),
      el("td", null, [
        el("strong", { className: "mono", text: v.pkg }),
        el("div", { className: "server-item-sub mono", text: v.installed }),
      ]),
      el("td", null, [
        v.fixed ? el("span", { className: "mono", text: v.fixed }) : el("span", { className: "badge badge-low", text: v.status || "unfixed" }),
      ]),
    ]);
  });

  host.appendChild(buildTable(
    ["Критичность", "CVE и описание", "Пакет / установлено", showReason ? "Статус" : "Исправлено / статус"],
    rows,
    "В этой категории нет уязвимостей."
  ));
}

function renderIgnoredSection(srv) {
  const list = srv.ignored || [];
  if (!list.length) return null;
  const rows = list.map((v) => {
    const idNode = v.url
      ? el("a", { href: v.url, target: "_blank", rel: "noopener noreferrer", className: "mono", text: v.id })
      : el("span", { className: "mono", text: v.id });
    return el("tr", null, [
      el("td", null, [el("div", { className: "badge-stack" }, [
        v.in_kev ? el("span", { className: "badge badge-kev", text: "Эксплойт (KEV)", title: KEV_TIP }) : null,
        sevBadge(v.severity),
      ])]),
      el("td", null, [
        el("div", null, [
          idNode,
          v.cvss != null ? el("span", { className: "server-item-sub mono", text: `  CVSS ${v.cvss}` }) : null,
        ]),
        v.title ? el("div", { className: "cve-title", text: v.title }) : null,
      ]),
      el("td", null, [
        el("strong", { className: "mono", text: v.pkg }),
        el("div", { className: "server-item-sub mono", text: v.installed }),
      ]),
      el("td", { text: v.ignore_reason || "—" }),
    ]);
  });
  return el("details", { className: "ignored-section" }, [
    el("summary", {
      className: "ignored-summary",
      text: `Скрытые по ignore_cves (${list.length}) — показаны только CVE без патча`,
    }),
    buildTable(["Критичность", "CVE и описание", "Пакет / установлено", "Причина (из servers.toml)"], rows, ""),
  ]);
}

function renderServerDetail(pane, srv) {
  const running = Boolean(state.status?.running);
  const meta = [
    el("span", { className: "mono", text: srv.host }),
    srv.os?.pretty_name ? el("span", { text: srv.os.pretty_name }) : null,
    srv.os?.kernel ? el("span", { className: "mono", text: `ядро ${srv.os.kernel}` }) : null,
    srv.scanned_at ? el("span", { text: `проверено ${fmtTime(srv.scanned_at)}` }) : null,
    (srv.ignored_cves || []).length
      ? el("span", {
          className: "tag-chip mono",
          title: "Игнорируется по ignore_cves в servers.toml",
          text: `игнор: ${srv.ignored_cves.join(", ")}`,
        })
      : null,
    ...(srv.tags || []).map((t) => el("span", { className: "tag-chip", text: t })),
  ];

  pane.appendChild(el("div", { className: "detail-header" }, [
    el("div", null, [el("h2", { className: "detail-title", text: srv.name }), el("div", { className: "detail-meta" }, meta)]),
    el("button", { type: "button", className: "btn", text: "Пересканировать сервер", disabled: running, onClick: () => triggerScan(srv.id) }),
  ]));

  if (srv.status === "error") {
    pane.appendChild(el("div", { className: "callout callout-error mono", text: srv.error || "Ошибка проверки" }));
    return;
  }
  if (srv.status === "pending") {
    pane.appendChild(el("div", { className: "empty-state", text: "Сервер ещё не проверялся. Нажмите «Пересканировать сервер»." }));
    return;
  }
  if (srv.os?.reboot_required === "yes") {
    const pkgs = srv.os.reboot_pkgs || [];
    const pkgText = pkgs.length ? ` (пакеты: ${pkgs.join(", ")})` : "";
    pane.appendChild(el("div", {
      className: "callout callout-reboot",
      text: `Нужна перезагрузка${pkgText}: обновления ядра или системных библиотек уже установлены на диск, но без ребута в памяти продолжает работать старая уязвимая версия.`,
    }));
  }
  const kernelBox = renderKernelUpdateBox(srv);
  if (kernelBox) pane.appendChild(kernelBox);

  const c = srv.counts || {};
  if (!c.actionable && !(c.obsolete_garbage_packages || 0) && !(c.obsolete_manual_packages || 0) && !c.watch && !c.backlog) {
    if (!c.kernel_updates && !(c.kernel_unfixed_important || 0)) {
      const okMsg = (c.ignored || 0) > 0
        ? `Активных уязвимостей в пакетах нет (скрыто по ignore_cves: ${c.ignored}).`
        : "Уязвимости в системных пакетах не обнаружены.";
      pane.appendChild(el("div", { className: "callout callout-ok", text: okMsg }));
    }
    const ignOnly = renderIgnoredSection(srv);
    if (ignOnly) pane.appendChild(ignOnly);
    return;
  }

  if (!TAB_INFO[state.activeTab]) state.activeTab = firstNonEmptyTab(srv);

  const tabBtns = Object.entries(TAB_INFO).map(([id, info]) => el("button", {
    type: "button",
    className: "tab-btn" + (state.activeTab === id ? " active" : ""),
    onClick: () => { state.activeTab = id; renderDetailPane(); },
  }, [info.label, el("span", { className: "tab-count", text: tabItemCount(srv, id) })]));

  const pkgTabs = {
    actionable: { pkgs: c.actionable_packages || 0, cves: c.actionable || 0 },
    obsolete_garbage: { pkgs: c.obsolete_garbage_packages || 0, cves: c.obsolete_garbage || 0 },
    obsolete_manual: { pkgs: c.obsolete_manual_packages || 0, cves: c.obsolete_manual || 0 },
  };
  const activePkgCounts = pkgTabs[state.activeTab];
  const viewSwitch = activePkgCounts && activePkgCounts.cves > 0
    ? el("div", { className: "scope-group" }, [
        el("button", { type: "button", className: "scope-btn" + (state.actionableView === "packages" ? " active" : ""), text: `По пакетам (${activePkgCounts.pkgs})`, onClick: () => { state.actionableView = "packages"; renderDetailPane(); } }),
        el("button", { type: "button", className: "scope-btn" + (state.actionableView === "cves" ? " active" : ""), text: `По CVE (${activePkgCounts.cves})`, onClick: () => { state.actionableView = "cves"; renderDetailPane(); } }),
      ])
    : null;

  pane.appendChild(el("div", { className: "tabs-bar" }, [el("div", { className: "tabs-list" }, tabBtns), viewSwitch]));
  pane.appendChild(el("p", { className: "tab-hint", text: TAB_INFO[state.activeTab].hint }));

  if (state.activeTab === "actionable") {
    const remBox = renderRemediationBox(srv);
    if (remBox) pane.appendChild(remBox);
  } else if (state.activeTab === "obsolete_garbage") {
    const obsBox = renderObsoleteBox(srv);
    if (obsBox) pane.appendChild(obsBox);
  }
  pane.appendChild(el("div", { className: "filter-bar" }, [
    el("input", {
      type: "search", className: "input-search", placeholder: "Поиск по CVE или пакету…", value: state.vulnSearch,
      onInput: (e) => { state.vulnSearch = e.target.value; renderVulnTable(srv); },
    }),
    el("select", {
      className: "select-control",
      onChange: (e) => { state.severityFilter = e.target.value; renderVulnTable(srv); },
    }, ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((opt) => el("option", {
      value: opt, text: opt === "ALL" ? "Все уровни" : opt, selected: state.severityFilter === opt ? "selected" : null,
    }))),
  ]));
  pane.appendChild(el("div", { id: "vuln-table-host" }));
  renderVulnTable(srv);
  const ignSec = renderIgnoredSection(srv);
  if (ignSec) pane.appendChild(ignSec);
}

function renderDetailPane() {
  const pane = document.getElementById("detail-pane");
  clear(pane);
  if (!state.report) return;
  if (state.selectedId === "__overview__") return renderOverview(pane);
  const srv = (state.report.servers || []).find((s) => s.id === state.selectedId);
  if (!srv) { state.selectedId = "__overview__"; return renderOverview(pane); }
  renderServerDetail(pane, srv);
}

function renderAll() {
  renderTopbar();
  renderProgress();
  renderWarnings();
  renderServerRail();
  renderDetailPane();
}

document.addEventListener("DOMContentLoaded", () => {
  captureHashToken();
  window.addEventListener("hashchange", () => {
    if (captureHashToken()) loadAll();
  });
  document.getElementById("btn-scan-all").addEventListener("click", () => triggerScan(null));
  document.getElementById("server-search").addEventListener("input", (e) => { state.serverFilter = e.target.value; renderServerRail(); });
  loadAll();
});
