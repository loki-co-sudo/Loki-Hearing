// AI-EDR Console フロントエンド。ビルド無しで動く素のJS(バンドラ不要)。
// Tauri v2の withGlobalTauri:true により window.__TAURI__.core.invoke が使える。

const POLL_INTERVAL_MS = 3000;

function invoke(cmd, args) {
  return window.__TAURI__.core.invoke(cmd, args);
}

function setStatusPill(state, text) {
  const pill = document.getElementById("status-pill");
  pill.textContent = text;
  pill.className = `status-pill status-pill--${state}`;
}

function formatDateTime(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString("ja-JP");
  } catch {
    return iso;
  }
}

async function refreshStatus() {
  try {
    const s = await invoke("get_status");
    document.getElementById("status-model").textContent = s.model_id ?? "—";
    document.getElementById("status-provider").textContent =
      [s.provider, s.series].filter(Boolean).join(" / ") || "—";
    document.getElementById("status-autonomy").textContent = s.autonomy_level ?? "—";
    document.getElementById("status-interval").textContent = s.polling_interval_seconds
      ? `${s.polling_interval_seconds}秒ごと`
      : "—";
    document.getElementById("status-last-cycle").textContent = formatDateTime(s.last_cycle_at);
    document.getElementById("status-cycles").textContent = s.cycles_completed ?? "0";
    setStatusPill("ok", "接続中");
  } catch (e) {
    setStatusPill("error", "エージェントに接続できません");
  }
}

function renderPendingCard(entry) {
  const li = document.createElement("li");
  li.className = "pending-card";

  const action = document.createElement("div");
  action.className = "pending-card__action";
  action.textContent = entry.action?.action ?? "unknown";
  li.appendChild(action);

  const meta = document.createElement("div");
  meta.className = "pending-card__meta";
  meta.textContent = `snapshot: ${entry.snapshot_id} / ${formatDateTime(entry.created_at)}`;
  li.appendChild(meta);

  const target = document.createElement("div");
  target.className = "pending-card__reason";
  const targetFields = Object.entries(entry.action ?? {})
    .filter(([k]) => k !== "action")
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");
  target.textContent = targetFields;
  li.appendChild(target);

  const reason = document.createElement("div");
  reason.className = "pending-card__reason";
  reason.textContent = `理由: ${entry.reason}`;
  li.appendChild(reason);

  const actions = document.createElement("div");
  actions.className = "pending-card__actions";

  const approveBtn = document.createElement("button");
  approveBtn.className = "btn-approve";
  approveBtn.textContent = "承認する(この操作を実行します)";
  approveBtn.title = "この操作を実際に実行します(隔離・停止・削除等が今すぐ行われます)";
  approveBtn.onclick = () => resolveEntry(entry.id, "approve", approveBtn, denyBtn);

  const denyBtn = document.createElement("button");
  denyBtn.className = "btn-deny";
  denyBtn.textContent = "却下する(何もしません)";
  denyBtn.title = "この操作を実行せず、一覧から削除します(対象のファイル・プロセスには何もしません)";
  denyBtn.onclick = () => resolveEntry(entry.id, "deny", approveBtn, denyBtn);

  actions.appendChild(approveBtn);
  actions.appendChild(denyBtn);
  li.appendChild(actions);

  return li;
}

async function resolveEntry(id, kind, approveBtn, denyBtn) {
  approveBtn.disabled = true;
  denyBtn.disabled = true;
  try {
    await invoke(kind === "approve" ? "approve_action" : "deny_action", { entryId: id });
  } catch (e) {
    alert(`操作に失敗しました: ${e}`);
  } finally {
    await refreshPending();
    await refreshAudit();
  }
}

async function refreshPending() {
  const list = document.getElementById("pending-list");
  const countBadge = document.getElementById("pending-count");
  try {
    const items = await invoke("get_pending");
    countBadge.textContent = items.length;
    list.innerHTML = "";
    if (items.length === 0) {
      const li = document.createElement("li");
      li.className = "empty-state";
      li.textContent = "承認待ちのアクションはありません。";
      list.appendChild(li);
      return;
    }
    for (const entry of items) {
      list.appendChild(renderPendingCard(entry));
    }
  } catch (e) {
    // 接続不可時はstatus-pillで既に知らせているので、ここでは何もしない。
  }
}

function eventDetailText(record) {
  const { ts, event, ...rest } = record;
  return JSON.stringify(rest);
}

async function refreshAudit() {
  const list = document.getElementById("audit-list");
  try {
    const records = await invoke("get_audit_tail", { n: 150 });
    list.innerHTML = "";
    for (const record of records.slice().reverse()) {
      const li = document.createElement("li");
      li.className = "audit-row";

      const time = document.createElement("time");
      time.textContent = formatDateTime(record.ts);
      li.appendChild(time);

      const type = document.createElement("span");
      type.className = "event-type";
      type.textContent = record.event ?? "?";
      li.appendChild(type);

      const detail = document.createElement("span");
      detail.className = "event-detail";
      detail.textContent = eventDetailText(record);
      li.appendChild(detail);

      list.appendChild(li);
    }
  } catch (e) {
    // 接続不可時は無視(status-pillが状態を示す)。
  }
}

const SERVICE_STATE_LABELS = {
  active: ["ok", "稼働中"],
  inactive: ["muted", "停止中"],
  failed: ["error", "失敗"],
  unknown: ["muted", "不明"],
};

async function refreshServiceStatus() {
  const badge = document.getElementById("service-state");
  const uninstalledNotice = document.getElementById("service-uninstalled-notice");
  const controls = document.getElementById("service-controls");
  try {
    const installed = await invoke("agent_service_installed");
    uninstalledNotice.hidden = installed;
    controls.hidden = !installed;
    if (!installed) {
      badge.className = "badge badge--muted";
      badge.textContent = "未インストール";
      return;
    }
    const state = (await invoke("agent_service_status")).trim();
    const [cls, label] = SERVICE_STATE_LABELS[state] ?? ["muted", state || "不明"];
    badge.className = `badge badge--${cls}`;
    badge.textContent = label;
  } catch (e) {
    badge.className = "badge badge--muted";
    badge.textContent = "不明";
  }
}

async function runAgentServiceAction(cmd) {
  const message = document.getElementById("service-message");
  const buttons = [btnAgentStart, btnAgentStop, btnAgentRestart];
  buttons.forEach((b) => (b.disabled = true));
  message.textContent = "実行中…";
  try {
    const result = await invoke(cmd);
    message.textContent = result;
  } catch (e) {
    message.textContent = `失敗しました: ${e}`;
  } finally {
    buttons.forEach((b) => (b.disabled = false));
    await refreshServiceStatus();
  }
}

const btnAgentStart = document.getElementById("btn-agent-start");
const btnAgentStop = document.getElementById("btn-agent-stop");
const btnAgentRestart = document.getElementById("btn-agent-restart");
const btnAgentInstall = document.getElementById("btn-agent-install");
btnAgentStart.onclick = () => runAgentServiceAction("agent_service_start");
btnAgentStop.onclick = () => runAgentServiceAction("agent_service_stop");
btnAgentRestart.onclick = () => runAgentServiceAction("agent_service_restart");
btnAgentInstall.onclick = async () => {
  const message = document.getElementById("service-message");
  btnAgentInstall.disabled = true;
  message.textContent = "インストールしています…";
  try {
    const result = await invoke("agent_service_install");
    message.textContent = result;
  } catch (e) {
    message.textContent = `インストールに失敗しました: ${e}`;
  } finally {
    btnAgentInstall.disabled = false;
    await refreshServiceStatus();
  }
};

async function refreshSensorStatus() {
  const badge = document.getElementById("sensor-state");
  const hint = document.getElementById("sensor-restart-hint");
  try {
    const state = (await invoke("sensor_service_status")).trim();
    const [cls, label] = SERVICE_STATE_LABELS[state] ?? ["muted", state || "不明"];
    badge.className = `badge badge--${cls}`;
    badge.textContent = label;
    hint.hidden = state === "active";
  } catch (e) {
    badge.className = "badge badge--muted";
    badge.textContent = "不明";
    hint.hidden = false;
  }
}

document.getElementById("btn-copy-sensor-restart").onclick = async () => {
  const text = document.getElementById("sensor-restart-command").textContent;
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    // クリップボードAPIが使えない環境向けのフォールバック: 手動選択を促すだけにする。
  }
};

const BREAKER_STATE_LABELS = {
  ok: ["ok", "正常"],
  tripped: ["error", "トリップ中"],
  unknown: ["muted", "不明"],
};

async function refreshBreakerStatus() {
  const badge = document.getElementById("breaker-state");
  const detail = document.getElementById("breaker-detail");
  const resetBtn = document.getElementById("btn-breaker-reset");
  try {
    const status = await invoke("get_circuit_breaker_status");
    const key = status.tripped ? "tripped" : "ok";
    const [cls, label] = BREAKER_STATE_LABELS[key];
    badge.className = `badge badge--${cls}`;
    badge.textContent = label;
    detail.hidden = !status.tripped;
    resetBtn.hidden = !status.tripped;
    if (status.tripped) {
      document.getElementById("breaker-reason").textContent = status.reason ?? "(理由不明)";
      document.getElementById("breaker-tripped-at").textContent = formatDateTime(status.tripped_at);
    }
  } catch (e) {
    const [cls, label] = BREAKER_STATE_LABELS.unknown;
    badge.className = `badge badge--${cls}`;
    badge.textContent = label;
    detail.hidden = true;
    resetBtn.hidden = true;
  }
}

document.getElementById("btn-breaker-reset").onclick = async () => {
  const message = document.getElementById("breaker-message");
  const ok = confirm(
    "サーキットブレーカーを解除します。トリップの原因(EDRの誤判定や暴走が無かったか)を" +
      "十分確認したうえで解除してください。よろしいですか?"
  );
  if (!ok) return;
  const btn = document.getElementById("btn-breaker-reset");
  btn.disabled = true;
  message.textContent = "解除しています…";
  try {
    await invoke("reset_circuit_breaker");
    message.textContent = "解除しました。";
  } catch (e) {
    message.textContent = `解除に失敗しました: ${e}`;
  } finally {
    btn.disabled = false;
    await refreshBreakerStatus();
  }
};

function renderQuarantineCard(entry) {
  const li = document.createElement("li");
  li.className = "quarantine-card";

  const path = document.createElement("div");
  path.className = "quarantine-card__path";
  path.textContent = entry.original_path ?? "(不明なパス)";
  li.appendChild(path);

  const meta = document.createElement("div");
  meta.className = "quarantine-card__meta";
  meta.textContent = `隔離日時: ${formatDateTime(entry.quarantined_at)} / id: ${entry.id}`;
  li.appendChild(meta);

  const suspended = entry.suspended_pids_still_running;
  if (Array.isArray(suspended) && suspended.length > 0) {
    const warn = document.createElement("div");
    warn.className = "quarantine-card__warn";
    warn.textContent = `隔離時点で実行中だったプロセス(pid: ${suspended.join(", ")})を一時停止(SIGSTOP)済み`;
    li.appendChild(warn);
  }

  const actions = document.createElement("div");
  actions.className = "button-row";

  const restoreBtn = document.createElement("button");
  restoreBtn.className = "btn-restore";
  restoreBtn.textContent = "元の場所へ復元";
  restoreBtn.onclick = () => restoreQuarantineEntry(entry.id, entry.original_path, restoreBtn, dismissBtn);
  actions.appendChild(restoreBtn);

  const dismissBtn = document.createElement("button");
  dismissBtn.className = "btn-dismiss";
  dismissBtn.textContent = "復元しない(一覧から消す)";
  dismissBtn.title = "隔離されたファイル自体は削除せずそのまま残し、この一覧から消すだけ";
  dismissBtn.onclick = () => dismissQuarantineEntry(entry.id, entry.original_path, restoreBtn, dismissBtn);
  actions.appendChild(dismissBtn);

  li.appendChild(actions);

  const result = document.createElement("div");
  result.className = "quarantine-card__result hint";
  li.appendChild(result);

  return li;
}

async function restoreQuarantineEntry(id, originalPath, restoreBtn, dismissBtn) {
  const ok = confirm(
    `以下のファイルを元の場所へ復元します:\n${originalPath}\n\n` +
      "誤検知だったことを十分確認したうえで実行してください。よろしいですか?"
  );
  if (!ok) return;
  restoreBtn.disabled = true;
  dismissBtn.disabled = true;
  const resultEl = restoreBtn.closest("li").querySelector(".quarantine-card__result");
  try {
    const result = await invoke("restore_quarantine", { quarantineId: id });
    if (result && result.ok === false) {
      resultEl.textContent = `復元できませんでした: ${result.message}`;
    }
  } catch (e) {
    resultEl.textContent = `復元できませんでした: ${e}`;
  } finally {
    restoreBtn.disabled = false;
    dismissBtn.disabled = false;
    await refreshQuarantineList();
  }
}

async function dismissQuarantineEntry(id, originalPath, restoreBtn, dismissBtn) {
  const ok = confirm(
    `以下のファイルを「復元しない」として一覧から消します:\n${originalPath}\n\n` +
      "隔離されたファイル自体は削除されず、隔離ディレクトリにそのまま残ります" +
      "(この一覧に出てこなくなるだけです)。よろしいですか?"
  );
  if (!ok) return;
  restoreBtn.disabled = true;
  dismissBtn.disabled = true;
  const resultEl = dismissBtn.closest("li").querySelector(".quarantine-card__result");
  try {
    const result = await invoke("dismiss_quarantine", { quarantineId: id });
    if (result && result.ok === false) {
      resultEl.textContent = `一覧から消せませんでした: ${result.message}`;
    }
  } catch (e) {
    resultEl.textContent = `一覧から消せませんでした: ${e}`;
  } finally {
    restoreBtn.disabled = false;
    dismissBtn.disabled = false;
    await refreshQuarantineList();
  }
}

async function refreshQuarantineList() {
  const list = document.getElementById("quarantine-list");
  const countBadge = document.getElementById("quarantine-count");
  try {
    const items = await invoke("get_quarantine_list");
    countBadge.textContent = items.length;
    list.innerHTML = "";
    if (items.length === 0) {
      const li = document.createElement("li");
      li.className = "empty-state";
      li.textContent = "隔離中のファイルはありません。";
      list.appendChild(li);
      return;
    }
    for (const entry of items) {
      list.appendChild(renderQuarantineCard(entry));
    }
  } catch (e) {
    // 「0件」と「取得失敗」を混同しない。取得できていないことが分かるようにする
    // (実際に、Layer1側がこのエンドポイントをまだ提供していない状態で「0件」と
    // 表示されてしまい、隔離ファイルが無いと誤解する不具合があった)。
    countBadge.textContent = "?";
    list.innerHTML = "";
    const li = document.createElement("li");
    li.className = "empty-state";
    li.textContent = `取得できませんでした: ${e}`;
    list.appendChild(li);
  }
}

const AUTONOMY_ORDER = ["observe", "suggest", "auto_safe", "full_auto"];
let currentConfig = null;
let modelChoices = [];

function populateSeriesOptions(provider) {
  const seriesSelect = document.getElementById("setting-series");
  seriesSelect.innerHTML = "";
  const choices = modelChoices.filter((c) => c.provider === provider);
  for (const c of choices) {
    const opt = document.createElement("option");
    opt.value = c.series;
    const agentic = c.agentic_index != null ? `, agentic適性${c.agentic_index.toFixed(1)}` : "";
    opt.textContent = `${c.latest_model_display}${c.is_free ? "(無料" : "(有料"}${agentic})`;
    seriesSelect.appendChild(opt);
  }
}

function populateProviderOptions() {
  const providerSelect = document.getElementById("setting-provider");
  providerSelect.innerHTML = "";
  const seen = new Set();
  for (const c of modelChoices) {
    if (seen.has(c.provider)) continue;
    seen.add(c.provider);
    const opt = document.createElement("option");
    opt.value = c.provider;
    opt.textContent = c.provider_display;
    providerSelect.appendChild(opt);
  }
  providerSelect.onchange = () => populateSeriesOptions(providerSelect.value);
}

async function loadSettings() {
  const message = document.getElementById("settings-message");
  try {
    modelChoices = await invoke("get_model_choices");
    populateProviderOptions();

    currentConfig = await invoke("get_config");
    document.getElementById("setting-provider").value = currentConfig.llm.provider;
    populateSeriesOptions(currentConfig.llm.provider);
    document.getElementById("setting-series").value = currentConfig.llm.series;
    document.getElementById("setting-autonomy").value = currentConfig.autonomy_level ?? "auto_safe";
    document.getElementById("setting-interval").value = currentConfig.polling?.interval_seconds ?? 30;
    document.getElementById("setting-virustotal").checked = !!currentConfig.triage?.enable_virustotal_lookup;
    document.getElementById("setting-max-destructive").value =
      currentConfig.max_destructive_actions_per_cycle ?? 5;
    message.textContent = "";
  } catch (e) {
    message.textContent = `設定を読み込めませんでした(Layer2が起動しているか確認してください): ${e}`;
  }
}

document.getElementById("settings-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const message = document.getElementById("settings-message");
  const saveBtn = document.getElementById("btn-settings-save");

  const newAutonomy = document.getElementById("setting-autonomy").value;
  const oldAutonomy = currentConfig?.autonomy_level ?? "auto_safe";
  if (AUTONOMY_ORDER.indexOf(newAutonomy) > AUTONOMY_ORDER.indexOf(oldAutonomy)) {
    const ok = confirm(
      `自律レベルを「${oldAutonomy}」から「${newAutonomy}」へ変更します。\n` +
        "より自動実行の範囲が広がる(kill・永続化削除等が自動実行される場合があります)変更です。本当に保存しますか?"
    );
    if (!ok) return;
  }

  const payload = {
    provider: document.getElementById("setting-provider").value,
    series: document.getElementById("setting-series").value,
    pinned_model_id: currentConfig?.llm?.pinned_model_id ?? null,
    autonomy_level: newAutonomy,
    polling_interval_seconds: parseInt(document.getElementById("setting-interval").value, 10),
    enable_virustotal_lookup: document.getElementById("setting-virustotal").checked,
    max_destructive_actions_per_cycle: parseInt(
      document.getElementById("setting-max-destructive").value,
      10
    ),
  };

  saveBtn.disabled = true;
  message.textContent = "保存中…";
  try {
    const result = await invoke("update_config", { body: payload });
    message.textContent = result.message ?? "保存しました。";
    currentConfig = await invoke("get_config");
  } catch (e) {
    message.textContent = `保存に失敗しました: ${e}`;
  } finally {
    saveBtn.disabled = false;
  }
});

async function refreshAll() {
  await Promise.all([
    refreshStatus(),
    refreshPending(),
    refreshAudit(),
    refreshServiceStatus(),
    refreshSensorStatus(),
    refreshBreakerStatus(),
    refreshQuarantineList(),
  ]);
}

refreshAll();
loadSettings();
setInterval(refreshAll, POLL_INTERVAL_MS);
