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
  approveBtn.textContent = "承認して実行";
  approveBtn.onclick = () => resolveEntry(entry.id, "approve", approveBtn, denyBtn);

  const denyBtn = document.createElement("button");
  denyBtn.className = "btn-deny";
  denyBtn.textContent = "却下";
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
  try {
    const state = (await invoke("agent_service_status")).trim();
    const [cls, label] = SERVICE_STATE_LABELS[state] ?? ["muted", state || "不明"];
    badge.className = `badge badge--${cls}`;
    badge.textContent = label;
  } catch (e) {
    badge.className = "badge badge--muted";
    badge.textContent = "不明";
  }
}

async function runAgentServiceAction(cmd, button) {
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
btnAgentStart.onclick = () => runAgentServiceAction("agent_service_start");
btnAgentStop.onclick = () => runAgentServiceAction("agent_service_stop");
btnAgentRestart.onclick = () => runAgentServiceAction("agent_service_restart");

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
    opt.textContent = `${c.latest_model_display}${c.is_free ? "(無料)" : "(有料)"}`;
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
  await Promise.all([refreshStatus(), refreshPending(), refreshAudit(), refreshServiceStatus()]);
}

refreshAll();
loadSettings();
setInterval(refreshAll, POLL_INTERVAL_MS);
