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

async function refreshAll() {
  await Promise.all([refreshStatus(), refreshPending(), refreshAudit()]);
}

refreshAll();
setInterval(refreshAll, POLL_INTERVAL_MS);
