"use strict";

const API = "https://nexora-admin-api.creyyllaguno.workers.dev";
const PENDING_STORAGE_KEY = "nexora_admin_pending_keys_v1";
const REFRESH_INTERVAL_MS = 30000;

let token = sessionStorage.getItem("nexora_session");
let refreshTimer = null;
let loadingLicenses = false;
let syncingPending = false;
let lastGeneratedKey = "";
let lastTrialKey = "";

function loadPendingQueue() {
  try {
    const raw = localStorage.getItem(PENDING_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function savePendingQueue(list) {
  try {
    localStorage.setItem(PENDING_STORAGE_KEY, JSON.stringify(list));
  } catch {}
}

function generateFallbackKey(trial = false) {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const hex = [...bytes].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  if (trial) return "NX-TRIAL-" + hex;
  const extra = new Uint8Array(16);
  crypto.getRandomValues(extra);
  const bin = [...extra].map(b => String.fromCharCode(b)).join("");
  return "NX-" + btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function queueFallbackRecord(payload) {
  const list = loadPendingQueue();
  const key = generateFallbackKey(Boolean(payload.trial));
  const now = Date.now();
  const expiresAt = payload.lifetime
    ? null
    : new Date(now + (Number(payload.days || 1) * 86400000)).toISOString();

  const rec = {
    id: "pending-" + crypto.randomUUID(),
    pendingSync: true,
    owner: payload.trial ? "" : String(payload.owner || "").trim(),
    trial: Boolean(payload.trial),
    lifetime: !payload.trial && Boolean(payload.lifetime),
    days: Number(payload.days || 1),
    deviceLimit: payload.trial ? Number(payload.deviceLimit || 1) : 1,
    licenseKey: key,
    createdAt: new Date(now).toISOString(),
    expiresAt,
    revoked: false,
    online: false,
    deviceBound: false,
    boundDeviceCount: 0,
    cpu: null,
    windows: null,
    lastSeen: null,
    lastHeartbeat: null
  };

  list.unshift(rec);
  savePendingQueue(list);
  return rec;
}

function exportPendingBackup() {
  const blob = new Blob(
    [JSON.stringify({ exportedAt: new Date().toISOString(), pending: loadPendingQueue() }, null, 2)],
    { type: "application/json" }
  );
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "nexora-pending-keys.json";
  a.click();
  URL.revokeObjectURL(url);
  status("licenseStatus", "Exported nexora-pending-keys.json backup.");
}

async function api(path, method = "GET", body = null) {
  const headers = {};
  if (body !== null) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = "Bearer " + token;

  const response = await fetch(API + path, {
    method,
    headers,
    body: body === null ? null : JSON.stringify(body),
    cache: "no-store"
  });
  const data = await response.json().catch(() => ({ error: "Invalid server response." }));

  if (!response.ok) {
    if (response.status === 401) {
      token = null;
      sessionStorage.removeItem("nexora_session");
    }
    const err = new Error(data.error || "HTTP " + response.status);
    err.status = response.status;
    throw err;
  }
  return data;
}

function status(id, message) {
  document.getElementById(id).textContent = message;
}

function showDashboard() {
  document.getElementById("login").classList.add("hidden");
  document.getElementById("dashboard").classList.remove("hidden");
  startAutoRefresh();
}

function showLogin() {
  stopAutoRefresh();
  document.getElementById("login").classList.remove("hidden");
  document.getElementById("dashboard").classList.add("hidden");
}

function startAutoRefresh() {
  stopAutoRefresh();
  refreshTimer = setInterval(() => {
    if (token && !document.getElementById("dashboard").classList.contains("hidden")) {
      loadLicenses(true);
    }
  }, REFRESH_INTERVAL_MS);
}

function stopAutoRefresh() {
  if (refreshTimer !== null) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
}

async function login() {
  const button = document.getElementById("loginBtn");
  const password = document.getElementById("password").value;
  if (!password) {
    status("loginStatus", "Enter administrator password.");
    return;
  }
  button.disabled = true;
  status("loginStatus", "Authenticating...");
  try {
    const result = await api("/api/login", "POST", { password });
    if (!result.token) throw new Error("Missing session token.");
    token = result.token;
    sessionStorage.setItem("nexora_session", token);
    document.getElementById("password").value = "";
    await verifySession();
  } catch (error) {
    token = null;
    sessionStorage.removeItem("nexora_session");
    status("loginStatus", error.message);
  } finally {
    button.disabled = false;
  }
}

async function verifySession() {
  try {
    await api("/api/admin/me");
    showDashboard();
    await loadLicenses();
  } catch (error) {
    token = null;
    sessionStorage.removeItem("nexora_session");
    showLogin();
    status("loginStatus", "Session verification failed: " + error.message);
  }
}

function toggleValidity() {
  const lifetime = document.getElementById("validity").value === "lifetime";
  const days = document.getElementById("days");
  days.classList.toggle("hidden", lifetime);
  days.required = !lifetime;
}
toggleValidity();

async function copyText(value, button) {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    const area = document.createElement("textarea");
    area.value = value;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
  if (button) {
    const old = button.textContent;
    button.textContent = "COPIED";
    setTimeout(() => (button.textContent = old), 1200);
  }
}

function copyGeneratedKey() {
  if (lastGeneratedKey) copyText(lastGeneratedKey, document.querySelector("#generatedKey button"));
}

function copyTrialKey() {
  if (lastTrialKey) copyText(lastTrialKey, document.querySelector("#trialGeneratedKey button"));
}

async function createLicense() {
  try {
    const owner = document.getElementById("owner").value.trim();
    const lifetime = document.getElementById("validity").value === "lifetime";
    const days = Number(document.getElementById("days").value);
    if (!owner) throw new Error("Enter a license owner.");
    if (!lifetime && (!Number.isInteger(days) || days < 1 || days > 3650)) {
      throw new Error("Enter a validity between 1 and 3650 days.");
    }
    const payload = { owner, days, lifetime };
    try {
      const result = await api("/api/licenses", "POST", payload);
      lastGeneratedKey = result.key || "";
      document.getElementById("generatedKeyText").textContent = lastGeneratedKey;
      document.getElementById("generatedKey").classList.remove("hidden");
      status(
        "createStatus",
        "LICENSE GENERATED\nValidity: " +
          (lifetime ? "LIFETIME / UNLIMITED" : "Expires: " + new Date(result.license.expiresAt).toLocaleString()) +
          "\nSave the key securely; it is shown here and in the admin database."
      );
    } catch (apiErr) {
      if (apiErr.status === 401) throw apiErr;
      const rec = queueFallbackRecord(payload);
      lastGeneratedKey = rec.licenseKey;
      document.getElementById("generatedKeyText").textContent = lastGeneratedKey;
      document.getElementById("generatedKey").classList.remove("hidden");
      status(
        "createStatus",
        "SERVER ERROR FALLBACK (" +
          (apiErr.message || "Unavailable") +
          ")\nKey generated locally and queued in PENDING SYNC.\nClick SYNC PENDING KEYS once the server recovers."
      );
    }
    document.getElementById("owner").value = "";
    document.getElementById("days").value = "";
    await loadLicenses(true);
  } catch (error) {
    status("createStatus", error.message);
  }
}

async function createTrialLicense() {
  try {
    const days = Number(document.getElementById("trialDays").value);
    const deviceLimit = Number(document.getElementById("trialDeviceLimit").value);
    if (!Number.isInteger(days) || days < 1 || days > 3) {
      throw new Error("Trial duration must be 1, 2, or 3 days.");
    }
    if (!Number.isInteger(deviceLimit) || deviceLimit < 1 || deviceLimit > 1000) {
      throw new Error("Device limit must be a whole number from 1 to 1,000.");
    }
    const payload = { days, trial: true, lifetime: false, deviceLimit };
    try {
      const result = await api("/api/licenses", "POST", payload);
      lastTrialKey = result.key || "";
      document.getElementById("trialGeneratedKeyText").textContent = lastTrialKey;
      document.getElementById("trialGeneratedKey").classList.remove("hidden");
      status(
        "trialCreateStatus",
        "TRIAL KEY GENERATED\nFormat: NX-TRIAL-…\nDuration: " +
          days +
          " day(s)\nDevice limit: " +
          deviceLimit +
          "\nExpires: " +
          new Date(result.license.expiresAt).toLocaleString() +
          "\nSave and share the key securely."
      );
    } catch (apiErr) {
      if (apiErr.status === 401) throw apiErr;
      const rec = queueFallbackRecord(payload);
      lastTrialKey = rec.licenseKey;
      document.getElementById("trialGeneratedKeyText").textContent = lastTrialKey;
      document.getElementById("trialGeneratedKey").classList.remove("hidden");
      status(
        "trialCreateStatus",
        "SERVER ERROR FALLBACK (" +
          (apiErr.message || "Unavailable") +
          ")\nTrial key generated locally and queued in PENDING SYNC.\nClick SYNC PENDING KEYS once the server recovers."
      );
    }
    document.getElementById("trialDeviceLimit").value = "1";
    await loadLicenses(true);
  } catch (error) {
    status("trialCreateStatus", error.message);
  }
}

async function syncPendingKeys() {
  if (syncingPending) return;
  const queue = loadPendingQueue();
  if (!queue.length) {
    status("licenseStatus", "No pending fallback keys to sync.");
    return;
  }
  syncingPending = true;
  status("licenseStatus", "Syncing " + queue.length + " pending key(s)...");
  const remaining = [];
  let synced = 0;
  try {
    for (const item of queue) {
      try {
        await api("/api/licenses", "POST", {
          owner: item.trial ? "Trial Operator" : item.owner || "Operator",
          trial: Boolean(item.trial),
          lifetime: Boolean(item.lifetime),
          days: Number(item.days || 1),
          deviceLimit: item.trial ? Number(item.deviceLimit || 1) : 1
        });
        synced++;
      } catch {
        remaining.push(item);
      }
    }
    savePendingQueue(remaining);
    status("licenseStatus", "Synced " + synced + " key(s). " + remaining.length + " remaining in pending queue.");
    await loadLicenses(true);
  } finally {
    syncingPending = false;
  }
}

function discardPendingKey(pendingId) {
  const next = loadPendingQueue().filter(item => item.id !== pendingId);
  savePendingQueue(next);
  status("licenseStatus", "Removed pending local key.");
  loadLicenses(true);
}

function makeCell(text, className = "") {
  const cell = document.createElement("td");
  if (className) cell.className = className;
  cell.textContent = text;
  return cell;
}

function makeBadge(text, className = "") {
  const badge = document.createElement("span");
  badge.className = "badge" + (className ? " " + className : "");
  badge.textContent = text;
  return badge;
}

async function loadLicenses(silent = false) {
  if (loadingLicenses) return;
  loadingLicenses = true;
  const pending = loadPendingQueue();
  try {
    const result = await api("/api/licenses");
    const serverLicenses = result.licenses || [];
    const combined = [...pending.map(p => ({ ...p, status: "pending_sync" })), ...serverLicenses];
    const rows = document.getElementById("licenseRows");
    rows.replaceChildren();
    let active = 0,
      bound = 0,
      online = 0;

    for (const license of combined) {
      const isPending = license.pendingSync === true || license.status === "pending_sync";
      if (license.status === "active") active++;
      if (license.deviceBound) bound++;
      if (license.online === true && license.status === "active") online++;

      const tr = document.createElement("tr");
      tr.appendChild(makeCell(license.trial ? "TRIAL (" + (license.owner || "Giveaway") + ")" : license.owner || "—"));

      const type = document.createElement("td");
      type.appendChild(makeBadge(license.trial ? "TRIAL" : "STANDARD", "unbound"));
      tr.appendChild(type);

      const keyCell = document.createElement("td");
      const keyWrap = document.createElement("div");
      keyWrap.className = "keycell";
      const keyText = document.createElement("span");
      keyText.className = "keytext";
      keyText.textContent = license.licenseKey || "Unavailable (legacy key)";
      keyWrap.appendChild(keyText);
      if (license.licenseKey) {
        const copy = document.createElement("button");
        copy.className = "secondary copykey";
        copy.textContent = "COPY";
        copy.onclick = () => copyText(license.licenseKey, copy);
        keyWrap.appendChild(copy);
      }
      keyCell.appendChild(keyWrap);
      tr.appendChild(keyCell);

      const state = document.createElement("td");
      let stateClass = "";
      if (isPending) stateClass = "pending";
      else if (license.status === "revoked") stateClass = "revoked";
      else if (license.status === "expired") stateClass = "expired";
      state.appendChild(makeBadge(isPending ? "PENDING SYNC" : (license.status || "unknown").toUpperCase(), stateClass));
      tr.appendChild(state);

      const onlineCell = document.createElement("td");
      const isOnline = license.online === true && license.status === "active";
      onlineCell.appendChild(makeBadge(isOnline ? "ONLINE" : "OFFLINE", isOnline ? "" : "offline"));
      tr.appendChild(onlineCell);

      tr.appendChild(
        makeCell(
          license.lifetime ? "LIFETIME / UNLIMITED" : license.expiresAt ? new Date(license.expiresAt).toLocaleDateString() : "—"
        )
      );

      const device = document.createElement("td");
      const boundCount = Number.isInteger(license.boundDeviceCount) ? license.boundDeviceCount : license.deviceBound ? 1 : 0;
      const deviceLimit = license.trial ? (Number.isInteger(license.deviceLimit) ? license.deviceLimit : 1) : 1;
      device.appendChild(makeBadge(boundCount + " / " + deviceLimit + " BOUND", "unbound"));
      tr.appendChild(device);

      const info = document.createElement("td");
      info.className = "deviceinfo";
      const cpu = document.createElement("div");
      cpu.textContent = "CPU: " + (license.cpu || (isPending ? "Queued locally" : "Not reported"));
      const os = document.createElement("div");
      os.textContent = "Windows: " + (license.windows || (isPending ? "Waiting for server sync" : "Not reported"));
      const seen = document.createElement("div");
      seen.className = "subtle";
      seen.textContent = "Last validation: " + (license.lastSeen ? new Date(license.lastSeen).toLocaleString() : "—");
      const heartbeat = document.createElement("div");
      heartbeat.className = "subtle";
      heartbeat.textContent = "Last heartbeat: " + (license.lastHeartbeat ? new Date(license.lastHeartbeat).toLocaleString() : "—");
      info.append(cpu, os, seen, heartbeat);
      tr.appendChild(info);

      const action = document.createElement("td");
      if (isPending) {
        const syncBtn = document.createElement("button");
        syncBtn.textContent = "Sync Now";
        syncBtn.onclick = () => syncPendingKeys();
        action.appendChild(syncBtn);
        const delPending = document.createElement("button");
        delPending.className = "danger";
        delPending.textContent = "Remove";
        delPending.onclick = () => discardPendingKey(license.id);
        action.appendChild(delPending);
      } else if (license.status === "active") {
        const revoke = document.createElement("button");
        revoke.className = "danger";
        revoke.textContent = "Revoke";
        revoke.onclick = () => revokeLicense(license.id);
        action.appendChild(revoke);
        if (license.deviceBound) {
          const reset = document.createElement("button");
          reset.className = "secondary";
          reset.textContent = "Reset Device";
          reset.onclick = () => unbindDevice(license.id);
          action.appendChild(reset);
        }
      } else if (license.status === "revoked" || license.status === "expired") {
        const remove = document.createElement("button");
        remove.className = "danger";
        remove.textContent = "Delete";
        remove.onclick = () => deleteLicense(license.id);
        action.appendChild(remove);
      } else {
        action.textContent = "—";
      }
      tr.appendChild(action);
      rows.appendChild(tr);
    }

    if (!combined.length) {
      const tr = document.createElement("tr");
      const td = makeCell("No licenses found.");
      td.colSpan = 9;
      tr.appendChild(td);
      rows.appendChild(tr);
    }
    document.getElementById("totalCount").textContent = combined.length;
    document.getElementById("activeCount").textContent = active;
    document.getElementById("pendingCount").textContent = pending.length;
    document.getElementById("onlineCount").textContent = online;
    document.getElementById("deviceCount").textContent = bound;
    status(
      "licenseStatus",
      serverLicenses.length + " server license(s) + " + pending.length + " pending key(s). Last refreshed: " + new Date().toLocaleTimeString()
    );
  } catch (error) {
    const rows = document.getElementById("licenseRows");
    rows.replaceChildren();
    for (const p of pending) {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(p.trial ? "TRIAL (" + (p.owner || "Giveaway") + ")" : p.owner || "—"));
      const type = document.createElement("td");
      type.appendChild(makeBadge(p.trial ? "TRIAL" : "STANDARD", "unbound"));
      tr.appendChild(type);
      const keyCell = document.createElement("td");
      const keyWrap = document.createElement("div");
      keyWrap.className = "keycell";
      const keyText = document.createElement("span");
      keyText.className = "keytext";
      keyText.textContent = p.licenseKey;
      const copy = document.createElement("button");
      copy.className = "secondary copykey";
      copy.textContent = "COPY";
      copy.onclick = () => copyText(p.licenseKey, copy);
      keyWrap.append(keyText, copy);
      keyCell.appendChild(keyWrap);
      tr.appendChild(keyCell);
      const state = document.createElement("td");
      state.appendChild(makeBadge("PENDING SYNC", "pending"));
      tr.appendChild(state);
      tr.appendChild(makeCell("OFFLINE", "offline"));
      tr.appendChild(
        makeCell(p.lifetime ? "LIFETIME / UNLIMITED" : p.expiresAt ? new Date(p.expiresAt).toLocaleDateString() : "—")
      );
      tr.appendChild(makeCell("0 / " + (p.trial ? p.deviceLimit || 1 : 1) + " BOUND", "unbound"));
      tr.appendChild(makeCell("Server unavailable — queued locally", "deviceinfo"));
      const action = document.createElement("td");
      const delPending = document.createElement("button");
      delPending.className = "danger";
      delPending.textContent = "Remove";
      delPending.onclick = () => discardPendingKey(p.id);
      action.appendChild(delPending);
      tr.appendChild(action);
      rows.appendChild(tr);
    }
    if (!pending.length) {
      const tr = document.createElement("tr");
      const td = makeCell("Server error/offline (" + error.message + ") — no pending keys.");
      td.colSpan = 9;
      tr.appendChild(td);
      rows.appendChild(tr);
    }
    document.getElementById("totalCount").textContent = pending.length;
    document.getElementById("activeCount").textContent = "0";
    document.getElementById("pendingCount").textContent = pending.length;
    document.getElementById("onlineCount").textContent = "0";
    document.getElementById("deviceCount").textContent = "0";
    if (!silent) {
      status("licenseStatus", "Server error/offline (" + error.message + "). You can still generate keys into PENDING SYNC.");
    }
    if (error.message === "Unauthorized.") {
      showLogin();
      status("loginStatus", "Session expired. Please authenticate again.");
    }
  } finally {
    loadingLicenses = false;
  }
}

async function revokeLicense(id) {
  if (!confirm("Permanently revoke this license?")) return;
  try {
    await api("/api/licenses/" + encodeURIComponent(id) + "/revoke", "POST");
    status("licenseStatus", "License revoked.");
    await loadLicenses();
  } catch (error) {
    status("licenseStatus", error.message);
  }
}

async function unbindDevice(id) {
  if (!confirm("Remove this license's registered device(s)?\nThe next successful activation will bind a device again.")) return;
  try {
    await api("/api/licenses/" + encodeURIComponent(id) + "/unbind", "POST");
    status("licenseStatus", "Device binding reset.");
    await loadLicenses();
  } catch (error) {
    status("licenseStatus", error.message);
  }
}

async function deleteLicense(id) {
  if (!confirm("PERMANENTLY DELETE THIS EXPIRED OR REVOKED LICENSE?\n\nThis action cannot be undone.")) return;
  try {
    await api("/api/licenses/" + encodeURIComponent(id), "DELETE");
    status("licenseStatus", "License permanently deleted.");
    await loadLicenses();
  } catch (error) {
    status("licenseStatus", error.message);
  }
}

async function logout() {
  try {
    await api("/api/logout", "POST");
  } catch (error) {
    console.error(error);
  } finally {
    token = null;
    sessionStorage.removeItem("nexora_session");
    showLogin();
    status("loginStatus", "Logged out successfully.");
  }
}

if (token) verifySesion();
