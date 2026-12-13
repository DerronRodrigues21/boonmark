(() => {
  "use strict";

  const ext = globalThis.browser ?? globalThis.chrome;
  const STORAGE_KEY_API = "apiKey";

  const openUiBtn = document.getElementById("open-ui-btn");
  const tabStatus = document.getElementById("tab-status");
  const logNowBtn = document.getElementById("log-now-btn");
  const logFeedback = document.getElementById("log-feedback");
  const privateToggleBtn = document.getElementById("private-toggle-btn");
  const queueRow = document.getElementById("queue-row");
  const queueLabel = document.getElementById("queue-label");
  const flushQueueBtn = document.getElementById("flush-queue-btn");
  const syncSitesBtn = document.getElementById("sync-sites-btn");
  const sitesList = document.getElementById("sites-list");
  const sitesFeedback = document.getElementById("sites-feedback");
  const settingsDetails = document.getElementById("settings-details");
  const serverForm = document.getElementById("server-form");
  const serverInput = document.getElementById("server-input");
  const serverStatus = document.getElementById("server-status");
  const keyState = document.getElementById("key-state");
  const keyForm = document.getElementById("key-form");
  const keyInput = document.getElementById("key-input");
  const clearKeyBtn = document.getElementById("clear-key-btn");

  let activeTabId = null;
  let currentServerUrl = "http://127.0.0.1:8000";
  let currentTrackPrivate = true;

  function sendBg(msg) {
    return new Promise((resolve) => {
      ext.runtime.sendMessage(msg, (resp) => {
        if (ext.runtime.lastError) {
          resolve({ ok: false, error: ext.runtime.lastError.message });
          return;
        }
        resolve(resp || { ok: false });
      });
    });
  }

  function sendToTab(tabId, msg) {
    return new Promise((resolve) => {
      ext.tabs.sendMessage(tabId, msg, (resp) => {
        if (ext.runtime.lastError) {
          resolve({ ok: false, noReceiver: true, error: ext.runtime.lastError.message });
          return;
        }
        resolve(resp || { ok: false });
      });
    });
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function setFeedback(text, kind) {
    logFeedback.textContent = text;
    logFeedback.className = "feedback" + (kind ? ` ${kind}` : "");
  }

  function globPathToRegex(pattern) {
    const safe = typeof pattern === "string" && pattern.startsWith("/") ? pattern : "/*";
    const escaped = safe
      .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*");
    return new RegExp(`^${escaped}$`);
  }

  function matchSite(urlStr, allowedSites) {
    if (typeof urlStr !== "string") return null;
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch {
      return null;
    }
    if (parsed.protocol !== "https:") return null;
    const host = parsed.hostname.toLowerCase();
    for (const s of allowedSites) {
      if (!s || s.enabled === false) continue;
      if (String(s.site_host || "").toLowerCase() !== host) continue;
      if (globPathToRegex(s.path_pattern || "/*").test(parsed.pathname)) {
        return s;
      }
    }
    return null;
  }

  function syncPrivateButton() {
    privateToggleBtn.textContent = currentTrackPrivate ? "ON" : "OFF";
    privateToggleBtn.setAttribute("aria-pressed", String(currentTrackPrivate));
  }

  async function renderSites(allowedSites) {
    clearNode(sitesList);
    if (allowedSites.length === 0) {
      const empty = document.createElement("p");
      empty.className = "hint";
      empty.textContent = "Add a site in the Web UI (Sites), then click Sync Sites.";
      sitesList.appendChild(empty);
      return;
    }

    for (const site of allowedSites) {
      const item = document.createElement("div");
      item.className = "site-item";

      const hostSpan = document.createElement("span");
      hostSpan.className = "site-item-host";
      hostSpan.textContent = `${site.site_host} (${site.slug})`;
      item.appendChild(hostSpan);

      if (site.enabled === false) {
        const disabledSpan = document.createElement("span");
        disabledSpan.className = "muted";
        disabledSpan.textContent = "Disabled";
        item.appendChild(disabledSpan);
      } else {
        const originPattern = `https://${site.site_host}/*`;
        const isPermitted = await ext.permissions.contains({ origins: [originPattern] });
        if (isPermitted) {
          const okSpan = document.createElement("span");
          okSpan.className = "site-status-ok";
          okSpan.textContent = "Permitted ✓";
          item.appendChild(okSpan);
        } else {
          const enableBtn = document.createElement("button");
          enableBtn.type = "button";
          enableBtn.className = "btn btn-accent";
          enableBtn.textContent = "Enable";
          enableBtn.addEventListener("click", async () => {
            try {
              const granted = await ext.permissions.request({ origins: [originPattern] });
              if (granted) {
                await sendBg({ type: "REGISTER_SCRIPTS" });
                sitesFeedback.textContent = `Enabled ${site.site_host}.`;
                await loadStateAndTab();
              } else {
                sitesFeedback.textContent = `Permission denied for ${site.site_host}.`;
              }
            } catch {
              sitesFeedback.textContent = `Could not request permission for ${site.site_host}.`;
            }
          });
          item.appendChild(enableBtn);
        }
      }

      sitesList.appendChild(item);
    }
  }

  async function inspectActiveTab(allowedSites) {
    const tabs = await ext.tabs.query({ active: true, currentWindow: true });
    const tab = tabs[0];
    const url = tab && typeof tab.url === "string" ? tab.url : "";
    const matched = matchSite(url, allowedSites);

    if (tab && tab.id && matched) {
      activeTabId = tab.id;
      tabStatus.textContent = `Ready on ${matched.label || matched.site_host}${tab.incognito ? " (Private)" : ""}`;
      logNowBtn.disabled = false;
    } else {
      activeTabId = null;
      tabStatus.textContent = "Open an allowed site page to log manually.";
      logNowBtn.disabled = true;
    }
  }

  async function loadStateAndTab() {
    const st = await sendBg({ type: "GET_STATE" });
    if (!st || !st.ok) return;

    currentServerUrl = st.serverUrl || "http://127.0.0.1:8000";
    serverInput.value = currentServerUrl;

    currentTrackPrivate = st.trackPrivate !== false;
    syncPrivateButton();

    keyState.textContent = st.hasApiKey
      ? "API key is saved in extension storage."
      : "No API key saved yet.";
    if (!st.hasApiKey) {
      settingsDetails.open = true;
    }

    const qLen = st.queueLength || 0;
    queueRow.classList.toggle("hidden", qLen === 0);
    queueLabel.textContent = `${qLen} queued offline`;

    const sites = st.allowedSites || [];
    sendBg({ type: "REGISTER_SCRIPTS" }).catch(() => {});
    await renderSites(sites);
    await inspectActiveTab(sites);
  }

  openUiBtn.addEventListener("click", () => {
    ext.tabs.create({ url: currentServerUrl });
  });

  logNowBtn.addEventListener("click", async () => {
    if (!activeTabId) return;
    logNowBtn.disabled = true;
    setFeedback("Logging...", "");

    let resp = await sendToTab(activeTabId, { type: "TRIGGER_MANUAL_LOG" });
    if (resp.noReceiver && ext.scripting && ext.scripting.executeScript) {
      try {
        await ext.scripting.executeScript({
          target: { tabId: activeTabId },
          files: ["content.js"],
        });
        resp = await sendToTab(activeTabId, { type: "TRIGGER_MANUAL_LOG" });
      } catch {
        // Fall through to error message below
      }
    }

    logNowBtn.disabled = false;
    if (resp && resp.noReceiver) {
      setFeedback("Refresh the tab once or grant permission under Allowed Sites.", "err");
      return;
    }
    if (resp && resp.ok && resp.queued) {
      setFeedback(`Server offline — queued (${resp.queueLength} pending).`, "ok");
      loadStateAndTab();
    } else if (resp && resp.ok) {
      setFeedback(`Logged #${resp.id} (${resp.status}).`, "ok");
    } else {
      setFeedback((resp && resp.error) || "Failed to log page.", "err");
    }
  });

  privateToggleBtn.addEventListener("click", async () => {
    const res = await sendBg({
      type: "SET_TRACK_PRIVATE",
      trackPrivate: !currentTrackPrivate,
    });
    if (res && res.ok) {
      currentTrackPrivate = res.trackPrivate;
      syncPrivateButton();
    }
  });

  flushQueueBtn.addEventListener("click", async () => {
    flushQueueBtn.disabled = true;
    const res = await sendBg({ type: "FLUSH_QUEUE" });
    flushQueueBtn.disabled = false;
    if (res && res.sent > 0) {
      setFeedback(`Synced ${res.sent} queued item(s).`, "ok");
    } else if (res && res.remaining > 0) {
      setFeedback("Server still unreachable.", "err");
    }
    await loadStateAndTab();
  });

  syncSitesBtn.addEventListener("click", async () => {
    syncSitesBtn.disabled = true;
    sitesFeedback.textContent = "Syncing...";
    const res = await sendBg({ type: "SYNC_SITES" });
    syncSitesBtn.disabled = false;
    if (res && res.ok) {
      sitesFeedback.textContent = `Synced ${res.sites.length} site(s).`;
      await loadStateAndTab();
    } else {
      sitesFeedback.textContent = (res && res.error) || "Sync failed.";
    }
  });

  serverForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = serverInput.value.trim().replace(/\/+$/, "");
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      serverStatus.textContent = "Enter a valid URL (e.g. http://127.0.0.1:8000 or https://node.tailnet.ts.net).";
      return;
    }

    if (parsed.protocol === "https:") {
      try {
        const granted = await ext.permissions.request({ origins: [`${parsed.origin}/*`] });
        if (!granted) {
          serverStatus.textContent = "Host permission is required to talk to your Tailscale server.";
          return;
        }
      } catch {
        serverStatus.textContent = "Failed to request host permission.";
        return;
      }
    }

    const res = await sendBg({ type: "SET_SERVER_URL", serverUrl: raw });
    if (res && res.ok) {
      currentServerUrl = res.serverUrl;
      serverStatus.textContent = `Saved: ${res.serverUrl}`;
    } else {
      serverStatus.textContent = (res && res.error) || "Invalid server URL.";
    }
  });

  keyForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const val = keyInput.value.trim();
    if (val.length < 32) {
      keyState.textContent = "Key looks too short (expected >= 32 chars).";
      return;
    }
    await ext.storage.local.set({ [STORAGE_KEY_API]: val });
    keyInput.value = "";
    await loadStateAndTab();
  });

  clearKeyBtn.addEventListener("click", async () => {
    await ext.storage.local.remove(STORAGE_KEY_API);
    await loadStateAndTab();
  });

  loadStateAndTab();
})();
