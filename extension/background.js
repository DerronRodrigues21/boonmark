"use strict";

const ext = globalThis.browser ?? globalThis.chrome;

const DEFAULT_SERVER_URL = "http://127.0.0.1:8000";
const STORAGE_KEYS = {
  apiKey: "apiKey",
  serverUrl: "serverUrl",
  trackPrivate: "trackPrivate",
  allowedSites: "allowedSites",
  offlineQueue: "offlineQueue",
};

const MAX_QUEUE_SIZE = 100;
const DYNAMIC_SCRIPT_PREFIX = "dyn-site-";
const FLUSH_ALARM_NAME = "flushOfflineQueue";

function setBadge(text, color) {
  if (!ext.action || !ext.action.setBadgeText) return;
  ext.action.setBadgeText({ text });
  if (color && ext.action.setBadgeBackgroundColor) {
    ext.action.setBadgeBackgroundColor({ color });
  }
  setTimeout(() => {
    ext.action.setBadgeText({ text: "" });
  }, 4000);
}

function detectClientSource(requestedSource) {
  if (requestedSource === "manual") return "manual";
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  if (ua.includes("Android") && ua.includes("Firefox")) {
    return "firefox_android";
  }
  return "browser";
}

function normalizeServerUrl(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    return null;
  }
  if (parsed.pathname && parsed.pathname !== "/") {
    return null;
  }
  const origin = parsed.origin.toLowerCase();
  if (origin === "http://127.0.0.1:8000" || origin === "http://localhost:8000") {
    return origin;
  }
  if (parsed.protocol === "https:" && parsed.hostname && parsed.hostname !== "localhost") {
    return origin;
  }
  return null;
}

function globPathToRegex(pattern) {
  const safe = typeof pattern === "string" && pattern.startsWith("/") ? pattern : "/*";
  const escaped = safe
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}

function matchAllowedSite(urlStr, allowedSites) {
  if (typeof urlStr !== "string") return null;
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  const host = parsed.hostname.toLowerCase();

  for (const site of allowedSites) {
    if (!site || site.enabled === false) continue;
    if (String(site.site_host || "").toLowerCase() !== host) continue;
    const pathRe = globPathToRegex(site.path_pattern || "/*");
    if (pathRe.test(parsed.pathname)) {
      return site;
    }
  }
  return null;
}

function sanitizeString(val, maxLen) {
  if (typeof val !== "string") return null;
  const trimmed = val.trim();
  if (!trimmed) return null;
  return trimmed.slice(0, maxLen);
}

function sanitizeList(val, maxItems, maxItemLen) {
  if (!Array.isArray(val)) return [];
  const out = [];
  for (const item of val) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed) continue;
    out.push(trimmed.slice(0, maxItemLen));
    if (out.length >= maxItems) break;
  }
  return out;
}

function sanitizePayload(raw, matchedSite, tabUrl) {
  if (!raw || typeof raw !== "object") return null;

  const siteSlug = matchedSite.slug;
  if (raw.site && raw.site !== siteSlug) return null;

  let parsedTab;
  try {
    parsedTab = new URL(tabUrl);
  } catch {
    return null;
  }

  let numericId = null;
  let externalId = sanitizeString(raw.external_id, 200);
  if (!externalId) {
    externalId = parsedTab.pathname.replace(/^\/+|\/+$/g, "").slice(0, 200) || "index";
  }

  if (raw.id !== undefined && raw.id !== null) {
    const n = Number(raw.id);
    if (Number.isInteger(n) && n >= 1 && n <= 999_999_999_999) {
      numericId = n;
    }
  }

  const pageCount =
    Number.isInteger(raw.page_count) && raw.page_count >= 1 && raw.page_count <= 10_000
      ? raw.page_count
      : null;

  const canonicalSourceUrl = `${parsedTab.origin}${parsedTab.pathname}`.slice(0, 1000);

  return {
    site: siteSlug,
    external_id: externalId,
    ...(numericId !== null ? { id: numericId } : {}),
    source_url: canonicalSourceUrl,
    title: sanitizeString(raw.title, 500),
    english_title: sanitizeString(raw.english_title, 500),
    authors: sanitizeList(raw.authors, 50, 100),
    publishers: sanitizeList(raw.publishers, 50, 100),
    series: sanitizeList(raw.series, 50, 100),
    characters: sanitizeList(raw.characters, 50, 100),
    tags: sanitizeList(raw.tags, 200, 100),
    languages: sanitizeList(raw.languages, 50, 100),
    categories: sanitizeList(raw.categories, 50, 100),
    page_count: pageCount,
    cover_url: sanitizeString(raw.cover_url, 1000),
    source: detectClientSource(raw.source),
  };
}

async function getConfig() {
  const stored = await ext.storage.local.get([
    STORAGE_KEYS.apiKey,
    STORAGE_KEYS.serverUrl,
    STORAGE_KEYS.trackPrivate,
    STORAGE_KEYS.allowedSites,
    STORAGE_KEYS.offlineQueue,
  ]);
  const apiKey = typeof stored[STORAGE_KEYS.apiKey] === "string" ? stored[STORAGE_KEYS.apiKey].trim() : "";
  const serverUrl = normalizeServerUrl(stored[STORAGE_KEYS.serverUrl]) || DEFAULT_SERVER_URL;
  const trackPrivate = stored[STORAGE_KEYS.trackPrivate] !== false;
  const allowedSites = Array.isArray(stored[STORAGE_KEYS.allowedSites])
    ? stored[STORAGE_KEYS.allowedSites]
    : [];
  const offlineQueue = Array.isArray(stored[STORAGE_KEYS.offlineQueue])
    ? stored[STORAGE_KEYS.offlineQueue]
    : [];

  return { apiKey, serverUrl, trackPrivate, allowedSites, offlineQueue };
}

async function enqueueOffline(payload) {
  const { offlineQueue } = await getConfig();
  const dedupeKey = `${payload.site}:${payload.external_id}`;
  const filtered = offlineQueue.filter(
    (item) => item && `${item.site}:${item.external_id}` !== dedupeKey
  );
  filtered.push(payload);
  while (filtered.length > MAX_QUEUE_SIZE) {
    filtered.shift();
  }
  await ext.storage.local.set({ [STORAGE_KEYS.offlineQueue]: filtered });
  return filtered.length;
}

async function fetchWithTimeout(url, options, timeoutMs = 10_000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function sendSingleLog(payload, serverUrl, apiKey) {
  const resp = await fetchWithTimeout(`${serverUrl}/log`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": apiKey,
    },
    body: JSON.stringify(payload),
  });

  if (resp.status === 401 || resp.status === 403) {
    return { kind: "auth_error", status: resp.status };
  }
  if (resp.status >= 500) {
    return { kind: "transient_error", status: resp.status };
  }
  if (!resp.ok) {
    return { kind: "client_error", status: resp.status };
  }
  const data = await resp.json();
  return { kind: "ok", data };
}

async function flushOfflineQueue() {
  const { apiKey, serverUrl, offlineQueue } = await getConfig();
  if (!apiKey || offlineQueue.length === 0) {
    return { ok: true, sent: 0, remaining: offlineQueue.length };
  }

  let sent = 0;
  const remaining = [];
  let aborted = false;

  for (let i = 0; i < offlineQueue.length; i += 1) {
    const item = offlineQueue[i];
    if (aborted) {
      remaining.push(item);
      continue;
    }
    try {
      const res = await sendSingleLog(item, serverUrl, apiKey);
      if (res.kind === "ok") {
        sent += 1;
      } else if (res.kind === "client_error") {
        // Drop permanently invalid payloads so they don't block the queue
      } else {
        remaining.push(item);
        aborted = true;
      }
    } catch {
      remaining.push(item);
      aborted = true;
    }
  }

  await ext.storage.local.set({ [STORAGE_KEYS.offlineQueue]: remaining });
  return { ok: !aborted, sent, remaining: remaining.length };
}

async function postOrQueueLog(payload) {
  const { apiKey, serverUrl } = await getConfig();

  if (!apiKey) {
    setBadge("KEY", "#e05a6d");
    return { ok: false, error: "API key not configured in extension popup" };
  }

  try {
    const res = await sendSingleLog(payload, serverUrl, apiKey);
    if (res.kind === "auth_error") {
      setBadge("KEY", "#e05a6d");
      return {
        ok: false,
        error: res.status === 403 ? "Site disabled or forbidden" : "API key rejected by server",
      };
    }
    if (res.kind === "client_error") {
      setBadge("ERR", "#e05a6d");
      return { ok: false, error: `Server returned HTTP ${res.status}` };
    }
    if (res.kind === "transient_error") {
      const qLen = await enqueueOffline(payload);
      setBadge("Q", "#f5b942");
      return { ok: true, queued: true, queueLength: qLen };
    }

    const data = res.data;
    if (data.status === "debounced") {
      setBadge("·", "#6c8cff");
    } else {
      setBadge("OK", "#2ea043");
    }

    flushOfflineQueue().catch(() => {});

    return { ok: true, status: data.status, id: data.id };
  } catch {
    const qLen = await enqueueOffline(payload);
    setBadge("Q", "#f5b942");
    return { ok: true, queued: true, queueLength: qLen };
  }
}

async function registerDynamicScripts(allowedSites) {
  if (!ext.scripting || !ext.scripting.registerContentScripts) {
    return;
  }

  const existing = await ext.scripting.getRegisteredContentScripts();
  const dynamicIds = existing
    .map((s) => s.id)
    .filter((id) => id.startsWith(DYNAMIC_SCRIPT_PREFIX));
  if (dynamicIds.length > 0) {
    await ext.scripting.unregisterContentScripts({ ids: dynamicIds });
  }

  const toRegister = [];
  for (const site of allowedSites) {
    if (!site || site.enabled === false) continue;
    const host = String(site.site_host || "").toLowerCase();
    const pathPattern = String(site.path_pattern || "/*");
    const originPattern = `https://${host}/*`;
    const granted = await ext.permissions.contains({ origins: [originPattern] });
    if (!granted) continue;

    toRegister.push({
      id: `${DYNAMIC_SCRIPT_PREFIX}${site.slug}`,
      matches: [`https://${host}${pathPattern}`],
      js: ["content.js"],
      runAt: "document_idle",
      persistAcrossSessions: true,
    });
  }

  if (toRegister.length > 0) {
    await ext.scripting.registerContentScripts(toRegister);
  }
}

async function syncSitesFromServer() {
  const { apiKey, serverUrl } = await getConfig();
  if (!apiKey) {
    return { ok: false, error: "Set API key first" };
  }
  try {
    const resp = await fetchWithTimeout(`${serverUrl}/api/sites`, {
      method: "GET",
      headers: { "X-API-Key": apiKey },
    });
    if (!resp.ok) {
      return { ok: false, error: `Server returned HTTP ${resp.status}` };
    }
    const data = await resp.json();
    const sites = Array.isArray(data.items) ? data.items : [];
    await ext.storage.local.set({ [STORAGE_KEYS.allowedSites]: sites });
    await registerDynamicScripts(sites);
    return { ok: true, sites };
  } catch {
    return { ok: false, error: `Could not reach ${serverUrl}` };
  }
}

if (ext.alarms) {
  ext.alarms.create(FLUSH_ALARM_NAME, { periodInMinutes: 15 });
  ext.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === FLUSH_ALARM_NAME) {
      flushOfflineQueue().catch(() => {});
    }
  });
}

if (ext.runtime.onStartup) {
  ext.runtime.onStartup.addListener(async () => {
    const { allowedSites } = await getConfig();
    await registerDynamicScripts(allowedSites).catch(() => {});
    await flushOfflineQueue().catch(() => {});
  });
}

if (ext.runtime.onInstalled) {
  ext.runtime.onInstalled.addListener(async () => {
    const { allowedSites } = await getConfig();
    await registerDynamicScripts(allowedSites).catch(() => {});
  });
}

if (ext.permissions && ext.permissions.onAdded) {
  ext.permissions.onAdded.addListener(async () => {
    const { allowedSites } = await getConfig();
    await registerDynamicScripts(allowedSites).catch(() => {});
  });
}

if (ext.permissions && ext.permissions.onRemoved) {
  ext.permissions.onRemoved.addListener(async () => {
    const { allowedSites } = await getConfig();
    await registerDynamicScripts(allowedSites).catch(() => {});
  });
}

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!sender || sender.id !== ext.runtime.id || !message || typeof message.type !== "string") {
    return false;
  }

  // Messages from content scripts (sender.tab is present)
  if (sender.tab) {
    const tabUrl = typeof sender.tab.url === "string" ? sender.tab.url : "";

    if (message.type === "GET_SITE_CONFIG") {
      getConfig().then(({ allowedSites }) => {
        const matched = matchAllowedSite(tabUrl, allowedSites);
        if (!matched) {
          sendResponse({ site: null });
          return;
        }
        sendResponse({
          site: {
            slug: matched.slug,
            site_host: matched.site_host,
            path_pattern: matched.path_pattern,
            adapter_type: matched.adapter_type || "generic",
            adapter_config: matched.adapter_config || {},
          },
        });
      });
      return true;
    }

    if (message.type === "LOG_ENTRY") {
      getConfig().then(({ trackPrivate, allowedSites }) => {
        const matched = matchAllowedSite(tabUrl, allowedSites);
        if (!matched) {
          sendResponse({ ok: false, error: "Site not in allowed list" });
          return;
        }
        const isManual = message.payload && message.payload.source === "manual";
        if (sender.tab.incognito && !trackPrivate && !isManual) {
          sendResponse({ ok: false, error: "Private window auto-logging is paused" });
          return;
        }

        const cleanPayload = sanitizePayload(message.payload, matched, tabUrl);
        if (!cleanPayload) {
          sendResponse({ ok: false, error: "Invalid entry payload" });
          return;
        }

        postOrQueueLog(cleanPayload).then(sendResponse);
      });
      return true;
    }

    return false;
  }

  // Messages strictly from extension popup (no sender.tab)
  if (message.type === "GET_STATE") {
    getConfig().then(({ apiKey, serverUrl, trackPrivate, allowedSites, offlineQueue }) => {
      sendResponse({
        ok: true,
        hasApiKey: apiKey.length >= 32,
        serverUrl,
        trackPrivate,
        allowedSites,
        queueLength: offlineQueue.length,
      });
    });
    return true;
  }

  if (message.type === "SET_SERVER_URL") {
    const normalized = normalizeServerUrl(message.serverUrl);
    if (!normalized) {
      sendResponse({
        ok: false,
        error: "Use http://127.0.0.1:8000, http://localhost:8000, or an https:// Tailscale origin.",
      });
      return false;
    }
    ext.storage.local.set({ [STORAGE_KEYS.serverUrl]: normalized }).then(() => {
      sendResponse({ ok: true, serverUrl: normalized });
    });
    return true;
  }

  if (message.type === "SET_TRACK_PRIVATE") {
    const nextVal = Boolean(message.trackPrivate);
    ext.storage.local.set({ [STORAGE_KEYS.trackPrivate]: nextVal }).then(() => {
      sendResponse({ ok: true, trackPrivate: nextVal });
    });
    return true;
  }

  if (message.type === "SYNC_SITES") {
    syncSitesFromServer().then(sendResponse);
    return true;
  }

  if (message.type === "REGISTER_SCRIPTS") {
    getConfig()
      .then(({ allowedSites }) => registerDynamicScripts(allowedSites))
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false, error: "Failed to register scripts" }));
    return true;
  }

  if (message.type === "FLUSH_QUEUE") {
    flushOfflineQueue().then(sendResponse);
    return true;
  }

  return false;
});
