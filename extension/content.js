(() => {
  "use strict";

  if (window.__boonmarkInit) return;
  window.__boonmarkInit = true;

  const ext = globalThis.browser ?? globalThis.chrome;

  let cachedSiteConfig = null;
  let lastPathname = "";
  const inMemoryLogged = new Set();

  function fetchSiteConfig() {
    return new Promise((resolve) => {
      ext.runtime.sendMessage({ type: "GET_SITE_CONFIG" }, (resp) => {
        if (ext.runtime.lastError || !resp || !resp.site) {
          resolve(null);
          return;
        }
        cachedSiteConfig = resp.site;
        resolve(cachedSiteConfig);
      });
    });
  }

  function resolveUrl(raw) {
    if (!raw || typeof raw !== "string") return null;
    const trimmed = raw.trim();
    if (!trimmed) return null;
    if (trimmed.startsWith("//")) return `https:${trimmed}`;
    if (trimmed.startsWith("https://")) return trimmed;
    try {
      const u = new URL(trimmed, window.location.origin);
      return u.protocol === "https:" ? u.href : null;
    } catch {
      return null;
    }
  }

  function extractExternalId(cfg) {
    if (cfg && cfg.id_path_regex) {
      try {
        const re = new RegExp(cfg.id_path_regex);
        const m = re.exec(window.location.pathname);
        if (m && m[1]) return m[1].slice(0, 200);
      } catch {
        // Fallback to path slug
      }
    }
    const slug = window.location.pathname.replace(/^\/+|\/+$/g, "");
    return (slug || "index").slice(0, 200);
  }

  function extractTexts(selector) {
    if (!selector) return [];
    try {
      return Array.from(document.querySelectorAll(selector))
        .map((el) => (el.textContent || "").trim())
        .filter(Boolean);
    } catch {
      return [];
    }
  }

  function readCachedMeta(siteSlug, externalId) {
    try {
      const raw = window.sessionStorage.getItem(`boonmark_meta_${siteSlug}:${externalId}`);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  function writeCachedMeta(siteSlug, externalId, meta) {
    try {
      const prev = readCachedMeta(siteSlug, externalId) || {};
      const merged = {
        title: meta.title || prev.title || null,
        cover_url: meta.cover_url || prev.cover_url || null,
        tags: meta.tags && meta.tags.length > 0 ? meta.tags : (prev.tags || []),
        authors: meta.authors && meta.authors.length > 0 ? meta.authors : (prev.authors || []),
      };
      window.sessionStorage.setItem(`boonmark_meta_${siteSlug}:${externalId}`, JSON.stringify(merged));
    } catch {
      // sessionStorage may be unavailable
    }
  }

  function extractRawGenericOrCustom(site) {
    const cfg = site.adapter_config || {};
    const externalId = extractExternalId(cfg);

    let title = null;
    if (site.adapter_type === "custom_css" && cfg.title_selector) {
      const tEl = document.querySelector(cfg.title_selector);
      if (tEl && tEl.textContent) title = tEl.textContent.trim();
    }
    if (!title) {
      const h1 = document.querySelector("h1");
      const ogTitle = document.querySelector('meta[property="og:title"]');
      title =
        (h1 && h1.textContent && h1.textContent.trim()) ||
        (document.title && document.title.trim()) ||
        (ogTitle && ogTitle.getAttribute("content") && ogTitle.getAttribute("content").trim()) ||
        null;
    }

    let coverUrl = null;
    if (site.adapter_type === "custom_css" && cfg.cover_selector) {
      const img = document.querySelector(cfg.cover_selector);
      if (img) {
        coverUrl = resolveUrl(img.getAttribute("data-src") || img.getAttribute("src") || img.getAttribute("content") || "");
      }
    }
    if (!coverUrl) {
      const ogImg =
        document.querySelector('meta[property="og:image"]') ||
        document.querySelector('meta[name="twitter:image"]');
      if (ogImg) {
        coverUrl = resolveUrl(ogImg.getAttribute("content") || "");
      }
    }
    if (!coverUrl) {
      const posterImg = document.querySelector(
        '.poster img, .cover img, img[src*="poster"], img[data-src*="poster"], img[src*="cover"], img[data-src*="cover"]'
      );
      if (posterImg) {
        coverUrl = resolveUrl(posterImg.getAttribute("data-src") || posterImg.getAttribute("src") || "");
      }
    }

    const tags = site.adapter_type === "custom_css" ? extractTexts(cfg.tags_selector) : [];
    const authors = site.adapter_type === "custom_css" ? extractTexts(cfg.authors_selector) : [];

    return { externalId, title, cover_url: coverUrl, tags, authors };
  }

  function cachePageMetadata(site) {
    if (!site) return;
    const raw = extractRawGenericOrCustom(site);
    if (raw.externalId && raw.externalId !== "index") {
      writeCachedMeta(site.slug, raw.externalId, raw);
    }
  }

  function collectPayload(site) {
    const raw = extractRawGenericOrCustom(site);
    const cached = readCachedMeta(site.slug, raw.externalId);

    const title = raw.title || (cached && cached.title) || null;
    const coverUrl = raw.cover_url || (cached && cached.cover_url) || null;
    const tags = raw.tags.length > 0 ? raw.tags : (cached && cached.tags) || [];
    const authors = raw.authors.length > 0 ? raw.authors : (cached && cached.authors) || [];

    writeCachedMeta(site.slug, raw.externalId, { title, cover_url: coverUrl, tags, authors });

    return {
      site: site.slug,
      external_id: raw.externalId,
      title,
      english_title: title,
      authors,
      publishers: [],
      series: [],
      characters: [],
      tags,
      languages: [],
      categories: [],
      page_count: null,
      cover_url: coverUrl,
    };
  }

  async function sendLog(source) {
    const site = cachedSiteConfig || (await fetchSiteConfig());
    if (!site) {
      return { ok: false, error: "Page does not match any enabled site" };
    }

    const payload = collectPayload(site);
    payload.source = source;

    return new Promise((resolve) => {
      ext.runtime.sendMessage({ type: "LOG_ENTRY", payload }, (response) => {
        if (ext.runtime.lastError) {
          resolve({ ok: false, error: "Background worker unavailable" });
          return;
        }
        resolve(response || { ok: false, error: "No response" });
      });
    });
  }

  ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!sender || sender.id !== ext.runtime.id) {
      return false;
    }
    if (!message || message.type !== "TRIGGER_MANUAL_LOG") {
      return false;
    }
    sendLog("manual").then(sendResponse);
    return true;
  });

  async function checkAutoLog() {
    const currentPath = window.location.pathname;
    if (currentPath === lastPathname) return;
    lastPathname = currentPath;

    const site = cachedSiteConfig || (await fetchSiteConfig());
    if (!site) return;

    if (!site.adapter_config || !site.adapter_config.auto_log_path_regex) {
      cachePageMetadata(site);
      window.setTimeout(() => cachePageMetadata(site), 1500);
      return;
    }

    let dedupeId;
    try {
      const autoRe = new RegExp(site.adapter_config.auto_log_path_regex);
      if (!autoRe.test(currentPath)) {
        cachePageMetadata(site);
        window.setTimeout(() => cachePageMetadata(site), 1500);
        return;
      }
      dedupeId = `${site.slug}:${extractExternalId(site.adapter_config)}`;
    } catch {
      return;
    }

    const sessionKey = `boonmark_logged_${dedupeId}`;
    if (inMemoryLogged.has(dedupeId)) return;
    try {
      if (window.sessionStorage.getItem(sessionKey)) return;
      window.sessionStorage.setItem(sessionKey, "1");
    } catch {
      // sessionStorage may be restricted
    }
    inMemoryLogged.add(dedupeId);

    const res = await sendLog("auto");
    if (!res || !res.ok) {
      inMemoryLogged.delete(dedupeId);
      try {
        window.sessionStorage.removeItem(sessionKey);
      } catch {
        // ignore
      }
    }
  }

  checkAutoLog();
  window.addEventListener("popstate", checkAutoLog);
  window.setInterval(checkAutoLog, 800);
})();
