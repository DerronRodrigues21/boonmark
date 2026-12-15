(() => {
  "use strict";

  const LEGACY_STORAGE_KEY_API = "boonmark_api_key";
  const PAGE_SIZE = 48;

  const state = {
    authenticated: false,
    q: "",
    site: "",
    tag: "",
    author: "",
    series: "",
    character: "",
    language: "",
    category: "",
    favorite: false,
    unrated: false,
    sort: "last_read",
    offset: 0,
    total: 0,
    siteCount: 1,
    blurEnabled: true,
    activeDetail: null,
    pendingDeleteId: null,
  };

  const els = {
    statsSummary: document.getElementById("stats-summary"),
    toggleBlurBtn: document.getElementById("toggle-blur-btn"),
    toggleFacetsBtn: document.getElementById("toggle-facets-btn"),
    sitesBtn: document.getElementById("sites-btn"),
    apiKeyBtn: document.getElementById("api-key-btn"),
    searchForm: document.getElementById("search-form"),
    searchInput: document.getElementById("search-input"),
    sortSelect: document.getElementById("sort-select"),
    favFilterBtn: document.getElementById("fav-filter-btn"),
    unratedFilterBtn: document.getElementById("unrated-filter-btn"),
    clearFiltersBtn: document.getElementById("clear-filters-btn"),
    activeFilters: document.getElementById("active-filters"),
    facetsPanel: document.getElementById("facets-panel"),
    facetSites: document.getElementById("facet-sites"),
    facetTags: document.getElementById("facet-tags"),
    facetAuthors: document.getElementById("facet-authors"),
    facetSeries: document.getElementById("facet-series"),
    facetLanguages: document.getElementById("facet-languages"),
    statusBanner: document.getElementById("status-banner"),
    entryGrid: document.getElementById("entry-grid"),
    emptyState: document.getElementById("empty-state"),
    pagination: document.getElementById("pagination"),
    prevPageBtn: document.getElementById("prev-page-btn"),
    nextPageBtn: document.getElementById("next-page-btn"),
    pageInfo: document.getElementById("page-info"),
    detailModal: document.getElementById("detail-modal"),
    detailCloseBtn: document.getElementById("detail-close-btn"),
    detailTitle: document.getElementById("detail-title"),
    detailSubtitle: document.getElementById("detail-subtitle"),
    detailCoverWrap: document.getElementById("detail-cover-wrap"),
    detailCoverImg: document.getElementById("detail-cover-img"),
    detailCoverPlaceholder: document.getElementById("detail-cover-placeholder"),
    detailPeekBtn: document.getElementById("detail-peek-btn"),
    detailMetaSummary: document.getElementById("detail-meta-summary"),
    ratingStars: document.getElementById("rating-stars"),
    detailFavBtn: document.getElementById("detail-fav-btn"),
    detailNotes: document.getElementById("detail-notes"),
    saveNotesBtn: document.getElementById("save-notes-btn"),
    detailSaveMsg: document.getElementById("detail-save-msg"),
    detailTaxonomy: document.getElementById("detail-taxonomy"),
    detailHistory: document.getElementById("detail-history"),
    deleteEntryBtn: document.getElementById("delete-entry-btn"),
    deleteHint: document.getElementById("delete-hint"),
    sitesModal: document.getElementById("sites-modal"),
    sitesCloseBtn: document.getElementById("sites-close-btn"),
    sitesList: document.getElementById("sites-list"),
    siteAddForm: document.getElementById("site-add-form"),
    siteLabel: document.getElementById("site-label"),
    siteSlug: document.getElementById("site-slug"),
    siteHost: document.getElementById("site-host"),
    sitePath: document.getElementById("site-path"),
    siteCoverHosts: document.getElementById("site-cover-hosts"),
    siteAdapter: document.getElementById("site-adapter"),
    siteReferer: document.getElementById("site-referer"),
    siteAutologRegex: document.getElementById("site-autolog-regex"),
    siteIdRegex: document.getElementById("site-id-regex"),
    siteTitleSel: document.getElementById("site-title-sel"),
    siteTagsSel: document.getElementById("site-tags-sel"),
    siteAuthorsSel: document.getElementById("site-authors-sel"),
    siteCoverSel: document.getElementById("site-cover-sel"),
    siteFormMsg: document.getElementById("site-form-msg"),
    keyModal: document.getElementById("key-modal"),
    keyCloseBtn: document.getElementById("key-close-btn"),
    keyForm: document.getElementById("key-form"),
    keyInput: document.getElementById("key-input"),
    keyClearBtn: document.getElementById("key-clear-btn"),
    keyStatus: document.getElementById("key-status"),
  };

  let slugManuallyEdited = false;

  function updateAuthButton() {
    els.apiKeyBtn.textContent = state.authenticated ? "Session ✓" : "Unlock";
    els.keyClearBtn.classList.toggle("hidden", !state.authenticated);
  }

  function showBanner(message) {
    if (!message) {
      els.statusBanner.classList.add("hidden");
      els.statusBanner.textContent = "";
      return;
    }
    els.statusBanner.textContent = message;
    els.statusBanner.classList.remove("hidden");
  }

  function formatDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleString();
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function clearProtectedUI(message = "") {
    state.authenticated = false;
    state.activeDetail = null;
    state.total = 0;
    updateAuthButton();
    els.statsSummary.textContent = "Locked";
    clearNode(els.entryGrid);
    clearNode(els.facetSites);
    clearNode(els.facetTags);
    clearNode(els.facetAuthors);
    clearNode(els.facetSeries);
    clearNode(els.facetLanguages);
    clearNode(els.sitesList);
    els.emptyState.classList.add("hidden");
    els.pagination.classList.add("hidden");
    if (els.detailModal.open) els.detailModal.close();
    if (els.sitesModal.open) els.sitesModal.close();
    showBanner(message || "Library locked. Click Unlock and enter your API_KEY to continue.");
  }

  function handleUnauthorized(statusMsg = "") {
    clearProtectedUI();
    openKeyModal(statusMsg || "Session expired or locked. Enter your API_KEY from .env.");
  }

  async function apiWrite(path, method, payload) {
    if (!state.authenticated) {
      openKeyModal("Unlock with your API key first to save changes.");
      return null;
    }

    const headers = {
      "X-Requested-With": "boonmark",
    };
    const opts = { method, headers, credentials: "same-origin" };
    if (payload !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(payload);
    }

    const resp = await fetch(path, opts);
    if (resp.status === 401) {
      handleUnauthorized("Session expired. Please unlock again.");
      return null;
    }
    if (resp.status === 403) {
      openKeyModal("Request blocked by origin/session policy. Reload and unlock again.");
      return null;
    }
    if (!resp.ok) {
      let msg = `Request failed (${resp.status})`;
      try {
        const errBody = await resp.json();
        if (errBody && errBody.detail) msg = String(errBody.detail);
      } catch {
        // Keep generic status
      }
      throw new Error(msg);
    }
    return resp.json();
  }

  function openKeyModal(statusMsg = "") {
    els.keyInput.value = "";
    updateAuthButton();
    els.keyStatus.textContent =
      statusMsg ||
      (state.authenticated
        ? "Unlocked with a signed HttpOnly session cookie."
        : "Enter your API_KEY from .env to unlock.");
    if (!els.keyModal.open) {
      els.keyModal.showModal();
    }
  }

  function syncBlurUI() {
    document.body.classList.toggle("blur-covers", state.blurEnabled);
    els.toggleBlurBtn.textContent = state.blurEnabled ? "Privacy Mode: ON" : "Privacy Mode: OFF";
    els.toggleBlurBtn.setAttribute("aria-pressed", String(state.blurEnabled));
  }

  function hasActiveFilters() {
    return Boolean(
      state.q ||
        state.site ||
        state.tag ||
        state.author ||
        state.series ||
        state.character ||
        state.language ||
        state.category ||
        state.favorite ||
        state.unrated
    );
  }

  function renderActiveFilters() {
    clearNode(els.activeFilters);
    const entries = [
      ["q", "search", state.q],
      ["site", "site", state.site],
      ["tag", "tag", state.tag],
      ["author", "author", state.author],
      ["series", "series", state.series],
      ["character", "character", state.character],
      ["language", "language", state.language],
      ["category", "category", state.category],
    ].filter(([, , val]) => Boolean(val));

    els.clearFiltersBtn.classList.toggle("hidden", !hasActiveFilters());

    if (entries.length === 0) {
      els.activeFilters.classList.add("hidden");
      return;
    }

    els.activeFilters.classList.remove("hidden");
    for (const [key, label, val] of entries) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "filter-pill";
      btn.textContent = `${label}: ${val} ×`;
      btn.addEventListener("click", () => {
        state[key] = "";
        if (key === "q") els.searchInput.value = "";
        state.offset = 0;
        loadEntries();
      });
      els.activeFilters.appendChild(btn);
    }
  }

  function renderFacetChips(container, filterKey, items) {
    clearNode(container);
    for (const item of items) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip";
      const nameSpan = document.createElement("span");
      nameSpan.textContent = item.name;
      const countSpan = document.createElement("span");
      countSpan.className = "chip-count";
      countSpan.textContent = String(item.count);
      btn.appendChild(nameSpan);
      btn.appendChild(countSpan);
      btn.addEventListener("click", () => {
        state[filterKey] = item.name;
        state.offset = 0;
        loadEntries();
      });
      container.appendChild(btn);
    }
  }

  async function loadFacets() {
    if (!state.authenticated) return;
    try {
      const resp = await fetch("/api/facets", { credentials: "same-origin" });
      if (resp.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!resp.ok) return;
      const data = await resp.json();
      const s = data.stats;
      const sites = data.sites || [];
      state.siteCount = Math.max(1, sites.length);
      els.statsSummary.textContent = `${s.total_entries} entries · ${s.total_reads} reads · ${s.favorites} favs · ${s.unrated} unrated`;
      renderFacetChips(els.facetSites, "site", sites);
      renderFacetChips(els.facetTags, "tag", data.tags || []);
      renderFacetChips(els.facetAuthors, "author", data.authors || []);
      renderFacetChips(els.facetSeries, "series", data.series || []);
      renderFacetChips(els.facetLanguages, "language", data.languages || []);
    } catch {
      els.statsSummary.textContent = "Stats unavailable";
    }
  }

  function createEntryCard(item) {
    const card = document.createElement("article");
    card.className = "card";
    card.tabIndex = 0;

    const coverBox = document.createElement("div");
    coverBox.className = "card-cover";

    if (item.cover_src) {
      const img = document.createElement("img");
      img.src = item.cover_src;
      img.alt = item.english_title || item.title || `Entry #${item.id}`;
      img.loading = "lazy";
      coverBox.appendChild(img);
    } else {
      const ph = document.createElement("div");
      ph.className = "cover-placeholder";
      ph.textContent = `#${item.external_id || item.id}`;
      coverBox.appendChild(ph);
    }

    const badges = document.createElement("div");
    badges.className = "card-badges";

    const leftGroup = document.createElement("span");
    const readBadge = document.createElement("span");
    readBadge.className = "badge";
    readBadge.textContent = `×${item.read_count}`;
    leftGroup.appendChild(readBadge);

    if (state.siteCount > 1 && item.site) {
      const siteBadge = document.createElement("span");
      siteBadge.className = "badge badge-site";
      siteBadge.textContent = item.site;
      leftGroup.appendChild(siteBadge);
    }
    badges.appendChild(leftGroup);

    const rightGroup = document.createElement("span");
    if (item.favorite) {
      const favBadge = document.createElement("span");
      favBadge.className = "badge badge-fav";
      favBadge.textContent = "♥";
      rightGroup.appendChild(favBadge);
    }
    if (item.rating) {
      const ratBadge = document.createElement("span");
      ratBadge.className = "badge badge-rating";
      ratBadge.textContent = `★${item.rating}`;
      rightGroup.appendChild(ratBadge);
    }
    badges.appendChild(rightGroup);
    coverBox.appendChild(badges);

    const body = document.createElement("div");
    body.className = "card-body";

    const title = document.createElement("h3");
    title.className = "card-title";
    title.textContent = item.english_title || item.title || `Entry #${item.external_id || item.id}`;
    body.appendChild(title);

    const meta = document.createElement("div");
    meta.className = "card-meta";
    const authorSpan = document.createElement("span");
    authorSpan.textContent = (item.authors && item.authors[0]) || item.site || `#${item.id}`;
    const pagesSpan = document.createElement("span");
    pagesSpan.textContent = item.page_count ? `${item.page_count}p` : "";
    meta.appendChild(authorSpan);
    meta.appendChild(pagesSpan);
    body.appendChild(meta);

    card.appendChild(coverBox);
    card.appendChild(body);

    const open = () => openDetail(item.id);
    card.addEventListener("click", open);
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        open();
      }
    });

    return card;
  }

  async function loadEntries() {
    if (!state.authenticated) {
      openKeyModal("Enter your API_KEY from .env to unlock.");
      return;
    }
    showBanner("");
    renderActiveFilters();

    const params = new URLSearchParams();
    params.set("sort", state.sort);
    params.set("limit", String(PAGE_SIZE));
    params.set("offset", String(state.offset));
    if (state.q) params.set("q", state.q);
    if (state.site) params.set("site", state.site);
    if (state.tag) params.set("tag", state.tag);
    if (state.author) params.set("author", state.author);
    if (state.series) params.set("series", state.series);
    if (state.character) params.set("character", state.character);
    if (state.language) params.set("language", state.language);
    if (state.category) params.set("category", state.category);
    if (state.favorite) params.set("favorite", "true");
    if (state.unrated) params.set("unrated", "true");

    try {
      const resp = await fetch(`/api/entries?${params.toString()}`, { credentials: "same-origin" });
      if (resp.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const data = await resp.json();
      state.total = data.total;

      clearNode(els.entryGrid);
      const items = data.items || [];
      els.emptyState.classList.toggle("hidden", items.length > 0);
      for (const item of items) {
        els.entryGrid.appendChild(createEntryCard(item));
      }

      const totalPages = Math.max(1, Math.ceil(state.total / PAGE_SIZE));
      const currentPage = Math.floor(state.offset / PAGE_SIZE) + 1;
      els.pagination.classList.toggle("hidden", state.total <= PAGE_SIZE);
      els.pageInfo.textContent = `Page ${currentPage} of ${totalPages} (${state.total} total)`;
      els.prevPageBtn.disabled = state.offset <= 0;
      els.nextPageBtn.disabled = state.offset + PAGE_SIZE >= state.total;
    } catch {
      showBanner("Could not load entries. Make sure the local server and Postgres are running.");
    }
  }

  function renderDetailStars(currentRating) {
    clearNode(els.ratingStars);
    for (let i = 1; i <= 5; i += 1) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "star-btn" + (currentRating && i <= currentRating ? " active" : "");
      btn.textContent = currentRating && i <= currentRating ? "★" : "☆";
      btn.setAttribute("aria-label", `Rate ${i} stars`);
      btn.addEventListener("click", async () => {
        if (!state.activeDetail) return;
        const nextRating = state.activeDetail.rating === i ? null : i;
        try {
          const updated = await apiWrite(`/api/entries/${state.activeDetail.id}`, "PATCH", {
            rating: nextRating,
          });
          if (!updated) return;
          state.activeDetail.rating = updated.rating;
          renderDetailStars(updated.rating);
          els.detailSaveMsg.textContent = updated.rating ? `Rated ${updated.rating}/5` : "Rating cleared";
          loadEntries();
          loadFacets();
        } catch {
          els.detailSaveMsg.textContent = "Failed to save rating.";
        }
      });
      els.ratingStars.appendChild(btn);
    }
  }

  function syncDetailFavorite(isFav) {
    els.detailFavBtn.textContent = isFav ? "♥ Favorited" : "♡ Favorite";
    els.detailFavBtn.setAttribute("aria-pressed", String(Boolean(isFav)));
  }

  function renderDetailTaxonomy(item) {
    clearNode(els.detailTaxonomy);
    const groups = [
      ["Authors", "author", item.authors],
      ["Publishers", null, item.publishers],
      ["Series", "series", item.series],
      ["Characters", "character", item.characters],
      ["Tags", "tag", item.tags],
      ["Languages", "language", item.languages],
      ["Categories", "category", item.categories],
    ];

    for (const [label, filterKey, values] of groups) {
      if (!values || values.length === 0) continue;
      const row = document.createElement("div");
      row.className = "tax-row";
      const lbl = document.createElement("span");
      lbl.className = "tax-label";
      lbl.textContent = label;
      const list = document.createElement("div");
      list.className = "chip-list";
      for (const val of values) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "chip";
        chip.textContent = val;
        if (filterKey) {
          chip.addEventListener("click", () => {
            state[filterKey] = val;
            state.offset = 0;
            els.detailModal.close();
            loadEntries();
          });
        } else {
          chip.disabled = true;
        }
        list.appendChild(chip);
      }
      row.appendChild(lbl);
      row.appendChild(list);
      els.detailTaxonomy.appendChild(row);
    }
  }

  async function openDetail(entryId) {
    state.pendingDeleteId = null;
    els.deleteHint.textContent = "";
    els.detailSaveMsg.textContent = "";
    els.detailCoverWrap.classList.remove("unblurred");

    try {
      const resp = await fetch(`/api/entries/${entryId}`, { credentials: "same-origin" });
      if (resp.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!resp.ok) return;
      const item = await resp.json();
      state.activeDetail = item;

      const extLabel = item.external_id || String(item.id);
      els.detailTitle.textContent = item.english_title || item.title || `Entry #${extLabel}`;
      els.detailSubtitle.textContent =
        item.title && item.english_title && item.title !== item.english_title
          ? `${item.title} · ${item.site || "site"} #${extLabel}`
          : `${item.site || "site"} · #${extLabel}`;

      if (item.cover_src) {
        els.detailCoverImg.src = item.cover_src;
        els.detailCoverImg.classList.remove("hidden");
        els.detailCoverPlaceholder.classList.add("hidden");
      } else {
        els.detailCoverImg.removeAttribute("src");
        els.detailCoverImg.classList.add("hidden");
        els.detailCoverPlaceholder.classList.remove("hidden");
      }

      clearNode(els.detailMetaSummary);
      const metaLines = [
        `Site: ${item.site || "—"}`,
        `Pages: ${item.page_count ?? "—"}`,
        `Reads: ${item.read_count}`,
        `First read: ${formatDate(item.first_read_at)}`,
        `Last read: ${formatDate(item.last_read_at)}`,
      ];
      for (const line of metaLines) {
        const div = document.createElement("div");
        div.textContent = line;
        els.detailMetaSummary.appendChild(div);
      }

      renderDetailStars(item.rating);
      syncDetailFavorite(item.favorite);
      els.detailNotes.value = item.notes || "";
      renderDetailTaxonomy(item);

      clearNode(els.detailHistory);
      for (const ev of item.read_events || []) {
        const li = document.createElement("li");
        li.textContent = `${formatDate(ev.read_at)} (${ev.source})`;
        els.detailHistory.appendChild(li);
      }

      els.detailModal.showModal();
    } catch {
      showBanner("Failed to load entry details.");
    }
  }

  // Sites Manager
  async function loadSitesList() {
    if (!state.authenticated) return;
    clearNode(els.sitesList);
    try {
      const resp = await fetch("/api/sites", { credentials: "same-origin" });
      if (resp.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!resp.ok) throw new Error("Failed");
      const data = await resp.json();
      const sites = data.items || [];

      if (sites.length === 0) {
        const empty = document.createElement("p");
        empty.className = "save-msg";
        empty.textContent = "No sites configured yet.";
        els.sitesList.appendChild(empty);
        return;
      }

      for (const site of sites) {
        const row = document.createElement("div");
        row.className = "site-row";

        const info = document.createElement("div");
        info.className = "site-row-info";

        const title = document.createElement("div");
        title.className = "site-row-title";
        title.textContent = `${site.label} (${site.slug})`;

        const meta = document.createElement("div");
        meta.className = "site-row-meta";
        const coverList = (site.cover_hosts || []).join(", ") || "none";
        meta.textContent = `https://${site.site_host}${site.path_pattern} · adapter: ${site.adapter_type} · covers: ${coverList}`;

        info.appendChild(title);
        info.appendChild(meta);

        const actions = document.createElement("div");
        actions.className = "site-row-actions";

        const toggleBtn = document.createElement("button");
        toggleBtn.type = "button";
        toggleBtn.className = site.enabled ? "btn btn-accent" : "btn";
        toggleBtn.textContent = site.enabled ? "Enabled" : "Disabled";
        toggleBtn.addEventListener("click", async () => {
          try {
            const updated = await apiWrite(`/api/sites/${site.id}`, "PATCH", {
              enabled: !site.enabled,
            });
            if (!updated) return;
            els.siteFormMsg.textContent = `${updated.label} ${updated.enabled ? "enabled" : "disabled"}.`;
            loadSitesList();
          } catch (err) {
            els.siteFormMsg.textContent = err.message || "Update failed.";
          }
        });

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-danger";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
          if (delBtn.dataset.confirm !== "1") {
            delBtn.dataset.confirm = "1";
            delBtn.textContent = "Confirm?";
            return;
          }
          try {
            const res = await apiWrite(`/api/sites/${site.id}`, "DELETE");
            if (!res) return;
            els.siteFormMsg.textContent = `Deleted ${site.label}.`;
            loadSitesList();
          } catch (err) {
            els.siteFormMsg.textContent = err.message || "Delete failed.";
          }
        });

        actions.appendChild(toggleBtn);
        actions.appendChild(delBtn);
        row.appendChild(info);
        row.appendChild(actions);
        els.sitesList.appendChild(row);
      }
    } catch {
      const errMsg = document.createElement("p");
      errMsg.className = "save-msg";
      errMsg.textContent = "Could not load sites.";
      els.sitesList.appendChild(errMsg);
    }
  }

  function openSitesModal() {
    if (!state.authenticated) {
      openKeyModal("Unlock with your API key first to manage sites.");
      return;
    }
    els.siteFormMsg.textContent = "";
    loadSitesList();
    if (!els.sitesModal.open) {
      els.sitesModal.showModal();
    }
  }

  els.toggleBlurBtn.addEventListener("click", () => {
    state.blurEnabled = !state.blurEnabled;
    syncBlurUI();
  });

  els.toggleFacetsBtn.addEventListener("click", () => {
    const isHidden = els.facetsPanel.classList.toggle("hidden");
    els.toggleFacetsBtn.setAttribute("aria-expanded", String(!isHidden));
  });

  els.sitesBtn.addEventListener("click", openSitesModal);
  els.sitesCloseBtn.addEventListener("click", () => els.sitesModal.close());

  els.siteLabel.addEventListener("input", () => {
    if (slugManuallyEdited) return;
    els.siteSlug.value = els.siteLabel.value
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 49);
  });

  els.siteSlug.addEventListener("input", () => {
    slugManuallyEdited = Boolean(els.siteSlug.value.trim());
  });

  els.siteAddForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    els.siteFormMsg.textContent = "Saving...";

    const coverHosts = els.siteCoverHosts.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const adapterConfig = {};
    if (els.siteTitleSel.value.trim()) adapterConfig.title_selector = els.siteTitleSel.value.trim();
    if (els.siteTagsSel.value.trim()) adapterConfig.tags_selector = els.siteTagsSel.value.trim();
    if (els.siteAuthorsSel.value.trim()) adapterConfig.authors_selector = els.siteAuthorsSel.value.trim();
    if (els.siteCoverSel.value.trim()) adapterConfig.cover_selector = els.siteCoverSel.value.trim();
    if (els.siteAutologRegex.value.trim()) adapterConfig.auto_log_path_regex = els.siteAutologRegex.value.trim();
    if (els.siteIdRegex.value.trim()) adapterConfig.id_path_regex = els.siteIdRegex.value.trim();

    const payload = {
      label: els.siteLabel.value.trim(),
      slug: els.siteSlug.value.trim().toLowerCase(),
      site_host: els.siteHost.value.trim().toLowerCase(),
      path_pattern: els.sitePath.value.trim() || "/*",
      cover_hosts: coverHosts,
      referer: els.siteReferer.value.trim() || null,
      adapter_type: els.siteAdapter.value,
      adapter_config: adapterConfig,
      enabled: true,
    };

    try {
      const created = await apiWrite("/api/sites", "POST", payload);
      if (!created) {
        els.siteFormMsg.textContent = "";
        return;
      }
      els.siteAddForm.reset();
      els.sitePath.value = "/*";
      slugManuallyEdited = false;
      els.siteFormMsg.textContent = `Added ${created.label}. Now click Sync Sites in your extension popup.`;
      loadSitesList();
    } catch (err) {
      els.siteFormMsg.textContent = err.message || "Failed to add site.";
    }
  });

  els.apiKeyBtn.addEventListener("click", () => openKeyModal());

  els.searchForm.addEventListener("submit", (e) => {
    e.preventDefault();
    state.q = els.searchInput.value.trim();
    state.offset = 0;
    loadEntries();
  });

  els.sortSelect.addEventListener("change", () => {
    state.sort = els.sortSelect.value;
    state.offset = 0;
    loadEntries();
  });

  els.favFilterBtn.addEventListener("click", () => {
    state.favorite = !state.favorite;
    els.favFilterBtn.setAttribute("aria-pressed", String(state.favorite));
    state.offset = 0;
    loadEntries();
  });

  els.unratedFilterBtn.addEventListener("click", () => {
    state.unrated = !state.unrated;
    els.unratedFilterBtn.setAttribute("aria-pressed", String(state.unrated));
    state.offset = 0;
    loadEntries();
  });

  els.clearFiltersBtn.addEventListener("click", () => {
    state.q = "";
    state.site = "";
    state.tag = "";
    state.author = "";
    state.series = "";
    state.character = "";
    state.language = "";
    state.category = "";
    state.favorite = false;
    state.unrated = false;
    state.offset = 0;
    els.searchInput.value = "";
    els.favFilterBtn.setAttribute("aria-pressed", "false");
    els.unratedFilterBtn.setAttribute("aria-pressed", "false");
    loadEntries();
  });

  els.prevPageBtn.addEventListener("click", () => {
    state.offset = Math.max(0, state.offset - PAGE_SIZE);
    loadEntries();
  });

  els.nextPageBtn.addEventListener("click", () => {
    if (state.offset + PAGE_SIZE < state.total) {
      state.offset += PAGE_SIZE;
      loadEntries();
    }
  });

  els.detailCloseBtn.addEventListener("click", () => els.detailModal.close());

  els.detailPeekBtn.addEventListener("click", () => {
    els.detailCoverWrap.classList.toggle("unblurred");
  });

  els.detailFavBtn.addEventListener("click", async () => {
    if (!state.activeDetail) return;
    try {
      const updated = await apiWrite(`/api/entries/${state.activeDetail.id}`, "PATCH", {
        favorite: !state.activeDetail.favorite,
      });
      if (!updated) return;
      state.activeDetail.favorite = updated.favorite;
      syncDetailFavorite(updated.favorite);
      els.detailSaveMsg.textContent = updated.favorite ? "Added to favorites" : "Removed from favorites";
      loadEntries();
      loadFacets();
    } catch {
      els.detailSaveMsg.textContent = "Failed to update favorite.";
    }
  });

  els.saveNotesBtn.addEventListener("click", async () => {
    if (!state.activeDetail) return;
    try {
      const updated = await apiWrite(`/api/entries/${state.activeDetail.id}`, "PATCH", {
        notes: els.detailNotes.value,
      });
      if (!updated) return;
      state.activeDetail.notes = updated.notes;
      els.detailSaveMsg.textContent = "Notes saved";
    } catch {
      els.detailSaveMsg.textContent = "Failed to save notes.";
    }
  });

  els.deleteEntryBtn.addEventListener("click", async () => {
    if (!state.activeDetail) return;
    const id = state.activeDetail.id;
    if (state.pendingDeleteId !== id) {
      state.pendingDeleteId = id;
      els.deleteHint.textContent = "Click Delete Entry again to confirm.";
      return;
    }
    try {
      const res = await apiWrite(`/api/entries/${id}`, "DELETE");
      if (!res) return;
      els.detailModal.close();
      loadEntries();
      loadFacets();
    } catch {
      els.deleteHint.textContent = "Delete failed.";
    }
  });

  els.keyCloseBtn.addEventListener("click", () => els.keyModal.close());

  els.keyForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const val = els.keyInput.value.trim();
    if (val.length < 32) {
      els.keyStatus.textContent = "Key looks too short (expected >= 32 chars from .env).";
      return;
    }
    els.keyStatus.textContent = "Verifying...";
    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "boonmark",
        },
        body: JSON.stringify({ api_key: val }),
      });
      if (resp.status === 401) {
        els.keyStatus.textContent = "Invalid API key. Check .env.";
        return;
      }
      if (!resp.ok) {
        els.keyStatus.textContent = `Unlock failed (HTTP ${resp.status}).`;
        return;
      }
      els.keyInput.value = "";
      state.authenticated = true;
      updateAuthButton();
      showBanner("");
      els.keyModal.close();
      loadFacets();
      loadEntries();
    } catch {
      els.keyStatus.textContent = "Could not reach the local server.";
    }
  });

  els.keyClearBtn.addEventListener("click", async () => {
    try {
      await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-Requested-With": "boonmark" },
      });
    } catch {
      // Clear local UI state even if offline
    }
    clearProtectedUI("Signed out. Click Unlock to view your library.");
    els.keyStatus.textContent = "Signed out. Session cookie cleared.";
  });

  async function checkAuthAndInit() {
    try {
      window.localStorage.removeItem(LEGACY_STORAGE_KEY_API);
    } catch {
      // Ignore storage errors
    }
    syncBlurUI();
    updateAuthButton();
    try {
      const resp = await fetch("/api/auth/status", { credentials: "same-origin" });
      if (!resp.ok) {
        showBanner("Could not reach the local server.");
        return;
      }
      const data = await resp.json();
      if (data && data.authenticated) {
        state.authenticated = true;
        updateAuthButton();
        loadFacets();
        loadEntries();
      } else {
        clearProtectedUI();
        openKeyModal("Enter your API_KEY from .env to unlock.");
      }
    } catch {
      showBanner("Could not reach the local server. Make sure FastAPI and Postgres are running.");
    }
  }

  checkAuthAndInit();
})();
