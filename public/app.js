(() => {
  const TOKEN_KEY = "firn_admin_token";
  const MAX_UI_GC_ROUNDS = 2000;
  const maxHttpRetries = 5;
  const retryableStatuses = new Set([429, 503]);
  const armTimers = new WeakMap();
  const copyTimers = new WeakMap();
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => root.querySelectorAll(sel);
  const getToken = () => sessionStorage.getItem(TOKEN_KEY) || "";
  const errMsg = (e) => (e instanceof Error ? e.message : String(e));
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function syncAdminVisibility(root = document) {
    const unlocked = Boolean(getToken());
    for (const el of $$(".admin-only", root)) {
      el.hidden = !unlocked;
    }
  }

  function setAdminUi(unlocked) {
    syncAdminVisibility();
    const toggleBtn = $("#admin-toggle-btn");
    if (toggleBtn) {
      toggleBtn.hidden = unlocked;
      toggleBtn.setAttribute("aria-expanded", "false");
    }
    const loginForm = $("#admin-login-form");
    if (loginForm) {
      loginForm.hidden = true;
    }
    const activeControls = $("#admin-active-controls");
    if (activeControls) {
      activeControls.hidden = !unlocked;
    }
  }

  function showNotice(id, text, kind = "") {
    const el = $(`#${id}`);
    if (!el) {
      return;
    }
    el.hidden = !text;
    el.textContent = text;
    el.className = `notice${kind ? ` ${kind}` : ""}`;
  }

  function retryDelayMs(res, attempt) {
    const header = res.headers.get("retry-after")?.trim();
    if (header) {
      if (/^\d+(?:\.\d+)?$/.test(header)) {
        const seconds = Number(header);
        if (Number.isFinite(seconds) && seconds >= 0) {
          return Math.min(Math.ceil(seconds * 1000), 15_000);
        }
      }
      const dateMs = Date.parse(header) - Date.now();
      if (Number.isFinite(dateMs) && dateMs > 0) {
        return Math.min(dateMs, 15_000);
      }
    }

    return Math.min(200 * 2 ** attempt, 15_000);
  }

  async function adminFetch(url, method) {
    for (let attempt = 0; ; attempt += 1) {
      const token = getToken();
      if (!token) {
        throw new Error("Admin session locked");
      }
      const res = await fetch(url, {
        method,
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        return res.json();
      }
      if (!retryableStatuses.has(res.status) || attempt >= maxHttpRetries) {
        throw new Error(await res.text());
      }
      await res.body?.cancel();
      await sleep(retryDelayMs(res, attempt));
    }
  }

  function resetArm(btn, idleLabel) {
    clearTimeout(armTimers.get(btn));
    armTimers.delete(btn);
    btn.removeAttribute("data-armed");
    btn.textContent = idleLabel;
  }

  function armConfirm(btn, confirmLabel, idleLabel) {
    if (btn.getAttribute("data-armed") === "true") {
      clearTimeout(armTimers.get(btn));
      armTimers.delete(btn);

      return true;
    }
    clearTimeout(armTimers.get(btn));
    btn.setAttribute("data-armed", "true");
    btn.textContent = confirmLabel;
    armTimers.set(
      btn,
      setTimeout(() => {
        if (btn.isConnected && btn.getAttribute("data-armed") === "true") {
          resetArm(btn, idleLabel);
        }
      }, 4000),
    );

    return false;
  }

  // Copy buttons
  document.addEventListener("click", async (event) => {
    const btn = event.target.closest("[data-copy]");
    if (!btn) {
      return;
    }
    const idleLabel = btn.dataset.copyLabel || btn.textContent;
    btn.dataset.copyLabel = idleLabel;
    clearTimeout(copyTimers.get(btn));
    try {
      await navigator.clipboard.writeText(btn.getAttribute("data-copy") || "");
      btn.textContent =
        idleLabel === idleLabel.toLowerCase() ? "copied" : "Copied";
    } catch {
      btn.textContent =
        idleLabel === idleLabel.toLowerCase() ? "failed" : "Failed";
    }
    copyTimers.set(
      btn,
      setTimeout(() => {
        btn.textContent = idleLabel;
        copyTimers.delete(btn);
      }, 1200),
    );
  });

  // Snippet tabs
  const snippetCopyBtn = $("#snippet-copy-btn");
  const tabButtons = [...$$(".tab-btn")];
  function activateTab(btn, shouldFocus = false) {
    const target = btn.getAttribute("data-tab");
    for (const other of tabButtons) {
      const selected = other === btn;
      other.setAttribute("aria-selected", String(selected));
      other.tabIndex = selected ? 0 : -1;
    }
    for (const panel of $$("[data-panel]")) {
      const active = panel.getAttribute("data-panel") === target;
      panel.hidden = !active;
      const pre = $("pre", panel);
      if (active && snippetCopyBtn && pre) {
        snippetCopyBtn.setAttribute("data-copy", pre.textContent || "");
      }
    }
    if (shouldFocus) {
      btn.focus();
    }
  }
  for (const [idx, btn] of tabButtons.entries()) {
    btn.addEventListener("click", () => activateTab(btn));
    btn.addEventListener("keydown", (event) => {
      let nextIdx = -1;
      if (event.key === "ArrowRight") {
        nextIdx = (idx + 1) % tabButtons.length;
      } else if (event.key === "ArrowLeft") {
        nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
      } else if (event.key === "Home") {
        nextIdx = 0;
      } else if (event.key === "End") {
        nextIdx = tabButtons.length - 1;
      }
      if (nextIdx !== -1) {
        event.preventDefault();
        activateTab(tabButtons[nextIdx], true);
      }
    });
  }

  // Live store paths filter & sort
  const searchInput = $("#filter-q");
  const ownerSelect = $("#filter-owner");
  const scopeSelect = $("#filter-scope");
  const limitSelect = $("#filter-limit");
  const deleteMatchingBtn = $("#delete-matching-btn");
  const sortButtons = $$(".sort-btn[data-sort]");
  const pathsBody = $("#paths-body");
  const pathsStatus = $("#paths-status");

  let currentSort = "accessed";
  let filterTimer = null;
  let activeController = null;
  let overviewController = null;

  function buildFilterParams() {
    const params = new URLSearchParams();
    if (searchInput.value.trim()) {
      params.set("q", searchInput.value.trim());
    }
    if (ownerSelect.value) {
      params.set("owner", ownerSelect.value);
    }
    if (scopeSelect.value) {
      params.set("scope", scopeSelect.value);
    }

    return params;
  }

  function disarmDeleteMatching() {
    if (deleteMatchingBtn?.getAttribute("data-armed") === "true") {
      resetArm(deleteMatchingBtn, "Delete matching");
    }
  }

  function syncDeleteMatchingState() {
    if (!deleteMatchingBtn) {
      return;
    }
    const hasFilter = Boolean(
      searchInput.value.trim() || ownerSelect.value || scopeSelect.value,
    );
    deleteMatchingBtn.disabled = !hasFilter;
    if (!hasFilter) {
      disarmDeleteMatching();
    }
  }

  function parseHtmlFragment(html) {
    const template = document.createElement("template");
    template.innerHTML = html;

    return template.content;
  }

  async function refreshOverview() {
    overviewController?.abort();
    const controller = new AbortController();
    overviewController = controller;

    try {
      const res = await fetch("/api/v1/public/overview", {
        cache: "no-store",
        signal: controller.signal,
      });
      if (
        !res.ok ||
        !(res.headers.get("content-type") || "").includes("application/json")
      ) {
        return false;
      }
      const data = await res.json();
      if (controller.signal.aborted) {
        return false;
      }
      for (const [selector, html] of [
        [".summary-line", data.summary_html],
        ['section[aria-labelledby="prs-heading"]', data.prs_html],
        ['section[aria-labelledby="owners-heading"]', data.owners_html],
      ]) {
        const cur = $(selector);
        const next = parseHtmlFragment(html).firstElementChild;
        if (cur && next) {
          cur.replaceWith(next);
        }
      }
      syncAdminVisibility();
      if (scopeSelect && typeof data.scopes_html === "string") {
        const selected = scopeSelect.value;
        scopeSelect.replaceChildren(
          ...parseHtmlFragment(data.scopes_html).children,
        );
        scopeSelect.value = selected;
        if (scopeSelect.value !== selected) {
          scopeSelect.value = "";
          disarmDeleteMatching();
          syncDeleteMatchingState();

          return true;
        }
        syncDeleteMatchingState();
      }
    } catch (error) {
      if (error?.name === "AbortError") {
        return false;
      }
      // Ignore transient refresh failures; primary action already succeeded
    }

    return false;
  }

  async function refreshAfterMutation() {
    const [, scopeCleared] = await Promise.all([
      refreshPaths(),
      refreshOverview(),
    ]);
    if (scopeCleared) {
      await refreshPaths();
    }
  }

  async function refreshPaths() {
    clearTimeout(filterTimer);
    activeController?.abort();
    const controller = new AbortController();
    activeController = controller;

    const params = buildFilterParams();
    if (limitSelect.value) {
      params.set("limit", limitSelect.value);
    }
    params.set("sort", currentSort);

    pathsStatus.textContent = "loading…";
    showNotice("paths-error", "");

    try {
      const res = await fetch(`/api/v1/public/paths?${params}`, {
        headers: { Accept: "text/html" },
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`Failed to load paths (${res.status})`);
      }
      if (!(res.headers.get("content-type") || "").includes("text/html")) {
        throw new Error("Unexpected non-HTML response while loading paths");
      }
      const html = await res.text();
      if (controller.signal.aborted) {
        return;
      }
      pathsBody.innerHTML = html;
      syncAdminVisibility(pathsBody);
      pathsStatus.textContent = `${res.headers.get("X-Firn-Count") ?? 0} shown`;
    } catch (error) {
      if (controller.signal.aborted || error?.name === "AbortError") {
        return;
      }
      pathsStatus.textContent = "";
      showNotice("paths-error", errMsg(error), "error");
    }
  }

  searchInput.addEventListener("input", () => {
    disarmDeleteMatching();
    syncDeleteMatchingState();
    clearTimeout(filterTimer);
    filterTimer = setTimeout(refreshPaths, 180);
  });
  for (const el of [ownerSelect, scopeSelect, limitSelect]) {
    el.addEventListener("change", () => {
      if (el !== limitSelect) {
        disarmDeleteMatching();
      }
      syncDeleteMatchingState();
      refreshPaths();
    });
  }
  syncDeleteMatchingState();

  deleteMatchingBtn?.addEventListener("click", async () => {
    if (
      !armConfirm(deleteMatchingBtn, "Confirm delete?", "Delete matching") ||
      !getToken()
    ) {
      return;
    }
    deleteMatchingBtn.disabled = true;
    deleteMatchingBtn.removeAttribute("data-armed");
    deleteMatchingBtn.textContent = "Deleting…";
    try {
      const data = await adminFetch(
        `/api/v1/admin/paths?${buildFilterParams()}`,
        "DELETE",
      );
      showNotice(
        "admin-notice",
        `Removed ${data.removed} store paths. Run GC to delete unreferenced GHCR blobs.`,
        "ok",
      );
      await refreshAfterMutation();
    } catch (error) {
      showNotice("admin-notice", errMsg(error), "error");
    } finally {
      deleteMatchingBtn.textContent = "Delete matching";
      syncDeleteMatchingState();
    }
  });

  for (const btn of sortButtons) {
    btn.addEventListener("click", () => {
      const next = btn.getAttribute("data-sort");
      if (!next || next === currentSort) {
        return;
      }
      currentSort = next;
      for (const other of sortButtons) {
        const active = other.getAttribute("data-sort") === currentSort;
        other.classList.toggle("active", active);
        other
          .closest("th")
          ?.setAttribute("aria-sort", active ? "descending" : "none");
      }
      refreshPaths();
    });
  }

  async function runRowDelete(btn, url, onSuccess) {
    if (!armConfirm(btn, "confirm?", "remove") || !getToken()) {
      return;
    }
    btn.disabled = true;
    try {
      await onSuccess(await adminFetch(url, "DELETE"));
    } catch (error) {
      btn.disabled = false;
      resetArm(btn, "remove");
      showNotice("admin-notice", errMsg(error), "error");
    }
  }

  // Row-level admin delete (paths & PR overlays)
  document.addEventListener("click", async (event) => {
    const pathBtn = event.target.closest("[data-delete-path]");
    if (pathBtn) {
      const raw = pathBtn.getAttribute("data-delete-path") || "";
      const sep = raw.indexOf("\t");
      const params = new URLSearchParams({
        scope: raw.slice(0, sep),
        hash: raw.slice(sep + 1),
      });
      await runRowDelete(pathBtn, `/api/v1/admin/paths?${params}`, (data) => {
        pathBtn.closest("tr")?.remove();
        const remaining = pathsBody.querySelectorAll(
          "tr:not(:has(.empty-cell))",
        ).length;
        showNotice(
          "admin-notice",
          `Removed ${data.removed} store path. Run GC to delete unreferenced GHCR blobs.`,
          "ok",
        );
        if (remaining === 0) {
          refreshAfterMutation();
        } else {
          pathsStatus.textContent = `${remaining} shown`;
          refreshOverview();
        }
      });

      return;
    }

    const prBtn = event.target.closest("[data-delete-pr]");
    if (prBtn) {
      const target = prBtn.getAttribute("data-delete-pr");
      await runRowDelete(prBtn, `/api/v1/admin/prs/${target}`, async (data) => {
        showNotice(
          "admin-notice",
          `Removed PR overlay ${target} (${data.removed} paths deleted)`,
          "ok",
        );
        await refreshAfterMutation();
      });
    }
  });

  // Admin drawer toggle / unlock / lock
  const toggleBtn = $("#admin-toggle-btn");
  const loginForm = $("#admin-login-form");
  const tokenInput = $("#admin-token-input");

  if (toggleBtn && loginForm) {
    toggleBtn.addEventListener("click", () => {
      const opening = loginForm.hidden;
      loginForm.hidden = !opening;
      toggleBtn.setAttribute("aria-expanded", String(opening));
      if (opening) {
        tokenInput?.focus();
      }
    });
  }

  if (loginForm && tokenInput) {
    loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const token = tokenInput.value.trim();
      if (!token) {
        return;
      }
      const submitBtn = $('button[type="submit"]', loginForm);
      if (submitBtn) {
        submitBtn.disabled = true;
      }
      showNotice("admin-notice", "");
      try {
        const res = await fetch("/api/v1/admin/status", {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok) {
          const message =
            res.status === 401 || res.status === 403
              ? `Invalid admin token (${res.status})`
              : `Admin unlock failed (${res.status})`;
          showNotice("admin-notice", message, "error");

          return;
        }
        sessionStorage.setItem(TOKEN_KEY, token);
        tokenInput.value = "";
        setAdminUi(true);
      } catch (error) {
        showNotice("admin-notice", errMsg(error), "error");
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
        }
      }
    });
  }

  $("#admin-lock-btn")?.addEventListener("click", () => {
    sessionStorage.removeItem(TOKEN_KEY);
    setAdminUi(false);
    showNotice("admin-notice", "");
  });

  // Admin GC buttons
  const dryRunBtn = $("#gc-dry-run-btn");
  const gcBtn = $("#gc-run-btn");

  async function triggerGc(dryRun) {
    if (!getToken()) {
      return;
    }
    function setGcDisabled(disabled) {
      for (const btn of [dryRunBtn, gcBtn]) {
        if (btn) {
          btn.disabled = disabled;
        }
      }
    }
    setGcDisabled(true);
    showNotice("admin-notice", dryRun ? "Running dry-run GC…" : "Running GC…");

    try {
      const totals = {
        pr_paths_removed: 0,
        main_paths_removed: 0,
        blobs_deleted: 0,
        blobs_blocked: 0,
        blobs_skipped: 0,
        blob_errors: 0,
        last_error: "",
      };
      const url = dryRun ? "/api/v1/admin/gc?dry_run=true" : "/api/v1/admin/gc";
      let rounds = 0;
      let hitCap = false;
      let lastOverviewAt = Date.now();

      while (rounds < MAX_UI_GC_ROUNDS) {
        if (!getToken()) {
          return;
        }
        rounds += 1;
        const step = await adminFetch(url, "POST");
        totals.pr_paths_removed += step.pr_paths_removed;
        totals.main_paths_removed += step.main_paths_removed;
        totals.blobs_deleted += step.blobs_deleted;
        totals.blobs_blocked += step.blobs_blocked;
        totals.blobs_skipped = step.blobs_skipped;
        totals.blob_errors += step.blob_errors;
        if (step.last_error) {
          totals.last_error = step.last_error;
        }

        const dataChanged =
          step.blobs_deleted > 0 ||
          step.blobs_blocked > 0 ||
          step.pr_paths_removed > 0 ||
          step.main_paths_removed > 0;
        const madeProgress = dataChanged || Boolean(step.scan_progressed);
        if (dryRun || step.blobs_skipped === 0 || !madeProgress) {
          break;
        }
        if (rounds >= MAX_UI_GC_ROUNDS) {
          hitCap = true;

          break;
        }

        if (!getToken()) {
          return;
        }
        showNotice(
          "admin-notice",
          `Running GC (round ${rounds + 1})… ${totals.blobs_deleted} blobs deleted${totals.blob_errors > 0 ? `, ${totals.blob_errors} errors` : ""}`,
        );
        if (dataChanged && Date.now() - lastOverviewAt >= 3000) {
          lastOverviewAt = Date.now();
          await refreshOverview();
        }
      }

      if (!getToken()) {
        return;
      }
      const prefix = dryRun
        ? "Dry-run GC"
        : hitCap
          ? `GC paused after ${rounds} rounds (more blobs remain)`
          : `GC complete${rounds > 1 ? ` (${rounds} rounds)` : ""}`;
      showNotice(
        "admin-notice",
        `${prefix}: pr_removed=${totals.pr_paths_removed}, main_removed=${totals.main_paths_removed}, blobs_deleted=${totals.blobs_deleted}, blocked=${totals.blobs_blocked}, skipped=${totals.blobs_skipped}, errors=${totals.blob_errors}${totals.last_error ? ` — ${totals.last_error}` : ""}`,
        hitCap || totals.blob_errors > 0 ? "error" : "ok",
      );
      if (!dryRun) {
        await refreshAfterMutation();
      }
    } catch (error) {
      if (getToken()) {
        showNotice("admin-notice", errMsg(error), "error");
      }
    } finally {
      setGcDisabled(false);
    }
  }

  dryRunBtn?.addEventListener("click", () => triggerGc(true));
  gcBtn?.addEventListener("click", () => triggerGc(false));

  if (getToken()) {
    setAdminUi(true);
  }
})();
