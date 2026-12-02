/* ============================================================================
   FU-LostPass — Frontend Application (Vanilla JS, Zero External Libraries)

   Security notes:
     - NEVER stores passwords, passphrases, or decrypted entries in
       localStorage, sessionStorage, or cookies.
     - Sends the per-launch `X-CSRF-Token` header on every `/api/*` call.
     - Clears all form inputs and in-memory state when locking or quitting.

   Table of Contents:
     SECTION 1: APPLICATION STATE & DOM HELPERS
     SECTION 2: AUTHENTICATED API CLIENT
     SECTION 3: VIEW ROUTING & TOASTS
     SECTION 4: GUIDED SETUP WIZARD (KEYPAIR + SYMMETRIC)
     SECTION 5: SYMMETRIC UNLOCK & LOCK / QUIT FLOWS
     SECTION 6: VAULT LIST, SEARCH & GREP (REGEX) FILTER
     SECTION 7: ENTRY VIEWER / EDITOR (READ, SAVE, DELETE, COPY)
     SECTION 8: PASSWORD GENERATOR MODAL
     SECTION 9: GIT SSH BACKUP MODAL
     SECTION 10: EVENT WIRING & BOOTSTRAP
   ============================================================================ */

"use strict";

// ============================================================================
// SECTION 1: APPLICATION STATE & DOM HELPERS
// ============================================================================

const state = {
  csrfToken: "",
  configured: false,
  config: null,
  gpg: null,
  unlocked: false,
  minPassphraseLength: 10,
  entries: [],
  // Currently open entry in the right-hand editor (null when creating new).
  activeEntry: null, // { site_slug, account_slug, created_at }
  editorOpen: false,
};

const $ = (id) => document.getElementById(id);

let toastTimer = null;

function showToast(message) {
  const el = $("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2600);
}

function showBanner(elId, message) {
  const el = $(elId);
  if (!message) {
    el.textContent = "";
    el.classList.add("hidden");
  } else {
    el.textContent = message;
    el.classList.remove("hidden");
  }
}

// ============================================================================
// SECTION 2: AUTHENTICATED API CLIENT
// ============================================================================

async function apiGet(path) {
  const res = await fetch(path, {
    method: "GET",
    credentials: "same-origin",
    headers: state.csrfToken ? { "X-CSRF-Token": state.csrfToken } : {},
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

async function apiPost(path, payload = {}) {
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": state.csrfToken,
    },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

// ============================================================================
// SECTION 3: VIEW ROUTING & TOASTS
// ============================================================================

const ALL_VIEWS = ["viewAuthError", "viewSetup", "viewUnlock", "viewVault", "viewShutdown"];

function showView(viewId) {
  for (const id of ALL_VIEWS) {
    $(id).classList.toggle("hidden", id !== viewId);
  }
  updateTopbar();
}

function updateTopbar() {
  const inVault = !$("viewVault").classList.contains("hidden");
  const isStopped = !$("viewShutdown").classList.contains("hidden");
  const isAuthed = $("viewAuthError").classList.contains("hidden") && !isStopped;

  $("btnNewEntry").disabled = !inVault;
  $("btnOpenGen").disabled = !isAuthed;
  $("btnOpenGit").disabled = !inVault;
  $("btnOpenSetup").disabled = !isAuthed;
  $("btnLock").disabled = !inVault;
  $("btnQuit").disabled = !isAuthed;

  const badge = $("modeBadge");
  if (isStopped) {
    badge.textContent = "Server stopped";
  } else if (!state.configured) {
    badge.textContent = "First-run setup";
  } else if (state.config.mode === "keypair") {
    badge.textContent = `GPG Keypair • ${state.config.gpg_uid || state.config.gpg_recipient}`;
  } else {
    badge.textContent = state.unlocked ? "AES-256 Passphrase (Unlocked)" : "AES-256 Passphrase (Locked)";
  }
}

// ============================================================================
// SECTION 4: GUIDED SETUP WIZARD (KEYPAIR + SYMMETRIC)
// ============================================================================

function getSelectedSetupMode() {
  const checked = document.querySelector('input[name="setupMode"]:checked');
  return checked ? checked.value : "keypair";
}

function syncSetupModeUI() {
  const mode = getSelectedSetupMode();
  $("cardModeKeypair").classList.toggle("selected", mode === "keypair");
  $("cardModeSymmetric").classList.toggle("selected", mode === "symmetric");
  $("panelSetupKeypair").classList.toggle("hidden", mode !== "keypair");
  $("panelSetupSymmetric").classList.toggle("hidden", mode !== "symmetric");
  showBanner("setupError", "");
}

async function loadGpgKeysIntoSelect() {
  const select = $("gpgKeySelect");
  select.innerHTML = "";
  try {
    const res = await apiGet("/api/gpg/keys");
    const keys = res.keys || [];
    if (keys.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "No GPG secret keys found yet — open the walkthrough below";
      select.appendChild(opt);
      $("gpgHelpDetails").open = true;
      return;
    }

    for (const k of keys) {
      const opt = document.createElement("option");
      opt.value = k.fingerprint;
      opt.dataset.uid = k.uid || k.key_id;
      const shortFpr = k.fingerprint.slice(-16);
      opt.textContent = `${k.uid || "(unnamed key)"}  [${shortFpr}]`;
      if (state.config && state.config.gpg_recipient === k.fingerprint) {
        opt.selected = true;
      }
      select.appendChild(opt);
    }
  } catch (err) {
    showBanner("setupError", err.message);
  }
}

async function openSetupView(allowCancel = false) {
  $("btnCancelSetup").classList.toggle("hidden", !allowCancel);
  showBanner("setupError", "");

  const gpgBox = $("gpgStatusBox");
  if (state.gpg && state.gpg.installed) {
    gpgBox.textContent = `Detected ${state.gpg.version} at ${state.gpg.path}`;
  } else {
    gpgBox.textContent = "Warning: gpg was not found on PATH. Install GnuPG before continuing.";
  }

  // Pre-select current mode if already configured, else default to recommended keypair.
  const defaultMode = state.config ? state.config.mode : "keypair";
  const radio = document.querySelector(`input[name="setupMode"][value="${defaultMode}"]`);
  if (radio) radio.checked = true;
  syncSetupModeUI();

  $("symSetupPass").value = "";
  $("symSetupPassConfirm").value = "";
  $("symStrengthHint").textContent = "";

  showView("viewSetup");
  await loadGpgKeysIntoSelect();
}

async function handleSaveSetup() {
  showBanner("setupError", "");
  const mode = getSelectedSetupMode();

  try {
    if (mode === "keypair") {
      const manual = $("gpgManualRecipient").value.trim();
      const select = $("gpgKeySelect");
      const selectedOpt = select.options[select.selectedIndex];
      const recipient = manual || (select.value || "").trim();
      const uid = manual ? manual : (selectedOpt?.dataset?.uid || recipient);

      if (!recipient) {
        showBanner("setupError", "Please create or select a GPG key first (or switch to Symmetric Passphrase mode).");
        return;
      }

      const res = await apiPost("/api/setup", {
        mode: "keypair",
        gpg_recipient: recipient,
        gpg_uid: uid,
      });
      state.configured = true;
      state.config = res.config;
      state.unlocked = true;
      showToast("GPG Keypair configured and verified!");
    } else {
      const p1 = $("symSetupPass").value;
      const p2 = $("symSetupPassConfirm").value;
      if (p1.length < state.minPassphraseLength) {
        showBanner("setupError", `Passphrase must be at least ${state.minPassphraseLength} characters.`);
        return;
      }
      if (p1 !== p2) {
        showBanner("setupError", "Passphrases do not match.");
        return;
      }

      const res = await apiPost("/api/setup", {
        mode: "symmetric",
        passphrase: p1,
      });
      state.configured = true;
      state.config = res.config;
      state.unlocked = true;
      $("symSetupPass").value = "";
      $("symSetupPassConfirm").value = "";
      showToast("Symmetric AES-256 mode configured and unlocked!");
    }

    showView("viewVault");
    await refreshEntryList();
  } catch (err) {
    showBanner("setupError", err.message);
  }
}

// ============================================================================
// SECTION 5: SYMMETRIC UNLOCK & LOCK / QUIT FLOWS
// ============================================================================

async function handleUnlockSubmit(event) {
  event.preventDefault();
  showBanner("unlockError", "");
  const pass = $("unlockPass").value;
  try {
    await apiPost("/api/unlock", { passphrase: pass });
    $("unlockPass").value = "";
    state.unlocked = true;
    showView("viewVault");
    await refreshEntryList();
    showToast("Vault unlocked");
  } catch (err) {
    showBanner("unlockError", err.message);
  }
}

function wipeEditorFields() {
  state.activeEntry = null;
  state.editorOpen = false;
  $("entryForm").reset();
  $("fieldPassword").type = "password";
  $("btnTogglePass").textContent = "Show";
  $("entryForm").classList.add("hidden");
  $("emptyState").classList.remove("hidden");
  showBanner("editorError", "");
}

async function handleLockVault() {
  wipeEditorFields();
  try {
    await apiPost("/api/lock");
  } catch (_) {
    // Ignore errors during lock
  }
  state.unlocked = false;

  if (state.config && state.config.mode === "symmetric") {
    showView("viewUnlock");
    $("unlockPass").focus();
    showToast("Vault locked — passphrase wiped from memory");
  } else {
    showToast("GPG agent reloaded — cached passphrase cleared");
    updateTopbar();
  }
}

async function handleQuitServer() {
  if (!confirm("Lock vault, stop the local FU-LostPass server, and release the port?")) {
    return;
  }
  wipeEditorFields();
  closeAllModals();
  try {
    await apiPost("/api/shutdown");
  } catch (_) {
    // Server may close connection immediately after sending response.
  }
  state.unlocked = false;
  showView("viewShutdown");
}

// ============================================================================
// SECTION 6: VAULT LIST, SEARCH & GREP (REGEX) FILTER
// ============================================================================

let searchDebounce = null;

async function refreshEntryList() {
  const query = $("searchInput").value;
  const useRegex = $("searchRegex").checked;
  const qs = new URLSearchParams({ q: query, regex: useRegex ? "1" : "0" });

  try {
    const res = await apiGet(`/api/entries?${qs.toString()}`);
    showBanner("searchRegexError", res.regex_error || "");
    state.entries = res.entries || [];
    renderEntryList();
  } catch (err) {
    showBanner("searchRegexError", err.message);
  }
}

function renderEntryList() {
  const container = $("entryList");
  container.innerHTML = "";

  const total = state.entries.length;
  $("searchMeta").textContent = `${total} encrypted ${total === 1 ? "entry" : "entries"}`;

  if (total === 0) {
    const empty = document.createElement("p");
    empty.className = "muted small";
    empty.style.padding = "8px";
    empty.textContent = $("searchInput").value.trim()
      ? "No matching sites or accounts."
      : "Vault is empty. Click '+ New Entry' to add your first login.";
    container.appendChild(empty);
    return;
  }

  // Group entries by their site folder (`vault/<site>/`).
  const grouped = new Map();
  for (const item of state.entries) {
    if (!grouped.has(item.site_slug)) {
      grouped.set(item.site_slug, []);
    }
    grouped.get(item.site_slug).push(item);
  }

  for (const [siteSlug, items] of grouped.entries()) {
    const groupEl = document.createElement("div");
    groupEl.className = "site-group";

    const headerEl = document.createElement("div");
    headerEl.className = "site-group-header";
    headerEl.textContent = `${siteSlug}/`;
    groupEl.appendChild(headerEl);

    for (const item of items) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "entry-item";
      if (
        state.activeEntry &&
        state.activeEntry.site_slug === item.site_slug &&
        state.activeEntry.account_slug === item.account_slug
      ) {
        btn.classList.add("active");
      }

      const nameSpan = document.createElement("span");
      nameSpan.className = "acct-name";
      nameSpan.textContent = item.account_slug;

      const extSpan = document.createElement("span");
      extSpan.className = "acct-ext";
      extSpan.textContent = ".gpg";

      btn.appendChild(nameSpan);
      btn.appendChild(extSpan);
      btn.addEventListener("click", () => openExistingEntry(item.site_slug, item.account_slug));
      groupEl.appendChild(btn);
    }

    container.appendChild(groupEl);
  }
}

// ============================================================================
// SECTION 7: ENTRY VIEWER / EDITOR (READ, SAVE, DELETE, COPY)
// ============================================================================

function openNewEntry() {
  state.activeEntry = null;
  state.editorOpen = true;
  $("entryForm").reset();
  $("fieldPassword").type = "password";
  $("btnTogglePass").textContent = "Show";
  $("editorHeading").textContent = "New Entry";
  $("editorPath").textContent = "vault/<site>/<account>.gpg";
  $("editorTimestamps").textContent = "";
  $("btnDeleteEntry").classList.add("hidden");
  showBanner("editorError", "");

  $("emptyState").classList.add("hidden");
  $("entryForm").classList.remove("hidden");
  renderEntryList();
  $("fieldSite").focus();
}

async function openExistingEntry(siteSlug, accountSlug) {
  showBanner("editorError", "");
  try {
    const res = await apiPost("/api/entry/read", {
      site_slug: siteSlug,
      account_slug: accountSlug,
    });
    const entry = res.entry || {};
    state.activeEntry = {
      site_slug: res.site_slug,
      account_slug: res.account_slug,
      created_at: entry.created_at || "",
    };
    state.editorOpen = true;

    $("editorHeading").textContent = `${entry.site || res.site_slug} (${entry.account || res.account_slug})`;
    $("editorPath").textContent = res.rel_path;
    $("fieldSite").value = entry.site || res.site_slug;
    $("fieldAccount").value = entry.account || res.account_slug;
    $("fieldUrl").value = entry.url || "";
    $("fieldEmail").value = entry.email || "";
    $("fieldUsername").value = entry.username || "";
    $("fieldPassword").value = entry.password || "";
    $("fieldPassword").type = "password";
    $("btnTogglePass").textContent = "Show";
    $("fieldNotes").value = entry.notes || "";
    $("editorTimestamps").textContent = entry.updated_at
      ? `Last encrypted: ${entry.updated_at}`
      : "";
    $("btnDeleteEntry").classList.remove("hidden");

    $("emptyState").classList.add("hidden");
    $("entryForm").classList.remove("hidden");
    renderEntryList();
  } catch (err) {
    showToast(err.message);
    showBanner("editorError", err.message);
  }
}

async function handleSaveEntry(event) {
  event.preventDefault();
  showBanner("editorError", "");

  const entry = {
    site: $("fieldSite").value.trim(),
    account: $("fieldAccount").value.trim(),
    url: $("fieldUrl").value.trim(),
    email: $("fieldEmail").value.trim(),
    username: $("fieldUsername").value.trim(),
    password: $("fieldPassword").value,
    notes: $("fieldNotes").value,
    created_at: state.activeEntry?.created_at || "",
  };

  if (!entry.site) {
    showBanner("editorError", "Site Name is required.");
    return;
  }

  try {
    const res = await apiPost("/api/entry/save", {
      entry,
      previous_site_slug: state.activeEntry?.site_slug || null,
      previous_account_slug: state.activeEntry?.account_slug || null,
    });

    state.activeEntry = {
      site_slug: res.site_slug,
      account_slug: res.account_slug,
      created_at: res.entry.created_at,
    };
    $("editorHeading").textContent = `${res.entry.site} (${res.entry.account})`;
    $("editorPath").textContent = res.rel_path;
    $("editorTimestamps").textContent = `Last encrypted: ${res.entry.updated_at}`;
    $("btnDeleteEntry").classList.remove("hidden");

    await refreshEntryList();
    showToast(`Encrypted & saved to ${res.rel_path}`);
  } catch (err) {
    showBanner("editorError", err.message);
  }
}

async function handleDeleteEntry() {
  if (!state.activeEntry) return;
  const target = `vault/${state.activeEntry.site_slug}/${state.activeEntry.account_slug}.gpg`;
  if (!confirm(`Permanently delete ${target}?`)) return;

  try {
    await apiPost("/api/entry/delete", {
      site_slug: state.activeEntry.site_slug,
      account_slug: state.activeEntry.account_slug,
    });
    wipeEditorFields();
    await refreshEntryList();
    showToast(`Deleted ${target}`);
  } catch (err) {
    showBanner("editorError", err.message);
  }
}

// Clipboard hygiene: a copied password should not sit in the clipboard (and any
// clipboard manager) after you walk away. We re-read before clearing so a value
// you copied afterwards is never clobbered. If the browser refuses clipboard
// reads, we leave it alone rather than risk trashing something else.
const CLIPBOARD_CLEAR_MS = 25000;
let clipboardClearTimer = null;

function scheduleClipboardClear(text) {
  if (clipboardClearTimer) {
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = null;
  }
  clipboardClearTimer = setTimeout(async () => {
    clipboardClearTimer = null;
    try {
      const current = await navigator.clipboard.readText();
      if (current === text) {
        await navigator.clipboard.writeText("");
        showToast("Clipboard cleared");
      }
    } catch (_) {
      // readText needs permission/focus — silently skip rather than overwrite.
    }
  }, CLIPBOARD_CLEAR_MS);
}

async function copyText(text, label = "Value") {
  if (!text) {
    showToast(`Nothing to copy`);
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    scheduleClipboardClear(text);
    showToast(`${label} copied to clipboard`);
  } catch (_) {
    // Fallback if clipboard API is restricted
    const tmp = document.createElement("textarea");
    tmp.value = text;
    document.body.appendChild(tmp);
    tmp.select();
    document.execCommand("copy");
    tmp.remove();
    scheduleClipboardClear(text);
    showToast(`${label} copied`);
  }
}

// ============================================================================
// SECTION 8: PASSWORD GENERATOR MODAL
// ============================================================================

async function runPasswordGenerator() {
  const payload = {
    length: parseInt($("genLength").value, 10) || 20,
    upper: $("genUpper").checked,
    lower: $("genLower").checked,
    digits: $("genDigits").checked,
    symbols: $("genSymbols").checked,
    exclude_ambiguous: $("genNoAmbiguous").checked,
  };
  try {
    const res = await apiPost("/api/generate", payload);
    $("genOutput").value = res.password;
    $("genEntropy").textContent = `${res.length} chars • ~${res.entropy_bits} bits of entropy (Python secrets CSPRNG)`;
  } catch (err) {
    showToast(err.message);
  }
}

async function openGeneratorModal() {
  $("btnGenApply").classList.toggle("hidden", !state.editorOpen);
  $("modalGenerator").classList.remove("hidden");
  await runPasswordGenerator();
}

// ============================================================================
// SECTION 9: GIT SSH BACKUP MODAL
// ============================================================================

async function loadGitStatus() {
  const box = $("gitStatusDetails");
  showBanner("gitError", "");
  box.textContent = "Checking git status…";

  try {
    const info = await apiGet("/api/git/status");
    if (!info.git_installed) {
      box.textContent = "git is not installed on this system.";
      $("btnGitBackup").disabled = true;
      return;
    }
    if (!info.is_repo) {
      box.textContent = "This folder is not a git repository yet.";
      $("btnGitBackup").disabled = true;
      return;
    }

    $("btnGitBackup").disabled = false;
    const remoteLine = info.remote_url
      ? `Remote (origin): ${info.remote_url} ${info.is_ssh ? "(SSH)" : "(non-SSH)"}`
      : "Remote (origin): Not configured yet (backup will commit locally only)";
    const changesLine =
      info.vault_change_count > 0
        ? `Pending encrypted vault changes: ${info.vault_change_count} file(s)`
        : "Pending encrypted vault changes: Clean (up to date)";

    box.textContent = `Branch: ${info.branch}\n${remoteLine}\n${changesLine}`;
    box.style.whiteSpace = "pre-line";
  } catch (err) {
    showBanner("gitError", err.message);
  }
}

async function openGitModal() {
  $("gitLogOutput").classList.add("hidden");
  $("gitLogOutput").textContent = "";
  $("gitCommitMsg").value = "";
  $("modalGit").classList.remove("hidden");
  await loadGitStatus();
}

async function handleRunGitBackup() {
  showBanner("gitError", "");
  const btn = $("btnGitBackup");
  btn.disabled = true;
  btn.textContent = "Backing up…";

  try {
    const res = await apiPost("/api/git/backup", {
      message: $("gitCommitMsg").value.trim(),
    });
    $("gitLogOutput").textContent = res.log || "Backup finished.";
    $("gitLogOutput").classList.remove("hidden");
    showToast(res.pushed ? "Vault committed & pushed!" : "Vault committed locally!");
    await loadGitStatus();
  } catch (err) {
    showBanner("gitError", err.message);
    if (err.data?.log) {
      $("gitLogOutput").textContent = err.data.log;
      $("gitLogOutput").classList.remove("hidden");
    }
  } finally {
    btn.disabled = false;
    btn.textContent = "Commit & Push Vault";
  }
}

function closeAllModals() {
  $("modalGenerator").classList.add("hidden");
  $("modalGit").classList.add("hidden");
}

// ============================================================================
// SECTION 10: EVENT WIRING & BOOTSTRAP
// ============================================================================

function bindEvents() {
  // Top bar buttons
  $("btnNewEntry").addEventListener("click", openNewEntry);
  $("btnOpenGen").addEventListener("click", openGeneratorModal);
  $("btnOpenGit").addEventListener("click", openGitModal);
  $("btnOpenSetup").addEventListener("click", () => openSetupView(state.configured));
  $("btnLock").addEventListener("click", handleLockVault);
  $("btnQuit").addEventListener("click", handleQuitServer);

  // Setup wizard
  document.querySelectorAll('input[name="setupMode"]').forEach((r) => {
    r.addEventListener("change", syncSetupModeUI);
  });
  $("btnRescanKeys").addEventListener("click", loadGpgKeysIntoSelect);
  $("btnSaveSetup").addEventListener("click", handleSaveSetup);
  $("btnCancelSetup").addEventListener("click", () => {
    if (state.config?.mode === "symmetric" && !state.unlocked) {
      showView("viewUnlock");
    } else {
      showView("viewVault");
    }
  });
  $("symSetupPass").addEventListener("input", () => {
    const len = $("symSetupPass").value.length;
    const min = state.minPassphraseLength;
    $("symStrengthHint").textContent =
      len < min
        ? `${len}/${min} characters (needs ${min - len} more)`
        : `${len} characters — meets minimum length requirement`;
  });

  // Unlock form
  $("unlockForm").addEventListener("submit", handleUnlockSubmit);

  // Search / grep filter
  $("searchInput").addEventListener("input", () => {
    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(refreshEntryList, 120);
  });
  $("searchRegex").addEventListener("change", refreshEntryList);

  // Entry editor
  $("entryForm").addEventListener("submit", handleSaveEntry);
  $("btnDeleteEntry").addEventListener("click", handleDeleteEntry);
  $("btnTogglePass").addEventListener("click", () => {
    const input = $("fieldPassword");
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    $("btnTogglePass").textContent = showing ? "Show" : "Hide";
  });
  $("btnInlineGen").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/generate", { length: 20, upper: true, lower: true, digits: true, symbols: true });
      $("fieldPassword").value = res.password;
      $("fieldPassword").type = "text";
      $("btnTogglePass").textContent = "Hide";
      showToast(`Generated ${res.length}-char password (~${res.entropy_bits} bits)`);
    } catch (err) {
      showToast(err.message);
    }
  });
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.copy;
      const val = $(targetId)?.value || "";
      copyText(val, targetId.replace("field", ""));
    });
  });

  // Password generator modal
  $("genLength").addEventListener("input", () => {
    $("genLengthVal").textContent = $("genLength").value;
    runPasswordGenerator();
  });
  ["genUpper", "genLower", "genDigits", "genSymbols", "genNoAmbiguous"].forEach((id) => {
    $(id).addEventListener("change", runPasswordGenerator);
  });
  $("btnGenRefresh").addEventListener("click", runPasswordGenerator);
  $("btnGenCopy").addEventListener("click", () => copyText($("genOutput").value, "Generated password"));
  $("btnGenApply").addEventListener("click", () => {
    $("fieldPassword").value = $("genOutput").value;
    $("fieldPassword").type = "text";
    $("btnTogglePass").textContent = "Hide";
    closeAllModals();
    showToast("Applied generated password to entry");
  });

  // Git backup modal
  $("btnGitRefresh").addEventListener("click", loadGitStatus);
  $("btnGitBackup").addEventListener("click", handleRunGitBackup);

  // Modal close buttons & backdrop click
  document.querySelectorAll(".modal-close").forEach((btn) => {
    btn.addEventListener("click", closeAllModals);
  });
  document.querySelectorAll(".modal").forEach((backdrop) => {
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) closeAllModals();
    });
  });

  // Keyboard shortcuts: Ctrl+S saves open entry, `/` focuses search, Esc closes modal
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
      if (state.editorOpen && !$("viewVault").classList.contains("hidden")) {
        e.preventDefault();
        $("entryForm").requestSubmit();
      }
    } else if (e.key === "Escape") {
      closeAllModals();
    } else if (
      e.key === "/" &&
      !$("viewVault").classList.contains("hidden") &&
      document.activeElement.tagName !== "INPUT" &&
      document.activeElement.tagName !== "TEXTAREA"
    ) {
      e.preventDefault();
      $("searchInput").focus();
    }
  });
}

async function bootstrap() {
  bindEvents();
  try {
    const info = await apiGet("/api/bootstrap");
    state.csrfToken = info.csrf_token;
    state.configured = info.configured;
    state.config = info.config;
    state.gpg = info.gpg;
    state.unlocked = info.unlocked;
    state.minPassphraseLength = info.min_passphrase_length || 10;

    if (!state.configured) {
      await openSetupView(false);
    } else if (state.config.mode === "symmetric" && !state.unlocked) {
      showView("viewUnlock");
      $("unlockPass").focus();
    } else {
      showView("viewVault");
      await refreshEntryList();
    }
  } catch (err) {
    if (err.status === 401 || err.data?.auth_required) {
      showView("viewAuthError");
    } else {
      showView("viewAuthError");
      showToast(err.message);
    }
  }
}

bootstrap();
