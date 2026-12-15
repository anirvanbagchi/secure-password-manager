(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const PLAIN_KEYS = new Set(["format", "version", "name", "salt", "iterations", "cipher", "id", "site", "created_at", "updated_at"]);
  const ENC_KEYS = new Set(["verifier", "username", "password", "notes"]);
  const AUTH_KEYS = new Set(["mac"]);

  const state = {
    hasVault: false,
    unlocked: false,
    ttlSeconds: 1800,
    deadline: 0,
    selected: null,
    entry: null,
    revealed: false,
    formMode: null,
    editingSite: null,
    searchTimer: 0,
    lockoutTimer: 0,
    lockedOut: false,
    toastTimer: 0,
  };

  class ApiFailure extends Error {
    constructor(status, body) {
      super(body && body.message ? body.message : "Request failed.");
      this.status = status;
      this.code = body && body.error ? body.error : "unknown";
      this.retryAfter = body && body.retry_after ? body.retry_after : 0;
    }
  }

  async function api(method, path, body) {
    const options = { method, credentials: "same-origin", headers: {} };
    if (body !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetch(path, options);
    } catch (error) {
      throw new ApiFailure(0, { error: "network", message: "Could not reach the server. Check your connection." });
    }
    if (response.status === 204) {
      touch();
      return null;
    }
    let data = null;
    try {
      data = await response.json();
    } catch (error) {
      data = null;
    }
    if (!response.ok) {
      throw new ApiFailure(response.status, data);
    }
    touch();
    return data;
  }

  function touch() {
    state.deadline = Date.now() + state.ttlSeconds * 1000;
    renderExpiry();
  }

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (key === "class") node.className = value;
        else if (key === "text") node.textContent = value;
        else node.setAttribute(key, value);
      }
    }
    for (const child of children) {
      node.append(child);
    }
    return node;
  }

  function show(node, visible) {
    node.hidden = !visible;
  }

  function showError(node, message) {
    node.textContent = message || "";
    show(node, Boolean(message));
  }

  function setBusy(button, busy, label) {
    if (busy) {
      if (!button.dataset.label) button.dataset.label = button.textContent;
      if (label) button.textContent = label;
    } else if (button.dataset.label) {
      button.textContent = button.dataset.label;
      delete button.dataset.label;
    }
    button.disabled = busy;
  }

  function toast(message) {
    const node = $("toast");
    node.textContent = message;
    show(node, true);
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => show(node, false), 1800);
  }

  function formatClock(totalSeconds) {
    const minutes = Math.floor(totalSeconds / 60);
    const seconds = totalSeconds % 60;
    return minutes + ":" + String(seconds).padStart(2, "0");
  }

  function renderExpiry() {
    const node = $("expiry");
    if (!state.hasVault) {
      show(node, false);
      return;
    }
    const remaining = Math.max(0, Math.round((state.deadline - Date.now()) / 1000));
    node.textContent = "Vault expires in " + formatClock(remaining);
    show(node, true);
  }

  function renderVaultPanel() {
    show($("vault-loading"), false);
    show($("create-form"), !state.hasVault);
    show($("unlock-form"), state.hasVault && !state.unlocked);
    show($("unlocked-panel"), state.unlocked);
    const pill = $("vault-pill");
    if (state.unlocked) {
      pill.textContent = "Unlocked";
      pill.dataset.state = "unlocked";
    } else if (state.hasVault) {
      pill.textContent = "Locked";
      pill.dataset.state = "locked";
    } else {
      pill.textContent = "No vault";
      pill.dataset.state = "none";
    }
    show($("entries-locked"), !state.unlocked);
    show($("entries-body"), state.unlocked);
    show($("new-entry-button"), state.unlocked);
    $("entries-locked-text").textContent = state.hasVault
      ? "The vault is locked. Unlock it to see your entries."
      : "Create a sandbox vault to start adding entries.";
    renderExpiry();
  }

  function classifyLine(line) {
    const match = /^\s*"([a-z_]+)":/.exec(line);
    if (!match) return "";
    const key = match[1];
    if (AUTH_KEYS.has(key)) return "line-auth";
    if (ENC_KEYS.has(key)) return "line-enc";
    if (PLAIN_KEYS.has(key)) return "line-plain";
    return "";
  }

  function renderRaw(content) {
    const pre = $("raw-json");
    pre.replaceChildren();
    for (const line of content.replace(/\n$/, "").split("\n")) {
      const cls = classifyLine(line);
      pre.append(el("span", { class: cls ? "line " + cls : "line", text: line || " " }));
    }
    pre.classList.remove("flash");
    void pre.offsetWidth;
    pre.classList.add("flash");

    try {
      const doc = JSON.parse(content);
      $("kdf-name").textContent = String(doc.kdf.name).toUpperCase();
      $("kdf-iterations").textContent = Number(doc.kdf.iterations).toLocaleString("en-US");
      $("kdf-salt").textContent = "16 random bytes";
      $("kdf-cipher").textContent = String(doc.cipher).toUpperCase();
      show($("kdf-params"), true);
    } catch (error) {
      show($("kdf-params"), false);
    }
    show($("raw-empty"), false);
    show(pre, true);
    show($("hood-live"), true);
  }

  function clearRaw() {
    $("raw-json").replaceChildren();
    show($("raw-json"), false);
    show($("kdf-params"), false);
    show($("hood-live"), false);
    show($("raw-empty"), true);
  }

  async function refreshRaw() {
    if (!state.hasVault) {
      clearRaw();
      return;
    }
    try {
      const data = await api("GET", "/api/vault/raw");
      renderRaw(data.content);
    } catch (error) {
      clearRaw();
    }
  }

  async function refreshState() {
    const data = await api("GET", "/api/state");
    state.hasVault = data.has_vault;
    state.unlocked = data.unlocked;
    state.ttlSeconds = Math.max(data.expires_in, 1);
    state.deadline = Date.now() + data.expires_in * 1000;
    renderVaultPanel();
  }

  function resetEntryPane() {
    state.selected = null;
    state.entry = null;
    state.revealed = false;
    state.formMode = null;
    show($("detail"), false);
    show($("entry-form"), false);
    show($("pane-empty"), true);
    show($("delete-confirm"), false);
  }

  function renderSiteList(sites, query) {
    const list = $("site-list");
    list.replaceChildren();
    const empty = $("list-empty");
    if (sites.length === 0) {
      empty.textContent = query ? "No entries match “" + query + "”." : "No entries yet. Add your first one.";
      show(empty, true);
      return;
    }
    show(empty, false);
    for (const site of sites) {
      const button = el(
        "button",
        { type: "button", class: "site-item" },
        el("span", { class: "avatar", "aria-hidden": "true", text: site.charAt(0) || "?" }),
        el("span", { class: "site-name", text: site }),
      );
      if (state.selected !== null && site.toLowerCase() === state.selected.toLowerCase()) {
        button.setAttribute("aria-current", "true");
      }
      button.addEventListener("click", () => selectSite(site));
      list.append(el("li", null, button));
    }
  }

  async function loadEntries() {
    const query = $("search-input").value.trim();
    const path = query ? "/api/entries?q=" + encodeURIComponent(query) : "/api/entries";
    try {
      const data = await api("GET", path);
      renderSiteList(data.sites, query);
    } catch (error) {
      if (!handleAuthLoss(error)) toast(error.message);
    }
  }

  function handleAuthLoss(error) {
    if (error.code === "locked" || error.code === "no_vault") {
      refreshState().then(() => {
        resetEntryPane();
        refreshRaw();
      });
      return true;
    }
    return false;
  }

  function renderPassword() {
    if (state.entry === null) return;
    const reveal = $("reveal-button");
    const length = Math.min(Math.max(state.entry.password.length, 8), 20);
    $("detail-password").textContent = state.revealed ? state.entry.password : "•".repeat(length);
    reveal.setAttribute("aria-pressed", String(state.revealed));
    reveal.setAttribute("aria-label", state.revealed ? "Hide password" : "Show password");
  }

  function renderDetail() {
    const entry = state.entry;
    $("detail-site").textContent = entry.site;
    $("detail-username").textContent = entry.username || "—";
    $("detail-notes").textContent = entry.notes || "—";
    $("detail-created").textContent = entry.created_at;
    $("detail-updated").textContent = entry.updated_at;
    state.revealed = false;
    renderPassword();
    show($("pane-empty"), false);
    show($("entry-form"), false);
    show($("delete-confirm"), false);
    show($("detail"), true);
  }

  async function selectSite(site) {
    try {
      const entry = await api("GET", "/api/entries/" + encodeURIComponent(site));
      state.selected = entry.site;
      state.entry = entry;
      renderDetail();
    } catch (error) {
      if (!handleAuthLoss(error)) toast(error.message);
    }
    loadEntries();
  }

  function openForm(mode, entry) {
    state.formMode = mode;
    state.editingSite = entry ? entry.site : null;
    $("form-title").textContent = mode === "edit" ? "Edit " + entry.site : "New entry";
    $("form-site").value = entry ? entry.site : "";
    $("form-username").value = entry ? entry.username : "";
    $("form-password").value = "";
    $("form-password").type = "password";
    $("form-reveal").textContent = "Show";
    $("form-reveal").setAttribute("aria-pressed", "false");
    $("form-password-label").textContent = mode === "edit" ? "New password (leave blank to keep)" : "Password";
    $("form-password").required = mode !== "edit";
    $("form-notes").value = entry ? entry.notes : "";
    showError($("form-error"), "");
    show($("pane-empty"), false);
    show($("detail"), false);
    show($("entry-form"), true);
    $("form-site").focus();
  }

  function closeForm() {
    show($("entry-form"), false);
    if (state.entry && state.formMode === "edit") {
      show($("detail"), true);
    } else {
      show($("pane-empty"), true);
    }
    state.formMode = null;
  }

  async function submitForm(event) {
    event.preventDefault();
    const button = $("form-submit");
    showError($("form-error"), "");
    setBusy(button, true, "Saving…");
    try {
      let saved;
      if (state.formMode === "edit") {
        const body = {
          username: $("form-username").value,
          notes: $("form-notes").value,
          new_site: $("form-site").value,
        };
        const password = $("form-password").value;
        if (password) body.password = password;
        saved = await api("PUT", "/api/entries/" + encodeURIComponent(state.editingSite), body);
      } else {
        saved = await api("POST", "/api/entries", {
          site: $("form-site").value,
          username: $("form-username").value,
          password: $("form-password").value,
          notes: $("form-notes").value,
        });
      }
      show($("entry-form"), false);
      state.formMode = null;
      await selectSite(saved.site);
      await refreshRaw();
      toast("Saved and re-encrypted");
    } catch (error) {
      if (!handleAuthLoss(error)) showError($("form-error"), error.message);
    } finally {
      setBusy(button, false);
    }
  }

  async function generatePassword() {
    const button = $("form-generate");
    setBusy(button, true, "…");
    try {
      const length = Number($("gen-length").value) || 20;
      const data = await api("POST", "/api/generate", { length, use_symbols: $("gen-symbols").checked });
      $("form-password").value = data.password;
      $("form-password").type = "text";
      $("form-reveal").textContent = "Hide";
      $("form-reveal").setAttribute("aria-pressed", "true");
      showError($("form-error"), "");
    } catch (error) {
      showError($("form-error"), error.message);
    } finally {
      setBusy(button, false);
    }
  }

  function toggleFormReveal() {
    const input = $("form-password");
    const revealing = input.type === "password";
    input.type = revealing ? "text" : "password";
    $("form-reveal").textContent = revealing ? "Hide" : "Show";
    $("form-reveal").setAttribute("aria-pressed", String(revealing));
  }

  async function copyField(field) {
    if (!state.entry) return;
    try {
      await navigator.clipboard.writeText(state.entry[field]);
      toast(field === "password" ? "Password copied" : "Username copied");
    } catch (error) {
      toast("Copy is blocked by your browser");
    }
  }

  async function confirmDelete() {
    const button = $("delete-yes");
    setBusy(button, true, "Deleting…");
    try {
      await api("DELETE", "/api/entries/" + encodeURIComponent(state.entry.site));
      resetEntryPane();
      await loadEntries();
      await refreshRaw();
      toast("Entry deleted");
    } catch (error) {
      if (!handleAuthLoss(error)) toast(error.message);
    } finally {
      setBusy(button, false);
    }
  }

  async function afterVaultChange() {
    await refreshState();
    resetEntryPane();
    $("search-input").value = "";
    if (state.unlocked) await loadEntries();
    await refreshRaw();
  }

  async function createVault(event) {
    event.preventDefault();
    const button = $("create-button");
    showError($("vault-error"), "");
    setBusy(button, true, "Creating…");
    show($("vault-busy"), true);
    try {
      await api("POST", "/api/vault", { master_password: $("create-password").value });
      $("create-password").value = "";
      await afterVaultChange();
      toast("Vault created and unlocked");
    } catch (error) {
      showError($("vault-error"), error.message);
    } finally {
      show($("vault-busy"), false);
      setBusy(button, false);
    }
  }

  function startLockout(seconds) {
    clearInterval(state.lockoutTimer);
    const note = $("lockout-note");
    const button = $("unlock-button");
    let remaining = seconds;
    state.lockedOut = true;
    const tick = () => {
      if (remaining <= 0) {
        clearInterval(state.lockoutTimer);
        state.lockedOut = false;
        show(note, false);
        button.disabled = false;
        return;
      }
      note.textContent = "Too many wrong passwords. Unlocking is blocked for " + remaining + "s.";
      show(note, true);
      button.disabled = true;
      remaining -= 1;
    };
    tick();
    state.lockoutTimer = setInterval(tick, 1000);
  }

  function clearLockout() {
    clearInterval(state.lockoutTimer);
    state.lockedOut = false;
    show($("lockout-note"), false);
  }

  async function unlockVault(event) {
    event.preventDefault();
    const button = $("unlock-button");
    showError($("vault-error"), "");
    setBusy(button, true, "Unlocking…");
    show($("vault-busy"), true);
    try {
      await api("POST", "/api/unlock", { master_password: $("unlock-password").value });
      $("unlock-password").value = "";
      clearLockout();
      await afterVaultChange();
    } catch (error) {
      if (error.code === "locked_out") {
        startLockout(error.retryAfter);
      } else {
        showError($("vault-error"), error.message);
      }
    } finally {
      show($("vault-busy"), false);
      setBusy(button, false);
      if (state.lockedOut) button.disabled = true;
    }
  }

  async function lockVault() {
    try {
      await api("POST", "/api/lock");
      await afterVaultChange();
      toast("Vault locked. Keys dropped from memory");
    } catch (error) {
      showError($("vault-error"), error.message);
    }
  }

  async function resetVault() {
    try {
      await api("DELETE", "/api/vault");
      clearLockout();
      $("unlock-button").disabled = false;
      show($("attack-result"), false);
      showError($("vault-error"), "");
      await afterVaultChange();
      toast("Sandbox reset");
    } catch (error) {
      showError($("vault-error"), error.message);
    }
  }

  async function runAttack(button) {
    const buttons = document.querySelectorAll(".attack");
    showError($("break-error"), "");
    buttons.forEach((b) => (b.disabled = true));
    show($("attack-result"), false);
    try {
      const data = await api("POST", "/api/vault/tamper", {
        target: button.dataset.target,
        master_password: $("break-password").value,
      });
      const result = $("attack-result");
      result.dataset.detected = String(data.detected);
      $("result-verdict").textContent = data.detected
        ? "Tampering detected"
        : data.error === "WrongMasterPasswordError"
          ? "Not tested: wrong master password"
          : "Not detected";
      $("result-error").textContent = data.error || "no error";
      $("result-diff").textContent = data.diff;
      $("result-message").textContent = data.message;
      show(result, true);
    } catch (error) {
      showError($("break-error"), error.message);
    } finally {
      buttons.forEach((b) => (b.disabled = false));
    }
  }

  function bind() {
    $("create-form").addEventListener("submit", createVault);
    $("unlock-form").addEventListener("submit", unlockVault);
    $("lock-button").addEventListener("click", lockVault);
    document.querySelectorAll("[data-action='reset']").forEach((button) => button.addEventListener("click", resetVault));

    $("new-entry-button").addEventListener("click", () => openForm("add", null));
    $("form-cancel").addEventListener("click", closeForm);
    $("entry-form").addEventListener("submit", submitForm);
    $("form-generate").addEventListener("click", generatePassword);
    $("form-reveal").addEventListener("click", toggleFormReveal);

    $("edit-button").addEventListener("click", () => openForm("edit", state.entry));
    $("delete-button").addEventListener("click", () => {
      $("delete-confirm-text").textContent = "Delete “" + state.entry.site + "”? This can't be undone.";
      show($("delete-confirm"), true);
      $("delete-no").focus();
    });
    $("delete-no").addEventListener("click", () => show($("delete-confirm"), false));
    $("delete-yes").addEventListener("click", confirmDelete);

    $("reveal-button").addEventListener("click", () => {
      state.revealed = !state.revealed;
      renderPassword();
    });
    document.querySelectorAll("[data-copy]").forEach((button) =>
      button.addEventListener("click", () => copyField(button.dataset.copy)),
    );

    $("search-input").addEventListener("input", () => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(loadEntries, 180);
    });

    document.querySelectorAll(".attack").forEach((button) => button.addEventListener("click", () => runAttack(button)));

    setInterval(renderExpiry, 1000);
  }

  async function init() {
    bind();
    try {
      await refreshState();
      if (state.unlocked) await loadEntries();
      await refreshRaw();
    } catch (error) {
      show($("vault-loading"), false);
      showError($("vault-error"), error.message);
    }
  }

  init();
})();
