(function () {
  const $ = (id) => document.getElementById(id);
  const myId = Number(document.body.dataset.userId);
  const RT = App.Realtime;
  App.state.suppressToast = true; // chat page shows its own notifications

  const S = {
    convs: [], active: null, items: [], mode: "server", privateKey: null, fingerprint: null,
    convKeys: new Map(), peerKeys: new Map(), known: new Map(), pending: new Map(), renderToken: 0,
    recorder: null, recBlob: null, recTimer: null, lastTyping: 0, typingHide: null,
  };

  // ------------------------------------------------------------------ key handling
  let unlockResolve = null;
  const modalEl = $("unlock-modal");
  const modal = new bootstrap.Modal(modalEl);

  async function hasKeys() {
    try { return await App.api("/api/keys/me"); } catch (e) { if (e.status === 404) return null; throw e; }
  }

  function ensureUnlocked() {
    if (S.privateKey) return Promise.resolve(true);
    return new Promise(async (resolve) => {
      unlockResolve = resolve;
      let rec;
      try { rec = await hasKeys(); } catch (e) { App.toast(e.message, "error"); return resolve(false); }
      const setup = !rec;
      modalEl.dataset.setup = setup ? "1" : "";
      $("unlock-msg").textContent = t(setup ? "unlock_setup" : "unlock_enter");
      $("unlock-pass2").classList.toggle("d-none", !setup);
      $("unlock-submit").textContent = t(setup ? "create_keys" : "unlock");
      $("unlock-pass").value = ""; $("unlock-pass2").value = ""; $("unlock-err").classList.add("d-none");
      modalEl._rec = rec;
      modal.show();
      setTimeout(() => $("unlock-pass").focus(), 300);
    });
  }
  function closeUnlock(ok) { modal.hide(); if (unlockResolve) { unlockResolve(ok); unlockResolve = null; } }
  function unlockError(msg) { const e = $("unlock-err"); e.textContent = msg; e.classList.remove("d-none"); }

  $("unlock-cancel").addEventListener("click", () => closeUnlock(false));
  $("unlock-submit").addEventListener("click", async () => {
    const pass = $("unlock-pass").value;
    const btn = $("unlock-submit");
    if (pass.length < 8) return unlockError(t("pw_rule").replace(/ ?, with.*$/, ""));
    App.setBusy(btn, true);
    try {
      if (modalEl.dataset.setup) {
        if (pass !== $("unlock-pass2").value) { App.setBusy(btn, false); return unlockError(t("pw_mismatch")); }
        const id = await E2E.generateIdentity();
        const wrap = await E2E.wrapPrivate(id.privateJwk, pass);
        await App.api("/api/keys/me", { method: "PUT", json: { public_key: id.publicJwk, ...wrap, replace: false } });
        S.privateKey = await E2E.unwrapPrivate(wrap, pass);
        S.fingerprint = await E2E.fingerprint(id.publicJwk);
      } else {
        const rec = modalEl._rec;
        S.privateKey = await E2E.unwrapPrivate(rec, pass);
        S.fingerprint = await E2E.fingerprint(rec.public_key);
      }
      App.setBusy(btn, false);
      S.convKeys.clear();
      closeUnlock(true);
      if (S.active) renderMessages();
    } catch (e) {
      App.setBusy(btn, false);
      unlockError(e.message === "wrong-passphrase" ? t("wrong_passphrase") : e.message);
    }
  });
  $("unlock-pass").addEventListener("keydown", (e) => { if (e.key === "Enter") $("unlock-submit").click(); });

  async function peerPublicKey(peerId) {
    if (S.peerKeys.has(peerId)) return S.peerKeys.get(peerId);
    const rec = await App.api("/api/keys/" + peerId); // 404 when the peer has no keys
    S.peerKeys.set(peerId, rec);
    return rec;
  }

  async function convKey() {
    if (!S.privateKey || !S.active) return null;
    const peerId = S.active.other.id;
    if (S.convKeys.has(peerId)) return S.convKeys.get(peerId);
    const rec = await peerPublicKey(peerId);
    const key = await E2E.deriveConversationKey(S.privateKey, rec.public_key, myId, peerId);
    S.convKeys.set(peerId, key);
    return key;
  }

  // ------------------------------------------------------------------ conversation list
  function previewHtml(c) {
    if (!c.last) return "";
    if (c.last.kind === "voice") return '<i class="bi bi-mic"></i> ' + t("encrypted_voice");
    if (c.last.e2e) return '<i class="bi bi-lock-fill"></i> E2E';
    return App.esc(c.last.preview || "");
  }

  function renderConvs() {
    const f = $("conv-filter").value.trim().toLowerCase();
    const box = $("conv-items");
    box.innerHTML = "";
    const list = S.convs.filter((c) => !f || c.other.full_name.toLowerCase().includes(f));
    if (!list.length) box.innerHTML = '<div class="p-3 text-body-secondary small">' + t("no_conversations") + "</div>";
    list.forEach((c) => {
      const d = document.createElement("div");
      d.className = "conv-item p-2 d-flex gap-2 align-items-center" + (S.active && S.active.id === c.id ? " active" : "");
      d.innerHTML = App.avatar(c.other) + '<div class="flex-grow-1 text-truncate"><div class="fw-semibold text-truncate"><span class="dot ' + (c.other.online ? "on" : "") + '"></span> ' +
        App.esc(c.other.full_name) + '</div><small class="text-body-secondary">' + previewHtml(c) + "</small></div>" +
        (c.unread ? '<span class="badge bg-danger rounded-pill">' + c.unread + "</span>" : "");
      d.addEventListener("click", () => openConv(c.id));
      box.appendChild(d);
    });
    App.setBadge(S.convs.reduce((a, c) => a + c.unread, 0));
  }

  async function loadConvs() {
    S.convs = await App.api("/api/conversations");
    renderConvs();
  }
  let loadTimer;
  const loadConvsSoon = () => { clearTimeout(loadTimer); loadTimer = setTimeout(() => loadConvs().catch(() => {}), 250); };

  // ------------------------------------------------------------------ opening a conversation
  async function openConv(id) {
    try {
      const data = await App.api("/api/messages/" + id);
      S.active = data.conversation;
      S.items = data.items;
    } catch (e) { return App.toast(e.message, "error"); }
    history.replaceState(null, "", "/chat?c=" + id);
    $("chat-layout").classList.add("in-conv");
    $("chat-empty").classList.add("d-none");
    const act = $("chat-active"); act.classList.remove("d-none"); act.classList.add("d-flex");
    $("peer-avatar").innerHTML = App.avatar(S.active.other);
    $("peer-name").textContent = S.active.other.full_name;
    updatePeerStatus();
    setMode("server", true);
    await renderMessages();
    markRead();
    const c = S.convs.find((x) => x.id === id); if (c) c.unread = 0;
    renderConvs();
    $("msg-input").focus();
  }

  function updatePeerStatus() {
    if (!S.active) return;
    const o = S.active.other;
    $("peer-status").innerHTML = '<span class="dot ' + (o.online ? "on" : "") + '"></span> ' + t(o.online ? "online" : "offline") +
      (o.department ? " · " + App.esc(o.department) : "");
  }

  function markRead() {
    if (!S.active) return;
    if (!RT.send({ type: "read", conversation_id: S.active.id })) App.api("/api/messages/" + S.active.id + "/read", { method: "POST" }).catch(() => {});
  }

  function setMode(mode, silent) {
    S.mode = mode;
    $("mode-" + mode).checked = true;
    $("mode-note").innerHTML = '<i class="bi bi-' + (mode === "e2e" ? "lock-fill text-uc" : "server") + '"></i> ' + t("mode_" + mode + "_tip") +
      (mode === "e2e" && S.fingerprint ? ' &nbsp; <a href="#" id="show-fp">' + t("fingerprint") + "</a>" : "");
    const fp = $("show-fp");
    if (fp) fp.addEventListener("click", showFingerprint);
  }

  async function showFingerprint(e) {
    e.preventDefault();
    let peerFp = "";
    try { peerFp = (await peerPublicKey(S.active.other.id)).fingerprint; } catch (err) { /* no keys */ }
    $("inspector-body").innerHTML = '<p class="small">' + t("fingerprint_help") + '</p><h6>' + t("fingerprint") + ' (me)</h6><pre class="lab-out">' +
      E2E.formatFingerprint(S.fingerprint) + "</pre><h6>" + App.esc(S.active.other.full_name) + '</h6><pre class="lab-out">' +
      (peerFp ? E2E.formatFingerprint(peerFp) : "-") + "</pre>";
    bootstrap.Offcanvas.getOrCreateInstance($("inspector")).show();
  }

  document.querySelectorAll("input[name=mode]").forEach((r) => r.addEventListener("change", async () => {
    if (!r.checked) return;
    if (r.value === "server") return setMode("server");
    if (!(await ensureUnlocked())) return setMode("server");
    try { await peerPublicKey(S.active.other.id); }
    catch (e) { App.toast(t("peer_no_keys"), "error"); return setMode("server"); }
    setMode("e2e");
  }));

  // ------------------------------------------------------------------ rendering messages
  const TICKS = { sent: "✓", delivered: "✓✓", read: "✓✓" };

  async function makeBubble(item) {
    const mine = item.sender_id === myId;
    const div = document.createElement("div");
    div.className = "bubble " + (mine ? "mine" : "theirs");
    div.dataset.kind = item.kind; div.dataset.id = item.id;
    const body = document.createElement("div");
    let verified = null;

    if (item.kind === "text") {
      if (item.e2e) {
        let key = null;
        try { key = await convKey(); } catch (e) { key = null; }
        if (!key) {
          body.innerHTML = '<i class="bi bi-lock-fill"></i> <a href="#" class="text-reset">' + t("locked_msg") + "</a>";
          body.querySelector("a").addEventListener("click", async (ev) => { ev.preventDefault(); if (await ensureUnlocked()) renderMessages(); });
        } else {
          try {
            const text = await E2E.decryptText(key, { ciphertext: item.stored_ciphertext, nonce: item.nonce, tag: item.tag }, E2E.textAad(item.conversation_id, item.sender_id));
            body.textContent = text; verified = true; S.known.set("text:" + item.id, text);
          } catch (e) { div.classList.add("bad"); body.textContent = "⚠ " + t("integrity_failed"); verified = false; }
        }
      } else if (item.integrity_ok === false) {
        div.classList.add("bad"); body.textContent = "⚠ " + t("integrity_failed"); verified = false;
      } else { body.textContent = item.content; S.known.set("text:" + item.id, item.content); verified = true; }
    } else {
      const b = document.createElement("button");
      b.className = "btn btn-sm " + (mine ? "btn-light" : "btn-outline-secondary");
      b.innerHTML = '<i class="bi bi-play-fill"></i> ' + t("encrypted_voice") + " (" + Math.max(1, Math.round(item.size / 1024)) + " KB)";
      b.addEventListener("click", async () => {
        App.setBusy(b, true);
        try {
          const url = await Voice.load(item, async () => { if (!(await ensureUnlocked())) return null; return convKey(); });
          const a = document.createElement("audio"); a.controls = true; a.src = url; a.style.maxWidth = "100%";
          b.replaceWith(a); a.play().catch(() => {});
        } catch (e) { App.setBusy(b, false); App.toast(e.message === "locked" ? t("locked_msg") : t("integrity_failed"), "error"); }
      });
      body.appendChild(b);
    }

    const meta = document.createElement("div");
    meta.className = "meta";
    const badge = item.e2e ? "E2E" : "SRV";
    meta.innerHTML = '<span>' + App.fmtTime(item.created_at) + "</span>" +
      '<a href="#" class="text-reset insp" title="' + t("inspector") + '"><i class="bi bi-' + (item.e2e ? "lock-fill" : "shield-check") + '"></i> ' + badge + "</a>" +
      (verified === true ? '<i class="bi bi-patch-check" title="' + t("verified") + '"></i>' : "") +
      (mine ? '<span class="tick' + (item.status === "read" ? " tick-read" : "") + '">' + (TICKS[item.status] || "✓") + "</span>" : "");
    meta.querySelector(".insp").addEventListener("click", (ev) => { ev.preventDefault(); showInspector(item, verified); });
    div.append(body, meta);
    return div;
  }

  async function renderMessages() {
    const token = ++S.renderToken;
    const box = $("messages");
    const frag = document.createDocumentFragment();
    for (const it of S.items) {
      const el = await makeBubble(it);
      if (token !== S.renderToken) return;
      frag.appendChild(el);
    }
    box.innerHTML = ""; box.appendChild(frag);
    box.scrollTop = box.scrollHeight;
  }

  async function addItem(item) {
    if (!S.active || item.conversation_id !== S.active.id) return;
    if (document.querySelector('#messages [data-kind="' + item.kind + '"][data-id="' + item.id + '"]')) return;
    S.items.push(item);
    const box = $("messages");
    const el = await makeBubble(item);
    box.appendChild(el); box.scrollTop = box.scrollHeight;
  }

  function updateStatus(kind, ids, status) {
    S.items.forEach((it) => { if (it.kind === kind && ids.includes(it.id)) it.status = status; });
    ids.forEach((id) => {
      const tick = document.querySelector('#messages [data-kind="' + kind + '"][data-id="' + id + '"] .tick');
      if (!tick) return;
      tick.textContent = TICKS[status]; tick.classList.toggle("tick-read", status === "read");
    });
  }

  function showInspector(item, verified) {
    const known = S.known.get("text:" + item.id);
    const row = (label, val) => '<div class="mb-2"><div class="small fw-semibold">' + label + '</div><pre class="lab-out">' + App.esc(val) + "</pre></div>";
    let html = row(t("insp_algo"), item.algorithm + (item.e2e ? "  (E2E: the server cannot read this)" : "  (the server holds the key)"));
    if (item.kind === "text") {
      html += row(t("insp_plain"), known != null ? known : "-");
      html += row(t("insp_cipher"), item.stored_ciphertext) + row(t("insp_nonce"), item.nonce) + row(t("insp_tag"), item.tag);
      html += row(t("insp_result"), verified === true ? "✔ " + t("verified") : verified === false ? "✘ " + t("integrity_failed") : t("locked_msg"));
    } else html += row("Voice", item.size + " bytes (AES-256-GCM, stored encrypted)");
    $("inspector-body").innerHTML = html;
    bootstrap.Offcanvas.getOrCreateInstance($("inspector")).show();
  }

  // ------------------------------------------------------------------ sending
  async function sendText() {
    const input = $("msg-input");
    const text = input.value.trim();
    if (!text || !S.active) return;
    const temp = "t" + Date.now() + Math.random().toString(36).slice(2, 6);
    const msg = { type: "send", conversation_id: S.active.id, mode: S.mode, temp_id: temp };
    try {
      if (S.mode === "e2e") {
        const key = await convKey();
        if (!key) { if (!(await ensureUnlocked())) return; return sendText(); }
        Object.assign(msg, await E2E.encryptText(key, text, E2E.textAad(S.active.id, myId)));
      } else msg.content = text;
    } catch (e) { return App.toast(e.status === 404 ? t("peer_no_keys") : e.message, "error"); }
    S.pending.set(temp, text);
    input.value = "";
    if (!RT.send(msg)) {
      try { const { type, ...rest } = msg; onAck({ item: await App.api("/api/messages", { json: rest }), temp_id: temp }); }
      catch (e) { App.toast(e.message, "error"); S.pending.delete(temp); }
    }
  }

  function onAck(d) {
    const text = S.pending.get(d.temp_id);
    if (text !== undefined && d.item.kind === "text") S.known.set("text:" + d.item.id, text);
    S.pending.delete(d.temp_id);
    addItem(d.item);
    loadConvsSoon();
  }

  $("send-btn").addEventListener("click", sendText);
  $("msg-input").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendText(); } });
  $("msg-input").addEventListener("input", () => {
    if (!S.active || Date.now() - S.lastTyping < 2000) return;
    S.lastTyping = Date.now(); RT.send({ type: "typing", conversation_id: S.active.id });
  });
  $("conv-filter").addEventListener("input", renderConvs);
  $("back-btn").addEventListener("click", () => { $("chat-layout").classList.remove("in-conv"); });

  // ------------------------------------------------------------------ voice
  const recBtn = $("mic-btn");
  function resetVoice() {
    S.recBlob = null; clearInterval(S.recTimer);
    $("rec-state").classList.add("d-none"); $("voice-preview").classList.add("d-none");
    recBtn.innerHTML = '<i class="bi bi-mic"></i>'; recBtn.classList.remove("btn-danger");
  }
  recBtn.addEventListener("click", async () => {
    if (!VoiceRecorder.supported()) return App.toast(t("mic_denied"), "error");
    if (S.recorder && S.recorder.rec && S.recorder.rec.state === "recording") {
      const blob = await S.recorder.stop();
      clearInterval(S.recTimer); $("rec-state").classList.add("d-none");
      recBtn.innerHTML = '<i class="bi bi-mic"></i>'; recBtn.classList.remove("btn-danger");
      S.recBlob = blob; $("preview-audio").src = URL.createObjectURL(blob);
      $("voice-preview").classList.remove("d-none");
      return;
    }
    try {
      resetVoice(); S.recorder = new VoiceRecorder(); await S.recorder.start();
    } catch (e) { return App.toast(t("mic_denied"), "error"); }
    const t0 = Date.now();
    $("rec-state").classList.remove("d-none");
    recBtn.innerHTML = '<i class="bi bi-stop-fill"></i>'; recBtn.classList.add("btn-danger");
    S.recTimer = setInterval(() => { const s = Math.floor((Date.now() - t0) / 1000); $("rec-time").textContent = Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); }, 500);
  });
  $("voice-discard").addEventListener("click", resetVoice);
  $("voice-send").addEventListener("click", async () => {
    if (!S.recBlob || !S.active) return;
    const btn = $("voice-send"); App.setBusy(btn, true);
    try {
      let key = null;
      if (S.mode === "e2e") { key = await convKey(); if (!key) throw new Error(t("locked_msg")); }
      const item = await Voice.upload(S.recBlob, S.active.id, myId, key);
      if (!RT.open) addItem(item);
      resetVoice();
    } catch (e) { App.toast(e.message, "error"); }
    App.setBusy(btn, false);
  });

  // ------------------------------------------------------------------ realtime events
  RT.on("open", () => { $("conn-dot").classList.add("on"); $("conn-text").textContent = t("online"); if (S.active) markRead(); loadConvsSoon(); });
  RT.on("close", () => { $("conn-dot").classList.remove("on"); $("conn-text").textContent = t("offline"); });
  RT.on("ack", onAck);
  RT.on("item", (d) => {
    const it = d.item;
    if (S.active && it.conversation_id === S.active.id) { addItem(it); markRead(); }
    else {
      App.toast(t("new_message_from") + " " + d.sender_name, "info");
    }
    loadConvsSoon();
  });
  RT.on("status", (d) => {
    if (!S.active || d.conversation_id !== S.active.id) return;
    updateStatus("text", d.message_ids, d.status); updateStatus("voice", d.voice_ids, d.status);
  });
  RT.on("presence", (d) => {
    S.convs.forEach((c) => { if (c.other.id === d.user_id) c.other.online = d.online; });
    if (S.active && S.active.other.id === d.user_id) { S.active.other.online = d.online; updatePeerStatus(); }
    renderConvs();
  });
  RT.on("typing", (d) => {
    if (!S.active || d.conversation_id !== S.active.id) return;
    $("typing").textContent = S.active.other.full_name + " ...";
    clearTimeout(S.typingHide); S.typingHide = setTimeout(() => { $("typing").textContent = ""; }, 3000);
  });
  RT.on("error", (d) => { App.toast(d.detail || t("error_generic"), "error"); if (d.temp_id) S.pending.delete(d.temp_id); });

  // ------------------------------------------------------------------ start
  (async () => {
    try { await loadConvs(); } catch (e) { App.toast(e.message, "error"); }
    const c = Number(new URLSearchParams(location.search).get("c"));
    if (c) openConv(c);
  })();
})();
