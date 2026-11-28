(function () {
  const $ = (id) => document.getElementById(id);
  const myId = Number(document.body.dataset.userId);
  const isProf = document.body.dataset.role === "professor";
  let rec = null, blob = null, timer = null;

  async function loadConvs() {
    const cs = await App.api("/api/conversations");
    const sel = $("conv-select");
    sel.innerHTML = cs.length ? "" : '<option value="">' + t("no_conversations") + "</option>";
    cs.forEach((c) => { const o = document.createElement("option"); o.value = c.id; o.textContent = c.other.full_name; sel.appendChild(o); });
  }

  function showPreview(b) {
    blob = b; $("preview-audio").src = URL.createObjectURL(b); $("preview-box").classList.remove("d-none");
  }
  function reset() { blob = null; $("preview-box").classList.add("d-none"); $("audio-file").value = ""; }

  $("rec-btn").addEventListener("click", async () => {
    const btn = $("rec-btn");
    if (!VoiceRecorder.supported()) return App.toast(t("mic_denied"), "error");
    if (rec && rec.rec && rec.rec.state === "recording") {
      showPreview(await rec.stop());
      clearInterval(timer); $("rec-state").classList.add("d-none");
      btn.innerHTML = '<i class="bi bi-mic"></i> ' + t("record"); btn.classList.remove("btn-danger");
      return;
    }
    try { reset(); rec = new VoiceRecorder(); await rec.start(); } catch (e) { return App.toast(t("mic_denied"), "error"); }
    const t0 = Date.now();
    $("rec-state").classList.remove("d-none");
    btn.innerHTML = '<i class="bi bi-stop-fill"></i> ' + t("stop"); btn.classList.add("btn-danger");
    timer = setInterval(() => { const s = Math.floor((Date.now() - t0) / 1000); $("rec-time").textContent = Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); }, 500);
  });
  $("audio-file").addEventListener("change", (e) => { const f = e.target.files[0]; if (f) showPreview(f); });
  $("discard-voice").addEventListener("click", reset);

  $("send-voice").addEventListener("click", async () => {
    const cid = Number($("conv-select").value);
    if (!blob || !cid) return App.toast(t("choose_conv"), "error");
    const btn = $("send-voice"); App.setBusy(btn, true);
    try { await Voice.upload(blob, cid, myId, null); App.toast(t("saved")); reset(); loadInbox(); }
    catch (e) { App.toast(e.message, "error"); }
    App.setBusy(btn, false);
  });

  async function audioFrom(url, holder) {
    const r = await fetch(url, { credentials: "same-origin" });
    if (!r.ok) throw new Error(t("error_generic"));
    const a = document.createElement("audio"); a.controls = true; a.className = "w-100 mt-1";
    a.src = URL.createObjectURL(await r.blob()); holder.appendChild(a); a.play().catch(() => {});
  }

  async function loadInbox() {
    const items = await App.api("/api/voice/inbox");
    const box = $("inbox");
    box.innerHTML = items.length ? "" : '<div class="p-3 text-body-secondary">' + t("no_voice") + "</div>";
    items.forEach((v) => {
      const li = document.createElement("div"); li.className = "list-group-item";
      const mine = v.sender_id === myId;
      li.innerHTML = '<div class="d-flex justify-content-between"><strong>' + (mine ? "→ " : "← ") + App.esc(v.other.full_name) + "</strong><small class='text-body-secondary'>" + App.fmtDateTime(v.created_at) + "</small></div>" +
        '<span class="badge ' + (v.e2e ? "badge-e2e" : "badge-srv") + '">' + (v.e2e ? "E2E" : "SRV") + " AES-GCM</span> ";
      const holder = document.createElement("div");
      const b = document.createElement("button"); b.className = "btn btn-sm btn-outline-secondary";
      if (v.e2e) { b.innerHTML = '<i class="bi bi-chat-dots"></i> Chat'; b.addEventListener("click", () => { location.href = "/chat?c=" + v.conversation_id; }); }
      else { b.innerHTML = '<i class="bi bi-play-fill"></i>'; b.addEventListener("click", async () => { b.remove(); try { await audioFrom(v.url, holder); } catch (e) { App.toast(e.message, "error"); } }); }
      li.append(b, holder); box.appendChild(li);
    });
  }

  async function loadSaved() {
    const box = $("saved-list"); if (!box) return;
    const rows = await App.api("/api/voice/saved");
    box.innerHTML = rows.length ? "" : '<div class="p-3 text-body-secondary">' + t("no_voice") + "</div>";
    rows.forEach((s) => {
      const li = document.createElement("div"); li.className = "list-group-item";
      li.innerHTML = '<div class="d-flex justify-content-between align-items-center"><strong>' + App.esc(s.title) + '</strong><small class="text-body-secondary"><i class="bi bi-patch-check"></i> ' + t("real_rec") + "</small></div>";
      const holder = document.createElement("div");
      const mk = (cls, html, fn) => { const b = document.createElement("button"); b.className = "btn btn-sm " + cls + " me-1 mt-1"; b.innerHTML = html; b.addEventListener("click", fn); return b; };
      li.append(
        mk("btn-outline-secondary", '<i class="bi bi-play-fill"></i>', async (e) => { e.currentTarget.remove(); try { await audioFrom("/api/voice/saved/" + s.id + "/audio", holder); } catch (err) { App.toast(err.message, "error"); } }),
        mk("btn-uc", '<i class="bi bi-send"></i> ' + t("reuse_send"), async () => {
          const cid = Number($("conv-select").value); if (!cid) return App.toast(t("choose_conv"), "error");
          try { await App.api("/api/voice/saved/" + s.id + "/send", { json: { conversation_id: cid } }); App.toast(t("saved")); loadInbox(); } catch (err) { App.toast(err.message, "error"); }
        }),
        mk("btn-outline-danger", '<i class="bi bi-trash"></i> ' + t("delete"), async () => {
          try { await App.api("/api/voice/saved/" + s.id, { method: "DELETE" }); loadSaved(); } catch (err) { App.toast(err.message, "error"); }
        }),
        holder);
      box.appendChild(li);
    });
  }

  if (isProf) $("save-voice").addEventListener("click", async () => {
    const title = $("save-title").value.trim();
    if (!blob || !title) return App.toast(t("voice_title"), "error");
    if (!$("consent").checked) return App.toast(t("consent_voice"), "error");
    const fd = new FormData();
    fd.append("title", title); fd.append("consent", "true"); fd.append("mime_type", blob.type || "audio/webm"); fd.append("file", blob, "saved.webm");
    const btn = $("save-voice"); App.setBusy(btn, true);
    try { await App.api("/api/voice/saved", { method: "POST", body: fd }); App.toast(t("saved")); $("save-title").value = ""; $("consent").checked = false; loadSaved(); }
    catch (e) { App.toast(e.message, "error"); }
    App.setBusy(btn, false);
  });

  App.Realtime.on("item", (d) => { if (d.item.kind === "voice") loadInbox().catch(() => {}); });
  loadConvs().catch((e) => App.toast(e.message, "error"));
  loadInbox().catch((e) => App.toast(e.message, "error"));
  loadSaved().catch(() => {});
})();
