(function () {
  const role = document.body.dataset.role;
  let target = role === "professor" ? "student" : "professor";
  const convBox = document.getElementById("conv-list");
  const results = document.getElementById("results");
  const q = document.getElementById("q"), dept = document.getElementById("dept");

  function preview(c) {
    if (!c.last) return "";
    if (c.last.kind === "voice") return '<i class="bi bi-mic"></i> ' + t("encrypted_voice");
    if (c.last.e2e) return '<i class="bi bi-lock-fill"></i> ' + t("locked_msg").replace(/ \(.*\)/, "");
    return App.esc(c.last.preview || "");
  }

  async function loadConvs() {
    const cs = await App.api("/api/conversations");
    convBox.innerHTML = cs.length ? "" : '<div class="p-3 text-body-secondary">' + t("no_conversations") + "</div>";
    cs.forEach((c) => {
      const a = document.createElement("a");
      a.href = "/chat?c=" + c.id;
      a.className = "list-group-item list-group-item-action d-flex align-items-center gap-2";
      a.innerHTML = App.avatar(c.other) + '<div class="flex-grow-1 text-truncate"><div class="fw-semibold"><span class="dot ' + (c.other.online ? "on" : "") + '"></span> ' +
        App.esc(c.other.full_name) + '</div><small class="text-body-secondary">' + preview(c) + "</small></div>" +
        (c.unread ? '<span class="badge bg-danger rounded-pill">' + c.unread + "</span>" : "");
      convBox.appendChild(a);
    });
  }

  let timer;
  async function search() {
    const p = new URLSearchParams({ role: target });
    if (q.value.trim()) p.set("q", q.value.trim());
    if (dept.value) p.set("department", dept.value);
    results.innerHTML = '<div class="text-body-secondary">' + t("loading") + "</div>";
    const users = await App.api("/api/users?" + p);
    results.innerHTML = users.length ? "" : '<div class="text-body-secondary">' + t("no_results") + "</div>";
    users.forEach((u) => {
      const col = document.createElement("div");
      col.className = "col-12 col-md-6";
      col.innerHTML = '<div class="card user-card h-100"><div class="card-body d-flex gap-2 align-items-center">' + App.avatar(u) +
        '<div class="flex-grow-1 text-truncate"><div class="fw-semibold">' + App.esc(u.full_name) + ' <span class="dot ' + (u.online ? "on" : "") + '"></span></div>' +
        '<small class="text-body-secondary">' + App.esc(u.department || "") + "</small></div>" +
        '<button class="btn btn-uc btn-sm" ' + (u.accepts_messages ? "" : "disabled") + ">" + t("start_chat") + "</button></div></div>";
      col.querySelector("button").addEventListener("click", async (e) => {
        App.setBusy(e.currentTarget, true);
        try { const c = await App.api("/api/conversations", { json: { user_id: u.id } }); location.href = "/chat?c=" + c.id; }
        catch (err) { App.toast(err.message, "error"); App.setBusy(e.currentTarget, false); }
      });
      results.appendChild(col);
    });
  }

  document.querySelectorAll("#target-tabs button").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("#target-tabs button").forEach((x) => x.classList.remove("active"));
    b.classList.add("active"); target = b.dataset.target; search();
  }));
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(search, 300); });
  dept.addEventListener("change", search);

  const accepts = document.getElementById("accepts");
  if (accepts) {
    App.api("/api/auth/me").then((me) => { accepts.checked = me.accepts_messages; });
    accepts.addEventListener("change", () => App.api("/api/users/me", { method: "PATCH", json: { accepts_messages: accepts.checked } })
      .then(() => App.toast(t("saved"))).catch((e) => App.toast(e.message, "error")));
  }
  loadConvs().catch((e) => App.toast(e.message, "error"));
  App.Realtime.on("item", () => loadConvs().catch(() => {}));
  App.Realtime.on("presence", () => loadConvs().catch(() => {}));
  search().catch((e) => App.toast(e.message, "error"));
})();
