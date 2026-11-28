(function () {
  const $ = (id) => document.getElementById(id);
  const form = $("profile-form");

  async function refresh() {
    const me = await App.api("/api/auth/me");
    $("avatar-box").innerHTML = App.avatar(me, "avatar-lg");
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const err = $("profile-error"); err.classList.add("d-none");
    const body = { full_name: $("full_name").value, department: $("department").value, bio: $("bio").value };
    if ($("accepts")) body.accepts_messages = $("accepts").checked;
    try { await App.api("/api/users/me", { method: "PATCH", json: body }); App.toast(t("saved")); }
    catch (ex) { err.textContent = ex.message; err.classList.remove("d-none"); }
  });

  $("avatar-file").addEventListener("change", async (e) => {
    const f = e.target.files[0]; if (!f) return;
    const fd = new FormData(); fd.append("file", f);
    try { await App.api("/api/users/me/avatar", { method: "POST", body: fd }); App.toast(t("saved")); refresh(); }
    catch (ex) { App.toast(ex.message, "error"); }
  });

  App.api("/api/keys/me").then(async (k) => {
    $("keys-status").textContent = t("keys_ready");
    $("fp").textContent = E2E.formatFingerprint(k.fingerprint); $("fp-box").classList.remove("d-none");
  }).catch(() => { $("keys-status").textContent = t("keys_none"); });
  refresh();
})();
