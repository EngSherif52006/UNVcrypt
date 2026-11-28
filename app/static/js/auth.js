(function () {
  const showErr = (m) => { const e = document.getElementById("form-error"); e.textContent = m; e.classList.remove("d-none"); };
  const nextUrl = () => { const n = new URLSearchParams(location.search).get("next"); return n && n.startsWith("/") && !n.startsWith("//") ? n : "/dashboard"; };

  const login = document.getElementById("login-form");
  if (login) login.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = login.querySelector("button[type=submit]");
    App.setBusy(btn, true);
    try {
      await App.api("/api/auth/login", { json: { username: login.username.value, password: login.password.value } });
      location.href = nextUrl();
    } catch (err) { showErr(err.message); App.setBusy(btn, false); }
  });

  const reg = document.getElementById("register-form");
  if (reg) {
    const roleInputs = reg.querySelectorAll("input[name=role]");
    const invite = document.getElementById("invite-box");
    roleInputs.forEach((r) => r.addEventListener("change", () => invite.classList.toggle("d-none", reg.role.value !== "professor")));
    reg.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (reg.password.value !== reg.password2.value) return showErr(t("pw_mismatch"));
      const btn = reg.querySelector("button[type=submit]");
      App.setBusy(btn, true);
      try {
        await App.api("/api/auth/register", { json: {
          username: reg.username.value, password: reg.password.value, role: reg.role.value,
          full_name: reg.full_name.value, department: reg.department.value,
          invite_code: reg.role.value === "professor" ? (reg.invite_code.value || null) : null } });
        location.href = "/dashboard";
      } catch (err) { showErr(err.message); App.setBusy(btn, false); }
    });
  }
})();
