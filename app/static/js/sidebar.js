document.addEventListener("DOMContentLoaded", async () => {
  const box = document.getElementById("side-avatar");
  if (!box) return;
  try { box.innerHTML = App.avatar(await App.api("/api/auth/me")); } catch (e) { /* ignore */ }
});
