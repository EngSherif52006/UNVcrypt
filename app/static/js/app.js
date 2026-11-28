/* Shared helpers: API wrapper, toasts, theme/language, logout, realtime socket, notifications. */
const App = (() => {
  class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }

  function errorText(data, status) {
    if (data && Array.isArray(data.detail)) return data.detail.map((d) => (d.msg || "").replace(/^Value error, /, "")).join(". ");
    if (data && typeof data.detail === "string") return data.detail;
    return t("error_generic") + " (" + status + ")";
  }

  async function api(path, opts = {}) {
    const o = { credentials: "same-origin", ...opts, headers: { ...(opts.headers || {}) } };
    if (opts.json !== undefined) {
      o.method = o.method || "POST";
      o.headers["Content-Type"] = "application/json";
      o.body = JSON.stringify(opts.json);
      delete o.json;
    }
    const r = await fetch(path, o);
    const isJson = (r.headers.get("content-type") || "").includes("json");
    const data = isJson ? await r.json().catch(() => null) : null;
    if (!r.ok) {
      if (r.status === 401 && document.body.dataset.userId) location.href = "/login";
      throw new ApiError(errorText(data, r.status), r.status);
    }
    return data;
  }

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function toast(msg, type = "success") {
    let box = document.getElementById("toasts");
    if (!box) return;
    const el = document.createElement("div");
    el.className = "toast align-items-center text-bg-" + (type === "error" ? "danger" : type === "info" ? "primary" : "success") + " border-0";
    el.setAttribute("role", "alert");
    el.innerHTML = '<div class="d-flex"><div class="toast-body"></div><button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button></div>';
    el.querySelector(".toast-body").textContent = msg;
    box.appendChild(el);
    const inst = new bootstrap.Toast(el, { delay: 4500 });
    el.addEventListener("hidden.bs.toast", () => el.remove());
    inst.show();
  }

  function setBusy(btn, busy) {
    if (!btn) return;
    btn.disabled = busy;
    if (busy) { btn.dataset.html = btn.innerHTML; btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>'; }
    else if (btn.dataset.html) btn.innerHTML = btn.dataset.html;
  }

  function fmtTime(iso) {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }
  function fmtDateTime(iso) {
    const d = new Date(iso);
    return d.toLocaleDateString() + " " + fmtTime(iso);
  }

  // ---------------------------------------------------------------- realtime socket
  const Realtime = (() => {
    const handlers = {};
    let ws = null, retry = 0, pingTimer = null, wantOpen = false;
    const on = (type, fn) => { (handlers[type] = handlers[type] || []).push(fn); };
    const emit = (type, data) => (handlers[type] || []).forEach((fn) => { try { fn(data); } catch (e) { console.error(e); } });
    function connect() {
      wantOpen = true;
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      ws = new WebSocket(proto + "//" + location.host + "/ws");
      ws.onopen = () => { retry = 0; emit("open", {}); clearInterval(pingTimer); pingTimer = setInterval(() => send({ type: "ping" }), 25000); };
      ws.onmessage = (ev) => { let d; try { d = JSON.parse(ev.data); } catch (e) { return; } emit(d.type, d); };
      ws.onclose = () => {
        clearInterval(pingTimer); emit("close", {});
        if (wantOpen) setTimeout(connect, Math.min(15000, 1000 * 2 ** retry++));
      };
    }
    function send(obj) {
      if (ws && ws.readyState === WebSocket.OPEN) { ws.send(JSON.stringify(obj)); return true; }
      return false;
    }
    return { connect, send, on, get open() { return ws && ws.readyState === WebSocket.OPEN; } };
  })();

  const state = { suppressToast: false, me: null };

  function setBadge(n) {
    const b = document.getElementById("nav-unread");
    if (!b) return;
    b.textContent = n; b.classList.toggle("d-none", !n);
    document.title = (n ? "(" + n + ") " : "") + document.title.replace(/^\(\d+\) /, "");
  }
  let unread = 0;

  function notifyBrowser(title, body) {
    if ("Notification" in window && Notification.permission === "granted" && document.hidden) {
      try { new Notification(title, { body, icon: "/static/images/logo.svg" }); } catch (e) { /* ignore */ }
    }
  }

  function initPrivate() {
    if (!document.body.dataset.userId) return;
    const uid = Number(document.body.dataset.userId);
    Realtime.on("item", (d) => {
      if (d.item.sender_id === uid) return;
      unread += 1; setBadge(unread);
      if (!state.suppressToast) toast(t("new_message_from") + " " + d.sender_name, "info");
      notifyBrowser("UniCrypt", t("new_message_from") + " " + d.sender_name);
    });
    Realtime.connect();
    api("/api/conversations").then((cs) => { unread = cs.reduce((a, c) => a + c.unread, 0); setBadge(unread); }).catch(() => {});
    if ("Notification" in window && Notification.permission === "default") {
      document.addEventListener("click", () => Notification.requestPermission(), { once: true });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const themeBtn = document.getElementById("theme-toggle");
    if (themeBtn) themeBtn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-bs-theme");
      const next = cur === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-bs-theme", next);
      try { localStorage.setItem("uc_theme", next); } catch (e) { /* ignore */ }
    });
    const langBtn = document.getElementById("lang-toggle");
    if (langBtn) langBtn.addEventListener("click", () => {
      try { localStorage.setItem("uc_lang", window.UC_LANG === "ar" ? "en" : "ar"); } catch (e) { /* ignore */ }
      location.reload();
    });
    const out = document.getElementById("logout-btn");
    if (out) out.addEventListener("click", async (e) => { e.preventDefault(); await api("/api/auth/logout", { method: "POST" }).catch(() => {}); location.href = "/"; });
    initPrivate();
  });

  function avatar(u, cls = "") {
    if (u.profile_image) return '<img class="avatar ' + cls + '" src="' + esc(u.profile_image) + '" alt="">';
    const ini = (u.full_name || u.username || "?").trim().split(/\s+/).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
    return '<span class="avatar ' + cls + '">' + esc(ini) + "</span>";
  }

  return { avatar, api, esc, toast, setBusy, fmtTime, fmtDateTime, Realtime, state, setBadge, ApiError, notifyBrowser };
})();
