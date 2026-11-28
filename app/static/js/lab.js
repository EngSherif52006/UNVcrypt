(function () {
  const $ = (id) => document.getElementById(id);
  const L = window.UC_LANG === "ar" ? "ar" : "en";
  let algos = [];
  const SEC = { broken: "sec-broken", weak: "sec-weak", obsolete: "sec-obsolete", strong: "sec-strong" };
  const cur = () => algos.find((a) => a.id === $("algo").value);

  function showInfo() {
    const a = cur(); if (!a) return;
    $("key").value = a.default_key; $("key-hint").textContent = a.key_hint[L];
    $("algo-info").innerHTML = "<h5>" + App.esc(a.name) + ' <span class="badge text-bg-secondary">' + t(a.type) + "</span></h5>" +
      '<p class="fw-semibold ' + SEC[a.security] + '"><i class="bi bi-shield-' + (a.security === "strong" ? "check" : "exclamation") + '"></i> ' + App.esc(a.security_label) + "</p>" +
      "<h6>" + t("how_it_works") + "</h6><p>" + App.esc(a.explanation[L]) + "</p><h6>" + t("limitations") + "</h6><p>" + App.esc(a.limitations[L]) + "</p>";
    $("cipher").value = ""; $("result").textContent = ""; $("aes-details").innerHTML = "";
    ["enc-time", "enc-size", "dec-time"].forEach((i) => { $(i).textContent = "-"; });
  }
  const err = (m) => { const e = $("lab-error"); e.textContent = m || ""; e.classList.toggle("d-none", !m); };

  $("algo").addEventListener("change", showInfo);
  $("enc-btn").addEventListener("click", async () => {
    err(""); const btn = $("enc-btn"); App.setBusy(btn, true);
    try {
      const r = await App.api("/api/encryption/encrypt", { json: { algorithm: $("algo").value, plaintext: $("plain").value, key: $("key").value } });
      $("cipher").value = r.ciphertext; $("enc-time").textContent = r.time_ms; $("enc-size").textContent = r.ciphertext_bytes;
      $("aes-details").innerHTML = r.details ? "<pre class='lab-out mb-0'>salt:  " + r.details.salt_hex + "\nnonce: " + r.details.nonce_hex + "\ntag:   " + r.details.tag_hex + "</pre>" : "";
      $("result").textContent = ""; $("dec-time").textContent = "-";
    } catch (e) { err(e.message); }
    App.setBusy(btn, false);
  });
  $("dec-btn").addEventListener("click", async () => {
    err(""); const btn = $("dec-btn"); App.setBusy(btn, true);
    try {
      const r = await App.api("/api/encryption/decrypt", { json: { algorithm: $("algo").value, ciphertext: $("cipher").value, key: $("key").value } });
      $("result").textContent = r.plaintext; $("dec-time").textContent = r.time_ms;
    } catch (e) { err(e.message); $("result").textContent = ""; }
    App.setBusy(btn, false);
  });

  App.api("/api/encryption/algorithms").then((list) => {
    algos = list;
    $("algo").innerHTML = list.map((a) => '<option value="' + a.id + '">' + App.esc(a.name) + " (" + t(a.type) + ")</option>").join("");
    showInfo();
  }).catch((e) => err(e.message));
})();
