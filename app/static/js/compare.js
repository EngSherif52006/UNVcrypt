(function () {
  const $ = (id) => document.getElementById(id);
  const SEC = { broken: "sec-broken", weak: "sec-weak", obsolete: "sec-obsolete", strong: "sec-strong" };
  let charts = [];

  function draw(rows) {
    charts.forEach((c) => c.destroy()); charts = [];
    const labels = rows.map((r) => r.name);
    const colors = rows.map((r) => (r.type === "classical" ? "#e08a00" : r.security === "strong" ? "#1fb26b" : "#b45309"));
    const common = { responsive: true, plugins: { legend: { labels: { color: getComputedStyle(document.body).color } } },
      scales: { x: { ticks: { color: getComputedStyle(document.body).color } }, y: { ticks: { color: getComputedStyle(document.body).color } } } };
    charts.push(new Chart($("chart-time"), { type: "bar",
      data: { labels, datasets: [{ label: t("enc_time") + " (" + t("ms") + ")", data: rows.map((r) => r.encrypt_ms), backgroundColor: colors },
                                 { label: t("dec_time") + " (" + t("ms") + ")", data: rows.map((r) => r.decrypt_ms), backgroundColor: "#4c6fa5" }] },
      options: { ...common, scales: { ...common.scales, y: { ...common.scales.y, type: "logarithmic" } } } }));
    charts.push(new Chart($("chart-size"), { type: "bar",
      data: { labels, datasets: [{ label: t("ciphertext_bytes"), data: rows.map((r) => r.ciphertext_bytes), backgroundColor: colors }] }, options: common }));
  }

  async function run() {
    const e = $("cmp-error"); e.classList.add("d-none");
    const btn = $("run"); App.setBusy(btn, true);
    try {
      const rows = await App.api("/api/encryption/compare", { json: { plaintext: $("sample").value, repeats: Number($("repeats").value) || 10 } });
      $("cmp-body").innerHTML = rows.map((r) => "<tr><td><strong>" + App.esc(r.name) + "</strong></td><td>" + t(r.type) + "</td><td>" + r.encrypt_ms + "</td><td>" + r.decrypt_ms +
        "</td><td>" + r.ciphertext_bytes + '</td><td class="' + SEC[r.security] + ' fw-semibold">' + App.esc(r.security_label) + "</td></tr>").join("");
      draw(rows);
    } catch (err) { e.textContent = err.message; e.classList.remove("d-none"); }
    App.setBusy(btn, false);
  }
  $("run").addEventListener("click", run);
  run();
})();
