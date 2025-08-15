// static/dashboard.js

let chartDaily, chartSeverity, chartVector, chartVendors, chartProducts, chartCompare;

const CHART_OPTS = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 200 },
  plugins: {
    legend: { labels: { font: { size: 11 } } },
    tooltip: { bodyFont: { size: 11 }, titleFont: { size: 12 } }
  },
  scales: {
    x: { ticks: { font: { size: 10 }, maxRotation: 45, minRotation: 0 } },
    y: { ticks: { font: { size: 10 } }, beginAtZero: true }
  }
};

// Helpers
const $ = (sel) => document.querySelector(sel);
function setLoading(on) { $("#loading").style.display = on ? "flex" : "none"; }
function shorten(labels, max = 22) {
  return labels.map(s => (s && s.length > max ? s.slice(0, max - 1) + "…" : s));
}
function topN(labels, values, n = 8) { // tighter: show top 8
  const zipped = labels.map((l, i) => ({ l, v: Number(values[i] ?? 0) }));
  zipped.sort((a, b) => b.v - a.v);
  const top = zipped.slice(0, n);
  return { labels: top.map(x => x.l), values: top.map(x => x.v) };
}
function showNo(id, show) { const el = $(id); if (el) el.style.display = show ? "block" : "none"; }
function destroy(chart) { if (chart) chart.destroy(); }

// ---- SUMMARY ----
async function loadSummary() {
  try {
    setLoading(true);
    const days = $("#days").value || 30;
    const q = $("#q").value || "";
    const url = `/api/summary?days=${encodeURIComponent(days)}${q ? `&q=${encodeURIComponent(q)}` : ""}`;
    const res = await fetch(url);
    const data = await res.json();

    $("#kpi-rows").innerText = data.totals?.rows ?? 0;
    $("#kpi-unique").innerText = data.totals?.unique_cves ?? 0;

    // Daily/weekly trend
    const byDay = data.charts?.by_day || [];
    const dLabels = byDay.map(d => d.published_date);
    const dCounts = byDay.map(d => Number(d.count || 0));
    const isWeekly = (data.charts?.granularity === "weekly");
    const seriesLabel = isWeekly ? "CVEs per week" : "CVEs per day";

    destroy(chartDaily);
    showNo("#noDaily", byDay.length === 0);
    chartDaily = byDay.length ? new Chart($("#chartDaily"), {
      type: "line",
      data: { labels: dLabels, datasets: [{ label: seriesLabel, data: dCounts, tension: 0.25, pointRadius: 0 }] },
      options: { ...CHART_OPTS }
    }) : null;

    // Severity
    const bySev = data.charts?.by_severity || [];
    const sLabels = bySev.map(d => d.severity);
    const sCounts = bySev.map(d => Number(d.count || 0));
    destroy(chartSeverity);
    showNo("#noSev", bySev.length === 0);
    chartSeverity = bySev.length ? new Chart($("#chartSeverity"), {
      type: "bar",
      data: { labels: shorten(sLabels, 14), datasets: [{ label: "Count", data: sCounts, maxBarThickness: 36 }] },
      options: { ...CHART_OPTS }
    }) : null;

    // Attack vector
    const byVec = data.charts?.by_vector || [];
    const vLabels = byVec.map(d => d.attack_vector);
    const vCounts = byVec.map(d => Number(d.count || 0));
    destroy(chartVector);
    showNo("#noVec", byVec.length === 0);
    chartVector = byVec.length ? new Chart($("#chartVector"), {
      type: "bar",
      data: { labels: vLabels, datasets: [{ label: "Count", data: vCounts, maxBarThickness: 36 }] },
      options: { ...CHART_OPTS }
    }) : null;

    // Vendors (horizontal bars)
    let vendLabels = (data.charts?.top_vendors || []).map(d => d.vendor);
    let vendCounts = (data.charts?.top_vendors || []).map(d => Number(d.count || 0));
    ({ labels: vendLabels, values: vendCounts } = topN(vendLabels, vendCounts, 8));
    destroy(chartVendors);
    showNo("#noVendors", vendLabels.length === 0);
    chartVendors = vendLabels.length ? new Chart($("#chartVendors"), {
      type: "bar",
      data: { labels: shorten(vendLabels, 20), datasets: [{ label: "CVEs", data: vendCounts }] },
      options: { ...CHART_OPTS, indexAxis: "y" }
    }) : null;

    // Products (horizontal bars)
    let prodLabels = (data.charts?.top_products || []).map(d => `${d.vendor} :: ${d.product}`);
    let prodCounts = (data.charts?.top_products || []).map(d => Number(d.count || 0));
    ({ labels: prodLabels, values: prodCounts } = topN(prodLabels, prodCounts, 8));
    destroy(chartProducts);
    showNo("#noProducts", prodLabels.length === 0);
    chartProducts = prodLabels.length ? new Chart($("#chartProducts"), {
      type: "bar",
      data: { labels: shorten(prodLabels, 28), datasets: [{ label: "CVEs", data: prodCounts }] },
      options: { ...CHART_OPTS, indexAxis: "y" }
    }) : null;

  } catch (e) {
    console.error("loadSummary error:", e);
    alert("Failed to load summary. Check server logs and browser console.");
  } finally {
    setLoading(false);
  }
}

// ---- SCORE ----
async function scoreWithModel() {
  try {
    setLoading(true);
    const days = $("#days").value || 30;
    const q = $("#q").value || "";
    const url = `/api/score?days=${encodeURIComponent(days)}${q ? `&q=${encodeURIComponent(q)}` : ""}`;
    const res = await fetch(url);
    const data = await res.json();
    if (data.error) { alert(data.error); return; }

    const labels = Array.from(new Set([
      ...Object.keys(data.compare?.nvd || {}),
      ...Object.keys(data.compare?.model || {})
    ])).sort();

    const nvdCounts = labels.map(l => Number(data.compare?.nvd?.[l] || 0));
    const mdlCounts = labels.map(l => Number(data.compare?.model?.[l] || 0));

    destroy(chartCompare);
    const emptyCompare = !labels.length || (nvdCounts.every(v => v === 0) && mdlCounts.every(v => v === 0));
    showNo("#noCompare", emptyCompare);

    if (!emptyCompare) {
      chartCompare = new Chart($("#chartCompare"), {
        type: "bar",
        data: {
          labels: shorten(labels, 14),
          datasets: [
            { label: "NVD", data: nvdCounts, backgroundColor: "rgba(33,150,243,0.8)", borderColor: "rgba(33,150,243,1)", borderWidth: 1, maxBarThickness: 28, categoryPercentage: 0.7, barPercentage: 0.9 },
            { label: "My Model", data: mdlCounts, backgroundColor: "rgba(76,175,80,0.8)", borderColor: "rgba(76,175,80,1)", borderWidth: 1, maxBarThickness: 28, categoryPercentage: 0.7, barPercentage: 0.9 }
          ]
        },
        options: { ...CHART_OPTS }
      });
    }

    // Table
    const tbody = $("#scoreTable tbody");
    tbody.innerHTML = "";
    (data.scored || []).slice(0, 20).forEach(r => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${r.id || ""}</td>
        <td>${r.published_date || ""}</td>
        <td>${r.vector || ""}</td>
        <td>${r.nvd_severity || ""}</td>
        <td>${r.predicted || ""}</td>
        <td>${r.confidence !== undefined && r.confidence !== null ? Number(r.confidence).toFixed(3) : ""}</td>
      `;
      tbody.appendChild(tr);
    });

  } catch (e) {
    console.error("scoreWithModel error:", e);
    alert("Failed to score with model. Check server logs and browser console.");
  } finally {
    setLoading(false);
  }
}

// ---- CSV ----
function downloadScoredCsv() {
  const days = $("#days").value || 30;
  const q = $("#q").value || "";
  const url = `/api/score.csv?days=${encodeURIComponent(days)}${q ? `&q=${encodeURIComponent(q)}` : ""}`;
  window.location.href = url;
}

// ---- Wire UI ----
$("#load")?.addEventListener("click", loadSummary);
$("#score")?.addEventListener("click", scoreWithModel);
$("#downloadCsv")?.addEventListener("click", downloadScoredCsv);

// Range preset buttons
document.querySelectorAll("#rangeBtns button").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#rangeBtns button").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    $("#days").value = btn.dataset.days;
    loadSummary();
  });
});

// Initial load
loadSummary();
