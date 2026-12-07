let lastResult = null;
let filterLevel = "All";

function esc(s) {
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function contextHtml(text) {
  const lines = String(text || "").split("\n");
  const hasMark = lines.some(l => l.includes("<-- improve here"));
  return lines.map(l => {
    const e = esc(l) || "&nbsp;";
    if (l.includes("<-- improve here") || !hasMark) return `<span class="bad-line">${e}</span>`;
    return `<span class="code-line">${e}</span>`;
  }).join("");
}
function changedLineSet(origText, fixedText) {
  const a = String(origText || "").split("\n"), b = String(fixedText || "").split("\n");
  const n = a.length, m = b.length;
  const dp = [];
  for (let i = 0; i <= n; i++) dp.push(new Array(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const changed = new Set();
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) { i++; }
    else { changed.add(j); j++; }
  }
  while (j < m) { changed.add(j); j++; }
  return changed;
}
function fixedCodeHtml(origText, fixedText) {
  const changed = changedLineSet(origText, fixedText);
  return String(fixedText || "").split("\n").map((l, idx) => {
    const e = esc(l) || "&nbsp;";
    return changed.has(idx) ? `<span class="changed-line">${e}</span>` : `<span class="code-line">${e}</span>`;
  }).join("");
}
const EXT_LANG = {py: "Python", js: "JavaScript", ts: "TypeScript", java: "Java", c: "C", cpp: "C++", cc: "C++", cs: "C#", go: "Go", php: "PHP", rb: "Ruby"};
function setLanguageFromName(name) {
  const ext = (name || "").split(".").pop().toLowerCase();
  if (EXT_LANG[ext]) document.getElementById("language").value = EXT_LANG[ext];
}
document.getElementById("fileInput").addEventListener("change", async (e) => {
  const f = e.target.files[0]; if (!f) return;
  document.getElementById("code").value = await f.text();
  document.getElementById("fileName").textContent = f.name;
  setLanguageFromName(f.name);
});
function setFilter(l) {
  filterLevel = l;
  document.querySelectorAll("[data-filter]").forEach(b => b.style.outline = b.dataset.filter === l ? "2px solid #0f766e" : "none");
  render();
}
function render() {
  const box = document.getElementById("results");
  if (!lastResult) { box.innerHTML = '<p class="empty">Paste code, then press Analyze.</p>'; return; }
  const s = lastResult.summary;
  const findings = lastResult.findings.filter(f => filterLevel === "All" || f.level === filterLevel);
  let html = `<div class="score-wrap">
    <div class="ring" style="--p:${s.security_score}%"><div style="position:relative;text-align:center"><b>${s.security_score}</b><small>Grade ${s.grade} / 100</small></div></div>
    <div><h2 style="margin:0">Security report</h2>
    <p class="hint" style="margin:6px 0">${(s.languages && s.languages.length > 1) ? "Languages: " + s.languages.map(esc).join(", ") : "Language: " + esc(s.language || "Unknown")} &middot; ${s.total} finding(s) in ${s.lines} lines. Highest risk: ${s.max_risk}/10.
    ${s.routes.length ? "Routes found: " + s.routes.map(esc).join(", ") : "No Flask routes found in this file."}</p>
    <p class="hint">Sorted by risk, not just by severity. A bug on a public route with user input reaching it ranks higher than the same bug hidden inside an internal helper.</p></div></div>
    <div class="stats">
      <div class="stat crit"><b>${s.critical}</b><span>Critical</span></div>
      <div class="stat high"><b>${s.high}</b><span>High</span></div>
      <div class="stat med"><b>${s.medium}</b><span>Medium</span></div>
      <div class="stat low"><b>${s.low}</b><span>Low</span></div>
    </div>
    <div class="row" style="margin-top:14px">
      <button class="primary" id="correctedBtn" onclick="getCorrectedCode()">Get advanced corrected code</button>
    </div>
    <p class="hint">The corrected version of this code appears below the report automatically, to download or copy.</p>
    <div class="row" style="margin-top:14px">
      ${["All","Critical","High","Medium","Low"].map(l => `<button class="secondary" data-filter="${l}" onclick="setFilter('${l}')">${l}</button>`).join("")}
    </div>`;
  if (!findings.length) {
    html += `<p class="empty">No findings at this filter level. ${s.total === 0 ? "Clean scan — no known patterns found. That does not prove the code is perfectly secure, only that none of the checked patterns matched." : ""}</p>`;
  }
  findings.forEach(f => {
    html += `<div class="finding"><h3>${esc(f.title)}<span class="badge ${esc(f.level)}">${esc(f.level)} ${f.risk_score}/10</span></h3>
      <div class="meta">${esc(f.cwe)} &middot; Line ${f.line}${f.context.route ? " &middot; Route " + esc(f.context.route) : ""}${f.context.tainted_flow ? " &middot; User input reaches this code" : ""}${f.context.public_route ? " &middot; Public route, no login check" : ""}</div>
      <p>${esc(f.description)}</p>
      <h3 style="font-size:14px">Where to improve — Line ${f.line}</h3><pre>${contextHtml(f.code_context || f.code)}</pre>
      <h3 style="font-size:14px">Why this score</h3><ul class="why">${f.why.map(w => `<li>${esc(w)}</li>`).join("")}</ul>
      <h3 style="font-size:14px">How to fix it</h3><pre>${esc(f.fix)}</pre>
      <p class="hint">The full corrected code for the whole file is below the report.</p></div>`;
  });
  box.innerHTML = html;
  document.querySelectorAll("[data-filter]").forEach(b => b.style.outline = b.dataset.filter === filterLevel ? "2px solid #0f766e" : "none");
}
let lastFixedCode = "";
async function getCorrectedCode(scroll = true) {
  const code = document.getElementById("code").value;
  if (!code.trim()) { alert("Paste some Python code first."); return; }
  const btn = document.getElementById("correctedBtn");
  if (btn) { btn.textContent = "Fixing..."; btn.disabled = true; }
  try {
    const r = await fetch("/api/fix", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, deployment: document.getElementById("deployment").value, sensitive_data: document.getElementById("sensitiveData").checked, language: document.getElementById("language").value }) });
    const data = await r.json();
    if (!r.ok) { alert(data.error || "Fix failed"); return; }
    lastFixedCode = data.fixed_code;
    const ol = data.original.summary;
    const langText = (ol.languages && ol.languages.length > 1) ? "Languages: " + ol.languages.join(", ") : "Language: " + (ol.language || "Unknown");
    document.getElementById("correctedSummary").textContent =
      `${langText} · Original: ${ol.security_score}/100 (${ol.total} findings) → Corrected: ${data.fixed.summary.security_score}/100 (${data.fixed.summary.total} findings).`;
    document.getElementById("correctedChanges").innerHTML = data.changes.map(c => `<li>${esc(c)}</li>`).join("");
    document.getElementById("correctedCode").innerHTML = fixedCodeHtml(code, data.fixed_code);
    document.getElementById("correctedSection").style.display = "block";
    if (scroll) document.getElementById("correctedSection").scrollIntoView({ behavior: "smooth" });
  } catch (e) { alert("Could not reach the server. Is it running?"); }
  finally { if (btn) { btn.textContent = "Get advanced corrected code"; btn.disabled = false; } }
}
function copyFixed() {
  if (!lastFixedCode) return;
  const done = () => alert("Corrected code copied.");
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(lastFixedCode).then(done).catch(() => {
      const t = document.createElement("textarea"); t.value = lastFixedCode; document.body.appendChild(t); t.select();
      try { document.execCommand("copy"); done(); } catch (e) { alert("Copy failed, select the code manually."); }
      document.body.removeChild(t);
    });
  }
}
function downloadFixed() {
  if (!lastFixedCode) return;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([lastFixedCode], { type: "text/plain" }));
  a.download = "corrected_code.py"; a.click(); URL.revokeObjectURL(a.href);
}
function useFixed() {
  if (!lastFixedCode) return;
  document.getElementById("code").value = lastFixedCode;
  document.getElementById("analyzer").scrollIntoView({ behavior: "smooth" });
  analyze();
}
async function analyze() {
  const code = document.getElementById("code").value;
  const btn = document.getElementById("analyzeBtn");
  btn.textContent = "Analyzing..."; btn.disabled = true;
  try {
    const r = await fetch("/api/analyze", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, deployment: document.getElementById("deployment").value, sensitive_data: document.getElementById("sensitiveData").checked, language: document.getElementById("language").value }) });
    const data = await r.json();
    if (!r.ok) { alert(data.error || "Analysis failed"); return; }
    lastResult = data; filterLevel = "All";
    if (data.summary && data.summary.language) { const sel = document.getElementById("language"); if ([...sel.options].some(o => o.value === data.summary.language)) sel.value = data.summary.language; }
    document.getElementById("correctedSection").style.display = "none";
    render();
    document.getElementById("results").scrollIntoView({ behavior: "smooth", block: "start" });
    if (data.summary && data.summary.total > 0) getCorrectedCode(false);
  } catch (e) { alert("Could not reach the server. Is it running?"); }
  finally { btn.textContent = "Analyze code"; btn.disabled = false; }
}
document.getElementById("analyzeBtn").onclick = analyze;
document.getElementById("copyFixedBtn").onclick = copyFixed;
document.getElementById("downloadFixedBtn").onclick = downloadFixed;
document.getElementById("useFixedBtn").onclick = useFixed;
render();
