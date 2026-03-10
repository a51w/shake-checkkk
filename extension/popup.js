// popup.js — Web Safety Scanner

const API = "http://localhost:5000";

const card      = document.getElementById("card");
const cardIcon  = document.getElementById("cardIcon");
const cardTitle = document.getElementById("cardTitle");
const cardSub   = document.getElementById("cardSub");
const scoreWrap = document.getElementById("scoreWrap");
const scoreNum  = document.getElementById("scoreNum");
const barFill   = document.getElementById("barFill");
const flagsWrap = document.getElementById("flagsWrap");
const flagsList = document.getElementById("flagsList");
const errorBox  = document.getElementById("errorBox");
const scanBtn   = document.getElementById("scanBtn");
const urlBar    = document.getElementById("urlBar");
const serverDot = document.getElementById("serverDot");
const scanTime  = document.getElementById("scanTime");

// ── Check server ──────────────────────────────────────────────────────────────
async function checkServer() {
  try {
    const r = await fetch(`${API}/health`, { signal: AbortSignal.timeout(2000) });
    if (r.ok) {
      serverDot.className = "dot";
      return true;
    }
  } catch (_) {}
  serverDot.className = "dot offline";
  return false;
}

// ── UI States ─────────────────────────────────────────────────────────────────
function setScanning() {
  card.className = "card";
  cardIcon.textContent = "";
  cardTitle.style.color = "#6366f1";
  cardTitle.textContent = "scanning...";
  cardSub.textContent = "Please wait...";
  scoreWrap.style.display = "none";
  flagsWrap.style.display = "none";
  errorBox.style.display  = "none";
  scanBtn.disabled = true;
  scanBtn.innerHTML = '<div class="spinner"></div><span>scanning...</span>';
}

function setResult(data) {
  const r     = (data.result || "SAFE").toUpperCase();
  const score = data.safety_score ?? (100 - (data.risk ?? 0));

  // Card
  const iconMap  = { SAFE:"✅", SUSPICIOUS:"⚠️", DANGEROUS:"🚨" };
  const titleMap = { SAFE:"Secure", SUSPICIOUS:"Suspicious", DANGEROUS:"Dangerous" };
  const clsMap   = { SAFE:"safe", SUSPICIOUS:"suspicious", DANGEROUS:"dangerous" };

  card.className      = "card " + (clsMap[r] || "");
  cardIcon.textContent = iconMap[r] || "🔍";
  cardTitle.className  = "card-title " + (clsMap[r] || "");
  cardTitle.textContent = titleMap[r] || r;
  cardSub.textContent  = `Risk Score: ${data.risk ?? "—"}/100`;

  // Score bar
  scoreWrap.style.display = "block";
  scoreNum.textContent    = `${score}/100`;
  barFill.style.background = r === "SAFE"
    ? "linear-gradient(90deg,#059669,#10b981)"
    : r === "SUSPICIOUS"
    ? "linear-gradient(90deg,#d97706,#f59e0b)"
    : "linear-gradient(90deg,#be123c,#f43f5e)";
  barFill.style.width = "0%";
  setTimeout(() => { barFill.style.width = score + "%"; }, 50);

  // Flags
  flagsWrap.style.display = "block";
  flagsList.innerHTML = "";
  const flags = data.flags || [];
  if (flags.length === 0) {
    flagsList.innerHTML = `<div class="flag good"><span>✅</span><span>ไม่พบรูปแบบน่าสงสัย</span></div>`;
  } else {
    flags.slice(0, 5).forEach(f => {
      const d = document.createElement("div");
      d.className = "flag " + (f.bad ? "bad" : "good");
      d.innerHTML = `<span>${f.icon}</span><span>${f.text}</span>`;
      flagsList.appendChild(d);
    });
  }

  errorBox.style.display = "none";
  scanBtn.disabled = false;
  scanBtn.innerHTML = '<span>🔄</span><span>Scan again</span>';
}

function setError() {
  card.className = "card";
  cardIcon.textContent = "⚠️";
  cardTitle.style.color = "#64748b";
  cardTitle.textContent = "Cannot Scan";
  cardSub.textContent = "";
  scoreWrap.style.display = "none";
  flagsWrap.style.display = "none";
  errorBox.style.display  = "block";
  scanBtn.disabled = false;
  scanBtn.innerHTML = '<span>🔁</span><span>Try again</span>';
}

// ── Scan ──────────────────────────────────────────────────────────────────────
async function scan(url) {
  setScanning();
  const t = Date.now();
  try {
    const res = await fetch(`${API}/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    setResult(data);
    scanTime.textContent = (Date.now() - t) + "ms";
    chrome.storage.local.set({ lastResult: data, lastUrl: url });
  } catch (e) {
    setError();
  }
}

// ── Init ──────────────────────────────────────────────────────────────────────
async function init() {
  await checkServer();

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url   = tab?.url || "";

  // แสดง URL
  try {
    const p = new URL(url);
    urlBar.textContent = p.hostname + p.pathname.slice(0, 25);
  } catch (_) {
    urlBar.textContent = url.slice(0, 50) || "URL not found";
  }

  // โหลดผลล่าสุดจาก storage
  const stored = await chrome.storage.local.get(["lastResult", "lastUrl"]);
  if (stored.lastResult && stored.lastUrl === url) {
    setResult(stored.lastResult);
  }

  // Scan button
  scanBtn.addEventListener("click", async () => {
    if (!url || url.startsWith("chrome://")) return;
    const online = await checkServer();
    if (!online) { setError(); return; }
    scan(url);
  });
}

init();