// background.js — SHAKE CHECK Service Worker

const API_URL = "http://localhost:5000/check";

const cache = new Map();
const CACHE_TTL = 5 * 60 * 1000;

function shouldSkip(url) {
  return !url ||
    url.startsWith("chrome://") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("edge://") ||
    url.startsWith("about:") ||
    url.startsWith("devtools://");
}

async function scanUrl(url) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.time < CACHE_TTL) return hit.result;

  try {
    const res = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const result = await res.json();
    cache.set(url, { result, time: Date.now() });
    return result;
  } catch (e) {
    console.error("Scan failed:", e.message);
    return null;
  }
}

// แก้ตรงนี้ — ห่อด้วย try/catch ทั้งหมด
function setBadge(tabId, result) {
  try {
    if (!chrome.action) return; // ป้องกัน undefined crash

    if (!result) {
      chrome.action.setBadgeText({ text: "?", tabId });
      chrome.action.setBadgeBackgroundColor({ color: "#64748b", tabId });
      return;
    }
    const map = {
      SAFE:       { text: "✓",   color: "#10b981" },
      SUSPICIOUS: { text: "!!",  color: "#f59e0b" },
      DANGEROUS:  { text: "!!!", color: "#f43f5e" },
    };
    const b = map[result.result] || map.SAFE;
    chrome.action.setBadgeText({ text: b.text, tabId });
    chrome.action.setBadgeBackgroundColor({ color: b.color, tabId });
  } catch (e) {
    console.warn("setBadge error:", e.message);
  }
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") return;
  if (shouldSkip(tab.url)) return;

  try {
    await chrome.tabs.sendMessage(tabId, { type: "SCAN_START" });
  } catch (_) {
    await new Promise(r => setTimeout(r, 800));
    try { await chrome.tabs.sendMessage(tabId, { type: "SCAN_START" }); } catch (_) {}
  }

  const result = await scanUrl(tab.url);
  setBadge(tabId, result);

  try {
    await chrome.tabs.sendMessage(tabId, {
      type: "SCAN_RESULT",
      data: result || { result: "SAFE", risk: 0, safety_score: 100, flags: [] },
    });
  } catch (_) {}

  chrome.storage.local.set({ lastResult: result, lastUrl: tab.url });
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === "RESCAN") {
    chrome.tabs.query({ active: true, currentWindow: true }, async ([tab]) => {
      if (!tab?.url || shouldSkip(tab.url)) return;
      cache.delete(tab.url);
      const result = await scanUrl(tab.url);
      setBadge(tab.id, result);
      chrome.storage.local.set({ lastResult: result, lastUrl: tab.url });
      reply({ result });
    });
    return true;
  }
});