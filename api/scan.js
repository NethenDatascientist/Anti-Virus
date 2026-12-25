const dns = require("dns").promises;
const net = require("net");

const DEFAULT_ALLOWED = [
  "https://ae-aee-overdue.vercel.app",
  "http://localhost:3000",
  "http://127.0.0.1:3000"
];

function getAllowedOrigins() {
  const extra = String(process.env.SCANNER_ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter(Boolean);
  return new Set([...DEFAULT_ALLOWED, ...extra]);
}

function isPrivateIp(ip) {
  if (!ip) return true;
  if (net.isIPv4(ip)) {
    const p = ip.split(".").map(Number);
    if (p[0] === 10) return true;
    if (p[0] === 127) return true;
    if (p[0] === 0) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    return false;
  }
  const low = ip.toLowerCase();
  if (low === "::1" || low === "::" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:")) {
    return true;
  }
  if (low.startsWith("::ffff:")) {
    return isPrivateIp(low.slice(7));
  }
  return false;
}

async function validatePublicUrl(raw) {
  let u;
  try {
    const cleaned = /^https?:\/\//i.test(raw) ? raw.trim() : "https://" + raw.trim();
    u = new URL(cleaned);
  } catch (_) {
    return { error: "Invalid URL format." };
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    return { error: "Only http:// and https:// URLs are supported." };
  }
  const host = (u.hostname || "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    return { error: "Local or private network addresses cannot be scanned from cloud." };
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) return { error: "Private IP addresses are blocked for security." };
    return { url: u };
  }
  try {
    const addrs = await dns.lookup(host, { all: true });
    if (!addrs || !addrs.length) return { error: "Domain could not be resolved." };
    for (const a of addrs) {
      if (isPrivateIp(a.address)) {
        return { error: "Domain resolves to a private/internal IP address." };
      }
    }
  } catch (_) {
    return { error: "Could not resolve domain DNS." };
  }
  return { url: u };
}

async function vtLookupHash(sha256, apiKey) {
  const resp = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
    method: "GET",
    headers: { "x-apikey": apiKey, Accept: "application/json" },
    signal: AbortSignal.timeout(10000)
  });
  if (resp.status === 404) {
    return { configured: true, found: false, message: "Hash not previously seen in VirusTotal database." };
  }
  if (resp.status === 429) {
    return { configured: true, rateLimited: true, message: "VirusTotal free API rate limit reached (4 req/min). Wait 15s and retry." };
  }
  if (!resp.ok) {
    return { configured: true, error: `VirusTotal HTTP ${resp.status}` };
  }
  const json = await resp.json();
  const attr = json?.data?.attributes || {};
  const stats = attr.last_analysis_stats || {};
  const results = attr.last_analysis_results || {};
  const flaggedBy = Object.entries(results)
    .filter(([, r]) => r && (r.category === "malicious" || r.category === "suspicious"))
    .slice(0, 10)
    .map(([eng, r]) => ({ engine: eng, category: r.category, result: r.result || "Flagged" }));

  return {
    configured: true,
    found: true,
    malicious: Number(stats.malicious || 0),
    suspicious: Number(stats.suspicious || 0),
    undetected: Number(stats.undetected || 0),
    harmless: Number(stats.harmless || 0),
    totalEngines:
      Number(stats.malicious || 0) +
      Number(stats.suspicious || 0) +
      Number(stats.undetected || 0) +
      Number(stats.harmless || 0),
    typeDescription: attr.type_description || "",
    flaggedBy,
    permalink: `https://www.virustotal.com/gui/file/${sha256}`
  };
}

async function vtLookupUrl(targetUrl, apiKey) {
  const urlId = Buffer.from(targetUrl).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const resp = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
    method: "GET",
    headers: { "x-apikey": apiKey, Accept: "application/json" },
    signal: AbortSignal.timeout(10000)
  });
  if (resp.status === 404) {
    // Submit URL for scanning so future checks have a report
    await fetch("https://www.virustotal.com/api/v3/urls", {
      method: "POST",
      headers: { "x-apikey": apiKey, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ url: targetUrl }).toString(),
      signal: AbortSignal.timeout(8000)
    }).catch(() => {});
    return {
      configured: true,
      found: false,
      message: "Submitted to VirusTotal for first-time analysis. Re-run in ~15 seconds for 70+ engine results."
    };
  }
  if (resp.status === 429) {
    return { configured: true, rateLimited: true, message: "VirusTotal free API rate limit reached (4 req/min)." };
  }
  if (!resp.ok) {
    return { configured: true, error: `VirusTotal HTTP ${resp.status}` };
  }
  const json = await resp.json();
  const attr = json?.data?.attributes || {};
  const stats = attr.last_analysis_stats || {};
  const results = attr.last_analysis_results || {};
  const flaggedBy = Object.entries(results)
    .filter(([, r]) => r && (r.category === "malicious" || r.category === "suspicious"))
    .slice(0, 10)
    .map(([eng, r]) => ({ engine: eng, category: r.category, result: r.result || "Flagged" }));

  return {
    configured: true,
    found: true,
    malicious: Number(stats.malicious || 0),
    suspicious: Number(stats.suspicious || 0),
    undetected: Number(stats.undetected || 0),
    harmless: Number(stats.harmless || 0),
    totalEngines:
      Number(stats.malicious || 0) +
      Number(stats.suspicious || 0) +
      Number(stats.undetected || 0) +
      Number(stats.harmless || 0),
    flaggedBy,
    permalink: `https://www.virustotal.com/gui/url/${urlId}`
  };
}

function inspectHtmlSignals(html, baseHost) {
  const sample = String(html || "").slice(0, 512 * 1024);
  const findings = [];
  const externalHosts = new Set();

  const scriptSrcRe = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = scriptSrcRe.exec(sample)) !== null) {
    try {
      const u = new URL(m[1], `https://${baseHost}`);
      if (u.hostname && u.hostname !== baseHost) externalHosts.add(u.hostname);
    } catch (_) {}
  }

  const hiddenIframeRe = /<iframe\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0|height\s*=\s*["']?0)/i;
  if (hiddenIframeRe.test(sample)) {
    findings.push({ severity: "warn", detail: "Hidden/zero-size <iframe> detected in HTML." });
  }
  if (/document\.write\s*\(\s*unescape\s*\(/i.test(sample) || /eval\s*\(\s*atob\s*\(/i.test(sample)) {
    findings.push({ severity: "high", detail: "Obfuscated eval(atob()) or document.write(unescape()) pattern found." });
  }
  if (/coinhive|cryptoloot|webminer/i.test(sample)) {
    findings.push({ severity: "high", detail: "Known browser cryptominer signature found." });
  }

  return {
    findings,
    externalScriptDomains: Array.from(externalHosts).slice(0, 20)
  };
}

async function handler(req, res) {
  const origin = String(req.headers.origin || "").trim().replace(/\/+$/, "");
  const allowed = getAllowedOrigins();
  if (origin && (allowed.has(origin) || origin.endsWith(".vercel.app"))) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "POST, GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "OPTIONS") return res.status(204).end();

  if (req.method === "GET") {
    return res.status(200).json({
      ok: true,
      engine: "MI Security Scanner API v1.0",
      vtConfigured: Boolean(process.env.VT_API_KEY)
    });
  }

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch (_) { body = {}; }
  }
  body = body || {};

  const mode = String(body.mode || "").toLowerCase();
  const vtKey = String(process.env.VT_API_KEY || "").trim();

  if (mode === "hash") {
    const sha256 = String(body.sha256 || "").trim().toLowerCase();
    const filename = String(body.filename || "file").slice(0, 180);
    if (!/^[a-f0-9]{64}$/.test(sha256)) {
      return res.status(400).json({ error: "Invalid SHA-256 hash." });
    }
    let vt = {
      configured: false,
      message: "Add a free VT_API_KEY in Vercel Environment Variables to enable 70+ cloud antivirus engines."
    };
    if (vtKey) {
      try {
        vt = await vtLookupHash(sha256, vtKey);
      } catch (e) {
        vt = { configured: true, error: e.message || "VirusTotal lookup failed" };
      }
    }
    return res.status(200).json({
      mode: "hash",
      filename,
      sha256,
      scannedAt: new Date().toISOString(),
      virustotal: vt
    });
  }

  if (mode === "url") {
    const rawUrl = String(body.url || "").trim();
    const checked = await validatePublicUrl(rawUrl);
    if (checked.error) return res.status(400).json({ error: checked.error });

    const targetUrl = checked.url.href;
    const isHttps = checked.url.protocol === "https:";
    const headersInfo = {};
    let httpStatus = 0;
    let htmlAnalysis = { findings: [], externalScriptDomains: [] };
    let fetchError = "";

    try {
      const resp = await fetch(targetUrl, {
        method: "GET",
        redirect: "follow",
        headers: { "User-Agent": "MI-Security-Scanner/1.0" },
        signal: AbortSignal.timeout(9000)
      });
      httpStatus = resp.status;
      const checkHeaders = [
        "strict-transport-security",
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy"
      ];
      checkHeaders.forEach((h) => {
        headersInfo[h] = resp.headers.get(h) || null;
      });
      const ct = String(resp.headers.get("content-type") || "");
      if (ct.includes("text/html") || ct.includes("javascript") || !ct) {
        const text = await resp.text();
        htmlAnalysis = inspectHtmlSignals(text, checked.url.hostname);
      }
    } catch (e) {
      fetchError = e && e.name === "TimeoutError" ? "Target site timed out" : (e.message || "Fetch error");
    }

    let vt = {
      configured: false,
      message: "Add a free VT_API_KEY in Vercel Environment Variables for 70+ antivirus URL checks."
    };
    if (vtKey) {
      try {
        vt = await vtLookupUrl(targetUrl, vtKey);
      } catch (e) {
        vt = { configured: true, error: e.message || "VirusTotal lookup failed" };
      }
    }

    const highCount = htmlAnalysis.findings.filter((f) => f.severity === "high").length;
    const vtMal = vt && vt.found ? Number(vt.malicious || 0) : 0;
    const verdict = vtMal > 0 || highCount > 0 ? "THREAT" : (!isHttps || htmlAnalysis.findings.length > 0 ? "CAUTION" : "CLEAN");

    return res.status(200).json({
      mode: "url",
      url: targetUrl,
      https: isHttps,
      httpStatus,
      fetchError,
      securityHeaders: headersInfo,
      htmlAnalysis,
      virustotal: vt,
      verdict,
      scannedAt: new Date().toISOString()
    });
  }

  return res.status(400).json({ error: "Unsupported scan mode. Use 'hash' or 'url'." });
}

module.exports = handler;
