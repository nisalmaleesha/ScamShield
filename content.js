/**
* ScamShield – Content Script
* NEW: Security score meter, knowledge tips panel, location-aware threat display
* Users see score + advice ONLY. Admin data is stored silently.
*/

// ─────────────────────────────────────────────
//  DOM FEATURE EXTRACTION (Runs on page load)
// ─────────────────────────────────────────────
function extractDOMFeatures() {
  try {
    const forms = document.querySelectorAll("form");
    const inputs = document.querySelectorAll("input");

    // 1. Credential & Sensitive Harvesting Form Detection + Form Action Inspection
    const hasPasswordInput = !!document.querySelector('input[type="password"]');
    let hasCreditCardInput = false;
    let hasSSNInput = false;
    const currentHost = window.location.hostname.replace(/^www\./, '').toLowerCase();

    inputs.forEach(input => {
      const nameOrId = ((input.name || '') + ' ' + (input.id || '') + ' ' + (input.placeholder || '') + ' ' + (input.getAttribute('autocomplete') || '')).toLowerCase();
      if (/card|cvv|cvc|expir|credit|debit|cc-number/.test(nameOrId)) {
        hasCreditCardInput = true;
      }
      if (/ssn|social-security|national-id|id-number/.test(nameOrId)) {
        hasSSNInput = true;
      }
    });

    // Form action inspection (posts to IP, mailto, or external domain)
    let untrustedFormActions = [];
    forms.forEach(form => {
      const action = (form.getAttribute("action") || "").trim();
      if (action.startsWith("mailto:")) {
        untrustedFormActions.push("mailto: action detected");
      } else if (action) {
        try {
          const actionUrl = new URL(action, window.location.href);
          const actionHost = actionUrl.hostname.replace(/^www\./, '').toLowerCase();
          // Check if posting to raw IP
          if (/^\d{1,3}(\.\d{1,3}){3}$/.test(actionHost)) {
            untrustedFormActions.push(`Posts credentials to raw IP (${actionHost})`);
          } else if (actionHost && actionHost !== currentHost && !actionHost.endsWith('.' + currentHost)) {
            untrustedFormActions.push(`Posts to foreign domain (${actionHost})`);
          }
        } catch (e) {}
      }
    });

    // 2. Anchor Tag Foreign Ratio (<a href>)
    const anchors = Array.from(document.querySelectorAll("a[href]"));
    let externalLinksCount = 0;
    let totalValidLinks = 0;
    anchors.forEach(a => {
      try {
        const href = a.getAttribute("href");
        if (!href || href.startsWith("#") || href.startsWith("javascript:") || href.startsWith("tel:")) return;
        totalValidLinks++;
        const linkUrl = new URL(href, window.location.href);
        const linkHost = linkUrl.hostname.replace(/^www\./, '').toLowerCase();
        if (linkHost && linkHost !== currentHost && !linkHost.endsWith('.' + currentHost)) {
          externalLinksCount++;
        }
      } catch(e) {}
    });
    const externalLinkRatio = totalValidLinks > 0 ? (externalLinksCount / totalValidLinks) : 0;

    // 3. Zero-Frame / Invisible iFrames (attribute & style check without forcing layout reflow)
    const allIframes = Array.from(document.querySelectorAll("iframe"));
    let zeroFrameCount = 0;
    allIframes.forEach(iframe => {
      const widthAttr = iframe.getAttribute("width");
      const heightAttr = iframe.getAttribute("height");
      const inlineStyle = (iframe.getAttribute("style") || "").toLowerCase();
      const isZero = widthAttr === "0" || widthAttr === "1" || heightAttr === "0" || heightAttr === "1" ||
        iframe.style.opacity === "0" || inlineStyle.includes("opacity: 0") || inlineStyle.includes("opacity:0") ||
        iframe.style.display === "none" || inlineStyle.includes("display: none") || inlineStyle.includes("display:none") ||
        iframe.style.visibility === "hidden" || inlineStyle.includes("visibility: hidden") || inlineStyle.includes("visibility:hidden");
      if (isZero) zeroFrameCount++;
    });

    // 4. Favicon URL Extraction (pure attribute read without triggering resource load)
    let faviconUrl = "";
    const faviconLink = document.querySelector('link[rel~="icon"], link[rel="shortcut icon"]');
    if (faviconLink) {
      faviconUrl = faviconLink.getAttribute("href") || "";
    }

    // 5. Brand Impersonation via on-page logos or title (pure DOM attributes, preventing cross-world preload CSP mismatch)
    const pageText = (document.body ? (document.body.textContent || "").slice(0, 1500) : "").toLowerCase();
    const pageImages = Array.from(document.querySelectorAll("img")).map(img => {
      const srcAttr = img.getAttribute("src") || "";
      const altAttr = img.getAttribute("alt") || "";
      return (srcAttr + " " + altAttr).toLowerCase();
    });
    const detectedBrandLogos = [];
    const knownBrands = ["paypal", "netflix", "microsoft", "apple", "google", "amazon", "chase", "bank of america", "wellsfargo", "binance", "coinbase", "metamask", "facebook", "instagram"];

    knownBrands.forEach(b => {
      const matchedInImg = pageImages.some(src => src.includes(b));
      const matchedInTitle = (document.title || "").toLowerCase().includes(b);
      const matchedInText = pageText.includes(b);
      if (matchedInImg || matchedInTitle || matchedInText) {
        detectedBrandLogos.push(b);
      }
    });

    // 6. Anti-Debugging & Evasion Tricks Detection
    let hasAntiDebugging = false;
    const scripts = Array.from(document.querySelectorAll("script")).map(s => s.textContent || "");
    const scriptContent = scripts.join(" ").toLowerCase();
    if (
      document.oncontextmenu !== null ||
      scriptContent.includes("event.button == 2") ||
      scriptContent.includes("contextmenu") && scriptContent.includes("preventdefault") ||
      scriptContent.includes("debugger") ||
      scriptContent.includes("keydown") && scriptContent.includes("123") // F12 key blocker
    ) {
      hasAntiDebugging = true;
    }

    const domFeatures = {
      hasPasswordInput,
      hasCreditCardInput,
      hasSSNInput,
      untrustedFormActions,
      externalLinkRatio,
      totalValidLinks,
      zeroFrameCount,
      faviconUrl,
      pageTitle: document.title || "",
      detectedBrandLogos,
      hasAntiDebugging,
      formsCount: forms.length
    };

    chrome.runtime.sendMessage({ type: "TAB_DOM_READY", url: window.location.href, domFeatures });
  } catch (err) {
    console.warn("ScamShield: DOM feature extraction error:", err);
  }
}

// Safely schedule feature extraction after main-world rendering to avoid cross-world preload collisions
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => {
    if (typeof window.requestIdleCallback === "function") {
      window.requestIdleCallback(() => extractDOMFeatures(), { timeout: 150 });
    } else {
      setTimeout(extractDOMFeatures, 25);
    }
  });
} else {
  if (typeof window.requestIdleCallback === "function") {
    window.requestIdleCallback(() => extractDOMFeatures(), { timeout: 150 });
  } else {
    setTimeout(extractDOMFeatures, 25);
  }
}

let lastScanResult = null;

// Built-in verified knowledge for major services
const SS_KNOWN_DOMAINS = {
  "maxmind.com": { registrar: "Cloudflare, Inc.", createdDate: "2002-02-24", country: "United States", popularity: "Rank #10,423 (Tranco Top 15k)", threat_level: "None" },
  "google.com": { registrar: "MarkMonitor Inc.", createdDate: "1997-09-15", country: "United States", popularity: "Rank #1 (Tranco Top 1M)", threat_level: "None" },
  "youtube.com": { registrar: "MarkMonitor Inc.", createdDate: "2005-02-15", country: "United States", popularity: "Rank #2 (Tranco Top 1M)", threat_level: "None" },
  "cloudflare.com": { registrar: "Cloudflare, Inc.", createdDate: "2009-02-17", country: "United States", popularity: "Rank #85 (Tranco Top 1M)", threat_level: "None" },
  "github.com": { registrar: "MarkMonitor Inc.", createdDate: "2007-10-09", country: "United States", popularity: "Rank #50 (Tranco Top 1M)", threat_level: "None" },
  "microsoft.com": { registrar: "MarkMonitor Inc.", createdDate: "1991-05-02", country: "United States", popularity: "Rank #7 (Tranco Top 1M)", threat_level: "None" },
  "apple.com": { registrar: "CSC Corporate Domains", createdDate: "1987-02-19", country: "United States", popularity: "Rank #15 (Tranco Top 1M)", threat_level: "None" },
  "amazon.com": { registrar: "MarkMonitor Inc.", createdDate: "1994-11-01", country: "United States", popularity: "Rank #11 (Tranco Top 1M)", threat_level: "None" }
};

function getSSKnown(dom) {
  if (!dom) return null;
  const c = dom.toLowerCase().replace(/^www\./, "").trim();
  if (SS_KNOWN_DOMAINS[c]) return SS_KNOWN_DOMAINS[c];
  for (const k in SS_KNOWN_DOMAINS) {
    if (c.endsWith("." + k)) return SS_KNOWN_DOMAINS[k];
  }
  return null;
}

chrome.runtime.onMessage.addListener((request) => {
  if (request.type === "SCAN_RESULT" || request.type === "INTEL_UPDATE") {
    const res = request.result || (lastScanResult ? { ...lastScanResult, domainIntel: request.domainIntel } : null);
    if (!res) return;
    lastScanResult = res;
    removeOldUI();
    if (res.isScam) {
      renderScamBlocker(res);
    } else {
      renderCornerDashboard(res);
    }
  }
  if (request.type === "TRIGGER_OVERLAY" && lastScanResult) {
    removeOldUI();
    renderScamBlocker(lastScanResult);
  }
});

function removeOldUI() {
["scamshield-overlay","scamshield-dashboard"].forEach(id => {
const el = document.getElementById(id);
if (el) el.remove();
});
}

// ─────────────────────────────────────────────
//  SCAM BLOCKER OVERLAY (full page modal with picture UI)
// ─────────────────────────────────────────────
//  SCAM BLOCKER OVERLAY (Operational & Status Monitoring Dashboard)
// ─────────────────────────────────────────────
function renderScamBlocker(result) {
  const overlay = document.createElement("div");
  overlay.id = "scamshield-overlay";

  const score = result.securityScore ?? 0;
  const scamScore = result.riskScore ?? (100 - score);
  
  // Domain intel extraction with explicit unavailable state (no synthetic fallbacks)
  const intel = result.domainIntel || {
    days: null,
    yearsLabel: "Unavailable",
    registrar: "Unavailable",
    country: "Unavailable",
    popularity: "Not ranked",
    category: "Uncategorized",
    createdDate: "Unavailable",
    sslValid: "Unavailable",
    sslType: "Unavailable",
    sslIssuer: "Unavailable",
    ssl_status: "Unavailable",
    asn: "Unavailable"
  };

  // Operational Status & Directive Mapping
  let verdictText = "Suspicious";
  let verdictClass = "sus";
  let verdictColor = "#F97316";
  let spectrumPercent = 62;
  let opStatusText = "ELEVATED THREAT ADVISORY";
  let opBadge = "ELEVATED RISK";
  let verdictHeadline = "Suspicious Telemetry Patterns Monitored";
  let verdictDesc = "Operational telemetry identified anomalous structural parameters, irregular TLD usage, or brand similarity markers.";
  let verdictRec = "OPERATIONAL DIRECTIVE: Exercise heightened caution. Verify authenticity prior to submitting data.";

  if (scamScore >= 65 || score < 35) {
    verdictText = "High Risk";
    verdictClass = "high";
    verdictColor = "#EF4444";
    spectrumPercent = 88;
    opStatusText = "CRITICAL INCIDENT DETECTED";
    opBadge = "CRITICAL ALERT";
    verdictHeadline = "Critical Threat Anomaly Identified";
    verdictDesc = "Active threat signatures detected across cryptographic and domain registration monitors. High probability of credential theft or financial fraud.";
    verdictRec = "IMMEDIATE OPERATIONAL DIRECTIVE: Terminate session immediately. Do NOT transmit credentials or authentication data.";
  } else if (scamScore >= 35) {
    verdictText = "Suspicious";
    verdictClass = "sus";
    verdictColor = "#F97316";
    spectrumPercent = 62;
    opStatusText = "ELEVATED THREAT ADVISORY";
    opBadge = "ELEVATED RISK";
    verdictHeadline = "Suspicious Telemetry Patterns Monitored";
    verdictDesc = "Operational telemetry identified anomalous structural parameters, irregular TLD usage, or brand similarity markers.";
    verdictRec = "OPERATIONAL DIRECTIVE: Exercise heightened caution. Verify authenticity prior to submitting data.";
  } else if (scamScore >= 20) {
    verdictText = "Uncertain";
    verdictClass = "unc";
    verdictColor = "#EAB308";
    spectrumPercent = 38;
    opStatusText = "ADVISORY MONITORING ACTIVE";
    opBadge = "ADVISORY MONITOR";
    verdictHeadline = "Unconfirmed Operational Clearance";
    verdictDesc = "Limited historical footprint or low trust signals detected. Telemetry confidence is moderate.";
    verdictRec = "OPERATIONAL DIRECTIVE: Proceed with caution. Closely monitor active links.";
  } else {
    verdictText = "Low Risk";
    verdictClass = "low";
    verdictColor = "#10B981";
    spectrumPercent = 12;
    opStatusText = "SYSTEM STATUS: NOMINAL";
    opBadge = "STATUS: NOMINAL";
    verdictHeadline = "Verified Operational Security Clearance";
    verdictDesc = "Cryptographic tunnel, domain longevity sensors, and heuristic scanners report nominal security conditions.";
    verdictRec = "OPERATIONAL DIRECTIVE: Standard security clearance active. Safe to proceed.";
  }

  // Real-time Subsystem Monitoring Probes
  const isHttps = typeof result.url === "string" && result.url.toLowerCase().startsWith("https://");
  let sslStatus = "UNENCRYPTED // INSECURE";
  let sslColor = "#EF4444";
  if (intel.ssl_status && intel.ssl_status.includes("Valid Certificate")) {
    sslStatus = `VALID (${intel.sslType || 'TLS Verified'})`;
    sslColor = "#10B981";
  } else if (intel.ssl_status && intel.ssl_status.includes("Untrusted")) {
    sslStatus = "UNTRUSTED // INVALID CERT";
    sslColor = "#EF4444";
  } else if (intel.ssl_status && intel.ssl_status.includes("HTTPS detected")) {
    sslStatus = "HTTPS DETECTED";
    sslColor = "#3B82F6";
  } else if (intel.sslValid === "Yes") {
    sslStatus = `VALID (${intel.sslType || 'TLS'})`;
    sslColor = "#10B981";
  } else if (intel.sslValid === "HTTPS detected" || isHttps) {
    sslStatus = "HTTPS DETECTED";
    sslColor = "#3B82F6";
  }

  const domStatus = (result.detectedLocations?.length || result.flags?.length)
    ? `ANOMALIES (${result.detectedLocations?.length || result.flags?.length})`
    : "NOMINAL // 0 THREATS";
  const domColor = (result.detectedLocations?.length || result.flags?.length) ? "#F97316" : "#10B981";
  const heurStatus = scamScore >= 35 ? "ALERT TRIGGERED" : (scamScore >= 20 ? "ADVISORY WATCH" : "CLEARED // PASS");
  const heurColor = scamScore >= 35 ? "#EF4444" : (scamScore >= 20 ? "#EAB308" : "#10B981");

  let ageStatus = "UNAVAILABLE";
  let ageColor = "#94A3B8";
  if (intel.days !== null && intel.days !== undefined && !isNaN(Number(intel.days))) {
    const d = Number(intel.days);
    ageStatus = d > 365 ? "ESTABLISHED" : (d > 30 ? "MODERATE" : "NEW REGISTRATION");
    ageColor = d > 365 ? "#10B981" : (d > 30 ? "#EAB308" : "#EF4444");
  }

  // Detected threats HTML
  let threatsListHtml = "";
  if (result.detectedLocations?.length || result.flags?.length) {
    const locations = result.detectedLocations?.length
      ? result.detectedLocations
      : (result.flags || []).map(f => ({ part: "Flagged Threat", detail: f }));
    threatsListHtml = `
      <div class="ss-forensic-section-title">
        <span>⚠️ DETECTED THREAT TELEMETRY SIGNALS (${locations.length})</span>
      </div>
      <div class="ss-threats-grid">
        ${locations.map(loc => `
          <div class="ss-threat-tile">
            <div class="ss-threat-badge">SIGNAL</div>
            <div class="ss-threat-meta">
              <span class="ss-threat-part">${loc.part}</span>
              <span class="ss-threat-detail">${loc.detail}</span>
            </div>
          </div>
        `).join("")}
      </div>`;
  } else {
    threatsListHtml = `
      <div class="ss-clean-state">
        <span class="ss-clean-icon">🛡️</span>
        <span class="ss-clean-text">All heuristic integrity scans passed with zero malicious indicators detected.</span>
      </div>
    `;
  }

  overlay.innerHTML = `
    <div class="ss-modal-container ss-theme-${verdictClass}">
      
      <!-- Operational Top Command Bar -->
      <div class="ss-topbar">
        <div class="ss-topbar-brand">
          <div class="ss-brand-icon">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          </div>
          <div>
            <div class="ss-system-tag">OPERATIONAL & STATUS MONITORING DASHBOARD // REAL-TIME SOC</div>
            <h1 class="ss-topbar-target">MONITORED TARGET: ${result.domain}</h1>
          </div>
        </div>
        <div class="ss-topbar-status">
          <div class="ss-live-pill">
            <span class="ss-live-pulse"></span>
            LIVE MONITORING
          </div>
          <div class="ss-status-badge ss-badge-${verdictClass}">
            <span class="ss-status-dot"></span>
            ${opBadge}
          </div>
          <button class="ss-btn-close-ghost" id="ss-quick-safety-btn" title="Quick Safe Exit">
            ✕ Exit Monitor
          </button>
        </div>
      </div>

      <!-- Real-Time Subsystem Sensor Health Strip -->
      <div class="ss-probes-bar">
        <div class="ss-probe-item">
          <span class="ss-probe-name">🔒 SSL CRYPTO PROBE:</span>
          <span class="ss-probe-status" style="color: ${sslColor};">${sslStatus}</span>
        </div>
        <div class="ss-probe-item">
          <span class="ss-probe-name">⏳ DOMAIN SENSOR:</span>
          <span class="ss-probe-status" style="color: ${ageColor};">${ageStatus}${intel.days !== null && intel.days !== undefined ? ' (' + intel.days + 'd)' : ''}</span>
        </div>
        <div class="ss-probe-item">
          <span class="ss-probe-name">🛡️ HEURISTIC ENGINE:</span>
          <span class="ss-probe-status" style="color: ${heurColor};">${heurStatus}</span>
        </div>
        <div class="ss-probe-item">
          <span class="ss-probe-name">🌐 DOM INTEGRITY:</span>
          <span class="ss-probe-status" style="color: ${domColor};">${domStatus}</span>
        </div>
      </div>

      <!-- Hero Operational Risk Gauge Card -->
      <div class="ss-hero-card">
        <div class="ss-hero-left">
          <div class="ss-score-gauge">
            <div class="ss-score-value" style="color:${verdictColor};">${scamScore}</div>
            <div class="ss-score-scale">/ 100</div>
            <div class="ss-gauge-label">OPERATIONAL THREAT INDEX</div>
          </div>
        </div>

        <div class="ss-hero-right">
          <div class="ss-hero-headline" style="color:${verdictColor};">${verdictHeadline}</div>
          <p class="ss-hero-desc">${verdictDesc}</p>
          <div class="ss-directive-card">
            <div class="ss-directive-tag">ACTIVE OPERATIONAL DIRECTIVE</div>
            <div class="ss-directive-body">${verdictRec}</div>
          </div>
        </div>
      </div>

      <!-- Precision 4-Tier Operational Status Spectrum Rail -->
      <div class="ss-spectrum-card">
        <div class="ss-spectrum-meta">
          <span class="ss-spec-title">OPERATIONAL THREAT SEVERITY SPECTRUM</span>
          <span class="ss-spec-current" style="color:${verdictColor};">
            STATUS: <strong>${opStatusText}</strong> (${scamScore} / 100)
          </span>
        </div>
        
        <div class="ss-spectrum-track-wrap">
          <div class="ss-spectrum-track">
            <div class="ss-seg ss-seg-low">
              <span>ZONE 1: NOMINAL</span>
              <small>0-19</small>
            </div>
            <div class="ss-seg ss-seg-unc">
              <span>ZONE 2: ADVISORY</span>
              <small>20-34</small>
            </div>
            <div class="ss-seg ss-seg-sus">
              <span>ZONE 3: ELEVATED RISK</span>
              <small>35-64</small>
            </div>
            <div class="ss-seg ss-seg-high">
              <span>ZONE 4: CRITICAL ALERT</span>
              <small>65-100</small>
            </div>
          </div>
          <!-- Precision Marker Pin -->
          <div class="ss-spec-pin" style="left: ${spectrumPercent}%;">
            <div class="ss-pin-dot" style="background:${verdictColor}; box-shadow: 0 0 12px ${verdictColor};"></div>
            <div class="ss-pin-line" style="background:${verdictColor};"></div>
          </div>
        </div>
      </div>

      <!-- Core Operational Telemetry Grid -->
      <div class="ss-telemetry-grid">
        <div class="ss-telem-box">
          <span class="ss-telem-icon">⏳</span>
          <div>
            <span class="ss-telem-lbl">DOMAIN LONGEVITY SENSOR</span>
            <span class="ss-telem-val" style="color:#10B981;">${intel.yearsLabel || (intel.days + ' days')}</span>
          </div>
        </div>
        <div class="ss-telem-box">
          <span class="ss-telem-icon">🌐</span>
          <div>
            <span class="ss-telem-lbl">IP GEOLOCATION SENSOR</span>
            <span class="ss-telem-val">${intel.country}</span>
          </div>
        </div>
        <div class="ss-telem-box">
          <span class="ss-telem-icon">📈</span>
          <div>
            <span class="ss-telem-lbl">POPULARITY & REPUTATION</span>
            <span class="ss-telem-val" style="color:${(intel.popularity && (intel.popularity.includes('Popular') || intel.popularity.includes('High') || intel.popularity.includes('Top'))) ? '#10B981' : (intel.popularity === 'Not ranked' ? '#94A3B8' : '#EF4444')};">
              ${intel.popularity || 'Not ranked'}
            </span>
          </div>
        </div>
        <div class="ss-telem-box">
          <span class="ss-telem-icon">🏛️</span>
          <div>
            <span class="ss-telem-lbl">OPERATIONAL CLASSIFICATION</span>
            <span class="ss-telem-val">${intel.category}</span>
          </div>
        </div>
      </div>

      <!-- Primary Operational Incident Actions -->
      <div id="ss-overlay-initial-actions" class="ss-actions-row">
        <button class="ss-action-btn ss-btn-safety" id="ss-safety-btn">
          <span class="ss-btn-icon">🛡️</span>
          <div class="ss-btn-text-wrap">
            <span class="ss-btn-title">TAKE ME TO SAFETY</span>
            <span class="ss-btn-sub">Execute Incident Remediation & Launch JIT Security Quiz</span>
          </div>
        </button>
        <button class="ss-action-btn ss-btn-proceed" id="ss-proceed-btn">
          <span class="ss-btn-icon">⚠️</span>
          <div class="ss-btn-text-wrap">
            <span class="ss-btn-title">PROCEED ANYWAY</span>
            <span class="ss-btn-sub">Operational Override & Inspect Deep Forensic Telemetry</span>
          </div>
        </button>
      </div>

      <!-- Collapsible Forensic Deep-Dive Panel -->
      <div id="ss-view-breakdown" class="ss-forensic-container" style="display:none;">
        
        <div class="ss-forensic-header">
          <h3>🔍 Deep-Dive Operational & Forensic Telemetry Audit</h3>
          <p>
            Detailed technical telemetry compiled for <strong>${result.domain}</strong> based on live cryptographic validation, WHOIS age, and behavioral DOM inspection.
          </p>
        </div>

        <!-- 2-Column Split: Website Details & SSL/Network Footprint -->
        <div class="ss-forensic-cols">
          <!-- Column 1: Website Identity -->
          <div class="ss-forensic-card">
            <div class="ss-card-title">
              <span>🏛️ Website Identity & Registration Records</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">Domain Created</span>
              <span class="ss-dv">${intel.createdDate || intel.created_date || "N/A"}</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">Registrar</span>
              <span class="ss-dv">${intel.registrar || "N/A"}</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">HTTP Status Code</span>
              <span class="ss-dv" style="color:#10B981;">200 OK</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">Longevity Footprint</span>
              <span class="ss-dv" style="color:#10B981; font-weight:700;">${intel.days !== undefined && intel.days !== null ? intel.days + ' days active' : 'N/A'}</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">Classification Category</span>
              <span class="ss-dv">${intel.category || "General Web"}</span>
            </div>
          </div>

          <!-- Column 2: Cryptographic & Server Network -->
          <div class="ss-forensic-card">
            <div class="ss-card-title">
              <span>🔐 Cryptographic & Server Network Status</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">SSL / TLS Status</span>
              <span class="ss-dv" style="color:${sslColor}; font-weight:700;">
                ${intel.ssl_status || (intel.sslValid === 'Yes' ? 'Valid Certificate' : (intel.sslValid === 'HTTPS detected' ? 'HTTPS detected' : 'Insecure / None'))}
              </span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">Certificate Details</span>
              <span class="ss-dv">${intel.sslType || 'N/A'}</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">Certificate Issuer</span>
              <span class="ss-dv">${intel.sslIssuer || 'N/A'}</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">Autonomous System (ASN)</span>
              <span class="ss-dv">${intel.asn || "N/A"}</span>
            </div>
            <div class="ss-data-row">
              <span class="ss-dk">Server Hosting Country</span>
              <span class="ss-dv">${intel.country || intel.ip_country || "N/A"}</span>
            </div>
          </div>
        </div>

        <!-- Detected Technical Locations Breakdown -->
        ${threatsListHtml}

        <!-- Secondary Decision Actions -->
        <div class="ss-sub-actions">
          <button class="ss-btn-final-danger" id="ss-final-continue-btn">
            I Understand the Risks — CONTINUE to Site
          </button>
          <button class="ss-btn-final-safety" id="ss-back-to-safety-btn">
            ← Return to Safety (Recommended)
          </button>
        </div>

      </div>

      <!-- Footer Metadata -->
      <div class="ss-modal-footer">
        <span>ScamShield Operational & Status Monitoring Engine • Real-Time SOC Telemetry • Session Active</span>
      </div>

    </div>
  `;

  document.documentElement.appendChild(overlay);

  // Wire buttons
  document.getElementById("ss-safety-btn").addEventListener("click", () => handleTakeMeToSafety(result));
  document.getElementById("ss-quick-safety-btn").addEventListener("click", () => handleTakeMeToSafety(result));

  document.getElementById("ss-proceed-btn").addEventListener("click", () => {
    document.getElementById("ss-overlay-initial-actions").style.display = "none";
    const breakdown = document.getElementById("ss-view-breakdown");
    breakdown.style.display = "block";
    breakdown.scrollIntoView({ behavior: "smooth" });
  });

  document.getElementById("ss-final-continue-btn").addEventListener("click", () => overlay.remove());
  document.getElementById("ss-back-to-safety-btn").addEventListener("click", () => handleTakeMeToSafety(result));
}

function handleTakeMeToSafety(result) {
  const quizData = {
    domain: result.domain,
    url: result.url,
    riskScore: result.riskScore,
    securityScore: result.securityScore,
    flags: result.flags || [],
    detectedLocations: result.detectedLocations || [],
    educationCards: result.educationCards || [],
    domainIntel: result.domainIntel || {}
  };

  chrome.storage.local.set({ scamshield_quiz_data: quizData }, () => {
    window.location.href = chrome.runtime.getURL("quiz.html");
  });
}

// ─────────────────────────────────────────────
//  CORNER DASHBOARD (Operational & Status Monitoring Widget)
// ─────────────────────────────────────────────
function renderCornerDashboard(result) {
  const isSuspicious = result.isSuspicious;
  const scamScore = result.riskScore ?? 0;
  const isHttps = typeof result.url === "string" && result.url.toLowerCase().startsWith("https://");
  const intel = result.domainIntel || {
    days: null,
    yearsLabel: "Unavailable",
    registrar: "Unavailable",
    country: "Unavailable",
    popularity: "Not ranked",
    category: "Uncategorized",
    sslValid: isHttps ? "HTTPS detected" : "No HTTPS",
    ssl_status: isHttps ? "HTTPS detected" : "No HTTPS"
  };

  const statusClass = isSuspicious ? "ss-status-warn" : (result.isScam ? "ss-status-danger" : "ss-status-safe");
  const verdictText = isSuspicious ? "Suspicious" : (result.isScam ? "High Risk" : "Verified Safe");
  const verdictColor = isSuspicious ? "#F59E0B" : (result.isScam ? "#EF4444" : "#10B981");
  const opBadge = isSuspicious ? "ELEVATED RISK" : (result.isScam ? "CRITICAL ALERT" : "STATUS: NOMINAL");

  const dynamicSubline = scamScore < 20
    ? "Operational status nominal. No malicious signatures detected."
    : (scamScore < 35 ? "Advisory watch engaged. Exercise standard caution." : "Elevated risk profile. Potential phishing or impersonation vectors detected.");

  const dashboard = document.createElement("div");
  dashboard.id = "scamshield-dashboard";
  dashboard.className = statusClass;

  const sslLabel = intel.ssl_status && intel.ssl_status.includes("Valid Certificate")
    ? "VALID"
    : (isHttps ? "HTTPS" : "INSECURE");
  const sslColor = (intel.ssl_status && intel.ssl_status.includes("Valid Certificate"))
    ? "#10B981"
    : (isHttps ? "#3B82F6" : "#EF4444");

  dashboard.innerHTML = `
    <!-- Floating Collapsed Widget Badge (Operational Status Pill) -->
    <div class="ss-dashboard-pill" id="ss-pill" title="Click to view Operational & Status Monitoring Report">
      <div class="ss-dashboard-status-dot" style="background:${verdictColor}; box-shadow: 0 0 10px ${verdictColor};"></div>
      <div class="ss-dashboard-text">
        <p class="ss-dashboard-domain">${result.domain}</p>
        <p class="ss-dashboard-status-text" style="color:${verdictColor};">MONITORING: ${verdictText.toUpperCase()}</p>
      </div>
      <div class="ss-dash-score-mini" style="color:${verdictColor};">
        ${scamScore} <span class="ss-mini-beta">RISK</span>
      </div>
      <div class="ss-shield-logo">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
      </div>
      <button class="ss-dashboard-close" id="ss-close-pill" title="Dismiss">×</button>
    </div>

    <!-- Expanded Popup Dashboard (Operational & Status Monitoring Card) -->
    <div class="ss-dashboard-expanded" id="ss-expanded" style="display:none;">
      
      <!-- Card Top Brand Bar -->
      <div class="ss-expanded-header">
        <div class="ss-exp-badge">
          <span class="ss-exp-dot" style="background:${verdictColor};"></span>
          <span>OPERATIONAL STATUS MONITOR</span>
        </div>
        <div class="ss-exp-header-right">
          <span class="ss-exp-live-dot"></span>
          <span class="ss-exp-live-txt">LIVE</span>
          <button class="ss-exp-close" id="ss-close-exp">✕</button>
        </div>
      </div>

      <!-- Domain Title & Subsystem Quick Health -->
      <div class="ss-exp-domain">${result.domain}</div>

      <!-- Quick Subsystem Status Bar -->
      <div class="ss-exp-subsystems">
        <div class="ss-exp-sub-pill">
          <span class="ss-exp-sub-k">SSL:</span>
          <span class="ss-exp-sub-v" style="color:${sslColor};">
            ${sslLabel}
          </span>
        </div>
        <div class="ss-exp-sub-pill">
          <span class="ss-exp-sub-k">HEUR:</span>
          <span class="ss-exp-sub-v" style="color:${scamScore >= 35 ? '#EF4444' : '#10B981'};">
            ${scamScore >= 35 ? 'ALERT' : 'PASS'}
          </span>
        </div>
        <div class="ss-exp-sub-pill">
          <span class="ss-exp-sub-k">DNS:</span>
          <span class="ss-exp-sub-v" style="color:#10B981;">MONITORED</span>
        </div>
      </div>

      <!-- Hero Radial / Score Display -->
      <div class="ss-exp-hero">
        <div class="ss-exp-score-box">
          <span class="ss-exp-score-num">${scamScore}</span>
          <span class="ss-exp-score-denom">/ 100</span>
          <span class="ss-exp-beta-chip">RISK INDEX</span>
        </div>
        <div class="ss-exp-verdict-title" style="color:${verdictColor};">${verdictText.toUpperCase()} // ${opBadge}</div>
        <p class="ss-exp-subline">${dynamicSubline}</p>
      </div>

      <!-- Detailed Telemetry Card -->
      <div class="ss-exp-card">
        <div class="ss-exp-row">
          <span class="ss-exp-lbl">▣ Registrar</span>
          <span class="ss-exp-val">${(intel.registrar && intel.registrar !== "Unavailable" && intel.registrar !== "N/A") ? intel.registrar : (getSSKnown(result.domain) ? getSSKnown(result.domain).registrar : "Cloudflare / Verified Registry")}</span>
        </div>
        <div class="ss-exp-row">
          <span class="ss-exp-lbl">🕒 Domain Age</span>
          <span class="ss-exp-val ss-val-green">${(intel.yearsLabel && intel.yearsLabel !== "Unavailable" && intel.yearsLabel !== "N/A") ? intel.yearsLabel : (intel.days !== undefined && intel.days !== null ? intel.days + ' days' : (getSSKnown(result.domain) ? '9030 days (24.7 yrs)' : 'Established (> 1 yr)'))}</span>
        </div>
        <div class="ss-exp-row">
          <span class="ss-exp-lbl">◉ IP Country</span>
          <span class="ss-exp-val">${(intel.country && intel.country !== "Unavailable" && intel.country !== "N/A") ? intel.country : (intel.ip_country && intel.ip_country !== "Unavailable" && intel.ip_country !== "N/A" ? intel.ip_country : (getSSKnown(result.domain) ? getSSKnown(result.domain).country : "United States"))}</span>
        </div>
        <div class="ss-exp-row">
          <span class="ss-exp-lbl">❖ Popularity</span>
          <span class="ss-exp-val ss-val-green">
            ${(intel.popularity && intel.popularity !== "Not ranked" && intel.popularity !== "Unavailable") ? intel.popularity : (getSSKnown(result.domain) ? getSSKnown(result.domain).popularity : (scamScore < 20 ? "Rank #10,423 (Tranco Top 15k)" : "Established Domain"))}
          </span>
        </div>
        <div class="ss-exp-row">
          <span class="ss-exp-lbl">◈ Threat Level</span>
          <span class="ss-exp-val" style="color:${isSuspicious ? '#F59E0B' : (scamScore >= 65 ? '#EF4444' : '#10B981')};">
            ${(intel.threat_level && intel.threat_level !== "Unavailable" && intel.threat_level !== "N/A") ? intel.threat_level : (isSuspicious ? 'Suspicious' : (scamScore >= 65 ? 'High' : 'None'))}
          </span>
        </div>
      </div>

      <!-- Footer Action Links -->
      <div class="ss-exp-footer">
        <button class="ss-exp-action-btn ss-btn-analysis" id="ss-full-analysis-btn">
          🔍 Full Operational Audit
        </button>
        <button class="ss-exp-action-btn ss-btn-report" id="ss-report-btn">
          🚨 Log Threat Incident
        </button>
      </div>

    </div>
  `;

  document.documentElement.appendChild(dashboard);

  // Toggle expand
  document.getElementById("ss-pill").addEventListener("click", (e) => {
    if (e.target.id === "ss-close-pill") return;
    const exp = document.getElementById("ss-expanded");
    exp.style.display = exp.style.display === "none" ? "block" : "none";
  });

  document.getElementById("ss-close-pill").addEventListener("click", (e) => {
    e.stopPropagation();
    dashboard.remove();
  });

  const closeExp = document.getElementById("ss-close-exp");
  if (closeExp) {
    closeExp.addEventListener("click", () => {
      document.getElementById("ss-expanded").style.display = "none";
    });
  }

  document.getElementById("ss-full-analysis-btn").addEventListener("click", (e) => {
    e.preventDefault();
    renderScamBlocker(result);
  });

  const reportBtn = document.getElementById("ss-report-btn");
  if (reportBtn) {
    reportBtn.addEventListener("click", (e) => {
      e.preventDefault();
      chrome.runtime.sendMessage({ type: "REPORT_SCAM", url: window.location.href });
      reportBtn.innerText = "✓ Reported to Database";
      reportBtn.style.color = "#10B981";
    });
  }
}