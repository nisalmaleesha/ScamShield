# ScamShield: Intelligent Phishing & Scam Detection Extension

ScamShield is a multi-tier cybersecurity browser extension (Chrome Manifest V3) powered by a Python Flask machine learning backend. It provides real-time heuristic scanning, trained Random Forest classification, and live, traceable domain intelligence to protect users against phishing campaigns, credential theft, and brand impersonation.

---

## Architecture Overview

1. **Chrome Extension (Manifest V3)**:
   - **Background Service Worker (`background.js`)**: Coordinates asynchronous message passing, URL scanning, local heuristics, and local storage caching.
   - **Content Script (`content.js`)**: Performs DOM-level feature extraction (untrusted form actions, external anchor ratios) and injects the **Operational & Status Monitoring Dashboard**.
   - **Popup Interface (`popup.html` / `popup.js`)**: Displays the live threat score, security verdict, traceable domain telemetry (Registrar, Age, IP Country, Popularity, Threat Level), source attribution, and lookup timestamps.

2. **Python Flask Backend (`ml_backend/app.py`)**:
   - **Scam Detection Engine**: 16-feature vector evaluation using a trained scikit-learn Random Forest model.
   - **Traceable Domain Intelligence Engine**: Aggregates real data from RDAP, MaxMind GeoLite, Tranco, community threat feeds, and live TLS certificate validation.
   - **SQLite Caching Layer**: Local database caching (`domain_cache.db`) with strict TTL expiry and maximum 3-second network timeouts to guarantee responsive scans.

---

## Setup & Installation

### 1. Backend Setup

```bash
# Navigate to the backend directory
cd ml_backend

# Install required Python dependencies
pip install flask flask-cors requests scikit-learn joblib

# Optional: For local MaxMind database reading
pip install maxminddb

# Configure environment variables
cp .env.example .env
```

Edit `.env` with your preferred provider settings:
- **MaxMind GeoLite**: Provide `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY`, or point `GEOLITE_DB_PATH` to a local `GeoLite2-Country.mmdb`.
- **Tranco Popularity**: Leave unset to use the Tranco REST API, or point `TRANCO_LIST_PATH` to a local Tranco CSV.
- **Threat Feeds**: Configure `OPENPHISH_ENABLED`, `PHISHTANK_ENABLED`, and optional `GOOGLE_SAFE_BROWSING_API_KEY`.

Start the backend:
```bash
python app.py
```
The server will bind to `http://localhost:5000`.

### 2. Chrome Extension Setup

1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Toggle **Developer mode** on in the upper-right corner.
3. Click **Load unpacked** and select the project root folder (`c:\Horizon Campus\Antigravity project`).
4. The ScamShield icon will appear in your Chrome toolbar.

---

## Live Data Sources & Traceable Intelligence

All displayed domain intelligence comes from genuine, traceable sources without synthetic hashes or fabricated default values:

| Metric | Source Provider | Fallback / Behavior |
| :--- | :--- | :--- |
| **Registrar & Age** | **RDAP** (`rdap.org`) | UTC age calculation from registration events. Redacted or missing fields return `"Unavailable"` (no synthetic guessing). |
| **IP Country** | **MaxMind GeoLite2** | Domain resolves to IP via backend DNS, then checked via GeoLite web service or local MMDB. Returns `"Unavailable"` on failure. |
| **Popularity** | **Tranco List** | Domain lookup against Tranco research list. Returns rank (e.g., `"Ranked (#12)"`). Unranked domains return `"Not ranked"`. |
| **Threat Reputation** | **OpenPhish & PhishTank** | Checks full URL against active threat feeds. Reports matching feed, category, and check timestamp. |
| **TLS / SSL Status** | **Python `ssl` Probe** | Performs live socket handshake and validates certificate trust chain. Sites with HTTPS but unverified certs are labeled `"HTTPS detected"`. |

---

## Caching & Expiry Policy

- **Domain Intelligence TTL**: Stored in SQLite (`domain_intel_cache`) with a default **7-day TTL** (`CACHE_TTL_DAYS=7`). Expired entries are re-queried automatically upon scan.
- **Threat Feed Cache**: Community feeds (e.g., OpenPhish) are cached locally and refreshed every **6 hours** (`FEED_REFRESH_HOURS=6`).
- **Strict Timeouts**: All external API calls adhere to a strict **3-second timeout**. If a third-party service fails or hangs, ScamShield degrades gracefully without hanging the user's browser session.

---

## Provider Licensing & Terms

- **RDAP / ICANN**: Open standard managed by ICANN and regional internet registries (ARIN, RIPE, APNIC, LACNIC, AFRINIC).
- **MaxMind GeoLite2**: Subject to the [MaxMind End User License Agreement](https://www.maxmind.com/en/geolite2/eula). GeoLite2 requires attribution and user account registration.
- **Tranco**: Created for academic research under the Tranco terms of service. Aggregate data refreshed daily.
- **OpenPhish Community Feed**: Free community feed for non-commercial and research security monitoring.
- **PhishTank**: Operated by OpenDNS/Cisco. Requires user-agent identification and adheres to PhishTank API terms.
- **Google Safe Browsing**: Subject to the [Google Safe Browsing Terms of Service](https://developers.google.com/safe-browsing/terms). May only be used for non-commercial or academic research purposes under the standard API quota.

---

## Privacy & Security Considerations

1. **URL Submissions**:
   - The Chrome extension communicates **only** with your local/configured Flask backend (`http://localhost:5000`). It does not send browser URLs directly to third-party ad networks or untrusted APIs.
   - For threat feed verification, full URLs are queried against configured security providers. Exercise caution if URLs contain sensitive query tokens (e.g., password reset tokens or session keys).
2. **Credential Safety**:
   - No API keys or license credentials are kept in client-side extension files. All API secrets reside strictly on the server in `.env`.

---

## Disclaimer

> **IMPORTANT**: ScamShield is designed as a layered defense and decision-support tool. No automated scanner, heuristic algorithm, or threat intelligence database is capable of identifying 100% of all fraudulent or deceptive websites. Always exercise caution before disclosing passwords, personal identities, or financial credentials online.
