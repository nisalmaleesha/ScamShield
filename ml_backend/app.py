from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import numpy as np
import math
import os
import sqlite3
import socket
import ssl
import datetime
import json
import requests
from urllib.parse import urlparse
from train_module import extract_features

app = Flask(__name__)
CORS(app)  # Enable Cross-Origin Resource Sharing for the Chrome Extension

# ─────────────────────────────────────────────────────────────
#  ENVIRONMENT CONFIGURATION & PROVIDER CREDENTIALS
# ─────────────────────────────────────────────────────────────
def load_env_file():
    """Load key-value pairs from .env or .env.example without external library dependency."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    root_dir = os.path.dirname(base_dir)
    candidates = [
        os.path.join(base_dir, ".env"),
        os.path.join(root_dir, ".env"),
        os.path.join(base_dir, ".env.example"),
        os.path.join(root_dir, ".env.example")
    ]
    for c in candidates:
        if os.path.isfile(c):
            try:
                with open(c, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip('"').strip("'")
                        # Do not load placeholder text as real API credentials
                        if k and k not in os.environ and "your_" not in v:
                            os.environ[k] = v
            except Exception as e:
                print(f"[-] Could not parse {c}: {e}")

load_env_file()

# Provider Environment Variables
MAXMIND_ACCOUNT_ID = os.environ.get("MAXMIND_ACCOUNT_ID", "").strip()
MAXMIND_LICENSE_KEY = os.environ.get("MAXMIND_LICENSE_KEY", "").strip()
GEOLITE_DB_PATH = os.environ.get("GEOLITE_DB_PATH", "").strip()
TRANCO_LIST_PATH = os.environ.get("TRANCO_LIST_PATH", "").strip()
OPENPHISH_ENABLED = os.environ.get("OPENPHISH_ENABLED", "true").lower() in ("1", "true", "yes")
PHISHTANK_ENABLED = os.environ.get("PHISHTANK_ENABLED", "true").lower() in ("1", "true", "yes")
PHISHTANK_API_KEY = os.environ.get("PHISHTANK_API_KEY", "").strip()
GOOGLE_SAFE_BROWSING_API_KEY = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()

# Documented Cache Expiry & TTL Policy
# - Domain Registration (RDAP): 24 hours (Registration dates are mostly static; registrar may change)
# - GeoIP / Country: 48 hours (Hosting locations and BGP routing change infrequently)
# - Popularity (Tranco): 24 hours (Tranco publishes a new top-1M list daily)
# - Threat Feeds (OpenPhish / PhishTank): 1 hour (Active phishing campaigns emerge and disappear rapidly)
# - TLS Certificate: 6 hours (Short expiry to catch newly rotated or revoked certificates)
TTL_RDAP_HOURS = int(os.environ.get("TTL_RDAP_HOURS", 24))
TTL_GEO_HOURS = int(os.environ.get("TTL_GEO_HOURS", 48))
TTL_TRANCO_HOURS = int(os.environ.get("TTL_TRANCO_HOURS", 24))
TTL_THREAT_HOURS = int(os.environ.get("TTL_THREAT_HOURS", 1))
TTL_SSL_HOURS = int(os.environ.get("TTL_SSL_HOURS", 6))

# Optional MaxMind Reader
try:
    import maxminddb
except ImportError:
    maxminddb = None

# ─────────────────────────────────────────────────────────────
#  LOCAL DATABASE CACHING (SQLite with TTL Expiry Tracking)
# ─────────────────────────────────────────────────────────────
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scamshield_cache.db")

def init_db():
    """Initialize local SQLite database cache with TTL and source tracking."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS domain_intel_cache (
                domain TEXT PRIMARY KEY,
                registrar TEXT,
                registrar_source TEXT,
                domain_age INTEGER,
                years_label TEXT,
                created_date TEXT,
                whois_checked_at TEXT,
                whois_expires_at TEXT,
                ip_address TEXT,
                ip_country TEXT,
                country_code TEXT,
                asn TEXT,
                geo_source TEXT,
                geo_checked_at TEXT,
                geo_expires_at TEXT,
                tranco_rank INTEGER,
                popularity TEXT,
                popularity_source TEXT,
                popularity_checked_at TEXT,
                popularity_expires_at TEXT,
                threat_matched INTEGER,
                threat_summary TEXT,
                threat_details TEXT,
                threat_checked_at TEXT,
                threat_expires_at TEXT,
                ssl_status TEXT,
                ssl_valid TEXT,
                ssl_issuer TEXT,
                ssl_checked_at TEXT,
                cached_at TEXT,
                expires_at TEXT
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS openphish_feed_cache (
                url TEXT PRIMARY KEY,
                discovered_at TEXT
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS feed_metadata (
                feed_name TEXT PRIMARY KEY,
                last_synced_at TEXT,
                item_count INTEGER
            )
        ''')
        # Ensure schema migrations if table existed previously with older columns
        cursor.execute("PRAGMA table_info(domain_intel_cache)")
        existing_cols = {row[1] for row in cursor.fetchall()}
        required_cols = {
            "registrar": "TEXT",
            "registrar_source": "TEXT",
            "domain_age": "INTEGER",
            "years_label": "TEXT",
            "created_date": "TEXT",
            "whois_checked_at": "TEXT",
            "whois_expires_at": "TEXT",
            "ip_address": "TEXT",
            "ip_country": "TEXT",
            "country_code": "TEXT",
            "asn": "TEXT",
            "geo_source": "TEXT",
            "geo_checked_at": "TEXT",
            "geo_expires_at": "TEXT",
            "tranco_rank": "INTEGER",
            "popularity": "TEXT",
            "popularity_source": "TEXT",
            "popularity_checked_at": "TEXT",
            "popularity_expires_at": "TEXT",
            "threat_matched": "INTEGER",
            "threat_summary": "TEXT",
            "threat_details": "TEXT",
            "threat_checked_at": "TEXT",
            "threat_expires_at": "TEXT",
            "ssl_status": "TEXT",
            "ssl_valid": "TEXT",
            "ssl_issuer": "TEXT",
            "ssl_checked_at": "TEXT",
            "cached_at": "TEXT",
            "expires_at": "TEXT"
        }
        for col_name, col_type in required_cols.items():
            if col_name not in existing_cols:
                try:
                    cursor.execute(f"ALTER TABLE domain_intel_cache ADD COLUMN {col_name} {col_type}")
                except Exception:
                    pass
        conn.commit()
        conn.close()
        print("[+] Local SQLite domain intelligence cache initialized at", DB_PATH)
    except Exception as e:
        print(f"[-] Database initialization error: {e}")

init_db()

def is_expired(expires_at_str):
    """Check if an ISO8601 UTC timestamp has passed."""
    if not expires_at_str:
        return True
    try:
        expires_dt = datetime.datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        return now_dt >= expires_dt
    except Exception:
        return True

def get_cached_intel(domain):
    """Retrieve non-expired domain intelligence from SQLite cache."""
    if not domain:
        return None
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM domain_intel_cache WHERE domain = ?', (domain.lower(),))
        row = cursor.fetchone()
        conn.close()
        if not row:
            return None
        
        # Check overall expiry
        if is_expired(row["expires_at"]):
            return None

        # Do not treat failed or unavailable lookups as permanent cache hits
        if row["registrar"] == "Unavailable" or row["ip_country"] == "Unavailable":
            return None

        threat_details = []
        if row["threat_details"]:
            try:
                threat_details = json.loads(row["threat_details"])
            except Exception:
                threat_details = []

        return {
            "registrar": row["registrar"] or "Unavailable",
            "domain_age": row["domain_age"],
            "days": row["domain_age"],
            "yearsLabel": row["years_label"] or ("Unavailable" if row["domain_age"] is None else f"{row['domain_age']} days"),
            "created_date": row["created_date"] or "Unavailable",
            "createdDate": row["created_date"] or "Unavailable",
            "ip_country": row["ip_country"] or "Unavailable",
            "country": row["ip_country"] or "Unavailable",
            "country_code": row["country_code"],
            "asn": row["asn"] or "Unavailable",
            "popularity": row["popularity"] or "Unavailable",
            "tranco_rank": row["tranco_rank"],
            "threat_matched": bool(row["threat_matched"]),
            "threat_summary": row["threat_summary"] or "No threat provider matches",
            "threat_level": "High" if row["threat_matched"] else "None",
            "threatLevel": "High" if row["threat_matched"] else "None",
            "threat_reputation": {
                "matched": bool(row["threat_matched"]),
                "summary": row["threat_summary"] or "No threat provider matches",
                "matches": threat_details,
                "checked_at": row["threat_checked_at"]
            },
            "ssl_status": row["ssl_status"] or "Unavailable",
            "ssl_valid": row["ssl_valid"] or "Unavailable",
            "sslValid": row["ssl_valid"] or "Unavailable",
            "ssl_issuer": row["ssl_issuer"] or "Unavailable",
            "sslIssuer": row["ssl_issuer"] or "Unavailable",
            "cached_at": row["cached_at"],
            "expires_at": row["expires_at"],
            "source": f"Cached ({row['registrar_source']} | {row['geo_source']} | {row['popularity_source']})",
            "sources": {
                "registration": {"source": row["registrar_source"], "checked_at": row["whois_checked_at"]},
                "geolocation": {"source": row["geo_source"], "checked_at": row["geo_checked_at"]},
                "popularity": {"source": row["popularity_source"], "checked_at": row["popularity_checked_at"]},
                "threat_reputation": {"checked_at": row["threat_checked_at"]},
                "ssl": {"status": row["ssl_status"], "checked_at": row["ssl_checked_at"]}
            }
        }
    except Exception as e:
        print(f"[-] Cache read error for {domain}: {e}")
        return None

def save_intel_to_cache(domain, intel_data):
    """Save freshly looked-up domain intelligence to SQLite cache with TTLs."""
    if not domain or not intel_data:
        return
    try:
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        now_iso = now_dt.isoformat()
        
        whois_exp = (now_dt + datetime.timedelta(hours=TTL_RDAP_HOURS)).isoformat()
        geo_exp = (now_dt + datetime.timedelta(hours=TTL_GEO_HOURS)).isoformat()
        tranco_exp = (now_dt + datetime.timedelta(hours=TTL_TRANCO_HOURS)).isoformat()
        threat_exp = (now_dt + datetime.timedelta(hours=TTL_THREAT_HOURS)).isoformat()
        overall_exp = (now_dt + datetime.timedelta(hours=min(TTL_RDAP_HOURS, TTL_GEO_HOURS, TTL_TRANCO_HOURS, TTL_THREAT_HOURS))).isoformat()

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO domain_intel_cache (
                domain, registrar, registrar_source, domain_age, years_label, created_date, whois_checked_at, whois_expires_at,
                ip_address, ip_country, country_code, asn, geo_source, geo_checked_at, geo_expires_at,
                tranco_rank, popularity, popularity_source, popularity_checked_at, popularity_expires_at,
                threat_matched, threat_summary, threat_details, threat_checked_at, threat_expires_at,
                ssl_status, ssl_valid, ssl_issuer, ssl_checked_at, cached_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            domain.lower(),
            intel_data.get("registrar"),
            intel_data.get("registrar_source"),
            intel_data.get("days"),
            intel_data.get("yearsLabel"),
            intel_data.get("created_date"),
            intel_data.get("whois_checked_at", now_iso),
            whois_exp,
            intel_data.get("ip_address"),
            intel_data.get("country"),
            intel_data.get("country_code"),
            intel_data.get("asn"),
            intel_data.get("geo_source"),
            intel_data.get("geo_checked_at", now_iso),
            geo_exp,
            intel_data.get("tranco_rank"),
            intel_data.get("popularity"),
            intel_data.get("popularity_source"),
            intel_data.get("popularity_checked_at", now_iso),
            tranco_exp,
            1 if intel_data.get("threat_matched") else 0,
            intel_data.get("threat_summary"),
            json.dumps(intel_data.get("threat_details") or []),
            intel_data.get("threat_checked_at", now_iso),
            threat_exp,
            intel_data.get("ssl_status"),
            intel_data.get("ssl_valid"),
            intel_data.get("ssl_issuer"),
            intel_data.get("ssl_checked_at", now_iso),
            now_iso,
            overall_exp
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[-] Cache write error for {domain}: {e}")

# ─────────────────────────────────────────────────────────────
#  1. DOMAIN REGISTRATION (Authoritative RDAP Lookup)
# ─────────────────────────────────────────────────────────────
def fetch_rdap_registration(domain):
    """
    Look up domain registrar and registration date via RDAP (RFC 7480-7484).
    Calculates domain age in days from UTC registration date.
    Respects omitted or redacted fields without inventing values.
    """
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    now_iso = now_utc.isoformat()
    clean_domain = domain.lower().replace("www.", "").strip()

    try:
        res = requests.get(
            f"https://rdap.org/domain/{clean_domain}",
            timeout=(1.5, 3.0),
            headers={"User-Agent": "ScamShield-RDAP/3.0", "Accept": "application/rdap+json, application/json"}
        )
        if res.status_code == 200:
            data = res.json()
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
            reg_date_str = events.get("registration")

            # Extract Registrar Name from entities
            registrar_name = None
            for entity in data.get("entities", []):
                roles = entity.get("roles", [])
                if "registrar" in roles:
                    vcard = entity.get("vcardArray", [])
                    if len(vcard) > 1 and isinstance(vcard[1], list):
                        for entry in vcard[1]:
                            if isinstance(entry, list) and len(entry) > 3 and entry[0] == "fn":
                                registrar_name = str(entry[3]).strip()
                                break
                    if not registrar_name and entity.get("handle"):
                        registrar_name = str(entity.get("handle")).strip()

            days = None
            years_label = "Unavailable"
            created_date = "Unavailable"

            if reg_date_str:
                try:
                    reg_dt = datetime.datetime.fromisoformat(reg_date_str.replace("Z", "+00:00"))
                    delta = now_utc - reg_dt
                    days = max(0, delta.days)
                    years = days / 365.25
                    years_label = f"{days} days ({years:.1f} years)" if days >= 365 else f"{days} days (New Domain)"
                    created_date = reg_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                except Exception as e:
                    print(f"[-] RDAP date parse error for {domain}: {e}")

            return {
                "registrar": registrar_name or "Unavailable (Redacted / Omitted by Registry)",
                "days": days,
                "years_label": years_label,
                "created_date": created_date,
                "source": "RDAP (rdap.org)",
                "checked_at": now_iso
            }
        elif res.status_code == 404:
            return {
                "registrar": "Not Found / Unregistered",
                "days": None,
                "years_label": "Unavailable",
                "created_date": "Unavailable",
                "source": "RDAP (rdap.org)",
                "checked_at": now_iso
            }
    except Exception as e:
        print(f"[-] RDAP request failed for {domain}: {e}")

    return {
        "registrar": "Unavailable",
        "days": None,
        "years_label": "Unavailable",
        "created_date": "Unavailable",
        "source": "RDAP (Unavailable / Timeout)",
        "checked_at": now_iso
    }

# ─────────────────────────────────────────────────────────────
#  2. IP RESOLUTION & GEOLOCATION (MaxMind GeoLite)
# ─────────────────────────────────────────────────────────────
def resolve_ip(domain):
    """Resolve domain to primary IPv4 address with strict socket timeout."""
    try:
        orig = socket.getdefaulttimeout()
        socket.setdefaulttimeout(2.0)
        addrinfo = socket.getaddrinfo(domain, 80, socket.AF_INET, socket.SOCK_STREAM)
        socket.setdefaulttimeout(orig)
        if addrinfo and addrinfo[0] and addrinfo[0][4]:
            return addrinfo[0][4][0]
    except Exception:
        pass
    return None

def fetch_geolite_country(domain):
    """
    Resolve IP and determine country using MaxMind GeoLite:
    1. Check local GeoLite2 database (.mmdb) if available.
    2. Check MaxMind GeoLite2 Web Service if credentials provided in environment.
    3. Return 'Unavailable' if lookup fails; never guess a country or ASN.
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    ip = resolve_ip(domain)
    if not ip:
        return {
            "ip": None,
            "country": "Unavailable",
            "country_code": None,
            "asn": "Unavailable",
            "source": "DNS Resolution Failed",
            "checked_at": now_iso
        }

    # 1. Local GeoLite2 database file (.mmdb)
    local_db_candidates = [
        GEOLITE_DB_PATH,
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "GeoLite2-Country.mmdb"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "GeoLite2-City.mmdb"),
    ]
    for db_file in local_db_candidates:
        if db_file and os.path.isfile(db_file) and maxminddb:
            try:
                with maxminddb.open_database(db_file) as reader:
                    record = reader.get(ip)
                    if record and isinstance(record, dict):
                        country_name = record.get("country", {}).get("names", {}).get("en")
                        iso_code = record.get("country", {}).get("iso_code")
                        if country_name:
                            return {
                                "ip": ip,
                                "country": country_name,
                                "country_code": iso_code,
                                "asn": "Unavailable",
                                "source": f"Local MaxMind GeoLite2 ({os.path.basename(db_file)})",
                                "checked_at": now_iso
                            }
            except Exception as e:
                print(f"[-] MaxMind local DB read error: {e}")

    # 2. MaxMind GeoLite2 Web Service
    if MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY:
        try:
            res = requests.get(
                f"https://geolite.info/geoip/v2.1/country/{ip}",
                auth=(MAXMIND_ACCOUNT_ID, MAXMIND_LICENSE_KEY),
                timeout=(1.5, 3.0),
                headers={"User-Agent": "ScamShield-GeoLite/3.0"}
            )
            if res.status_code == 200:
                data = res.json()
                country_name = data.get("country", {}).get("names", {}).get("en")
                iso_code = data.get("country", {}).get("iso_code")
                traits_asn = data.get("traits", {}).get("autonomous_system_organization")
                asn_num = data.get("traits", {}).get("autonomous_system_number")
                asn_str = f"AS{asn_num} ({traits_asn})" if asn_num else "Unavailable"
                if country_name:
                    return {
                        "ip": ip,
                        "country": country_name,
                        "country_code": iso_code,
                        "asn": asn_str,
                        "source": "MaxMind GeoLite2 Web Service",
                        "checked_at": now_iso
                    }
        except Exception as e:
            print(f"[-] MaxMind Web Service error: {e}")

    # 3. Explicit Unavailable state (no guessing)
    return {
        "ip": ip,
        "country": "Unavailable",
        "country_code": None,
        "asn": "Unavailable",
        "source": "MaxMind GeoLite (Unavailable / Not configured)",
        "checked_at": now_iso
    }

# ─────────────────────────────────────────────────────────────
#  3. POPULARITY RANKING (Tranco Top Sites Signal)
# ─────────────────────────────────────────────────────────────
def fetch_tranco_popularity(domain):
    """
    Look up domain ranking in Tranco Top 1M research list.
    Supports local CSV or Tranco REST API.
    If absent, explicitly returns 'Not ranked'; does not infer popularity from age.
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    clean_domain = domain.lower().replace("www.", "").strip()

    # 1. Check local Tranco CSV file if configured
    if TRANCO_LIST_PATH and os.path.isfile(TRANCO_LIST_PATH):
        try:
            with open(TRANCO_LIST_PATH, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    parts = line.strip().split(",", 1)
                    if len(parts) == 2 and parts[1].strip().lower() == clean_domain:
                        rank_int = int(parts[0].strip())
                        return {
                            "rank": rank_int,
                            "popularity": f"Rank #{rank_int:,} (Tranco)",
                            "source": f"Tranco Local List ({os.path.basename(TRANCO_LIST_PATH)})",
                            "checked_at": now_iso
                        }
            # Domain read through file and not found
            return {
                "rank": None,
                "popularity": "Not ranked",
                "source": "Tranco Local List (Not in Top 1M)",
                "checked_at": now_iso
            }
        except Exception as e:
            print(f"[-] Tranco CSV lookup error: {e}")

    # 2. Official Tranco REST API lookup
    try:
        res = requests.get(
            f"https://tranco-list.eu/api/ranks/domain/{clean_domain}",
            timeout=(1.5, 3.0),
            headers={"User-Agent": "ScamShield-Tranco/3.0"}
        )
        if res.status_code == 200:
            data = res.json()
            ranks = data.get("ranks", [])
            if ranks and isinstance(ranks, list) and len(ranks) > 0:
                rank_int = ranks[0].get("rank")
                list_id = ranks[0].get("list_id", "recent")
                list_date = ranks[0].get("date", "recent")
                return {
                    "rank": rank_int,
                    "popularity": f"Rank #{rank_int:,} (Tranco)",
                    "source": f"Tranco List (ID: {list_id}, Date: {list_date})",
                    "checked_at": now_iso
                }
            else:
                return {
                    "rank": None,
                    "popularity": "Not ranked",
                    "source": "Tranco List (Absence Confirmed)",
                    "checked_at": now_iso
                }
        elif res.status_code == 404:
            return {
                "rank": None,
                "popularity": "Not ranked",
                "source": "Tranco List (Absence Confirmed)",
                "checked_at": now_iso
            }
    except Exception as e:
        print(f"[-] Tranco API request failed for {domain}: {e}")

    return {
        "rank": None,
        "popularity": "Unavailable",
        "source": "Tranco (Unavailable / Timeout)",
        "checked_at": now_iso
    }

# ─────────────────────────────────────────────────────────────
#  4. THREAT REPUTATION (OpenPhish, PhishTank, Google Safe Browsing)
# ─────────────────────────────────────────────────────────────
def sync_openphish_feed():
    """Sync OpenPhish community feed if cache is older than TTL."""
    if not OPENPHISH_ENABLED:
        return
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT last_synced_at FROM feed_metadata WHERE feed_name = 'openphish'")
        row = cursor.fetchone()
        
        needs_sync = True
        if row and row[0]:
            try:
                synced_dt = datetime.datetime.fromisoformat(row[0].replace("Z", "+00:00"))
                now_dt = datetime.datetime.now(datetime.timezone.utc)
                if (now_dt - synced_dt) < datetime.timedelta(hours=TTL_THREAT_HOURS):
                    needs_sync = False
            except Exception:
                needs_sync = True

        if needs_sync:
            res = requests.get(
                "https://openphish.com/feed.txt",
                timeout=(2.0, 4.0),
                headers={"User-Agent": "ScamShield-ThreatSync/3.0"}
            )
            if res.status_code == 200:
                urls = [u.strip() for u in res.text.splitlines() if u.strip().startswith("http")]
                now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
                cursor.execute("DELETE FROM openphish_feed_cache")
                cursor.executemany("INSERT OR IGNORE INTO openphish_feed_cache (url, discovered_at) VALUES (?, ?)", [(u, now_iso) for u in urls])
                cursor.execute("INSERT OR REPLACE INTO feed_metadata (feed_name, last_synced_at, item_count) VALUES ('openphish', ?, ?)", (now_iso, len(urls)))
                conn.commit()
                print(f"[+] Synced OpenPhish feed: {len(urls)} URLs")
        conn.close()
    except Exception as e:
        print(f"[-] OpenPhish feed sync failed: {e}")

def check_openphish(url):
    """Check if the full URL matches an entry in OpenPhish community feed."""
    if not OPENPHISH_ENABLED:
        return {"provider": "OpenPhish", "configured": False, "matched": False}
    try:
        sync_openphish_feed()
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        clean_url = url.strip()
        cursor.execute("SELECT discovered_at FROM openphish_feed_cache WHERE url = ? OR url = ? OR url = ?", 
                       (clean_url, clean_url.rstrip("/"), clean_url + "/"))
        row = cursor.fetchone()
        conn.close()
        if row:
            return {
                "provider": "OpenPhish",
                "configured": True,
                "matched": True,
                "category": "Phishing / Social Engineering",
                "discovered_at": row[0]
            }
    except Exception as e:
        print(f"[-] OpenPhish query error: {e}")
    return {"provider": "OpenPhish", "configured": True, "matched": False}

def check_phishtank(url):
    """Check URL against PhishTank API."""
    if not PHISHTANK_ENABLED:
        return {"provider": "PhishTank", "configured": False, "matched": False}
    try:
        data = {"url": url, "format": "json"}
        if PHISHTANK_API_KEY:
            data["app_key"] = PHISHTANK_API_KEY
        res = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data=data,
            timeout=(1.5, 3.0),
            headers={"User-Agent": "phishtank/scamshield-verifier"}
        )
        if res.status_code == 200:
            result = res.json().get("results", {})
            if result.get("in_database") and result.get("valid"):
                return {
                    "provider": "PhishTank",
                    "configured": True,
                    "matched": True,
                    "category": "Verified Phishing",
                    "phish_id": result.get("phish_id"),
                    "phish_detail_url": result.get("phish_detail_page")
                }
    except Exception as e:
        print(f"[-] PhishTank API query error: {e}")
    return {"provider": "PhishTank", "configured": True, "matched": False}

def check_google_safebrowsing(url):
    """Check URL against Google Safe Browsing v4 (non-commercial use)."""
    if not GOOGLE_SAFE_BROWSING_API_KEY:
        return {"provider": "Google Safe Browsing", "configured": False, "matched": False}
    try:
        payload = {
            "client": {"clientId": "scamshield-academic", "clientVersion": "3.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        res = requests.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_API_KEY}",
            json=payload,
            timeout=(1.5, 3.0)
        )
        if res.status_code == 200:
            matches = res.json().get("matches", [])
            if matches:
                first = matches[0]
                return {
                    "provider": "Google Safe Browsing",
                    "configured": True,
                    "matched": True,
                    "category": first.get("threatType", "Malicious URL"),
                    "platform": first.get("platformType", "Any")
                }
    except Exception as e:
        print(f"[-] Google Safe Browsing query error: {e}")
    return {"provider": "Google Safe Browsing", "configured": True, "matched": False}

def evaluate_threat_reputation(full_url):
    """
    Run configurable threat provider checks against the full page URL.
    Returns matched status and list of provider matches.
    Does NOT treat 'no match' as proof that a site is safe.
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    providers_checked = []
    matches = []

    # 1. OpenPhish
    if OPENPHISH_ENABLED:
        providers_checked.append("OpenPhish")
        op_res = check_openphish(full_url)
        if op_res.get("matched"):
            matches.append(op_res)

    # 2. PhishTank
    if PHISHTANK_ENABLED:
        providers_checked.append("PhishTank")
        pt_res = check_phishtank(full_url)
        if pt_res.get("matched"):
            matches.append(pt_res)

    # 3. Google Safe Browsing (if key provided)
    if GOOGLE_SAFE_BROWSING_API_KEY:
        providers_checked.append("Google Safe Browsing")
        gsb_res = check_google_safebrowsing(full_url)
        if gsb_res.get("matched"):
            matches.append(gsb_res)

    matched = len(matches) > 0
    if matched:
        matched_names = [m["provider"] for m in matches]
        summary = f"Threat confirmed by {', '.join(matched_names)}"
    else:
        summary = "No threat provider matches (does not guarantee safety; model evaluation applies)"

    return {
        "matched": matched,
        "summary": summary,
        "matches": matches,
        "providers_checked": providers_checked,
        "checked_at": now_iso
    }

# ─────────────────────────────────────────────────────────────
#  5. REAL TLS CERTIFICATE PROBE (No HTTPS=Valid Fallacy)
# ─────────────────────────────────────────────────────────────
def verify_tls_certificate(domain, port=443, timeout=2.0):
    """
    Connect to domain via TLS to verify if the certificate is genuinely valid,
    trusted by system CAs, and non-expired.
    Labels clearly; never assumes 'valid' just because URL is HTTPS.
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    clean_domain = domain.lower().replace("www.", "").strip()
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((clean_domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                cert = ssock.getpeercert()
                ver = ssock.version()
                issuer_dict = dict(x[0] for x in cert.get('issuer', ()))
                issuer_name = issuer_dict.get('organizationName') or issuer_dict.get('commonName') or 'Trusted CA'
                return {
                    "status": f"Valid Certificate ({ver})",
                    "valid": "Yes",
                    "issuer": issuer_name,
                    "checked_at": now_iso
                }
    except ssl.SSLCertVerificationError as e:
        return {
            "status": "Untrusted / Invalid Certificate",
            "valid": "No",
            "issuer": "Verification Failed",
            "error": str(e),
            "checked_at": now_iso
        }
    except Exception as e:
        # TLS probe incomplete or timed out; label accurately as 'HTTPS detected'
        return {
            "status": "HTTPS detected (Cert unverified)",
            "valid": "HTTPS detected",
            "issuer": "Unavailable",
            "error": str(e),
            "checked_at": now_iso
        }

# ─────────────────────────────────────────────────────────────
#  DOMAIN INTELLIGENCE AGGREGATOR
# ─────────────────────────────────────────────────────────────
def compute_domain_intelligence(domain, url, risk_score=0, is_scam=False, is_suspicious=False):
    """
    Compile live, traceable domain intelligence:
    - Checks SQLite cache respecting TTLs.
    - If expired or absent, performs RDAP, MaxMind GeoLite, Tranco, Threat Feed, and TLS lookups.
    - Preserves all frontend keys while attaching source and checked-at metadata.
    - Returns 'Unavailable' / 'Not ranked' rather than fabricated values.
    """
    clean_domain = (domain or "").lower().replace("www.", "").strip()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    if not clean_domain:
        return {
            "registrar": "Unavailable", "domain_age": None, "days": None, "yearsLabel": "Unavailable",
            "created_date": "Unavailable", "createdDate": "Unavailable", "ip_country": "Unavailable", "country": "Unavailable",
            "popularity": "Unavailable", "threat_level": "Unavailable", "threatLevel": "Unavailable",
            "ssl_status": "No HTTPS", "ssl_valid": "No", "sslValid": "No", "ssl_issuer": "Unavailable", "sslIssuer": "Unavailable",
            "asn": "Unavailable", "source": "None", "checked_at": now_iso, "sources": {}
        }

    # 1. Check local cache (respects component TTLs)
    cached = get_cached_intel(clean_domain)
    if cached:
        return cached

    # Run independent lookups concurrently to drastically reduce API response latency (< 2s)
    from concurrent.futures import ThreadPoolExecutor
    target_url = url if url else f"https://{clean_domain}"
    is_https_url = target_url.lower().startswith("https://")

    with ThreadPoolExecutor(max_workers=5) as executor:
        f_whois = executor.submit(fetch_rdap_registration, clean_domain)
        f_geo = executor.submit(fetch_geolite_country, clean_domain)
        f_tranco = executor.submit(fetch_tranco_popularity, clean_domain)
        f_threat = executor.submit(evaluate_threat_reputation, target_url)
        f_ssl = executor.submit(verify_tls_certificate, clean_domain) if is_https_url else None

        whois_info = f_whois.result()
        geo_info = f_geo.result()
        tranco_info = f_tranco.result()
        threat_info = f_threat.result()
        ssl_info = f_ssl.result() if f_ssl else {
            "status": "No HTTPS (Insecure HTTP)",
            "valid": "No",
            "issuer": "None",
            "checked_at": now_iso
        }

    # Threat Level formatting:
    # If external threat feed matched: High threat
    # Else model evaluation governs
    if threat_info["matched"]:
        threat_level = "High"
    elif risk_score >= 65 or is_scam:
        threat_level = "High"
    elif risk_score >= 35 or is_suspicious:
        threat_level = "Suspicious"
    elif risk_score > 15:
        threat_level = "Low"
    else:
        threat_level = "None"

    intel = {
        "registrar": whois_info["registrar"],
        "registrar_source": whois_info["source"],
        "domain_age": whois_info["days"],
        "days": whois_info["days"],
        "yearsLabel": whois_info["years_label"],
        "created_date": whois_info["created_date"],
        "createdDate": whois_info["created_date"],
        "whois_checked_at": whois_info["checked_at"],
        "ip_address": geo_info["ip"],
        "ip_country": geo_info["country"],
        "country": geo_info["country"],
        "country_code": geo_info["country_code"],
        "asn": geo_info["asn"],
        "geo_source": geo_info["source"],
        "geo_checked_at": geo_info["checked_at"],
        "tranco_rank": tranco_info["rank"],
        "popularity": tranco_info["popularity"],
        "popularity_source": tranco_info["source"],
        "popularity_checked_at": tranco_info["checked_at"],
        "threat_matched": threat_info["matched"],
        "threat_summary": threat_info["summary"],
        "threat_details": threat_info["matches"],
        "threat_checked_at": threat_info["checked_at"],
        "threat_reputation": threat_info,
        "threat_level": threat_level,
        "threatLevel": threat_level,
        "ssl_status": ssl_info["status"],
        "ssl_valid": ssl_info["valid"],
        "sslValid": ssl_info["valid"],
        "ssl_issuer": ssl_info["issuer"],
        "sslIssuer": ssl_info["issuer"],
        "ssl_checked_at": ssl_info["checked_at"],
        "checked_at": now_iso,
        "source": f"{whois_info['source']} | {geo_info['source']} | {tranco_info['source']}",
        "sources": {
            "registration": {"source": whois_info["source"], "checked_at": whois_info["checked_at"]},
            "geolocation": {"source": geo_info["source"], "checked_at": geo_info["checked_at"]},
            "popularity": {"source": tranco_info["source"], "checked_at": tranco_info["checked_at"]},
            "threat_reputation": threat_info,
            "ssl": {"status": ssl_info["status"], "checked_at": ssl_info["checked_at"]}
        }
    }

    # Save to SQLite Cache
    save_intel_to_cache(clean_domain, intel)
    return intel

# ─────────────────────────────────────────────────────────────
#  RANDOM FOREST MACHINE LEARNING MODEL
# ─────────────────────────────────────────────────────────────
MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scamshield_model.pkl")
try:
    model = joblib.load(MODEL_PATH)
    print("[+] ScamShield 16-feature model loaded successfully from", MODEL_PATH)
except Exception as e:
    print(f"[-] Error loading model: {e}. Please run train_module.py first.")
    model = None

# ─────────────────────────────────────────────────────────────
#  API ROUTES
# ─────────────────────────────────────────────────────────────
@app.route('/check', methods=['POST'])
def check_url():
    """
    Primary endpoint hit by ScamShield background worker.
    Preserves ML model prediction, extracted features, and backward-compatible fields
    while integrating real, traceable domain intelligence and threat provider feeds.
    """
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    parsed_u = urlparse(url if "://" in url else "http://" + url)
    dom = (parsed_u.hostname or "").lower().replace("www.", "")

    if model is None:
        # Fallback if model pkl is missing
        intel = compute_domain_intelligence(dom, url, 0, False, False)
        return jsonify({
            "risk_score": 0,
            "flags": [],
            "is_scam": False,
            "is_suspicious": False,
            "confidence": 0.0,
            "locations": [],
            "domain_intel": intel,
            "domainIntel": intel,
            "registrar": intel["registrar"],
            "domain_age": intel["days"],
            "days": intel["days"],
            "yearsLabel": intel["yearsLabel"],
            "ip_country": intel["country"],
            "country": intel["country"],
            "popularity": intel["popularity"],
            "threat_level": intel["threat_level"],
            "threatLevel": intel["threat_level"],
            "threat_reputation": intel.get("threat_reputation"),
            "ssl_status": intel.get("ssl_status"),
            "checked_at": intel.get("checked_at")
        })

    # 1. Extract base heuristic features (shares exact logic with train_module)
    features = extract_features(url)
    X = np.array([features])
    
    # 2. Predict probability using Random Forest Model
    probabilities = model.predict_proba(X)[0]
    classes = list(model.classes_)
    
    if 1 in classes:
        malicious_idx = classes.index(1)
        confidence = float(probabilities[malicious_idx])
    else:
        confidence = float(probabilities[1]) if len(probabilities) > 1 else 0.0
    
    # Check if domain is a legitimate primary brand
    legit_domains = [
        "google.com", "youtube.com", "facebook.com", "amazon.com",
        "twitter.com", "instagram.com", "linkedin.com", "microsoft.com",
        "apple.com", "github.com", "stackoverflow.com", "wikipedia.org",
        "paypal.com", "chase.com", "bankofamerica.com", "wellsfargo.com", "binance.com", "coinbase.com",
        "maxmind.com", "cloudflare.com"
    ]
    is_legit_brand = any(dom == l or dom.endswith("." + l) for l in legit_domains)
    if is_legit_brand:
        confidence = 0.02
        features[6] = 0  # Clear brand spoofing flag
    
    risk_score = int(confidence * 100)
    flags = []
    locations = []
    
    # Map 16 features back to UI flags
    if features[0]: 
        flags.append("ip_address")
        locations.append({"part": "Hostname", "detail": "Raw IP address found instead of registered domain", "flag": "ip_address"})
    if features[1]:
        flags.append("http_only")
        locations.append({"part": "Protocol", "detail": "Insecure unencrypted HTTP connection", "flag": "http_only"})
    if features[2]:
        flags.append("excessive_subdomains")
        locations.append({"part": "Subdomains", "detail": f"{features[13]} subdomains chained together", "flag": "excessive_subdomains"})
    if features[3]:
        flags.append("long_url")
        locations.append({"part": "URL Length", "detail": f"Abnormally long URL ({len(url)} chars)", "flag": "long_url"})
    if features[4]:
        flags.append("domain_age")
        locations.append({"part": "TLD", "detail": "High-risk domain extension commonly used by scam campaigns", "flag": "domain_age"})
    if features[5]:
        flags.append("keywords")
        locations.append({"part": "URL Path", "detail": f"{features[14]} urgency / threat keyword(s) detected", "flag": "keywords"})
    if features[6]:
        flags.append("typosquatting")
        locations.append({"part": "Domain Spoofing", "detail": "Brand impersonation pattern detected", "flag": "typosquatting"})
    if features[7]:
        flags.append("excessive_subdomains")
        locations.append({"part": "Free Host", "detail": "Hosted on public free cloud platform often abused for phishing", "flag": "excessive_subdomains"})
    if features[8] >= 2:
        locations.append({"part": "Domain Syntax", "detail": f"Excessive hyphens ({features[8]}) used for domain obfuscation", "flag": "typosquatting"})
    if features[10]:
        flags.append("typosquatting")
        locations.append({"part": "URL Syntax", "detail": "Contains @ symbol (credential stealing trick)", "flag": "typosquatting"})
    if features[11]:
        flags.append("long_url")
        locations.append({"part": "Redirection", "detail": "Hidden secondary redirect (//) detected in path", "flag": "long_url"})
        
    domain_entropy = features[12]
    if domain_entropy > 3.8:
        if "typosquatting" not in flags: flags.append("typosquatting")
        locations.append({"part": "AI Analysis", "detail": f"High character entropy ({domain_entropy:.2f}) indicates random domain", "flag": "typosquatting"})

    is_scam = risk_score >= 40
    is_suspicious = risk_score >= 20 and risk_score < 40

    # 3. Live, Traceable Domain Intelligence (with DB caching + timeouts)
    domain_intel = compute_domain_intelligence(dom, url, risk_score, is_scam, is_suspicious)

    # If external threat feed verified phishing, elevate threat flag
    if domain_intel.get("threat_matched"):
        is_scam = True
        if "keywords" not in flags:
            flags.append("keywords")
        locations.append({
            "part": "Threat Intelligence",
            "detail": domain_intel.get("threat_summary", "Confirmed Phishing / Malware"),
            "flag": "threat_feed"
        })

    return jsonify({
        "risk_score": risk_score,
        "flags": flags,
        "is_scam": is_scam,
        "is_suspicious": is_suspicious,
        "confidence": confidence,
        "locations": locations,
        "domain_intel": domain_intel,
        "domainIntel": domain_intel,
        # Direct matching root keys for backward compatibility
        "registrar": domain_intel["registrar"],
        "domain_age": domain_intel["days"],
        "days": domain_intel["days"],
        "yearsLabel": domain_intel["yearsLabel"],
        "ip_country": domain_intel["country"],
        "country": domain_intel["country"],
        "popularity": domain_intel["popularity"],
        "threat_level": domain_intel["threat_level"],
        "threatLevel": domain_intel["threat_level"],
        "threat_reputation": domain_intel.get("threat_reputation"),
        "ssl_status": domain_intel.get("ssl_status"),
        "checked_at": domain_intel.get("checked_at")
    })

@app.route('/domain_intel', methods=['GET', 'POST'])
@app.route('/intel', methods=['GET', 'POST'])
def domain_intelligence_endpoint():
    """Dedicated endpoint to retrieve live, traceable domain intelligence."""
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        domain = data.get("domain", "")
        url = data.get("url", "")
    else:
        domain = request.args.get("domain", "")
        url = request.args.get("url", "")

    if not domain and url:
        parsed_u = urlparse(url if "://" in url else "http://" + url)
        domain = parsed_u.hostname or ""

    domain = domain.lower().replace("www.", "").strip()
    if not domain:
        return jsonify({"error": "No domain provided"}), 400

    intel = compute_domain_intelligence(domain, url or f"https://{domain}")
    return jsonify({
        "domain": domain,
        "domain_intel": intel,
        "domainIntel": intel,
        "registrar": intel["registrar"],
        "domain_age": intel["days"],
        "days": intel["days"],
        "yearsLabel": intel["yearsLabel"],
        "ip_country": intel["country"],
        "country": intel["country"],
        "popularity": intel["popularity"],
        "threat_level": intel["threat_level"],
        "threatLevel": intel["threat_level"],
        "threat_reputation": intel.get("threat_reputation"),
        "ssl_status": intel.get("ssl_status"),
        "checked_at": intel.get("checked_at")
    }), 200

@app.route('/report', methods=['POST'])
def report_url():
    """Endpoint to handle crowdsourced scam reports from users."""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    if url:
        report_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reported_scams.txt")
        with open(report_file, "a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now().isoformat()} - {url}\n")
        print(f"🚩 NEW SCAM REPORTED by user: {url}")
        return jsonify({"status": "success", "message": "URL reported to threat intelligence database."}), 200
    return jsonify({"error": "No URL provided"}), 400

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    app.run(port=port, debug=True)
