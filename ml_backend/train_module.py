import pandas as pd
import numpy as np
import re
import math
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
import joblib

SUSPICIOUS_TLDS = ['.xyz', '.top', '.tk', '.click', '.club', '.cc', '.info', '.cfd', '.buzz', '.icu', '.vip', '.work', '.gq', '.ml', '.ga']
ABUSED_PLATFORMS = ['workers.dev', 'pages.dev', 'web.app', 'firebaseapp.com', 'glitch.me', 'vercel.app', 'github.io', 'netlify.app']
KEYWORDS = ['login', 'verify', 'secure', 'update', 'bank', 'account', 'alert', 'urgent', 'signin', 'confirm', 'suspend', 'claim', 'wallet', 'auth']
BRANDS = ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook', 'netflix', 'instagram', 'twitter', 'binance', 'coinbase', 'metamask', 'chase', 'wellsfargo']

def calculate_entropy(s):
    if not s:
        return 0.0
    p, lns = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))], float(len(s))
    return float(-sum(c * math.log(c, 2) for c in p))

def extract_features(url):
    """
    Extracts a 16-dimension feature vector directly from the URL.
    Used by both train_module.py and app.py for fast, high-accuracy inference.
    """
    try:
        url_str = str(url).strip()
        parsed_url = urlparse(url_str if "://" in url_str else "http://" + url_str)
        domain = parsed_url.hostname if parsed_url.hostname else url_str
        domain = domain.lower().replace("www.", "")
        url_lower = url_str.lower()
        path = parsed_url.path.lower()
        
        # 1. IP Address Usage
        ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
        has_ip = 1 if re.match(ip_pattern, domain) or (all(part.isdigit() for part in domain.split('.')) and len(domain.split('.')) == 4) else 0
        
        # 2. Protocol Check (1 if HTTP only)
        is_http = 1 if parsed_url.scheme == "http" else 0
        
        # 3. Subdomain count
        dots = domain.count('.')
        excessive_subdomains = 1 if dots >= 3 else 0
        subdomain_count = max(0, dots - 1)
        
        # 4. URL Length
        url_len = len(url_str)
        is_long_url = 1 if url_len > 75 else 0
        
        # 5. Domain Length
        domain_len = len(domain)
        is_long_domain = 1 if domain_len > 25 else 0
        
        # 6. Suspicious TLD
        has_suspicious_tld = 1 if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0
        
        # 7. Threat / Urgency Keywords
        has_keywords = 1 if any(kw in url_lower for kw in KEYWORDS) else 0
        keyword_count = sum(1 for kw in KEYWORDS if kw in url_lower)
        
        # 8. Brand Impersonation in domain
        has_brand = 1 if any(b in domain for b in BRANDS) else 0
        
        # 9. Free hosting platform abuse
        has_abused_platform = 1 if any(domain.endswith("." + p) for p in ABUSED_PLATFORMS) else 0
        
        # 10. Hyphen count in domain
        hyphen_count = domain.count('-')
        
        # 11. Digits count in domain
        digit_count = sum(c.isdigit() for c in domain)
        
        # 12. At symbol (@ indicates user info obfuscation)
        has_at_symbol = 1 if '@' in url_str else 0
        
        # 13. Double slash redirection
        has_double_slash = 1 if url_str.rfind('//') > 7 else 0
        
        # 14. Domain Shannon Entropy
        entropy = calculate_entropy(domain)
        
        return [
            has_ip, is_http, excessive_subdomains, is_long_url, has_suspicious_tld,
            has_keywords, has_brand, has_abused_platform, hyphen_count, digit_count,
            has_at_symbol, has_double_slash, entropy, subdomain_count, keyword_count, is_long_domain
        ]
        
    except Exception:
        return [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.0, 0, 0, 0]

def train_scamshield():
    print("[*] Processing dataset and extracting feature vectors...")
    
    # Load dataset with selected subset for fast training
    df = pd.read_csv("malicious_urls.csv", usecols=['url', 'label'], nrows=50000)
    df = df.dropna(subset=['url', 'label'])
    
    # Binary classification: 0 = Benign, 1 = Malicious (phishing, defacement, malware)
    y = np.where(df['label'] > 0, 1, 0)
    
    print(f"[*] Dataset size: {len(df)} samples (Benign: {np.sum(y == 0)}, Malicious: {np.sum(y == 1)})")
    
    # Generate 16-feature matrix
    X = np.array([extract_features(u) for u in df['url']])
    
    # Train-test split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Initialize Random Forest Classifier
    model = RandomForestClassifier(n_estimators=100, max_depth=15, random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)
    
    # Evaluate performance
    train_acc = model.score(X_train, y_train)
    test_acc = model.score(X_test, y_test)
    print(f"[+] Training Accuracy: {train_acc * 100:.2f}% | Validation Accuracy: {test_acc * 100:.2f}%")
    
    # Save the synchronized 16-feature model
    joblib.dump(model, "scamshield_model.pkl")
    print("[+] 16-feature model exported successfully as 'scamshield_model.pkl'!")

if __name__ == "__main__":
    train_scamshield()