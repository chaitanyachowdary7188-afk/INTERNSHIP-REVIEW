"""
analyzer.py - URL Analysis Engine for AI URL Safety Checker
============================================================
This module contains the core analysis logic:
  1. Feature extraction from URLs
  2. Rule-based risk scoring
  3. Lightweight ML-based prediction (Decision Tree)
  4. Final classification and recommendations
"""

import re
import numpy as np
from urllib.parse import urlparse

# ──────────────────────────────────────────────
#  Suspicious Keywords List
# ──────────────────────────────────────────────

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "free",
    "bank", "payment", "confirm", "suspend", "alert", "click",
    "urgent", "expire", "password", "credential", "signin",
    "billing", "paypal", "wallet", "prize", "winner", "offer",
    "gift", "bonus", "reward", "netflix", "apple", "amazon",
    "microsoft", "google", "support", "helpdesk", "reset",
]


# ──────────────────────────────────────────────
#  Feature Extraction
# ──────────────────────────────────────────────

def extract_features(url):
    """
    Extract security-relevant features from a given URL.

    Args:
        url (str): The URL to analyze.

    Returns:
        dict: A dictionary containing all extracted features.

    Features extracted:
        - is_https:           Whether the URL uses HTTPS
        - has_ip_address:     Whether the domain is an IP address
        - url_length:         Total character count of the URL
        - num_dots:           Number of dots in the URL
        - num_special_chars:  Count of special characters (@, !, -, _, ~, etc.)
        - num_subdomains:     Number of subdomains (dots in hostname)
        - has_at_symbol:      Whether '@' is present (phishing indicator)
        - has_double_slash:   Whether '//' appears in the path (redirect trick)
        - suspicious_words:   List of suspicious keywords found
        - path_length:        Length of the URL path
        - has_port:           Whether a non-standard port is specified
        - domain:             The parsed domain/hostname
    """
    # Ensure the URL has a scheme for proper parsing
    parsed_url = url.strip()
    if not parsed_url.startswith(("http://", "https://")):
        parsed_url = "http://" + parsed_url

    parsed = urlparse(parsed_url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""

    # ---- Feature: HTTPS check ----
    is_https = url.strip().lower().startswith("https://")

    # ---- Feature: IP address detection ----
    ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    has_ip_address = bool(ip_pattern.match(hostname))

    # ---- Feature: URL length ----
    url_length = len(url.strip())

    # ---- Feature: Dot count ----
    num_dots = url.count('.')

    # ---- Feature: Special characters count ----
    special_chars = re.findall(r'[@!#\$%\^&\*\(\)_\+\-=\[\]\{\};:\'",<>\?\\|`~]', url)
    num_special_chars = len(special_chars)

    # ---- Feature: Subdomain count ----
    num_subdomains = max(0, hostname.count('.') - 1)

    # ---- Feature: '@' symbol (often used in phishing) ----
    has_at_symbol = '@' in url

    # ---- Feature: Double slash in path ----
    has_double_slash = '//' in path

    # ---- Feature: Suspicious keywords ----
    url_lower = url.lower()
    suspicious_words = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]

    # ---- Feature: Path length ----
    path_length = len(path)

    # ---- Feature: Non-standard port ----
    has_port = parsed.port is not None and parsed.port not in (80, 443)

    return {
        "is_https":          is_https,
        "has_ip_address":    has_ip_address,
        "url_length":        url_length,
        "num_dots":          num_dots,
        "num_special_chars": num_special_chars,
        "num_subdomains":    num_subdomains,
        "has_at_symbol":     has_at_symbol,
        "has_double_slash":  has_double_slash,
        "suspicious_words":  suspicious_words,
        "path_length":       path_length,
        "has_port":          has_port,
        "domain":            hostname,
    }


# ──────────────────────────────────────────────
#  Rule-Based Risk Scoring
# ──────────────────────────────────────────────

def calculate_risk_score(features):
    """
    Calculate a risk score (0-100) based on extracted URL features.

    Scoring Rules:
        - No HTTPS:                 +15 points
        - IP address as domain:     +25 points
        - Each suspicious keyword:  +8  points (capped at 40)
        - URL length > 75 chars:    +10 points
        - URL length > 150 chars:   +10 more points
        - '@' symbol present:       +15 points
        - Non-standard port:        +10 points
        - Excessive subdomains:     +10 points
        - Double slash in path:     +5  points
        - Many special characters:  +5  points

    Args:
        features (dict): Feature dictionary from extract_features().

    Returns:
        tuple: (risk_score, reasons) where reasons is a list of strings
               explaining each risk factor found.
    """
    score = 0
    reasons = []

    # --- Rule 1: HTTPS check ---
    if not features["is_https"]:
        score += 15
        reasons.append("⚠ Missing HTTPS — connection is not encrypted")

    # --- Rule 2: IP address instead of domain ---
    if features["has_ip_address"]:
        score += 25
        reasons.append("🚨 IP address used instead of domain name — common phishing tactic")

    # --- Rule 3: Suspicious keywords ---
    keyword_score = min(len(features["suspicious_words"]) * 8, 40)
    if keyword_score > 0:
        score += keyword_score
        words = ", ".join(features["suspicious_words"][:5])
        reasons.append(f"⚠ Suspicious keywords detected: {words}")

    # --- Rule 4: URL length ---
    if features["url_length"] > 150:
        score += 20
        reasons.append("🚨 Extremely long URL — often used to hide malicious content")
    elif features["url_length"] > 75:
        score += 10
        reasons.append("⚠ Unusually long URL")

    # --- Rule 5: '@' symbol ---
    if features["has_at_symbol"]:
        score += 15
        reasons.append("🚨 '@' symbol in URL — may redirect to a different site")

    # --- Rule 6: Non-standard port ---
    if features["has_port"]:
        score += 10
        reasons.append("⚠ Non-standard port detected")

    # --- Rule 7: Excessive subdomains ---
    if features["num_subdomains"] >= 3:
        score += 10
        reasons.append("⚠ Excessive subdomains — may indicate domain spoofing")

    # --- Rule 8: Double slash in path ---
    if features["has_double_slash"]:
        score += 5
        reasons.append("⚠ Double slash in URL path — possible redirect trick")

    # --- Rule 9: Many special characters ---
    if features["num_special_chars"] > 5:
        score += 5
        reasons.append("⚠ High number of special characters")

    # Clamp score to 0-100 range
    score = min(100, max(0, score))

    # If no issues found, add a positive note
    if not reasons:
        reasons.append("✅ No suspicious indicators detected")

    return score, reasons


# ──────────────────────────────────────────────
#  Lightweight ML Model (Decision Tree)
# ──────────────────────────────────────────────

def build_ml_model():
    """
    Build and train a lightweight Decision Tree classifier on
    synthetic URL feature data. This simulates an AI/ML component
    suitable for a college project.

    The model is trained on hand-crafted examples representing
    safe, suspicious, and malicious URL patterns.

    Returns:
        sklearn.tree.DecisionTreeClassifier: A trained classifier.

    Feature vector (6 features):
        [is_https, has_ip, num_suspicious_kw, url_length_norm,
         has_at_symbol, num_subdomains]

    Labels:
        0 = SAFE, 1 = SUSPICIOUS, 2 = MALICIOUS
    """
    from sklearn.tree import DecisionTreeClassifier

    # Synthetic training data — each row is a feature vector
    # [is_https, has_ip, num_keywords, url_len_norm, has_at, num_subdomains]
    X_train = np.array([
        # SAFE examples (label 0)
        [1, 0, 0, 0.2, 0, 0],
        [1, 0, 0, 0.3, 0, 1],
        [1, 0, 0, 0.1, 0, 0],
        [1, 0, 0, 0.25, 0, 0],
        [1, 0, 1, 0.3, 0, 1],
        [1, 0, 0, 0.15, 0, 0],
        [1, 0, 0, 0.4, 0, 1],
        [1, 0, 0, 0.2, 0, 0],

        # SUSPICIOUS examples (label 1)
        [0, 0, 1, 0.5, 0, 1],
        [1, 0, 2, 0.6, 0, 2],
        [0, 0, 2, 0.4, 0, 1],
        [1, 0, 1, 0.7, 0, 2],
        [0, 0, 1, 0.5, 0, 2],
        [0, 0, 2, 0.55, 0, 1],
        [1, 0, 3, 0.5, 0, 1],
        [0, 0, 1, 0.65, 0, 2],

        # MALICIOUS examples (label 2)
        [0, 1, 3, 0.8, 1, 3],
        [0, 1, 4, 0.9, 0, 4],
        [0, 0, 5, 1.0, 1, 3],
        [0, 1, 3, 0.7, 1, 2],
        [0, 1, 2, 0.85, 1, 4],
        [0, 0, 4, 0.95, 1, 3],
        [0, 1, 5, 0.8, 0, 5],
        [0, 1, 3, 0.9, 1, 3],
    ])

    y_train = np.array([
        0, 0, 0, 0, 0, 0, 0, 0,    # SAFE
        1, 1, 1, 1, 1, 1, 1, 1,    # SUSPICIOUS
        2, 2, 2, 2, 2, 2, 2, 2,    # MALICIOUS
    ])

    # Train a Decision Tree with limited depth to avoid overfitting
    model = DecisionTreeClassifier(max_depth=5, random_state=42)
    model.fit(X_train, y_train)

    return model


def ml_predict(features, model):
    """
    Use the trained ML model to predict the URL classification.

    Args:
        features (dict): Feature dictionary from extract_features().
        model: Trained sklearn classifier.

    Returns:
        tuple: (prediction_label, confidence)
            - prediction_label: 'SAFE', 'SUSPICIOUS', or 'MALICIOUS'
            - confidence: float between 0.0 and 1.0
    """
    # Convert features to the model's expected input vector
    feature_vector = np.array([[
        int(features["is_https"]),
        int(features["has_ip_address"]),
        len(features["suspicious_words"]),
        min(features["url_length"] / 200.0, 1.0),  # normalize length
        int(features["has_at_symbol"]),
        features["num_subdomains"],
    ]])

    # Get prediction and confidence (probability)
    prediction = model.predict(feature_vector)[0]
    probabilities = model.predict_proba(feature_vector)[0]
    confidence = float(max(probabilities))

    labels = {0: "SAFE", 1: "SUSPICIOUS", 2: "MALICIOUS"}
    return labels.get(prediction, "SUSPICIOUS"), confidence


# ──────────────────────────────────────────────
#  Combined Analysis (Rules + ML)
# ──────────────────────────────────────────────

def classify_url(risk_score):
    """
    Classify a URL based on its risk score.

    Args:
        risk_score (int): Score from 0 to 100.

    Returns:
        str: 'SAFE', 'SUSPICIOUS', or 'MALICIOUS'
    """
    if risk_score <= 20:
        return "SAFE"
    elif risk_score <= 55:
        return "SUSPICIOUS"
    else:
        return "MALICIOUS"


def get_recommendation(classification):
    """
    Return a security recommendation based on the classification.

    Args:
        classification (str): 'SAFE', 'SUSPICIOUS', or 'MALICIOUS'

    Returns:
        str: Human-readable security recommendation.
    """
    recommendations = {
        "SAFE": (
            "This URL appears to be safe. However, always exercise caution "
            "when entering personal information. Verify the website's identity "
            "through its SSL certificate if in doubt."
        ),
        "SUSPICIOUS": (
            "This URL shows some suspicious characteristics. Proceed with "
            "extreme caution. Do NOT enter any personal or financial information. "
            "Verify the URL through an official source before continuing."
        ),
        "MALICIOUS": (
            "⚠ HIGH RISK — This URL exhibits multiple indicators of malicious "
            "intent. DO NOT visit this website. It may attempt to steal your "
            "credentials, install malware, or conduct phishing attacks. Report "
            "this URL to your IT department or a phishing reporting service."
        ),
    }
    return recommendations.get(classification, recommendations["SUSPICIOUS"])


def analyze_url(url):
    """
    Perform a complete analysis on the given URL.

    This is the main entry point that combines:
      1. Feature extraction
      2. Rule-based risk scoring
      3. ML prediction
      4. Classification and recommendation

    Args:
        url (str): The URL to analyze.

    Returns:
        dict: Complete analysis results containing:
            - url, features, risk_score, reasons
            - classification, ml_prediction, ml_confidence
            - recommendation, analysis_time
    """
    # Step 1: Extract features
    features = extract_features(url)

    # Step 2: Rule-based scoring
    risk_score, reasons = calculate_risk_score(features)

    # Step 3: Rule-based classification
    rule_classification = classify_url(risk_score)

    # Step 4: ML prediction
    model = build_ml_model()
    ml_label, ml_confidence = ml_predict(features, model)

    # Step 5: Combine — use the higher-risk classification
    risk_levels = {"SAFE": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
    if risk_levels.get(ml_label, 0) > risk_levels.get(rule_classification, 0):
        final_classification = ml_label
    else:
        final_classification = rule_classification

    # Compute a blended confidence score
    # Weight: 60% rules, 40% ML
    rule_confidence = 1.0 - (abs(risk_score - 50) / 100.0)
    blended_confidence = 0.6 * (risk_score / 100.0) + 0.4 * ml_confidence
    # Adjust confidence to match classification
    if final_classification == "SAFE":
        blended_confidence = max(0.70, 1.0 - blended_confidence)
    elif final_classification == "MALICIOUS":
        blended_confidence = max(0.70, blended_confidence)
    else:
        blended_confidence = max(0.50, min(0.85, blended_confidence + 0.2))

    # Step 6: Recommendation
    recommendation = get_recommendation(final_classification)

    from utils import get_formatted_datetime

    return {
        "url":              url.strip(),
        "features":         features,
        "risk_score":       risk_score,
        "reasons":          reasons,
        "classification":   final_classification,
        "ml_prediction":    ml_label,
        "ml_confidence":    round(ml_confidence * 100, 1),
        "confidence":       round(blended_confidence * 100, 1),
        "recommendation":   recommendation,
        "analysis_time":    get_formatted_datetime(),
    }
