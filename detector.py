from urllib.parse import urlparse
import ipaddress
import re


def analyze_url(url):
    score = 0
    reasons = []

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # Rule 1: Check for HTTPS
    if parsed.scheme != "https":
        score += 10
        reasons.append("URL does not use HTTPS.")

    # Rule 2: Check for IP address instead of domain
    try:
        ipaddress.ip_address(hostname)
        score += 25
        reasons.append("URL uses an IP address instead of a domain.")
    except ValueError:
        pass

    # Rule 3: Check for suspicious symbols
    if "@" in url:
        score += 20
        reasons.append("URL contains an @ symbol.")

    # Rule 4: Check for unusually long URLs
    if len(url) > 75:
        score += 10
        reasons.append("URL is unusually long.")

    # Rule 5: Check for suspicious keywords
    keywords = [
        "login",
        "verify",
        "password",
        "account",
        "banking",
        "free-gift"
    ]

    found_keywords = [
        word for word in keywords
        if word in url.lower()
    ]

    if found_keywords:
        score += min(10 * len(found_keywords), 20)
        reasons.append(
            "Potentially sensitive or suspicious keywords found: "
            + ", ".join(found_keywords)
        )

    # Limit the score to 100
    score = min(score, 100)

    # Classify the result
    if score >= 50:
        result = "High Risk"
    elif score >= 25:
        result = "Suspicious"
    else:
        result = "Low Risk"

    if not reasons:
        reasons.append(
            "No warning signs were detected by the implemented rules."
        )

    return {
        "url": url,
        "score": score,
        "result": result,
        "reasons": reasons
    }