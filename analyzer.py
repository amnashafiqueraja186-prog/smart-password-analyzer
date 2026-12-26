
from zxcvbn import zxcvbn
import math
import re
import hashlib
import requests


def check_password_breach(password):
    sha1_hash = hashlib.sha1(
        password.encode("utf-8")
    ).hexdigest().upper()

    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    try:
        url = f"https://api.pwnedpasswords.com/range/{prefix}"

        response = requests.get(
            url,
            headers={"Add-Padding": "true"},
            timeout=10
        )

        response.raise_for_status()

        for line in response.text.splitlines():
            hash_suffix, count = line.split(":")

            if hash_suffix == suffix:
                return {
                    "status": "Leaked",
                    "count": int(count)
                }

        return {
            "status": "Not Found",
            "count": 0
        }

    except requests.RequestException:
        return {
            "status": "Unavailable",
            "count": None
        }


def analyze_password(password):

    result = zxcvbn(password)

    score = result["score"]
    guesses = result["guesses"]

    if score <= 1:
        strength = "Weak"
    elif score <= 2:
        strength = "Medium"
    else:
        strength = "Strong"

    entropy = math.log2(guesses) if guesses > 0 else 0

    checks = {
        "Minimum 12 Characters": len(password) >= 12,
        "Uppercase Letter": bool(re.search(r"[A-Z]", password)),
        "Lowercase Letter": bool(re.search(r"[a-z]", password)),
        "At Least 2 Numbers": len(re.findall(r"\d", password)) >= 2,
        "At Least 2 Special Characters": len(
            re.findall(r"[^A-Za-z0-9\s]", password)
        ) >= 2,
        "No Spaces": not any(char.isspace() for char in password)
    }

    patterns = []

    if re.search(r"(.)\1{2,}", password):
        patterns.append("Repeated characters")

    if re.search(r"123|234|345|456|567|678|789", password):
        patterns.append("Sequential numbers")

    suggestions = []

    if len(password) < 12:
        suggestions.append("Use at least 12 characters.")

    if not checks["Uppercase Letter"]:
        suggestions.append("Add uppercase letters.")

    if not checks["Lowercase Letter"]:
        suggestions.append("Add lowercase letters.")

    if not checks["At Least 2 Numbers"]:
        suggestions.append("Add at least 2 numbers.")

    if not checks["At Least 2 Special Characters"]:
        suggestions.append("Add at least 2 special characters.")

    if not checks["No Spaces"]:
        suggestions.append("Remove spaces.")

    if patterns:
        suggestions.append("Avoid repeated or sequential patterns.")

    breach = check_password_breach(password)

    if breach["status"] == "Leaked":
        strength = "Compromised"
        suggestions.insert(
            0,
            "This password was found in known breaches. Choose a different password."
        )

    return {
        "score": score,
        "strength": strength,
        "entropy": round(entropy, 2),
        "crack_time": result["crack_times_display"][
            "offline_slow_hashing_1e4_per_second"
        ],
        "checks": checks,
        "patterns": patterns,
        "suggestions": list(dict.fromkeys(suggestions)),
        "breach_status": breach["status"],
        "breach_count": breach["count"]
    }
