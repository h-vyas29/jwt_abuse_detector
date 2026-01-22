import time
import base64
import json
from jose import jwt


def decode_segment(segment: str):
    padding = '=' * (-len(segment) % 4)
    return json.loads(
        base64.urlsafe_b64decode(segment + padding)
    )


def analyze_jwt(token: str):
    issues = []

    try:
        header_segment, payload_segment, _ = token.split(".")
        header = decode_segment(header_segment)
        payload = decode_segment(payload_segment)
    except Exception:
        return [{
            "type": "INVALID_FORMAT",
            "severity": "CRITICAL",
            "message": "Token is not a valid JWT format"
        }]

    # 1️⃣ alg = none
    if header.get("alg") == "none":
        issues.append({
            "type": "ALG_NONE",
            "severity": "CRITICAL",
            "message": "Token uses alg=none (signature bypass risk)"
        })

    # 2️⃣ Missing exp
    if "exp" not in payload:
        issues.append({
            "type": "NO_EXPIRY",
            "severity": "CRITICAL",
            "message": "Token has no expiry (permanent access risk)"
        })
    else:
        now = int(time.time())
        lifetime = payload["exp"] - now

        if lifetime > 60 * 60 * 24 * 30:
            issues.append({
                "type": "LONG_EXPIRY",
                "severity": "HIGH",
                "message": "Token expiry is longer than 30 days"
            })

    # 3️⃣ Missing audience
    if "aud" not in payload:
        issues.append({
            "type": "NO_AUDIENCE",
            "severity": "MEDIUM",
            "message": "Token missing audience (aud)"
        })

    # 4️⃣ Missing issuer
    if "iss" not in payload:
        issues.append({
            "type": "NO_ISSUER",
            "severity": "MEDIUM",
            "message": "Token missing issuer (iss)"
        })

    # 5️⃣ Weak algorithm warning
    if header.get("alg") in ["HS256", "HS384"]:
        issues.append({
            "type": "WEAK_ALG",
            "severity": "MEDIUM",
            "message": "Symmetric algorithm used; ensure secret strength"
        })

    return issues
