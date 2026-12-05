from __future__ import annotations

from . import core

from . import core

from . import core

from datetime import datetime, timezone
from typing import Optional, Tuple

from .dates import has_punycode, norm, now_utc, strict_match, tld_plus_one
from .core import C

def compute_threat_score(
    subject: str,
    base_domain: str,
    label: str,
    suspicious: bool,
    nb_dt: Optional[datetime] = None,
) -> int:
    """
    Returns integer 0-100.
    Higher = more dangerous.
    """
    if not suspicious:
        return 5 if "subdomain" not in label.lower() else 15

    score = 0
    lbl   = label.lower()

    # Base label scores
    if "critical" in lbl or "unrelated" in lbl or "spoof" in lbl:
        score += 70
    elif "idn" in lbl or "punycode" in lbl or "homograph" in lbl:
        score += 60
    elif "typosquat" in lbl:
        score += 45
    elif "subdomain" in lbl and "idn" in lbl:
        score += 50
    elif "subdomain" in lbl:
        score += 20
    else:
        score += 30

    # Recency bonus: cert issued recently is more urgent
    if nb_dt:
        age_hours = (now_utc() - nb_dt.astimezone(timezone.utc)).total_seconds() / 3600
        if age_hours < 24:
            score += 20
        elif age_hours < 72:
            score += 10
        elif age_hours < 168:
            score += 5

    # Punycode present anywhere
    if has_punycode(subject):
        score += 10

    # Subject contains brand name embedded oddly (e.g. paypal-login.evil.com)
    brand = tld_plus_one(base_domain).split(".")[0]
    sub_n = norm(subject)
    if brand and brand in sub_n and not strict_match(sub_n, base_domain):
        score += 10

    return min(100, score)


def threat_label(score: int) -> Tuple[str, str]:
    """Returns (label, color_code) for a threat score."""
    if score < 20:
        return "Informational", C.DIM + C.GREEN
    if score < 40:
        return "Low",           C.GREEN
    if score < 70:
        return "Medium",        C.YELLOW
    if score < 90:
        return "High",          C.ORANGE
    return "Critical",          C.RED + C.BOLD
