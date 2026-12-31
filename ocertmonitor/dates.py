from __future__ import annotations

from . import core

import re
from datetime import datetime, timezone
from typing import Optional

def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return now_utc().isoformat()


def now_fmt() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def parse_dt(s: str) -> Optional[datetime]:
    if not s:
        return None
    s = str(s).strip()
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except Exception:
            pass
    return None


def human_delta(dt: datetime) -> str:
    """Returns human-readable relative time string."""
    if not dt:
        return "unknown"
    delta = now_utc() - dt.astimezone(timezone.utc)
    secs  = int(delta.total_seconds())
    if secs < 0:
        return "in the future"
    if secs < 60:
        return f"{secs}s ago"
    if secs < 3600:
        return f"{secs // 60}m ago"
    if secs < 86400:
        return f"{secs // 3600}h ago"
    return f"{secs // 86400}d ago"


def norm(d: str) -> str:
    return (d or "").strip().lower().rstrip(".")


def idn_ascii(d: str) -> str:
    d = norm(d)
    try:
        return d.encode("idna").decode("ascii")
    except Exception:
        return d


def idn_unicode(d: str) -> str:
    """Readable form of a punycode name: 'xn--pypal-4ve.com' -> 'pаypal.com'."""
    d = norm(d)
    try:
        return d.encode("ascii").decode("idna")
    except Exception:
        return d


def has_punycode(d: str) -> bool:
    return any(p.startswith("xn--") for p in norm(d).split("."))


def strip_wildcard(d: str) -> str:
    d = norm(d)
    return d[2:] if d.startswith("*.") else d


def validate_domain(d: str) -> bool:
    d = strip_wildcard(d)
    if not d or len(d) > 253:
        return False
    pattern = re.compile(
        r"^(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
        r"\.)+(?:[a-zA-Z]{2,}|xn--[a-zA-Z0-9\-]+)$"
    )
    return bool(pattern.match(d))


def strict_match(subject: str, base: str) -> bool:
    """True if subject IS base or is a sub-domain of base."""
    s, b = norm(subject), norm(base)
    return s == b or s.endswith("." + b)


# registries that sell names one level below the country code
_SECOND_LEVEL = {"ac", "co", "com", "edu", "gob", "gov", "ltd", "mil", "ne", "net", "nom", "or", "org"}


def tld_plus_one(domain: str) -> str:
    """Extract registrable domain (approximation without publicsuffix list)."""
    parts = norm(domain).split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])          # example.co.uk, example.com.au
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain
