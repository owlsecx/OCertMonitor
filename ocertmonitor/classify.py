from __future__ import annotations

from . import core

from typing import Any, List, Tuple

from .levenshtein import dl_distance
from .dates import has_punycode, idn_ascii, idn_unicode, norm, strict_match, tld_plus_one

def classify(
    subject:    str,
    watched:    List[str],
    allowlist:  List[Any],
    similarity: bool = True,
    max_dist:   int  = 2,
) -> Tuple[bool, str]:
    """
    Returns (suspicious: bool, label: str).
    Evaluated in priority order: allowlist → exact → subdomain → typo → unrelated.
    """
    s     = norm(subject)
    s_asc = idn_ascii(s)
    puny  = has_punycode(s_asc)

    # 1. Allowlist wins — not suspicious
    for pat in allowlist:
        try:
            if pat.search(s) or pat.search(s_asc):
                return False, "Allowlisted"
        except Exception:
            pass

    # 2. Exact match
    for d in watched:
        d_n = norm(d)
        if s == d_n or s_asc == idn_ascii(d_n):
            return False, "Legitimate"

    # 3. Strict sub-domain match
    for d in watched:
        d_n = norm(d)
        if strict_match(s, d_n) or strict_match(s_asc, idn_ascii(d_n)):
            if puny:
                return True, "Subdomain + IDN/Punycode (homograph risk)"
            return True, "Subdomain (review recommended)"

    # 4. Typosquatting / edit-distance similarity
    if similarity:
        for d in watched:
            d_asc = idn_ascii(d)
            dist  = dl_distance(tld_plus_one(s_asc), tld_plus_one(d_asc), cap=max_dist)
            if puny:    # compare what the reader sees, not the xn-- spelling
                dist = min(dist, dl_distance(tld_plus_one(idn_unicode(s_asc)),
                                             tld_plus_one(idn_unicode(d_asc)), cap=max_dist))
            if 0 < dist <= max_dist:
                reason = f"Possible typosquatting (distance={dist})"
                prefix = "IDN/Punycode + " if puny else ""
                return True, prefix + reason

    # 5. IDN with no match
    if puny:
        return True, "Unrelated + IDN/Punycode (homograph risk)"

    return True, "Unrelated / Potential spoof"
