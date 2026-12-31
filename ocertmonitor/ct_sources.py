from __future__ import annotations

from . import core

import json
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote_plus, urlencode

from .dates import norm, strip_wildcard
from .http import HttpClient
from .core import clean_text

def query_crtsh(client: HttpClient, query: str) -> Tuple[List[Dict], Optional[str]]:
    url  = f"https://crt.sh/?q={quote_plus(query)}&output=json"
    data, e = client.get_json(url)
    if e:
        return [], e
    if not isinstance(data, list):
        return [], "unexpected response format"
    return data, None


def merge_crtsh(rows: List[Dict]) -> List[Dict]:
    """One row per certificate. crt.sh lists the pre-certificate separately and
    returns only the names that match the query, so the names are joined."""
    merged: Dict[Tuple, Dict] = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        key   = (r.get("serial_number") or r.get("id"), r.get("not_before"))
        first = merged.setdefault(key, dict(r))
        names = {n for x in (first, r) for n in str(x.get("name_value") or "").split("\n") if n}
        first["name_value"] = "\n".join(sorted(names))
    return list(merged.values())


def query_certspotter(
    client:      HttpClient,
    base_domain: str,
    wildcard:    bool,
) -> Tuple[List[Dict], Optional[str]]:
    d = strip_wildcard(base_domain)
    params = {
        "domain":             d,
        "include_subdomains": "true" if wildcard else "false",
        "expand":             ["dns_names", "issuer"],
    }
    found: List[Dict] = []
    # The API returns 100 certificates per page, oldest first
    for _ in range(50):
        url     = "https://api.certspotter.com/v1/issuances?" + urlencode(params, doseq=True)
        data, e = client.get_json(url)
        if e:
            return found, e
        if not isinstance(data, list):
            return found, "unexpected format"
        found.extend(data)
        if len(data) < 100:
            return found, None
        params["after"] = data[-1].get("id", "")
    return found, "too many certificates — result is incomplete"


def _parse_crtsh_entry(entry: Dict) -> Tuple[str, str, str, List[str]]:
    cid   = clean_text(entry.get("id", ""), 64)
    iss   = clean_text(entry.get("issuer_name", ""))
    nb    = clean_text(entry.get("not_before", ""), 64)
    names = sorted({
        norm(clean_text(x, 253))
        for x in str(entry.get("name_value", "")).split("\n")
        if norm(clean_text(x, 253))
    })
    return cid, iss, nb, names


def _parse_certspotter_entry(entry: Dict) -> Tuple[str, str, str, List[str]]:
    cid  = clean_text(entry.get("id", entry.get("cert_sha256", "")), 128)
    iss  = entry.get("issuer", entry.get("issuer_name", ""))
    if isinstance(iss, dict):          # Cert Spotter v1 returns an object
        iss = iss.get("name") or iss.get("friendly_name") or json.dumps(iss)
    iss  = clean_text(iss)
    nb   = clean_text(entry.get("not_before", entry.get("not_before_date", "")), 64)
    dns  = entry.get("dns_names") or []
    if not isinstance(dns, list):
        dns = []
    names = sorted({norm(clean_text(x, 253)) for x in dns if norm(clean_text(x, 253))})
    if not names:
        cn = norm(clean_text(entry.get("common_name", ""), 253))
        if cn:
            names = [cn]
    return cid, iss, nb, names


def parse_entry(entry: Dict, source: str) -> Tuple[str, str, str, List[str]]:
    if source == "crtsh":
        return _parse_crtsh_entry(entry)
    return _parse_certspotter_entry(entry)
