from __future__ import annotations

from . import core

from . import core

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


def query_certspotter(
    client:      HttpClient,
    base_domain: str,
    wildcard:    bool,
) -> Tuple[List[Dict], Optional[str]]:
    d = strip_wildcard(base_domain)
    params = {
        "domain":             d,
        "include_subdomains": "true" if wildcard else "false",
        "expand":             "dns_names",
    }
    url  = "https://api.certspotter.com/v1/issuances?" + urlencode(params)
    data, e = client.get_json(url)
    if e:
        return [], e
    if not isinstance(data, list):
        return [], "unexpected format"
    return data, None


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
