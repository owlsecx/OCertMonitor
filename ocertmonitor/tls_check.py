from __future__ import annotations

from . import core

import ipaddress
import json
import os
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Dict, Tuple

from .dates import idn_ascii, now_iso, strict_match, strip_wildcard
from .notifications import _tls_context
from .core import ensure_parent

from .core import C
from .core import Spinner, ask, clean_path, clean_text, confirm, err, nfo, ok, print_header, row, section, warn
from .core import APP_NAME, VERSION

def _parse_target(t: str) -> Tuple[str, int]:
    """'host', 'host:port', 'https://host[:port]/path', '[v6]:port' → (host, port)."""
    t = (t or "").strip()
    t = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", t, flags=re.I).split("/", 1)[0]
    port = 443
    m = re.match(r"^\[([0-9a-fA-F:.]+)\](?::(\d+))?$", t)
    if m:
        host = m.group(1); port = int(m.group(2) or 443)
    elif t.count(":") == 1:
        host, _, p = t.partition(":")
        if not p.isdigit():
            raise ValueError(f"invalid port: {p}")
        port = int(p)
    else:
        host = t
    if not host or not 1 <= port <= 65535:
        raise ValueError("invalid host or port")
    return host, port


def _x509_name(seq) -> str:
    return ", ".join(f"{k}={v}" for rdn in seq or () for k, v in rdn)


def tls_check(target: str, timeout: float = 10.0, warn_days: int = 30) -> Dict:
    """One TLS handshake (verified first; on verify failure a second,
    unverified handshake is made only to report protocol/cipher). Returns
    a result dict — never raises for network errors."""
    res: Dict[str, Any] = {"target": target, "checked": now_iso()}
    try:
        host, port = _parse_target(target)
    except ValueError as e:
        res["error"] = str(e); return res
    res.update(host=host, port=port)
    try:
        ipaddress.ip_address(host)
        sni = None
    except ValueError:
        sni = idn_ascii(host)
    ctx = _tls_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, \
             ctx.wrap_socket(raw, server_hostname=sni or host) as tls:
            cert = tls.getpeercert()
            res.update(verified=True, protocol=tls.version(),
                       cipher=(tls.cipher() or ("",))[0])
    except ssl.SSLCertVerificationError as e:
        res.update(verified=False, verify_error=clean_text(e.verify_message or str(e), 200))
        cert = None
        try:
            nctx = ssl.create_default_context()
            nctx.check_hostname = False
            nctx.verify_mode    = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as raw, \
                 nctx.wrap_socket(raw, server_hostname=sni) as tls:
                res.update(protocol=tls.version(), cipher=(tls.cipher() or ("",))[0])
        except (OSError, ssl.SSLError):
            pass
        return res
    except (OSError, ssl.SSLError) as e:
        res["error"] = clean_text(e, 200); return res

    if cert:
        nb = ssl.cert_time_to_seconds(cert["notBefore"])
        na = ssl.cert_time_to_seconds(cert["notAfter"])
        days_left = int((na - time.time()) // 86400)
        sans = [clean_text(v, 253) for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        res.update(
            subject   = clean_text(_x509_name(cert.get("subject"))),
            issuer    = clean_text(_x509_name(cert.get("issuer"))),
            not_before= datetime.fromtimestamp(nb, timezone.utc).isoformat(),
            not_after = datetime.fromtimestamp(na, timezone.utc).isoformat(),
            days_left = days_left,
            expiring  = days_left <= warn_days,
            serial    = clean_text(cert.get("serialNumber", ""), 80),
            sans      = sans,
        )
        # SAN entries outside the watched domains are worth a look
        watched = core._cfg.get("domains", [])
        if watched:
            res["unwatched_sans"] = [n for n in sans
                                     if not any(strict_match(strip_wildcard(n), d) for d in watched)]
    return res


def print_tls_result(r: Dict):
    section(f"TLS Check — {r.get('host', r.get('target'))}:{r.get('port', '')}")
    if r.get("error"):
        err(f"Connection failed: {r['error']}"); return
    if r.get("verified"):
        row("Chain / hostname", "VALID (verified against trusted CAs)", val_color=C.GREEN)
    else:
        row("Chain / hostname", f"INVALID — {r.get('verify_error', '')}", val_color=C.RED + C.BOLD)
    row("Protocol",  r.get("protocol") or "?",
        val_color=C.RED if r.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3") else C.WHITE)
    row("Cipher",    r.get("cipher") or "?")
    if "days_left" not in r:
        warn("Certificate details unavailable (verification failed)")
        return
    row("Subject",   r["subject"][:60])
    row("Issuer",    r["issuer"][:60])
    row("Valid from", r["not_before"])
    row("Valid to",   r["not_after"])
    dl = r["days_left"]
    row("Days left", str(dl),
        val_color=C.RED + C.BOLD if dl < 0 else C.ORANGE if r["expiring"] else C.GREEN)
    if dl < 0:
        err("Certificate has EXPIRED")
    elif r["expiring"]:
        warn(f"Certificate expires in {dl} day(s)")
    row("Serial",    r["serial"])
    row("SANs",      f"{len(r['sans'])}: " + ", ".join(r["sans"][:6]) +
                     (" …" if len(r["sans"]) > 6 else ""))
    if r.get("unwatched_sans"):
        warn(f"{len(r['unwatched_sans'])} SAN(s) outside watched domains: "
             + ", ".join(r["unwatched_sans"][:5]))


def module_tls_check():
    print_header("Live TLS Check — Endpoint Certificate & Expiry")
    nfo("Single handshake per host — host, host:port or https://URL")
    nfo("Blank = check all watched domains")
    raw = ask("Target(s), space-separated")
    targets = raw.split() if raw else list(core._cfg.get("domains", []))
    if not targets:
        warn("No targets given and no watched domains configured"); return
    if len(targets) > 50:
        warn("Limiting to the first 50 targets"); targets = targets[:50]
    results = []
    for t in targets:
        with Spinner(f"TLS handshake — {t}"):
            r = tls_check(t, float(core._cfg.get("timeout", 15.0)),
                          int(core._cfg.get("expiry_warn_days", 30)))
        print_tls_result(r)
        results.append(r)
    bad = [r for r in results if r.get("error") or not r.get("verified")
           or r.get("expiring")]
    print()
    (warn if bad else ok)(f"{len(results)} checked — {len(bad)} need attention")
    if confirm("Save results as JSON?"):
        out = clean_path(ask("Output path",
                             f"ocert_tls_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"))
        try:
            ensure_parent(os.path.abspath(out))
            with open(out, "w", encoding="utf-8") as f:
                json.dump({"tool": APP_NAME, "version": VERSION, "results": results},
                          f, indent=2)
            ok(f"Saved: {os.path.abspath(out)}")
        except OSError as e:
            err(f"Save failed: {e}")
