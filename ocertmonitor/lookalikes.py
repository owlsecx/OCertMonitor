from __future__ import annotations

from . import core

import json
import os
import random
import secrets
import socket
import struct
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .classify import classify
from .core import APP_NAME, DEFAULT_JSONL, DEFAULT_LOG_NAME, VERSION
from .core import C, Spinner, color, err, nfo, ok, row, section, warn
from .core import _compiled_allowlist, abs_path, atomic_write_json, safe_append
from .dates import idn_ascii, idn_unicode, now_iso, tld_plus_one
from .notifications import fire_notifications, wait_notifications
from .scoring import threat_label
from .tls_check import tls_check

# ═══════════════════════════════════════════════════════════════════
#   LOOK-ALIKE DOMAINS
# ═══════════════════════════════════════════════════════════════════

KEYBOARD = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok",
    "o": "ipl", "p": "ol", "a": "qsz", "s": "adwx", "d": "sfec", "f": "dgrv", "g": "fhtb", "h": "gjyn",
    "j": "hkum", "k": "jlim", "l": "kop", "z": "xas", "x": "zcsd", "c": "xvdf", "v": "cbfg", "b": "vngh",
    "n": "bmhj", "m": "njk", "0": "9", "1": "2", "2": "13", "3": "24", "4": "35", "5": "46", "6": "57",
    "7": "68", "8": "79", "9": "80",
}
SIMILAR = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"], "m": ["rn", "nn"],
           "w": ["vv"], "d": ["cl"], "g": ["q", "9"], "q": ["g"], "s": ["5"], "5": ["s"], "b": ["8"],
           "e": ["3"], "a": ["4"], "u": ["v"], "v": ["u"], "z": ["2"]}
CYRILLIC = {"a": "а", "c": "с", "e": "е", "i": "і", "j": "ј", "o": "о", "p": "р", "s": "ѕ", "x": "х", "y": "у"}
OTHER_TLDS = ("com", "net", "org", "co", "io", "info", "biz", "online", "site", "shop", "store", "app", "dev",
              "xyz", "top", "club", "live", "me", "us", "cc")
ADDED_WORDS = ("login", "signin", "secure", "account", "verify", "support", "help", "pay", "mail", "portal",
               "update", "my", "app", "online", "shop")

LOOKALIKE_STATE = "ocert_lookalikes.json"


def lookalike_names(domain: str) -> Dict[str, str]:
    """Names people could take for this domain → how each one was made."""
    base = tld_plus_one(idn_ascii(domain))
    label, _, suffix = base.partition(".")
    ascii_label, label = label, idn_unicode(label)      # work on what people read
    found: Dict[str, str] = {}

    def add(name: str, how: str, ending: str = suffix):
        name = idn_ascii(name)
        full = f"{name}.{ending}"
        if (name and name != ascii_label or ending != suffix) and full not in found and full.isascii() \
                and len(name) <= 63 and not name.startswith("-") and not name.endswith("-"):
            found[full] = how

    for i, ch in enumerate(label):
        before, after = label[:i], label[i + 1:]
        if len(label) > 3:
            add(before + after, "missing letter")
        add(before + ch + ch + after, "doubled letter")
        if after and after[0] != ch:
            add(before + after[0] + ch + after[1:], "swapped letters")
        for sub in SIMILAR.get(ch, []):
            add(before + sub + after, "similar character")
        if ch in CYRILLIC:
            add(before + CYRILLIC[ch] + after, "foreign letter (IDN)")
        for sub in KEYBOARD.get(ch, ""):
            add(before + sub + after, "neighbouring key")
        if 0 < i and "-" not in (ch, label[i - 1]):
            add(before + "-" + ch + after, "added hyphen")
    if "-" in label:
        add(label.replace("-", ""), "hyphen removed")
    if all(ch in CYRILLIC for ch in label if ch.isalpha()):
        add("".join(CYRILLIC.get(ch, ch) for ch in label), "foreign letter (IDN)")
    for word in ADDED_WORDS:
        add(f"{label}-{word}", "added word"); add(f"{word}-{label}", "added word")
        add(f"{label}{word}", "added word")
    for tld in OTHER_TLDS:
        if tld != suffix:
            add(label, "other ending", tld)
    return found


# ── Small DNS client: NS / A / MX, standard library only ──────────────

DNS_TYPES = {"A": 1, "NS": 2, "MX": 15}


class DnsError(Exception):
    """No usable answer (not the same as "this name does not exist")."""


def _name_servers() -> List[str]:
    found = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as f:
            for line in f:
                part = line.split("#")[0].split()
                if len(part) >= 2 and part[0] == "nameserver":
                    found.append(part[1])
    except OSError:
        pass
    return found or ["127.0.0.1"]


def _dns_name(data: bytes, pos: int) -> Tuple[str, int]:
    """Read a (compressed) name; returns it with the position after it."""
    labels, end, jumps = [], None, 0
    while True:
        size = data[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = struct.unpack_from(">H", data, pos)[0] & 0x3FFF
            jumps += 1
            if jumps > 20:
                raise DnsError("bad answer")
            continue
        pos += 1
        if size == 0:
            return ".".join(labels).lower(), end if end is not None else pos
        labels.append(data[pos:pos + size].decode("ascii", "replace"))
        pos += size


def dns_lookup(name: str, kind: str, servers: List[str], timeout: float = 3.0) -> Optional[List[str]]:
    """Records of one type; None = the name does not exist; raises DnsError."""
    question = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\0"
    problem = "no answer"
    for attempt in range(2):
        for server in servers[:3]:
            ident = random.randrange(65536)
            packet = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", DNS_TYPES[kind], 1)
            family = socket.AF_INET6 if ":" in server else socket.AF_INET
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as s:
                    s.settimeout(timeout)
                    s.connect((server, 53))
                    s.send(packet)
                    data = s.recv(4096)
                    while data[:2] != packet[:2]:
                        data = s.recv(4096)
                _, flags, _, answers, _, _ = struct.unpack_from(">HHHHHH", data)
                code = flags & 15
                if code == 3:
                    return None
                if code:
                    problem = f"server answered with error {code}"
                    continue
                pos, out = _dns_name(data, 12)[1] + 4, []
                for _ in range(answers):
                    owner, pos = _dns_name(data, pos)
                    rtype, _, _, size = struct.unpack_from(">HHIH", data, pos)
                    pos += 10
                    if rtype == DNS_TYPES[kind]:
                        if kind == "A":
                            out.append(socket.inet_ntoa(data[pos:pos + 4]))
                        else:
                            out.append(_dns_name(data, pos + (2 if kind == "MX" else 0))[0])
                    pos += size
                return sorted(out)
            except (OSError, IndexError, struct.error, ValueError) as e:
                problem = str(e) or "bad answer"
    raise DnsError(problem)


def _inspect_name(name: str, servers: List[str], wildcard: Dict[str, List[str]]) -> Optional[Dict]:
    """Facts about a registered name, or None when nobody has it."""
    ns = dns_lookup(name, "NS", servers)
    if ns is None:
        return None
    addresses = dns_lookup(name, "A", servers) or []
    ending = name.partition(".")[2]
    if not ns and (not addresses or set(addresses) <= set(wildcard.get(ending, []))):
        return None                  # the registry answers for every name
    mail = [m for m in dns_lookup(name, "MX", servers) or [] if m]
    return {"ns": ns, "a": addresses, "mx": mail}


def _lookalike_score(how: str, facts: Dict, own: bool) -> int:
    """Being registered is a warning; able to send mail, more so."""
    if own:
        return 10
    score = 45 + (20 if facts["mx"] else 0) + (10 if facts["a"] else 0)
    if how in ("similar character", "foreign letter (IDN)", "missing letter", "doubled letter", "swapped letters"):
        score += 15
    return min(100, score)


def find_lookalikes(domains: List[str], with_tls: bool = False, verbose: bool = True) -> Dict:
    """Which look-alike names are registered; new ones are logged and notified."""
    started, servers = time.monotonic(), _name_servers()
    state_path = abs_path(LOOKALIKE_STATE)
    try:
        with open(state_path, encoding="utf-8") as f:
            state = json.load(f)
        if not isinstance(state, dict):
            state = {}
    except (OSError, ValueError):
        state = {}
    result: Dict[str, Any] = {"found": [], "new": [], "gone": [], "failed": [], "checked": 0, "unanswered": 0}
    allowlist, stamp_ = _compiled_allowlist(), now_iso()
    for domain in dict.fromkeys(tld_plus_one(idn_ascii(d)) for d in domains):
        names = lookalike_names(domain)
        if verbose:
            nfo(f"{color(domain, C.CYAN + C.BOLD)}: checking {len(names)} look-alike names in DNS")
        try:
            own_ns = set(dns_lookup(domain, "NS", servers) or [])
            wildcard = {}
            for ending in {n.partition(".")[2] for n in names}:
                wildcard[ending] = dns_lookup(f"{secrets.token_hex(10)}.{ending}", "A", servers) or []
        except DnsError as e:
            if verbose:
                err(f"DNS does not work: {e} — {domain} was not checked")
            result["failed"].append(domain)
            continue

        def look(name: str):
            try:
                return name, _inspect_name(name, servers, wildcard), False
            except DnsError:
                return name, None, True

        with Spinner(f"DNS — {domain}", silent=not verbose):
            with ThreadPoolExecutor(max_workers=20) as pool:
                answers = list(pool.map(look, names))
        silent = sum(1 for _, _, failed in answers if failed)
        result["checked"]    += len(answers)
        result["unanswered"] += silent
        if silent > len(answers) // 10:
            result["failed"].append(domain)
        known = state.get(domain) if isinstance(state.get(domain), dict) else None
        baseline, now_known = known is None, {}
        for name, facts, failed in answers:
            if failed and known and name in known:
                now_known[name] = known[name]        # keep what we knew
            if not facts:
                continue
            how, own = names[name], bool(own_ns) and set(facts["ns"]) == own_ns
            if not classify(name, [domain], allowlist)[0]:
                continue                             # allow-listed by the user
            tls = tls_check(name, min(5.0, float(core._cfg.get("timeout", 15.0)))) if with_tls and facts["a"] else {}
            detail = "; ".join(filter(None, [
                "same name servers as yours" if own else "",
                "mail: " + ", ".join(facts["mx"][:2]) if facts["mx"] else "no mail server",
                "address: " + ", ".join(facts["a"][:2]) if facts["a"] else "no address",
                f"certificate: {tls['issuer']}" if tls.get("issuer") else "",
            ]))
            score = _lookalike_score(how, facts, own)
            before = (known or {}).get(name)
            alert = {
                "tool": APP_NAME, "version": VERSION, "timestamp": stamp_, "scan_host": socket.gethostname(),
                "domain": name, "base_domain": domain, "label": f"Look-alike registered: {how}",
                "suspicious": not own, "threat_score": score, "threat_level": threat_label(score)[0],
                "issuer": tls.get("issuer", ""), "not_before": tls.get("not_before", ""), "source": "dns",
                "entry_id": "", "entry_url": "N/A", "detail": detail,
                "first_seen": before["first_seen"] if before else stamp_, "is_new": before is None,
                "mail_added": bool(before and facts["mx"] and not before.get("mx")),
            }
            now_known[name] = {"first_seen": alert["first_seen"], **facts}
            result["found"].append(alert)
            if alert["is_new"] or alert["mail_added"]:
                if alert["mail_added"]:
                    alert["label"] += ", now with a mail server"
                result["new"].append(alert)
                safe_append(core._cfg.get("alert_jsonl") or abs_path(DEFAULT_JSONL), json.dumps(alert, ensure_ascii=True))
                safe_append(core._cfg.get("alert_log") or abs_path(DEFAULT_LOG_NAME),
                            f"[{datetime.now():%Y-%m-%d %H:%M:%S}] [{alert['threat_level']:12s}] [{score:3d}] "
                            f"{name} | {detail[:60]} | {alert['label']}")
                if not baseline:
                    fire_notifications(alert)
        result["gone"] += sorted(set(known or {}) - set(now_known))
        state[domain] = now_known
    try:
        atomic_write_json(state_path, state)
    except OSError as e:
        err(f"Could not remember the result: {e}")
    wait_notifications()
    result["found"].sort(key=lambda a: (-a["threat_score"], a["domain"]))
    result["elapsed"] = time.monotonic() - started
    return result


def print_lookalikes(result: Dict, limit: int = 60):
    section("Registered Look-alikes")
    for a in result["found"][:limit]:
        lvl, clr = threat_label(a["threat_score"])
        shown = idn_unicode(a["domain"])
        name = a["domain"] + (f" ({shown})" if shown != a["domain"] else "")
        print("  " + color(f"{a['threat_score']:3d} {lvl:<13}", clr) + " " + color(f"{name:<34}", C.WHITE) + " " +
              (color("NEW  ", C.RED + C.BOLD) if a["is_new"] else "     ") + a["label"].split(": ", 1)[1])
        print(color(f"                    {a['detail']}", C.DIM))
    if len(result["found"]) > limit:
        nfo(f"… {len(result['found']) - limit} more in the exported report")
    by_level = Counter(a["threat_level"] for a in result["found"])
    print()
    row("Names checked", str(result["checked"]))
    row("Registered", f"{len(result['found'])}  ({', '.join(f'{n} {k}' for k, n in by_level.most_common()) or 'none'})")
    row("New since last check", str(sum(a["is_new"] for a in result["found"])))
    if result["gone"]:
        row("No longer registered", ", ".join(result["gone"][:8]))
    if result["unanswered"]:
        warn(f"{result['unanswered']} name(s) got no DNS answer and are unknown, not free")
    if result["failed"]:
        err("Not fully checked: " + ", ".join(result["failed"]))
    elif not result["found"]:
        ok("No look-alike of these domains is registered")
