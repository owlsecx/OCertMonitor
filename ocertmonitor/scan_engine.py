from __future__ import annotations

from . import core

import hashlib
import json
import socket
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
from urllib.parse import quote_plus

from .ct_sources import merge_crtsh, parse_entry, query_certspotter, query_crtsh
from .database import load_db, prune_db, save_db
from .dates import norm, now_iso, parse_dt, strict_match, strip_wildcard
from .http import HttpClient
from .notifications import fire_notifications, wait_notifications
from .core import abs_path, safe_append
from .core import acquire_lock, release_lock
from .classify import classify
from .core import C, color
from .scoring import compute_threat_score, threat_label
from .core import Spinner, dbg, err, nfo, ok, score_bar, strip_ansi, suspicion_color, warn
from .core import APP_NAME, DEFAULT_DB_NAME, DEFAULT_JSONL, DEFAULT_LOG_NAME, VERSION

def run_scan(
    domains:        List[str],
    wildcard:       bool         = False,
    fallback:       bool         = False,
    similarity:     bool         = True,
    max_dist:       int          = 2,
    allowlist:      Optional[List[Any]] = None,
    retention:      int          = 90,
    db_path:        str          = "",
    alert_log:      str          = "",
    alert_jsonl:    str          = "",
    timeout:        float        = 15.0,
    retries:        int          = 3,
    backoff:        float        = 1.5,
    rate_limit:     float        = 0.3,
    proxy:          str          = "",
    min_alert_score:int          = 0,
    verbose:        bool         = True,
) -> Dict:
    """
    Run a single full scan cycle.
    Returns summary dict: {new_total, alerts, domains_scanned, elapsed}.
    """
    if allowlist is None:
        allowlist = []

    db_path     = db_path     or abs_path(DEFAULT_DB_NAME)
    alert_log   = alert_log   or abs_path(DEFAULT_LOG_NAME)
    alert_jsonl = alert_jsonl or abs_path(DEFAULT_JSONL)

    watched = sorted(set(strip_wildcard(d) for d in domains if norm(d)))
    if not watched:
        err("No valid domains to scan")
        return {"new_total": 0, "alerts": [], "domains_scanned": 0, "elapsed": 0.0,
                "failed": []}

    # Process lock: two scans writing the same seen-DB would lose updates.
    if not acquire_lock():
        err("Another OCertMonitor scan is running (lock held) — skipped this cycle")
        return {"new_total": 0, "alerts": [], "domains_scanned": 0, "elapsed": 0.0,
                "failed": [], "locked": True}
    try:
        return _run_scan_locked(watched, wildcard, fallback, similarity, max_dist,
                                allowlist, retention, db_path, alert_log, alert_jsonl,
                                timeout, retries, backoff, rate_limit, proxy,
                                min_alert_score, verbose)
    finally:
        wait_notifications()
        release_lock()


NB_GRACE = timedelta(days=7)


def _run_scan_locked(watched, wildcard, fallback, similarity, max_dist,
                     allowlist, retention, db_path, alert_log, alert_jsonl,
                     timeout, retries, backoff, rate_limit, proxy,
                     min_alert_score, verbose) -> Dict:
    db           = load_db(db_path)
    db, pruned   = prune_db(db, retention)
    if pruned and verbose:
        nfo(f"Pruned {pruned} expired entries from DB")
    seen         = db.setdefault("seen", {})
    seen_set     = set(seen.keys())

    client       = HttpClient(
        timeout=timeout, retries=retries,
        backoff=backoff, rate_limit=rate_limit, proxy=proxy,
    )
    run_ts       = now_iso()
    new_total    = 0
    all_alerts: List[Dict] = []
    failed: List[str] = []          # domains no source could answer for

    t_start = time.monotonic()

    for idx, domain in enumerate(watched, 1):
        if verbose:
            nfo(f"[{idx}/{len(watched)}] Querying CT logs for: {color(domain, C.CYAN + C.BOLD)}")

        last_dt  = parse_dt((db.get("last_check") or {}).get(domain, ""))
        baseline = last_dt is None   # first scan of this domain: record, don't notify
        if baseline and verbose:
            nfo("First scan of this domain — baseline run (alerts logged, "
                "notifications suppressed)")
        # "%.domain" does not match a certificate issued for the bare domain only
        queries = [f"%.{domain}", domain] if wildcard else [domain]

        # ── Primary source: crt.sh ──
        crt_rows: List[Dict] = []
        src_err = None
        with Spinner(f"crt.sh — {domain}", silent=not verbose):
            for query in queries:
                part, e = query_crtsh(client, query)
                crt_rows.extend(part)
                src_err = src_err or e
        entries = [(x, "crtsh") for x in merge_crtsh(crt_rows)]

        if src_err and verbose:
            warn(f"crt.sh error: {src_err}")
        query_failed = bool(src_err)

        # ── Fallback: Cert Spotter ──
        if (not entries or src_err) and fallback:
            if verbose:
                nfo("Trying Cert Spotter fallback…")
            with Spinner(f"Cert Spotter — {domain}", silent=not verbose):
                fb, fb_err = query_certspotter(client, domain, wildcard)
            entries.extend((x, "certspotter") for x in fb)
            if not fb_err:
                query_failed = False
            elif verbose:
                warn(f"Cert Spotter: {fb_err}")

        if query_failed:
            failed.append(domain)
        if verbose:
            nfo(f"{len(entries)} entries received")

        new_in_domain = 0

        for entry, source in entries:
            src_label = "crt.sh" if source == "crtsh" else "Cert Spotter"
            try:
                cid, iss, nb_str, subjects = parse_entry(entry, source)

                nb_dt = parse_dt(nb_str)
                if last_dt and nb_dt and nb_dt <= last_dt - NB_GRACE:
                    continue

                # crt.sh lists the pre-certificate and the certificate separately and
                # both sources know the same ones: identify by date and own names.
                own       = [n for n in subjects if strict_match(strip_wildcard(n), domain)]
                cert_hash = hashlib.sha256(json.dumps(
                    {"nb": nb_dt.isoformat() if nb_dt else nb_str,
                     "sub": own or subjects, "dom": domain}, sort_keys=True,
                ).encode()).hexdigest()

                # Fingerprint written by earlier versions, still valid in the DB
                identity  = {"src": source, "id": cid, "iss": iss,
                             "nb": nb_str, "sub": sorted(subjects)}
                old_hash  = hashlib.sha256(
                    json.dumps(identity, sort_keys=True).encode()
                ).hexdigest()

                known = cert_hash in seen_set or old_hash in seen_set
                if cert_hash not in seen_set:
                    seen_set.add(cert_hash)
                    seen[cert_hash] = run_ts
                if known:
                    continue

                # Classify ALL subjects from this cert
                for subj in subjects:
                    suspicious, label = classify(
                        subj, watched, allowlist, similarity, max_dist
                    )

                    # Compute threat score
                    score    = compute_threat_score(subj, domain, label, suspicious, nb_dt)
                    t_lbl, _ = threat_label(score)

                    if score < min_alert_score:
                        continue

                    entry_url = (
                        f"https://crt.sh/?id={quote_plus(cid)}"
                        if source == "crtsh" and cid else "N/A"
                    )

                    alert_obj = {
                        "tool":         APP_NAME,
                        "version":      VERSION,
                        "timestamp":    run_ts,
                        "scan_host":    socket.gethostname(),
                        "domain":       subj,
                        "base_domain":  domain,
                        "label":        label,
                        "suspicious":   bool(suspicious),
                        "threat_score": score,
                        "threat_level": t_lbl,
                        "issuer":       iss,
                        "not_before":   nb_str,
                        "source":       source,
                        "entry_id":     cid,
                        "entry_url":    entry_url,
                    }

                    # ── Terminal display ──
                    if verbose:
                        _print_cert_card(alert_obj, src_label)

                    # ── Persist ──
                    ts_fmt = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    safe_append(
                        alert_log,
                        f"[{ts_fmt}] [{t_lbl:12s}] [{score:3d}] {subj} | {iss[:45]} | {label}"
                    )
                    safe_append(alert_jsonl, json.dumps(alert_obj, ensure_ascii=True))

                    # ── Notifications ──
                    if not baseline:
                        fire_notifications(alert_obj)

                    all_alerts.append(alert_obj)
                    new_in_domain += 1
                    new_total     += 1

            except Exception as e:
                dbg(f"Parse error on entry: {e}")

        # Only advance last_check when the CT query actually succeeded —
        # otherwise an outage would silently skip certificates next run.
        if not query_failed:
            db.setdefault("last_check", {})[domain] = run_ts

        # Update global stats (per-domain counts, not cumulative)
        stats = db.setdefault("stats", {})
        stats["total_scanned"]  = stats.get("total_scanned", 0) + len(entries)
        stats["total_alerts"]   = stats.get("total_alerts",  0) + new_in_domain
        crit = sum(1 for a in all_alerts[-new_in_domain:] if a.get("threat_score", 0) >= 90) \
            if new_in_domain else 0
        stats["critical_count"] = stats.get("critical_count", 0) + crit
        # Persist progress after every domain (an interrupted run keeps it)
        db["seen"] = seen
        save_db(db_path, db)

        if verbose:
            if new_in_domain:
                warn(f"{new_in_domain} new cert(s) for {domain}")
            elif not query_failed:
                ok(f"No new certs for {domain}")
            if query_failed:
                err(f"CT query failed for {domain} — result incomplete, will retry next run")

    elapsed = time.monotonic() - t_start
    db["seen"] = seen
    save_db(db_path, db)
    client.close()

    return {
        "new_total":       new_total,
        "alerts":          all_alerts,
        "domains_scanned": len(watched),
        "elapsed":         elapsed,
        "failed":          failed,
    }


def _print_cert_card(a: Dict, src_label: str):
    """Print a single certificate card to terminal."""
    score     = a["threat_score"]
    t_lbl, _  = threat_label(score)
    lclr      = suspicion_color(a["label"])
    W         = 62

    print()
    print("  " + color("╔" + "═" * W + "╗", C.CYAN))
    # Header row
    status = color("⚠ SUSPICIOUS", C.RED + C.BOLD) if a["suspicious"] else color("✔ CLEAN", C.GREEN)
    print(
        "  " + color("║ ", C.CYAN) +
        color("NEW CERTIFICATE", C.BOLD + C.WHITE) + "  " + status +
        " " * max(0, W - 19 - len(strip_ansi(status))) + color(" ║", C.CYAN)
    )
    print("  " + color("╠" + "═" * W + "╣", C.CYAN))

    def card_row(k, v, vc=C.WHITE):
        kk  = f"  {k:<12} "
        vv  = str(v)[:W - len(kk) - 1]
        pad = W - len(kk) - len(vv)
        print(
            "  " + color("║", C.CYAN) +
            color(kk, C.DIM + C.CYAN) +
            color(vv, vc) +
            " " * max(0, pad) + color("║", C.CYAN)
        )

    card_row("Domain",    a["domain"],     suspicion_color(a["label"]))
    card_row("Label",     a["label"],      lclr)
    card_row("Score",     f"{score}/100  {threat_label(score)[0]}")
    card_row("Issuer",    a["issuer"][:50])
    card_row("Not Before",a["not_before"])
    card_row("Source",    src_label,       C.DIM)
    if a["entry_url"] != "N/A":
        card_row("URL",   a["entry_url"],  C.BLUE + C.UNDER)

    # Score bar
    bar_str = score_bar(score, 30)
    print("  " + color("║  ", C.CYAN) + bar_str +
          " " * max(0, W - 4 - len(strip_ansi(bar_str))) + color("  ║", C.CYAN))
    print("  " + color("╚" + "═" * W + "╝", C.CYAN))
