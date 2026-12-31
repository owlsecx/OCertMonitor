from __future__ import annotations

from . import core

import copy
import glob
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime
from typing import Dict, List

from .app import REQUESTS_OK
from .scan_engine import run_scan
from .lookalikes import find_lookalikes, print_lookalikes
from .database import load_db, prune_db, save_db
from .dates import human_delta, idn_ascii, parse_dt, strip_wildcard, validate_domain
from .export import export_csv, export_html, export_json
from .core import abs_path, config_dir, data_dir, read_jsonl, read_log_lines
from .core import _DEFAULT_CFG, _compiled_allowlist, save_config
from .core import C, color
from .scoring import threat_label
from .core import ask, ask_float, ask_int, clean_path, confirm, err, nfo, ok, print_header, row, section, suspicion_color, warn
from .core import DEFAULT_DB_NAME, DEFAULT_JSONL, DEFAULT_LOG_NAME

def _run_cfg(verbose: bool = True) -> Dict:
    return run_scan(
        domains         = core._cfg["domains"],
        wildcard        = core._cfg["wildcard"],
        fallback        = core._cfg["fallback"],
        similarity      = core._cfg["similarity"],
        max_dist        = core._cfg["max_dist"],
        allowlist       = _compiled_allowlist(),
        retention       = core._cfg["retention"],
        db_path         = core._cfg["db_path"]      or abs_path(DEFAULT_DB_NAME),
        alert_log       = core._cfg["alert_log"]    or abs_path(DEFAULT_LOG_NAME),
        alert_jsonl     = core._cfg["alert_jsonl"]  or abs_path(DEFAULT_JSONL),
        timeout         = core._cfg["timeout"],
        retries         = core._cfg["retries"],
        backoff         = core._cfg["backoff"],
        rate_limit      = core._cfg["rate_limit"],
        proxy           = core._cfg.get("proxy", ""),
        min_alert_score = core._cfg.get("min_alert_score", 0),
        verbose         = verbose,
    )


def module_single_scan():
    print_header("Single Scan — CT Query")

    if not REQUESTS_OK:
        err("requests not installed — pip install requests"); return
    if not core._cfg["domains"]:
        warn("No domains configured — go to [3] Manage Domains first"); return

    section("Active Configuration")
    row("Domains",     ", ".join(core._cfg["domains"]))
    row("Wildcard",    "Yes" if core._cfg["wildcard"]   else "No")
    row("Fallback",    "Yes" if core._cfg["fallback"]   else "No")
    row("Similarity",  "Yes" if core._cfg["similarity"] else "No")
    row("Max dist.",   str(core._cfg["max_dist"]))
    row("Min score",   str(core._cfg.get("min_alert_score", 0)))
    if core._cfg["allowlist"]:
        row("Allowlist", f"{len(core._cfg['allowlist'])} pattern(s)")
    print()

    section("Scan Results")
    result  = _run_cfg(verbose=True)
    found   = result["new_total"]
    elapsed = result["elapsed"]

    section("Summary")
    row("Domains scanned",  str(result["domains_scanned"]))
    row("New certs found",  str(found),  val_color=C.RED if found else C.GREEN)
    row("Elapsed",          f"{elapsed:.2f}s")
    if found:
        row("Alert log", core._cfg["alert_log"] or abs_path(DEFAULT_LOG_NAME))
        row("JSONL log", core._cfg["alert_jsonl"] or abs_path(DEFAULT_JSONL))

        # Threat level breakdown
        lv_count: Counter = Counter(a["threat_level"] for a in result["alerts"])
        section("Alert Breakdown")
        for lvl, cnt in lv_count.most_common():
            _, lclr = threat_label({"Critical":95,"High":75,"Medium":55,"Low":25}.get(lvl, 5))
            row(lvl, str(cnt), val_color=lclr)

    if result["failed"]:
        err("Not fully checked: " + ", ".join(result["failed"]))
    elif not found:
        ok("No new certificates detected in this run")


def module_lookalikes():
    print_header("Look-alike Domains — Who Registered Names Like Yours")
    nfo("Typos, similar characters, foreign letters, added words and other endings are")
    nfo("looked up in DNS. Nothing is sent to the look-alike sites unless you ask for TLS.")
    raw = ask("Domain(s), space-separated (blank = watched domains)")
    domains = [idn_ascii(d) for d in raw.split()] if raw else list(core._cfg["domains"])
    bad = [d for d in domains if not validate_domain(d)]
    if bad:
        err("Invalid domain: " + ", ".join(bad)); return
    if not domains:
        warn("No domain given and none configured"); return
    with_tls = confirm("Also connect to the sites found and read their certificates?")
    result = find_lookalikes(domains, with_tls)
    print_lookalikes(result)
    if result["found"] and confirm("Save as HTML report?"):
        export_html(result["found"], ask(
            "Output path", f"ocert_lookalikes_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"))


def module_live_monitor():
    print_header("Live Monitor — Continuous")

    if not REQUESTS_OK:
        err("requests not installed"); return
    if not core._cfg["domains"]:
        warn("No domains configured — go to [3] Manage Domains first"); return

    iv = ask_int("Check interval seconds", core._cfg["interval"], lo=30, hi=7 * 86400)
    core._cfg["interval"] = iv

    section("Live Monitor")
    ok(f"Monitoring {len(core._cfg['domains'])} domain(s) every {iv}s")
    warn("Press Ctrl+C to stop")
    print()

    run_count   = 0
    total_found = 0
    try:
        while True:
            run_count += 1
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(color(f"\n  ── Run #{run_count}  {ts}  ──────────────────────────", C.CYAN))

            result = _run_cfg(verbose=True)
            found  = result["new_total"]
            total_found += found

            if core._cfg.get("lookalikes"):
                extra = find_lookalikes(core._cfg["domains"])
                print_lookalikes(dict(extra, found=extra["new"]))
                total_found += len(extra["new"])

            print()
            if found:
                warn(f"Run #{run_count}: {found} new cert(s) detected")
            elif result["failed"]:
                err(f"Run #{run_count}: CT query failed for " + ", ".join(result["failed"]))
            else:
                ok(f"Run #{run_count}: No new certs")

            nfo(f"Cumulative: {total_found} alert(s) | Next check in {iv}s")

            # Countdown
            for remaining in range(iv, 0, -1):
                sys.stdout.write(
                    color(f"  [~] Next scan in {remaining:4d}s…", C.DIM) + "\r"
                )
                sys.stdout.flush()
                time.sleep(1)
            sys.stdout.write(" " * 40 + "\r")

    except KeyboardInterrupt:
        print()
        ok(f"Monitor stopped after {run_count} run(s), {total_found} total alert(s)")


def module_manage_domains():
    print_header("Manage Watched Domains")

    while True:
        section(f"Current Domains  ({len(core._cfg['domains'])} configured)")
        if core._cfg["domains"]:
            for i, d in enumerate(core._cfg["domains"]):
                print("  " + color("│", C.YELLOW) + "  " +
                      color(f"[{i:2d}]", C.DIM) + "  " + color(d, C.WHITE))
        else:
            print("  " + color("│", C.YELLOW) + "  " + color("(none)", C.DIM))
        print()
        print(color("  [A]", C.GREEN)  + "  Add domain")
        print(color("  [R]", C.RED)    + "  Remove by index")
        print(color("  [I]", C.CYAN)   + "  Import from file (one domain per line)")
        print(color("  [E]", C.YELLOW) + "  Export domain list to file")
        print(color("  [C]", C.ORANGE) + "  Clear all")
        print(color("  [0]", C.YELLOW) + "  Back")
        print()

        ch = ask("Option").upper()
        if ch == "0":
            break
        elif ch == "A":
            d = idn_ascii(strip_wildcard(ask("Domain (e.g. example.com)").lower()))
            if not d:
                err("Empty input"); continue
            if not validate_domain(d):
                err(f"Invalid domain format: {d}"); continue
            if d in core._cfg["domains"]:
                warn("Domain already in list"); continue
            core._cfg["domains"].append(d)
            save_config()
            ok(f"Added: {d}")
        elif ch == "R":
            raw = ask("Index to remove")
            try:
                idx     = int(raw)
                if idx < 0:
                    raise IndexError
                removed = core._cfg["domains"].pop(idx)
                save_config()
                ok(f"Removed: {removed}")
            except (ValueError, IndexError):
                err("Invalid index")
        elif ch == "I":
            path = clean_path(ask("File path"))
            if not os.path.isfile(path):
                err("File not found"); continue
            added = 0
            skipped = 0
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        d = line.split("#", 1)[0].strip().lower()
                        d = idn_ascii(strip_wildcard(d)) if d else ""
                        if not d:
                            continue
                        if not validate_domain(d):
                            warn(f"Skipped invalid: {d}")
                            skipped += 1
                            continue
                        if d not in core._cfg["domains"]:
                            core._cfg["domains"].append(d)
                            added += 1
                        else:
                            skipped += 1
                save_config()
                ok(f"Imported {added} domain(s), skipped {skipped}")
            except Exception as e:
                err(f"Error reading file: {e}")
        elif ch == "E":
            path = clean_path(ask("Save to file", "domains.txt"))
            try:
                with open(path, "w", encoding="utf-8") as f:
                    for d in core._cfg["domains"]:
                        f.write(d + "\n")
                ok(f"Exported {len(core._cfg['domains'])} domain(s) to {path}")
            except Exception as e:
                err(f"Export failed: {e}")
        elif ch == "C":
            if confirm("Clear all domains?"):
                core._cfg["domains"].clear()
                save_config()
                ok("All domains cleared")


def module_db_inspector():
    print_header("Database Inspector")

    db_path = core._cfg["db_path"] or abs_path(DEFAULT_DB_NAME)
    section("Database Info")
    row("Path", db_path)

    if not os.path.exists(db_path):
        warn("No database found — run a scan first"); return

    db   = load_db(db_path)
    seen = db.get("seen", {})
    lc   = db.get("last_check", {})
    meta = db.get("meta", {})
    st   = db.get("stats", {})

    row("Schema version",    str(db.get("schema_version", "?")))
    row("Tool / version",    f"{meta.get('tool','')} v{meta.get('version','')}")
    row("Created",           meta.get("created", "?"))
    row("Hostname",          meta.get("host",    "?"))
    row("Seen certs",        str(len(seen)),   val_color=C.CYAN  if seen else C.DIM)
    row("Retention days",    str(core._cfg["retention"]))
    row("Total scanned",     str(st.get("total_scanned",  0)))
    row("Total alerts",      str(st.get("total_alerts",   0)), val_color=C.ORANGE)
    row("Critical count",    str(st.get("critical_count", 0)), val_color=C.RED)

    if seen:
        times = [parse_dt(ts) for ts in seen.values() if parse_dt(ts)]
        if times:
            row("Oldest entry", min(times).strftime("%Y-%m-%d %H:%M UTC"))
            row("Newest entry", max(times).strftime("%Y-%m-%d %H:%M UTC"))

    if lc:
        section("Last Check Per Domain")
        for domain, ts in sorted(lc.items()):
            dt     = parse_dt(ts)
            ts_fmt = dt.strftime("%Y-%m-%d %H:%M UTC") if dt else str(ts)
            ago    = human_delta(dt) if dt else ""
            row(domain, f"{ts_fmt}  ({ago})")

    al = core._cfg["alert_log"] or abs_path(DEFAULT_LOG_NAME)
    if os.path.exists(al):
        section("Alert Log Files")
        row("Primary log", al)
        sz = os.path.getsize(al)
        row("Size", f"{sz:,} bytes")
        backups = sorted(glob.glob(al + ".*"))
        if backups:
            row("Backups", str(len(backups)))

        row("Total lines", str(len(read_log_lines(al))))

    # Prune option
    print()
    if confirm("Run DB prune now? (removes expired entries)", default=False):
        db, pruned = prune_db(db, core._cfg["retention"])
        save_db(db_path, db)
        ok(f"Pruned {pruned} expired entries")


def module_view_alerts():
    print_header("View & Search Alerts")

    al      = core._cfg["alert_log"]    or abs_path(DEFAULT_LOG_NAME)
    al_jsonl= core._cfg["alert_jsonl"]  or abs_path(DEFAULT_JSONL)

    section("Alert Log")
    row("Text log",  al)
    row("JSONL log", al_jsonl)

    if not os.path.exists(al):
        warn("No alert log found — run a scan first"); return

    while True:
        print()
        print(color("  [1]", C.CYAN)   + "  Show recent N lines")
        print(color("  [2]", C.CYAN)   + "  Search / filter by keyword")
        print(color("  [3]", C.CYAN)   + "  Filter by threat level")
        print(color("  [4]", C.CYAN)   + "  Filter by domain")
        print(color("  [5]", C.CYAN)   + "  Show only suspicious")
        print(color("  [0]", C.YELLOW) + "  Back")
        print()

        ch = ask("Option")
        if ch == "0":
            break

        records = read_jsonl(al_jsonl)

        if ch == "1":
            n     = ask_int("How many recent lines", 30, lo=1, hi=9999)
            lines = read_log_lines(al, n)
            _print_alert_lines(lines)

        elif ch == "2":
            kw = ask("Keyword / regex").strip()
            if not kw: continue
            try:
                pat = re.compile(kw, re.IGNORECASE)
            except re.error:
                pat = re.compile(re.escape(kw), re.IGNORECASE)
            filtered = [r for r in records
                        if pat.search(r.get("domain", "")) or
                           pat.search(r.get("label", ""))  or
                           pat.search(r.get("issuer", ""))]
            nfo(f"{len(filtered)} match(es)")
            _print_records_table(filtered)

        elif ch == "3":
            print()
            for i, lvl in enumerate(["Critical","High","Medium","Low","Informational"], 1):
                print(color(f"  [{i}]", C.CYAN) + f"  {lvl}")
            idx = ask_int("Level (1-5)", 1, lo=1, hi=5)
            lvl_names = ["Critical","High","Medium","Low","Informational"]
            chosen    = lvl_names[idx - 1]
            filtered  = [r for r in records if r.get("threat_level") == chosen]
            nfo(f"{len(filtered)} {chosen} alert(s)")
            _print_records_table(filtered)

        elif ch == "4":
            d        = ask("Domain or partial").lower()
            filtered = [r for r in records if d in r.get("base_domain", "")]
            nfo(f"{len(filtered)} record(s) for '{d}'")
            _print_records_table(filtered)

        elif ch == "5":
            filtered = [r for r in records if r.get("suspicious")]
            nfo(f"{len(filtered)} suspicious cert(s)")
            _print_records_table(filtered)


def _print_alert_lines(lines: List[str]):
    if not lines:
        nfo("No lines to display"); return
    print("  " + color("│", C.YELLOW) + color("  " + "─" * 60, C.DIM))
    for line in lines:
        lbl_map = {
            "critical": C.RED + C.BOLD, "high": C.ORANGE,
            "medium": C.YELLOW, "low": C.GREEN, "informational": C.DIM,
        }
        clr = C.WHITE
        ll  = line.lower()
        for k, v in lbl_map.items():
            if k in ll:
                clr = v; break
        print("  " + color("│", C.YELLOW) + "  " + color(line[:75], clr))
    print("  " + color("│", C.YELLOW) + color(f"  … {len(lines)} line(s) shown", C.DIM))


def _print_records_table(records: List[Dict], max_rows: int = 50):
    if not records:
        nfo("No records to display"); return
    displayed = records[:max_rows]
    section(f"Results  ({len(displayed)} of {len(records)})")
    header = f"  {'Level':<12} {'Score':>5}  {'Domain':<35} {'Label'}"
    print(color(header, C.DIM + C.CYAN))
    print(color("  " + "─" * 80, C.DIM))
    for r in displayed:
        score = r.get("threat_score", 0)
        t_lbl = r.get("threat_level", "?")
        _, lclr = threat_label(score)
        dom   = r.get("domain", "")[:34]
        lbl   = r.get("label", "")[:35]
        print(
            "  " + color(f"{t_lbl:<12}", lclr) +
            color(f" {score:3d}  ", C.DIM) +
            color(f"{dom:<35}", C.WHITE) + "  " +
            color(lbl, suspicion_color(lbl))
        )
    if len(records) > max_rows:
        nfo(f"… {len(records) - max_rows} more record(s) not shown")


def module_export_report():
    print_header("Export Report")

    al_jsonl = core._cfg["alert_jsonl"] or abs_path(DEFAULT_JSONL)
    records  = read_jsonl(al_jsonl)

    if not records:
        warn("No JSONL records found — run a scan first"); return

    section("Export Options")
    row("Available records", str(len(records)))

    print()
    print(color("  [1]", C.CYAN)   + "  HTML report  (rich, self-contained)")
    print(color("  [2]", C.CYAN)   + "  CSV export   (spreadsheet-ready)")
    print(color("  [3]", C.CYAN)   + "  JSON export  (structured, API-ready)")
    print(color("  [4]", C.CYAN)   + "  All three formats")
    print(color("  [0]", C.YELLOW) + "  Back")
    print()

    ch = ask("Format")
    if ch == "0":
        return

    default_stem = f"ocert_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    # Optional: filter by min score
    min_s = ask_int("Minimum threat score to include [0=all]", 0, lo=0, hi=100)
    if min_s > 0:
        records = [r for r in records if r.get("threat_score", 0) >= min_s]
        nfo(f"Filtered to {len(records)} record(s) with score ≥ {min_s}")

    if ch in ("1", "4"):
        path = ask("HTML output path", f"{default_stem}.html")
        export_html(records, path)
    if ch in ("2", "4"):
        path = ask("CSV output path", f"{default_stem}.csv")
        export_csv(records, path)
    if ch in ("3", "4"):
        path = ask("JSON output path", f"{default_stem}.json")
        export_json(records, path)
    if ch not in ("0","1","2","3","4"):
        err("Invalid choice")


def module_settings():
    print_header("Settings")

    while True:
        section("Detection")
        row("Wildcard search",    "Yes" if core._cfg["wildcard"]   else "No")
        row("Fallback source",    "Yes" if core._cfg["fallback"]   else "No")
        row("Similarity (typo)",  "Yes" if core._cfg["similarity"] else "No")
        row("Max typo distance",  str(core._cfg["max_dist"]))
        row("Look-alikes in monitor", "Yes" if core._cfg.get("lookalikes") else "No")
        row("Retention days",     str(core._cfg["retention"]))
        row("Min alert score",    str(core._cfg.get("min_alert_score", 0)))

        section("Network")
        row("Timeout",            f"{core._cfg['timeout']}s")
        row("Retries",            str(core._cfg["retries"]))
        row("Backoff factor",     str(core._cfg["backoff"]))
        row("Rate limit",         f"{core._cfg['rate_limit']}s")
        row("Proxy",              core._cfg.get("proxy") or "(none)")

        section("Notifications")
        row("Desktop notify",     "Yes" if core._cfg.get("notify_desktop") else "No")
        row("Webhook URL",        ((core._cfg.get("notify_webhook") or "(none)")[:40]))
        ecfg = core._cfg.get("notify_email", {})
        row("Email alerts",       "Yes" if ecfg.get("enabled") else "No")
        row("Notify min score",   str(core._cfg.get("notify_min_score", 40)))
        row("Expiry warn days",   str(core._cfg.get("expiry_warn_days", 30)))

        section("Allowlist")
        row("Patterns",           str(len(core._cfg.get("allowlist", []))))

        section("Paths")
        row("Config dir",         str(config_dir()))
        row("Data dir",           str(data_dir()))

        print()
        print(color("  ─── Detection ──────────────────────────────────", C.DIM))
        print(color("  [1]", C.CYAN) + "  Toggle Wildcard     " +
              color("[2]", C.CYAN)   + "  Toggle Fallback     " +
              color("[3]", C.CYAN)   + "  Toggle Similarity")
        print(color("  [4]", C.CYAN) + "  Max typo distance   " +
              color("[5]", C.CYAN)   + "  Retention days      " +
              color("[6]", C.CYAN)   + "  Min alert score")
        print(color("  [K]", C.CYAN) + "  Toggle look-alike search in Live Monitor")
        print(color("  ─── Network ────────────────────────────────────", C.DIM))
        print(color("  [7]", C.CYAN) + "  Timeout             " +
              color("[8]", C.CYAN)   + "  Retries             " +
              color("[9]", C.CYAN)   + "  Interval")
        print(color("  [P]", C.CYAN) + "  Set proxy")
        print(color("  ─── Notifications ──────────────────────────────", C.DIM))
        print(color("  [N]", C.CYAN) + "  Toggle desktop notify  " +
              color("[W]", C.CYAN)   + "  Set webhook URL")
        print(color("  [M]", C.CYAN) + "  Configure email alerts  " +
              color("[S]", C.CYAN)   + "  Notify min score")
        print(color("  [E]", C.CYAN) + "  Expiry warning days (Live TLS check)")
        print(color("  ─── Allowlist ──────────────────────────────────", C.DIM))
        print(color("  [L]", C.CYAN) + "  Manage allowlist")
        print(color("  ─── Reset ──────────────────────────────────────", C.DIM))
        print(color("  [X]", C.RED)  + "  Reset all settings to defaults")
        print(color("  [0]", C.YELLOW) + "  Back (changes auto-saved)")
        print()

        ch = ask("Option").upper()

        if ch == "0":
            save_config()
            ok("Settings saved")
            break
        elif ch == "1":
            core._cfg["wildcard"]   = not core._cfg["wildcard"]
            ok(f"Wildcard: {'Yes' if core._cfg['wildcard'] else 'No'}")
        elif ch == "2":
            core._cfg["fallback"]   = not core._cfg["fallback"]
            ok(f"Fallback: {'Yes' if core._cfg['fallback'] else 'No'}")
        elif ch == "3":
            core._cfg["similarity"] = not core._cfg["similarity"]
            ok(f"Similarity: {'Yes' if core._cfg['similarity'] else 'No'}")
        elif ch == "K":
            core._cfg["lookalikes"] = not core._cfg.get("lookalikes")
            ok(f"Look-alikes in Live Monitor: {'Yes' if core._cfg['lookalikes'] else 'No'}")
        elif ch == "4":
            core._cfg["max_dist"]   = ask_int("Max edit distance", core._cfg["max_dist"], lo=1, hi=6)
        elif ch == "5":
            core._cfg["retention"]  = ask_int("Retention days", core._cfg["retention"], lo=1, hi=3650)
        elif ch == "6":
            core._cfg["min_alert_score"] = ask_int(
                "Min score to log/alert (0=all)", core._cfg.get("min_alert_score", 0), lo=0, hi=100
            )
        elif ch == "7":
            core._cfg["timeout"]    = ask_float("Timeout seconds", core._cfg["timeout"], 1.0, 300.0)
        elif ch == "8":
            core._cfg["retries"]    = ask_int("Retries", core._cfg["retries"], lo=0, hi=10)
        elif ch == "9":
            core._cfg["interval"]   = ask_int("Interval seconds", core._cfg["interval"], lo=30, hi=7 * 86400)
        elif ch == "P":
            p = ask("Proxy URL, e.g. http://host:3128 or socks5h://host:9050 ('-' to clear)",
                    core._cfg.get("proxy", "")).strip()
            if p == "-":
                p = ""
            if p and not re.match(r"^(https?|socks5h?|socks4a?)://[^\s/]+(:\d+)?/?$", p, re.I):
                err("Invalid proxy URL — unchanged")
            else:
                core._cfg["proxy"] = p
                ok(f"Proxy: {p or '(none)'}")
        elif ch == "N":
            core._cfg["notify_desktop"] = not core._cfg.get("notify_desktop", False)
            ok(f"Desktop notifications: {'On' if core._cfg['notify_desktop'] else 'Off'}")
        elif ch == "W":
            wh = ask("Webhook URL ('-' to clear)", core._cfg.get("notify_webhook", "")).strip()
            if wh == "-":
                wh = ""
            if wh and not re.match(r"^https?://\S+$", wh, re.I):
                err("Webhook must be an http(s):// URL — unchanged")
            else:
                if wh.lower().startswith("http://"):
                    warn("Plain http:// webhook — alerts travel unencrypted")
                core._cfg["notify_webhook"] = wh
                ok(f"Webhook: {(wh[:40] + '…') if len(wh) > 40 else (wh or '(none)')}")
        elif ch == "S":
            core._cfg["notify_min_score"] = ask_int(
                "Min score for desktop/webhook notifications",
                core._cfg.get("notify_min_score", 40), lo=0, hi=100)
        elif ch == "E":
            core._cfg["expiry_warn_days"] = ask_int(
                "Live TLS check: warn when expiring within N days",
                core._cfg.get("expiry_warn_days", 30), lo=1, hi=365)
        elif ch == "M":
            _configure_email()
        elif ch == "L":
            _manage_allowlist()
        elif ch == "X":
            if confirm("Reset all settings to defaults?"):
                defaults = copy.deepcopy(_DEFAULT_CFG)
                defaults["domains"] = list(core._cfg["domains"])   # keep domains
                core._cfg.clear()
                core._cfg.update(defaults)
                save_config()
                ok("Settings reset to defaults (domains preserved)")
        else:
            err("Invalid option")


def _configure_email():
    section("Email Configuration")
    ecfg = core._cfg.setdefault("notify_email", dict(_DEFAULT_CFG["notify_email"]))
    row("Status",    "Enabled" if ecfg.get("enabled") else "Disabled")
    row("SMTP host", ecfg.get("smtp_host", ""))
    row("SMTP port", str(ecfg.get("smtp_port", 587)))
    row("Username",  ecfg.get("username", ""))
    row("From",      ecfg.get("from_addr", ""))
    row("To",        ", ".join(ecfg.get("to_addrs", [])))
    row("Min score", str(ecfg.get("min_score", 40)))
    print()

    ecfg["smtp_host"]  = ask("SMTP host",              ecfg.get("smtp_host", ""))
    ecfg["smtp_port"]  = ask_int("SMTP port (587 STARTTLS / 465 TLS)", ecfg.get("smtp_port", 587),
                                 lo=1, hi=65535)
    ecfg["use_tls"]    = confirm("Use STARTTLS? (ignored on 465 — always TLS)",
                                 default=ecfg.get("use_tls", True))
    ecfg["username"]   = ask("Username",               ecfg.get("username", ""))
    import getpass
    try:
        pw = getpass.getpass(color("  [»] Password (blank = keep; stored in owner-only "
                                   "config file): ", C.YELLOW))
    except (EOFError, getpass.GetPassWarning):
        pw = ""
    if pw:
        ecfg["password"] = pw
    ecfg["from_addr"]  = ask("From address",           ecfg.get("from_addr", ""))
    to_raw             = ask("To addresses (comma-separated)", ", ".join(ecfg.get("to_addrs", [])))
    addrs = [x.strip() for x in to_raw.split(",") if x.strip()]
    bad   = [a for a in addrs if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", a)]
    if bad:
        warn(f"Ignored invalid address(es): {', '.join(bad)}")
    ecfg["to_addrs"]   = [a for a in addrs if a not in bad]
    ecfg["min_score"]  = ask_int("Min score to email", ecfg.get("min_score", 40), lo=0, hi=100)
    ecfg["enabled"]    = confirm("Enable email notifications?", default=ecfg.get("enabled", False))
    if ecfg["enabled"] and (not ecfg["smtp_host"] or not ecfg["to_addrs"]):
        warn("SMTP host and at least one recipient are required — email left disabled")
        ecfg["enabled"] = False
    core._cfg["notify_email"] = ecfg
    save_config()
    ok("Email config updated")


def _manage_allowlist():
    while True:
        section(f"Allowlist  ({len(core._cfg['allowlist'])} pattern(s))")
        if core._cfg["allowlist"]:
            for i, rx in enumerate(core._cfg["allowlist"]):
                print("  " + color("│", C.YELLOW) + "  " +
                      color(f"[{i:2d}] ", C.DIM) + color(rx, C.WHITE))
        else:
            print("  " + color("│", C.YELLOW) + "  " + color("(empty)", C.DIM))
        print()
        print(color("  [A]", C.GREEN) + "  Add pattern  " +
              color("[D]", C.RED)     + "  Delete by index  " +
              color("[C]", C.ORANGE)  + "  Clear all  " +
              color("[0]", C.YELLOW)  + "  Back")
        print()

        ch = ask("Option").upper()
        if ch == "0":
            break
        elif ch == "A":
            rx = ask("Regex pattern")
            if not rx: continue
            try:
                re.compile(rx)
                if len(rx) > 300:
                    raise re.error("pattern too long (max 300 chars)")
                core._cfg["allowlist"].append(rx)
                save_config()
                ok(f"Added: {rx}")
            except re.error as e:
                err(f"Invalid regex: {e}")
        elif ch == "D":
            idx = ask_int("Index to remove", 0, lo=0, hi=max(0, len(core._cfg["allowlist"]) - 1))
            try:
                removed = core._cfg["allowlist"].pop(idx)
                save_config()
                ok(f"Removed: {removed}")
            except IndexError:
                err("Invalid index")
        elif ch == "C":
            if confirm("Clear all allowlist patterns?"):
                core._cfg["allowlist"].clear()
                save_config()
                ok("Allowlist cleared")
