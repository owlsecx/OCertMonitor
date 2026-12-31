from __future__ import annotations

from . import core

import argparse
import json
import os
import sys
import textwrap
import time
from datetime import datetime

from .banner import banner
from .scan_engine import run_scan
from .dates import idn_ascii, norm, strip_wildcard, validate_domain
from .export import export_csv, export_html, export_json
from .lookalikes import find_lookalikes, print_lookalikes
from .tls_check import print_tls_result, tls_check
from .screens import _run_cfg
from .core import abs_path
from .core import _compiled_allowlist
from .core import err, nfo, ok, warn
from .core import APP_NAME, DEFAULT_DB_NAME, DEFAULT_JSONL, DEFAULT_LOG_NAME, VERSION, WEBSITE

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OCertMonitor",
        description=f"Certificate Transparency Monitor v{VERSION} — {WEBSITE}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""
        Examples:
          OCertMonitor --scan example.com evil.org
          OCertMonitor --scan example.com --export html
          OCertMonitor --monitor --interval 1800
          OCertMonitor --scan example.com --no-fallback --no-wildcard
          OCertMonitor --check example.com mail.example.com:465
          OCertMonitor --lookalikes example.com -o lookalikes.html
          OCertMonitor --monitor --lookalikes

        Exit codes: 0 = nothing new / all OK, 1 = new certificates or look-alike
        domains found or a --check target needs attention, 2 = usage /
        configuration error, or the CT logs or DNS could not be queried.
        """),
    )
    p.add_argument("--scan",      nargs="+", metavar="DOMAIN",  help="Run a one-shot scan")
    p.add_argument("--monitor",   action="store_true",           help="Start monitor mode")
    p.add_argument("--interval",  type=int,  default=None,       help="Monitor interval in seconds (default: config, 3600)")
    p.add_argument("--check",     nargs="+", metavar="HOST[:PORT]", help="Live TLS check of endpoint(s)")
    p.add_argument("--lookalikes", nargs="*", metavar="DOMAIN",
                   help="Find registered look-alike domains (no name = watched domains; with --monitor: on every run)")
    p.add_argument("--with-tls",  action="store_true",
                   help="With --lookalikes: connect to the sites found and read their certificates")
    p.add_argument("--export",    choices=["html","csv","json"],  help="Export format after scan")
    p.add_argument("-o", "--output", default="", metavar="FILE",
                   help="Report file; the format comes from its name (.html .csv .json)")
    p.add_argument("--no-color",  action="store_true",           help="Disable ANSI color")
    p.add_argument("--no-wildcard",action="store_true",          help="Disable wildcard search")
    p.add_argument("--no-fallback",action="store_true",          help="Disable Cert Spotter fallback")
    p.add_argument("--quiet",     action="store_true",           help="Suppress informational output")
    p.add_argument("--config",    default="",  metavar="DIR",    help="Alternate config directory")
    p.add_argument("--version",   action="version", version=f"{APP_NAME} {VERSION}")
    return p


def cli_scan(args: argparse.Namespace):
    """Non-interactive CLI scan."""
    if args.no_color:
        core.NO_COLOR = True

    verbose = not args.quiet

    if verbose:
        banner()

    domains = [idn_ascii(strip_wildcard(d)) for d in args.scan if norm(d)]
    valid   = [d for d in domains if validate_domain(d)]
    invalid = set(domains) - set(valid)
    if invalid:
        for d in invalid:
            err(f"Invalid domain skipped: {d}")

    if not valid:
        err("No valid domains provided"); sys.exit(2)

    result = run_scan(
        domains         = valid,
        wildcard        = not args.no_wildcard,
        fallback        = not args.no_fallback,
        similarity      = core._cfg.get("similarity", True),
        max_dist        = core._cfg.get("max_dist", 2),
        allowlist       = _compiled_allowlist(),
        retention       = core._cfg.get("retention", 90),
        db_path         = core._cfg.get("db_path")    or abs_path(DEFAULT_DB_NAME),
        alert_log       = core._cfg.get("alert_log")  or abs_path(DEFAULT_LOG_NAME),
        alert_jsonl     = core._cfg.get("alert_jsonl")or abs_path(DEFAULT_JSONL),
        timeout         = core._cfg.get("timeout", 15.0),
        retries         = core._cfg.get("retries", 3),
        backoff         = core._cfg.get("backoff", 1.5),
        rate_limit      = core._cfg.get("rate_limit", 0.3),
        proxy           = core._cfg.get("proxy", ""),
        min_alert_score = core._cfg.get("min_alert_score", 0),
        verbose         = verbose,
    )

    if verbose:
        print()
        ok(f"Scan complete — {result['new_total']} new cert(s) in {result['elapsed']:.2f}s")

    saved = True
    if args.export and result["alerts"]:
        writer = {"html": export_html, "csv": export_csv, "json": export_json}[args.export]
        stem   = f"ocert_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        saved  = writer(result["alerts"], args.output or f"{stem}.{args.export}")
    elif args.export:
        nfo("Nothing new in this scan — no report written (menu [6] exports the full history)")

    if result.get("locked") or result["failed"] or not saved:
        sys.exit(2)
    sys.exit(0 if result["new_total"] == 0 else 1)


def cli_check(args: argparse.Namespace):
    """Non-interactive live TLS check (one handshake per target)."""
    verbose = not args.quiet
    bad = 0
    out = []
    for t in args.check:
        r = tls_check(t, float(core._cfg.get("timeout", 15.0)), int(core._cfg.get("expiry_warn_days", 30)))
        out.append(r)
        if r.get("error") or not r.get("verified") or r.get("expiring"):
            bad += 1
        if verbose:
            print_tls_result(r)
    if args.export == "json":
        path = args.output or f"ocert_tls_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"tool": APP_NAME, "version": VERSION, "results": out}, f, indent=2)
        except OSError as e:
            err(f"Could not save the report: {e}"); sys.exit(2)
        if verbose:
            ok(f"JSON saved: {os.path.abspath(path)}")
    sys.exit(1 if bad else 0)


def cli_lookalikes(args: argparse.Namespace):
    """Registered look-alike domains; exit 1 when one is new."""
    verbose = not args.quiet
    if verbose:
        banner()
    domains = [idn_ascii(strip_wildcard(d)) for d in args.lookalikes] or list(core._cfg["domains"])
    bad = [d for d in domains if not validate_domain(d)]
    if bad or not domains:
        err("Invalid domain: " + ", ".join(bad) if bad else "No domain given and none configured")
        sys.exit(2)
    result = find_lookalikes(domains, args.with_tls, verbose)
    if verbose:
        print_lookalikes(result)
    saved = True
    if args.export and result["found"]:
        writer = {"html": export_html, "csv": export_csv, "json": export_json}[args.export]
        saved  = writer(result["found"], args.output or
                        f"ocert_lookalikes_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{args.export}")
    elif args.export:
        nfo("Nothing found — no report written")
    sys.exit(2 if result["failed"] or not saved else 1 if result["new"] else 0)


def cli_monitor(args: argparse.Namespace):
    """Non-interactive CLI monitor loop."""
    if args.no_color:
        core.NO_COLOR = True

    verbose = not args.quiet
    if verbose:
        banner()

    if not core._cfg["domains"]:
        err("No domains in config — use --scan DOMAIN or add via interactive menu")
        sys.exit(2)

    interval = int(core._cfg.get("interval", 3600) if args.interval is None else args.interval)
    if interval < 30:
        warn("Interval raised to the minimum of 30 seconds")
        interval = 30
    if verbose:
        ok(f"Starting monitor for {len(core._cfg['domains'])} domain(s), interval={interval}s")
        warn("Press Ctrl+C to stop")

    run_count   = 0
    total_found = 0
    try:
        while True:
            run_count += 1
            result      = _run_cfg(verbose=verbose)
            total_found += result["new_total"]
            if core._cfg.get("lookalikes") or args.lookalikes is not None:
                extra = find_lookalikes(core._cfg["domains"], args.with_tls, verbose)
                total_found += len(extra["new"])
                if verbose:
                    print_lookalikes(dict(extra, found=extra["new"]))
            if verbose:
                nfo(f"Run #{run_count}: {result['new_total']} new cert(s) | total {total_found}")
            time.sleep(interval)
    except KeyboardInterrupt:
        if verbose:
            ok(f"Stopped after {run_count} run(s), {total_found} total alert(s)")
        sys.exit(0)
