from __future__ import annotations

from . import core

import csv
import functools
import html
import json
import os
from collections import Counter
from typing import Dict, List

from .dates import idn_unicode, now_fmt, now_iso
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .core import ensure_parent
from .core import clean_path, err, ok, warn
from .core import APP_NAME, VERSION, WEBSITE

def _report_errors(fn):
    """A path that cannot be written is reported, it must not end the tool."""
    @functools.wraps(fn)
    def wrapper(records: List[Dict], path: str) -> bool:
        try:
            fn(records, path)
            return True
        except OSError as e:
            err(f"Could not save the report: {e}")
            return False
    return wrapper


@_report_errors
def export_html(records: List[Dict], path: str):
    """Generate a full HTML report from JSONL alert records."""
    if not records:
        warn("No records to export"); return

    by_level: Counter = Counter(r.get("threat_level", "Unknown") for r in records)
    levels = [("Critical", "critical"), ("High", "high"), ("Medium", "medium"),
              ("Low", "low"), ("Informational", "info")]
    sev_of = dict(levels)

    # Every certificate or DNS field is attacker-controlled → escaped throughout.
    def cell(r: Dict, key: str, limit: int = 200) -> str:
        return html.escape(str(r.get(key, "") or "")[:limit])

    def domain_cell(r: Dict) -> str:
        url, dom = str(r.get("entry_url", "") or ""), cell(r, "domain")
        shown = idn_unicode(str(r.get("domain", "")))
        if shown != r.get("domain"):
            dom += f" ({html.escape(shown[:120])})"
        if url.startswith("https://crt.sh/?id="):
            return f'<a href="{html.escape(url)}" rel="noopener noreferrer">{dom}</a>'
        return dom

    rows = []
    for r in sorted(records, key=lambda x: x.get("threat_score", 0), reverse=True):
        lvl = str(r.get("threat_level", "Unknown"))
        rows.append([(html_chip(lvl, sev_of.get(lvl, "info")), "n"), r.get("threat_score", 0),
                     (domain_cell(r), "b"), (cell(r, "base_domain"), "n"), str(r.get("label", ""))[:200],
                     str(r.get("issuer", "") or r.get("detail", ""))[:120],
                     (cell(r, "not_before")[:10] or cell(r, "timestamp")[:10], "n"), r.get("source", "")])
    days = Counter(str(r.get("timestamp", ""))[:10] for r in records if r.get("timestamp"))
    body = html_tiles([("Alerts", len(records), "in this report")]
                      + [(k, by_level[k], "alerts") for k, _ in levels])
    if len(days) > 1:
        body += html_bars("Alerts per day", sorted(days.items())[-30:])
    body += "<h2>Alerts</h2>" + html_search("Filter by domain, label, issuer…") + html_table(
        ["Level", "Score", "Domain", "Watched domain", "Why", "Issuer / details", "Date", "Source"], rows, find=True)
    html_doc = html_page(APP_NAME, VERSION, WEBSITE, "certificate and domain alerts",
                         [("Generated", now_fmt()), ("Records", len(records))], body,
                         "a score is a hint, look at the domain before acting")

    path = clean_path(path)
    ensure_parent(os.path.abspath(path))
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    ok(f"HTML report saved: {os.path.abspath(path)}")


@_report_errors
def export_csv(records: List[Dict], path: str):
    if not records:
        warn("No records to export"); return
    fields = [
        "timestamp", "threat_level", "threat_score", "domain",
        "base_domain", "label", "suspicious", "issuer",
        "not_before", "source", "entry_id", "entry_url", "detail",
    ]
    def _safe(v):
        # Neutralise spreadsheet formula injection (=, +, -, @ …)
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    path = clean_path(path)
    ensure_parent(os.path.abspath(path))
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in records:
            w.writerow({k: _safe(r.get(k)) for k in fields})
    ok(f"CSV report saved: {os.path.abspath(path)}  ({len(records)} rows)")


@_report_errors
def export_json(records: List[Dict], path: str):
    if not records:
        warn("No records to export"); return
    path = clean_path(path)
    ensure_parent(os.path.abspath(path))
    with open(path, "w", encoding="utf-8") as f:
        json.dump({
            "meta": {
                "tool":      APP_NAME,
                "version":   VERSION,
                "generated": now_iso(),
                "count":     len(records),
            },
            "alerts": records,
        }, f, indent=2, ensure_ascii=True)
    ok(f"JSON report saved: {path}  ({len(records)} records)")
