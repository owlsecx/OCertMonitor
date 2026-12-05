from __future__ import annotations

from . import core

from . import core

from . import core

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Dict, List

from .database import load_db
from .dates import now_utc, parse_dt
from .core import abs_path, read_jsonl

from .core import C, color
from .core import print_header, row, section, warn
from .core import DEFAULT_DB_NAME, DEFAULT_JSONL

def _ascii_bar_chart(
    data:    Dict[str, int],
    title:   str,
    bar_w:   int = 30,
    max_rows:int = 15,
):
    section(title)
    if not data:
        print(color("  │  (no data)", C.DIM)); return
    max_val = max(data.values()) or 1
    for k, v in sorted(data.items(), key=lambda x: -x[1])[:max_rows]:
        filled = round(v / max_val * bar_w)
        bar    = "█" * filled + "░" * (bar_w - filled)
        print(
            "  " + color("│", C.YELLOW) +
            color(f"  {k:<30}", C.WHITE) +
            color(bar, C.CYAN) +
            color(f"  {v}", C.DIM)
        )


def _sparkline(values: List[int], width: int = 40) -> str:
    if not values:
        return ""
    blocks = " ▁▂▃▄▅▆▇█"
    mn, mx = min(values), max(values)
    span   = mx - mn or 1
    chars  = [blocks[round((v - mn) / span * (len(blocks) - 1))] for v in values]
    # Downsample if too wide
    if len(chars) > width:
        step   = len(chars) / width
        chars  = [chars[round(i * step)] for i in range(width)]
    return color("".join(chars), C.CYAN)


def module_statistics():
    print_header("Statistics Dashboard")

    db_path     = core._cfg["db_path"]     or abs_path(DEFAULT_DB_NAME)
    alert_jsonl = core._cfg["alert_jsonl"] or abs_path(DEFAULT_JSONL)

    db      = load_db(db_path)
    records = read_jsonl(alert_jsonl)

    section("Database Metrics")
    seen  = db.get("seen", {})
    stats = db.get("stats", {})
    row("Seen certificates",  str(len(seen)),                     val_color=C.CYAN)
    row("Total entries scanned", str(stats.get("total_scanned",  0)))
    row("Total alerts fired", str(stats.get("total_alerts",  0)), val_color=C.ORANGE)
    row("Critical alerts",    str(stats.get("critical_count", 0)),val_color=C.RED)
    row("DB file",            db_path)

    if not records:
        warn("No JSONL alert records found — run a scan first")
        return

    # By threat level
    by_level = Counter(r.get("threat_level", "Unknown") for r in records)
    _ascii_bar_chart(by_level, "Alerts by Threat Level")

    # By base domain
    by_dom = Counter(r.get("base_domain", "") for r in records)
    _ascii_bar_chart(by_dom, "Alerts by Base Domain", max_rows=10)

    # By issuer (top 10)
    by_iss = Counter(
        (r.get("issuer", "") or "")[:40]
        for r in records
        if r.get("suspicious")
    )
    _ascii_bar_chart(by_iss, "Top Issuers (suspicious certs)", max_rows=10)

    # Label distribution
    by_label = Counter(r.get("label", "") for r in records)
    _ascii_bar_chart(by_label, "Alert Label Distribution", max_rows=12)

    # Daily trend (last 30 days)
    section("Daily Alert Trend (last 30 days)")
    day_counts: Dict[str, int] = defaultdict(int)
    cutoff = now_utc() - timedelta(days=30)
    for r in records:
        dt = parse_dt(r.get("timestamp", ""))
        if dt and dt >= cutoff:
            day_counts[dt.strftime("%Y-%m-%d")] += 1

    if day_counts:
        days   = sorted(day_counts.keys())
        values = [day_counts[d] for d in days]
        print("  " + color("│  ", C.YELLOW) + _sparkline(values))
        print("  " + color("│  ", C.YELLOW) +
              color(f"  {days[0]}  →  {days[-1]}  |  peak: {max(values)}/day", C.DIM))

    # Suspicion rate
    section("Suspicion Rate")
    sus   = sum(1 for r in records if r.get("suspicious"))
    clean = len(records) - sus
    pct   = sus / len(records) * 100 if records else 0
    row("Total processed", str(len(records)))
    row("Suspicious",      str(sus),   val_color=C.RED   if sus   else C.GREEN)
    row("Clean",           str(clean), val_color=C.GREEN if clean else C.DIM)
    row("Suspicion rate",  f"{pct:.1f}%", val_color=C.ORANGE if pct > 20 else C.GREEN)
