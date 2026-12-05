from __future__ import annotations

from . import core

from . import core

from . import core

import csv
import html
import json
import os
from collections import Counter
from typing import Dict, List

from .dates import now_fmt, now_iso
from .core import ensure_parent
from .core import clean_path, ok, warn
from .core import APP_NAME, VERSION, WEBSITE

def export_html(records: List[Dict], path: str):
    """Generate a full HTML report from JSONL alert records."""
    if not records:
        warn("No records to export"); return

    by_level: Counter = Counter(r.get("threat_level", "Unknown") for r in records)

    rows_html = ""
    for r in sorted(records, key=lambda x: x.get("threat_score", 0), reverse=True):
        score  = r.get("threat_score", 0)
        t_lbl  = r.get("threat_level", "Unknown")
        color_map = {
            "Critical": "#ff4444", "High": "#ff8800",
            "Medium":   "#ffcc00", "Low": "#44cc44",
            "Informational": "#aaaaaa",
        }
        clr = color_map.get(t_lbl, "#888")
        # Every CT-derived field is attacker-controlled → HTML-escape it all.
        esc = lambda k, n=200: html.escape(str(r.get(k, "") or "")[:n])
        url = str(r.get("entry_url", "") or "")
        dom = esc("domain")
        if url.startswith("https://crt.sh/?id="):
            dom = f'<a href="{html.escape(url)}" rel="noopener noreferrer">{dom}</a>'
        rows_html += f"""
        <tr>
          <td style="color:{clr};font-weight:bold">{html.escape(str(t_lbl))}</td>
          <td>{int(score) if str(score).isdigit() else 0}</td>
          <td style="font-family:monospace">{dom}</td>
          <td>{esc('label')}</td>
          <td style="font-size:0.85em;color:#aaa">{esc('issuer', 50)}</td>
          <td style="font-size:0.85em">{esc('not_before')}</td>
          <td style="font-size:0.85em">{esc('source')}</td>
        </tr>"""

    stats_html = "".join(
        f"<div class='stat'><span class='num'>{v}</span>"
        f"<span class='lbl'>{html.escape(str(k))}</span></div>"
        for k, v in by_level.most_common()
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{APP_NAME} Report — {now_fmt()}</title>
<style>
  :root {{
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --dim: #8b949e; --accent: #58a6ff;
    --red: #ff4444; --orange: #ff8800; --yellow: #ffcc00;
    --green: #44cc44; --cyan: #4eb8c8;
  }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ background:var(--bg); color:var(--text); font-family:
    'JetBrains Mono','Fira Code','Cascadia Code',monospace; padding:2rem; }}
  h1 {{ color:var(--cyan); font-size:1.6rem; margin-bottom:.4rem; }}
  .meta {{ color:var(--dim); font-size:.85rem; margin-bottom:2rem; }}
  .stats {{ display:flex; gap:1rem; flex-wrap:wrap; margin-bottom:2rem; }}
  .stat {{
    background:var(--surface); border:1px solid var(--border);
    border-radius:8px; padding:1rem 1.5rem; text-align:center;
    min-width:120px;
  }}
  .stat .num {{ display:block; font-size:2rem; font-weight:700; color:var(--accent); }}
  .stat .lbl {{ display:block; font-size:.75rem; color:var(--dim); margin-top:.2rem; }}
  table {{
    width:100%; border-collapse:collapse;
    background:var(--surface); border-radius:8px; overflow:hidden;
    border:1px solid var(--border);
  }}
  thead {{ background:#1c2128; }}
  th {{
    padding:.75rem 1rem; text-align:left; font-size:.8rem;
    text-transform:uppercase; letter-spacing:.05em; color:var(--dim);
  }}
  td {{ padding:.6rem 1rem; border-top:1px solid var(--border); font-size:.85rem; }}
  tr:hover td {{ background:rgba(88,166,255,.06); }}
  .footer {{ margin-top:2rem; color:var(--dim); font-size:.75rem; text-align:center; }}
  a {{ color:var(--accent); }}
</style>
</head>
<body>
<h1>🦉 {APP_NAME} — Certificate Transparency Report</h1>
<div class="meta">
  Generated: {now_fmt()} &nbsp;·&nbsp;
  Tool: {APP_NAME} v{VERSION} &nbsp;·&nbsp;
  Total records: {len(records)}
</div>
<div class="stats">
  <div class="stat"><span class="num">{len(records)}</span><span class="lbl">Total Alerts</span></div>
  {stats_html}
</div>
<table>
<thead><tr>
  <th>Level</th><th>Score</th><th>Domain</th><th>Label</th>
  <th>Issuer</th><th>Not Before</th><th>Source</th>
</tr></thead>
<tbody>{rows_html}</tbody>
</table>
<div class="footer">
  <a href="https://{WEBSITE}">{WEBSITE}</a> — {APP_NAME} v{VERSION}
</div>
</body>
</html>"""

    path = clean_path(path)
    ensure_parent(os.path.abspath(path))
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    ok(f"HTML report saved: {os.path.abspath(path)}")


def export_csv(records: List[Dict], path: str):
    if not records:
        warn("No records to export"); return
    fields = [
        "timestamp", "threat_level", "threat_score", "domain",
        "base_domain", "label", "suspicious", "issuer",
        "not_before", "source", "entry_id", "entry_url",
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
