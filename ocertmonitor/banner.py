from __future__ import annotations

from . import core

from .app import REQUESTS_OK
from .core import C, color
from .core import APP_NAME, AUTHOR, VERSION, WEBSITE

_BANNER = r"""
   ██████╗  ██████╗███████╗██████╗ ████████╗
  ██╔═══██╗██╔════╝██╔════╝██╔══██╗╚══██╔══╝
  ██║   ██║██║     █████╗  ██████╔╝   ██║
  ██║   ██║██║     ██╔══╝  ██╔══██╗   ██║
  ╚██████╔╝╚██████╗███████╗██║  ██║   ██║
   ╚═════╝  ╚═════╝╚══════╝╚═╝  ╚═╝   ╚═╝
"""


def banner():
    print(color(_BANNER, C.CYAN))
    ver_line = f"  Certificate Transparency Monitor  v{VERSION}"
    print(color(ver_line, C.MAGENTA))
    print(color("  CT Logs · Typosquatting · IDN · Brand Protection · Threat Scoring", C.WHITE))
    print()
    print(
        color("  Developer : ", C.DIM) + color(AUTHOR, C.CYAN) +
        color("   |   Website : ", C.DIM) + color(WEBSITE, C.CYAN)
    )
    if not REQUESTS_OK:
        print(color("  [!] requests not found — pip install requests", C.YELLOW))
    if core.NO_COLOR:
        print(color("  [i] Color output disabled (CI / NO_COLOR mode)", C.DIM))
    print(color("─" * 68, C.CYAN))
    print()


def show_help():
    W = 68
    print()
    print(color("╔" + "═" * W + "╗", C.CYAN))
    title = f"  {APP_NAME} v{VERSION} — Help & Usage  "
    print(color("║", C.CYAN) + color(title.center(W), C.BOLD + C.WHITE) + color("║", C.CYAN))
    print(color("╠" + "═" * W + "╣", C.CYAN))

    sections = [
        ("DESCRIPTION", [
            "Monitors public Certificate Transparency logs for SSL/TLS",
            "certificates issued under your domains. Detects typosquatting,",
            "IDN homograph attacks, rogue sub-domains and performs threat",
            "scoring so you can prioritise your response.",
        ]),
        ("MAIN MENU", [
            "[1]  Single Scan       — One-shot CT query for watched domains",
            "[2]  Live Monitor      — Continuous polling at set interval",
            "[3]  Manage Domains    — Add / remove / import domains",
            "[4]  DB Inspector      — Seen-cert database statistics",
            "[5]  View Alerts       — Browse / search / filter alert log",
            "[6]  Export Report     — HTML / CSV / JSON report",
            "[7]  Statistics        — ASCII dashboard & trend charts",
            "[8]  Settings          — All configuration options",
            "[9]  Live TLS Check    — Endpoint chain / expiry / SANs",
            "[L]  Look-alikes       — Registered names resembling yours",
            "[H]  Help              — This page",
            "[0]  Exit",
        ]),
        ("CLI FLAGS", [
            "--scan DOMAIN [DOMAIN …]  Run non-interactive scan",
            "--monitor                  Start monitor mode from CLI",
            "--check HOST[:PORT] …      Live TLS check (exit 1 = issue)",
            "--lookalikes [DOMAIN …]    Search registered look-alikes",
            "--interval N               Check interval (seconds)",
            "--export FORMAT            html | csv | json",
            "-o FILE                    Report file (format from its name)",
            "--no-color                 Disable ANSI colours",
            "--config DIR               Use alternate config directory",
            "--quiet                    Suppress informational output",
        ]),
        ("CT SOURCES", [
            "crt.sh          — Primary, public, no API key required",
            "Cert Spotter    — SSLMate fallback, rate-limited",
        ]),
        ("THREAT SCORE", [
            "0-19   ■ Informational — Legitimate / allowlisted cert",
            "20-39  ■ Low           — Subdomain or unrelated name",
            "40-69  ■ Medium        — Your brand inside another domain, IDN",
            "70-89  ■ High          — Typosquatting / homograph look-alike",
            "90-100 ■ Critical      — Look-alike issued in the last day",
        ]),
        ("REQUIREMENTS", [
            "pip install requests          (required)",
            "pip install requests[socks]   (optional — SOCKS proxy)",
            "notify-send                   (optional — desktop alerts)",
        ]),
    ]

    for title_s, lines in sections:
        hl  = "  ┌─ " + title_s
        pad = W - len(hl)
        print(color("║", C.CYAN) + color(hl, C.YELLOW) + " " * max(pad, 0) + color("║", C.CYAN))
        for line in lines:
            pl  = "  │  " + line
            pad = W - len(pl)
            print(color("║", C.CYAN) + color(pl, C.WHITE) + " " * max(pad, 0) + color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * W + color("║", C.CYAN))

    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()
