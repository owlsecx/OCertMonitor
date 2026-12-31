from __future__ import annotations

from . import core

import sys
import time

from .dashboard import module_statistics
from .banner import banner, show_help
from .tls_check import module_tls_check
from .screens import module_db_inspector, module_export_report, module_live_monitor, module_lookalikes, module_manage_domains, module_settings, module_single_scan, module_view_alerts
from .core import abs_path, read_jsonl
from .core import save_config
from .core import C, color
from .core import _input, clear, err, pause, warn
from .core import DEFAULT_JSONL, WEBSITE

def main_menu():
    while True:
        clear()
        banner()

        if core._cfg["domains"]:
            print("  " + color("Watching : ", C.DIM) +
                  color(", ".join(core._cfg["domains"][:5]), C.CYAN) +
                  (color(f"  + {len(core._cfg['domains'])-5} more", C.DIM)
                   if len(core._cfg["domains"]) > 5 else ""))
        else:
            print("  " + color("No domains configured", C.DIM))

        al_jsonl = core._cfg.get("alert_jsonl") or abs_path(DEFAULT_JSONL)
        records  = read_jsonl(al_jsonl)
        if records:
            sus = sum(1 for r in records if r.get("suspicious"))
            print("  " + color(f"Alerts: {len(records)} total, {sus} suspicious", C.DIM))
        print()

        items = [
            ("1", "Single Scan    ", "One-shot CT query for all watched domains",    C.GREEN),
            ("2", "Live Monitor   ", "Continuous polling at configurable interval",  C.GREEN),
            ("3", "Manage Domains ", "Add / remove / import / export domains",       C.CYAN),
            ("4", "DB Inspector   ", "Seen-cert database statistics and maintenance",C.CYAN),
            ("5", "View Alerts    ", "Browse, search and filter alert log",          C.YELLOW),
            ("6", "Export Report  ", "Generate HTML / CSV / JSON report",            C.YELLOW),
            ("7", "Statistics     ", "ASCII dashboard and trend analysis",           C.MAGENTA),
            ("8", "Settings       ", "Detection, network, notifications, allowlist", C.ORANGE),
            ("9", "Live TLS Check ", "Handshake: chain, expiry, protocol, SANs",     C.BLUE),
            ("L", "Look-alikes    ", "Registered domains that resemble yours",       C.BLUE),
        ]
        for num, name, desc, clr in items:
            print(
                "  " + color(f"[{num}]", clr) + "  " +
                color(name, C.WHITE + C.BOLD) + " " +
                color("─ " + desc, C.DIM)
            )
        print()
        print(color("  [H]", C.YELLOW) + color("  Help             ", C.WHITE) +
              color("─ Sources, labels, threat scoring, requirements", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 68, C.CYAN))

        choice = _input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        try:
            _dispatch(choice)
        except KeyboardInterrupt:
            print()
            warn("Interrupted — back to main menu")
            time.sleep(0.8)


def _dispatch(choice: str):
    """Run one main-menu choice (Ctrl+C inside returns to the menu)."""

    if choice == "0":
        save_config()
        print(color(f"\n  [✔] Goodbye!  — {WEBSITE}  🦉\n", C.GREEN))
        sys.exit(0)
    elif choice == "H":
        clear(); banner(); show_help(); pause()
    elif choice == "1":
        clear(); module_single_scan();    pause()
    elif choice == "2":
        clear(); module_live_monitor();   pause()
    elif choice == "3":
        clear(); module_manage_domains()
    elif choice == "4":
        clear(); module_db_inspector();   pause()
    elif choice == "5":
        clear(); module_view_alerts();    pause()
    elif choice == "6":
        clear(); module_export_report();  pause()
    elif choice == "7":
        clear(); module_statistics();     pause()
    elif choice == "8":
        clear(); module_settings()
    elif choice == "9":
        clear(); module_tls_check();      pause()
    elif choice == "L":
        clear(); module_lookalikes();     pause()
    else:
        err("Invalid option — type H for help")
        time.sleep(1)
