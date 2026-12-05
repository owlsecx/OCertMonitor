from __future__ import annotations

from . import core

from . import core

from . import core

import signal
import sys
import traceback

from .cli import build_arg_parser, cli_check, cli_monitor, cli_scan
from .main_menu import main_menu
from .core import load_config
from .core import release_lock
from .core import C, color
from .core import err, warn
from .core import WEBSITE

def _handle_signal(sig, frame):
    # SIGTERM only — SIGINT stays a KeyboardInterrupt so Ctrl+C can stop
    # Live Monitor / a scan and return to the menu instead of killing the app.
    release_lock()
    print(color(f"\n\n  [✔] Terminated — {WEBSITE}  🦉\n", C.YELLOW))
    sys.exit(0)


def main():

    # Parse CLI args first (before loading config, to allow --config)
    parser = build_arg_parser()
    args   = parser.parse_args()

    if args.no_color:
        core.NO_COLOR = True

    # Load persistent config
    try:
        core._cfg = load_config(args.config)
    except OSError as e:
        err(f"Cannot use config directory: {e}"); sys.exit(2)

    signal.signal(signal.SIGTERM, _handle_signal)

    # ── Non-interactive CLI modes ──
    if args.check:
        try:
            cli_check(args)
        except KeyboardInterrupt:
            sys.exit(130)
        return

    if args.scan:
        try:
            cli_scan(args)
        except KeyboardInterrupt:
            release_lock()
            print(); warn("Scan interrupted"); sys.exit(130)
        return

    if args.monitor:
        cli_monitor(args)
        return

    # ── Interactive TUI ──
    if not sys.stdin.isatty():
        err("stdin is not a terminal — use --scan or --monitor for non-interactive use")
        sys.exit(2)

    try:
        main_menu()
    except KeyboardInterrupt:
        release_lock()
        print(color(f"\n\n  [✔] Stopped — {WEBSITE}  🦉\n", C.YELLOW))
    except Exception:
        release_lock()
        print(color("\n  [✘] Unexpected error:", C.RED))
        traceback.print_exc()
        sys.exit(1)
    finally:
        release_lock()
