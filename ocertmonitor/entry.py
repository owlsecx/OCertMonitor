from __future__ import annotations

from . import core

import atexit
import signal
import threading
import sys
import traceback

from .cli import build_arg_parser, cli_check, cli_lookalikes, cli_monitor, cli_scan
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


def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def main():
    single_interrupt()

    # Parse CLI args first (before loading config, to allow --config)
    parser = build_arg_parser()
    args   = parser.parse_args()
    if args.output and not args.export:
        ext = args.output.rsplit(".", 1)[-1].lower() if "." in args.output else ""
        args.export = {"htm": "html"}.get(ext, ext)
        if args.export not in ("html", "csv", "json"):
            parser.error("--output needs a name ending in .html, .csv or .json (or add --export)")
    if args.export and args.monitor:
        parser.error("--export and --output work with --scan, --check or --lookalikes")
    if args.lookalikes and (args.scan or args.check or args.monitor):
        parser.error("--lookalikes DOMAIN runs alone; --monitor --lookalikes uses the watched domains")
    if args.with_tls and args.lookalikes is None:
        parser.error("--with-tls works with --lookalikes")
    if args.check and args.export not in (None, "json"):
        parser.error("--check results can only be exported as json")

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

    if args.lookalikes is not None and not args.monitor:
        try:
            cli_lookalikes(args)
        except KeyboardInterrupt:
            print(); warn("Search interrupted"); sys.exit(130)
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
