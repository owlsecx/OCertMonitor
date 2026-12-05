from __future__ import annotations




import json
import os
import shutil
import threading
from pathlib import Path
from typing import Any, Dict, List


def app_dir() -> Path:
    return Path(os.path.abspath(__file__)).parent


_CONFIG_OVERRIDE: List[str] = [""]     # set by --config DIR


def config_dir() -> Path:
    if _CONFIG_OVERRIDE[0]:
        d = Path(_CONFIG_OVERRIDE[0])
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        d    = base / CONFIG_DIR_NAME
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def data_dir() -> Path:
    base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    d    = base / CONFIG_DIR_NAME
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def abs_path(name: str) -> str:
    return str(data_dir() / name)


def ensure_parent(path: str):
    Path(path).parent.mkdir(parents=True, exist_ok=True)


def atomic_write_json(path: str, data: Any, mode: int = 0o600):
    """Write JSON atomically; files are created owner-only (they may hold
    SMTP passwords / webhook secrets)."""
    ensure_parent(path)
    p   = Path(path)
    tmp = p.parent / f".tmp_{p.name}_{os.getpid()}_{threading.get_ident()}"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=True)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(p)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def safe_append(path: str, line: str):
    ensure_parent(path)
    try:
        # Rotate if over size limit
        p = Path(path)
        if p.exists() and p.stat().st_size > LOG_MAX_BYTES:
            _rotate_log(path)
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def _rotate_log(path: str):
    """Rotate log files keeping up to LOG_BACKUP_COUNT backups."""
    for i in range(LOG_BACKUP_COUNT - 1, 0, -1):
        src = Path(f"{path}.{i}")
        dst = Path(f"{path}.{i + 1}")
        if src.exists():
            shutil.move(str(src), str(dst))
    src = Path(path)
    if src.exists():
        shutil.move(str(src), str(path + ".1"))


def read_log_lines(path: str, n: int = 0) -> List[str]:
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = [l.rstrip() for l in f.readlines()]
        return lines[-n:] if n > 0 else lines
    except Exception:
        return []


def read_jsonl(path: str) -> List[Dict]:
    if not os.path.exists(path):
        return []
    records = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    except Exception:
        pass
    return records




import copy
import re


_DEFAULT_CFG: Dict = {
    # Domains
    "domains":      [],
    # Live TLS check: warn when a certificate expires within N days
    "expiry_warn_days": 30,
    # Notify (desktop/webhook) only for suspicious certs with score >= this
    "notify_min_score": 40,
    # Detection
    "wildcard":     True,
    "fallback":     True,
    "similarity":   True,
    "max_dist":     2,
    "allowlist":    [],
    "retention":    90,
    # Network
    "timeout":      15.0,
    "retries":      3,
    "backoff":      1.5,
    "rate_limit":   0.3,
    "proxy":        "",
    # Paths (empty = use data_dir defaults)
    "db_path":      "",
    "alert_log":    "",
    "alert_jsonl":  "",
    # Continuous monitoring
    "interval":     3600,
    # Notifications
    "notify_desktop": False,
    "notify_webhook": "",
    "notify_email":   {
        "enabled":  False,
        "smtp_host": "",
        "smtp_port": 587,
        "use_tls":   True,
        "username":  "",
        "password":  "",
        "from_addr": "",
        "to_addrs":  [],
        "min_score": 40,
    },
    # Display
    "verbose":       True,
    "quiet":         False,
    # Filters: only alert if score >= this
    "min_alert_score": 0,
    # Schema
    "_schema": 1,
}


_cfg: Dict = {}


def _cfg_path() -> str:
    return str(config_dir() / CONFIG_FILE)


def _typed_merge(defaults: Dict, saved: Dict) -> Dict:
    """Merge saved values over deep-copied defaults, dropping values whose
    type does not match (a hand-edited config can never crash the tool)."""
    merged = copy.deepcopy(defaults)
    for k, v in saved.items():
        if k not in defaults:
            merged[k] = v
            continue
        dv = defaults[k]
        if isinstance(dv, dict) and isinstance(v, dict):
            merged[k] = _typed_merge(dv, v)
        elif isinstance(dv, bool):
            if isinstance(v, bool): merged[k] = v
        elif isinstance(dv, (int, float)) and isinstance(v, (int, float)) \
                and not isinstance(v, bool):
            merged[k] = type(dv)(v) if isinstance(dv, float) else int(v)
        elif isinstance(dv, type(v)) or isinstance(v, type(dv)):
            merged[k] = v
    return merged


def load_config(custom_dir: str = "") -> Dict:
    if custom_dir:
        _CONFIG_OVERRIDE[0] = os.path.abspath(clean_path(custom_dir))
    path = _cfg_path()
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if not isinstance(saved, dict):
                raise ValueError("top level is not an object")
            merged = _typed_merge(_DEFAULT_CFG, saved)
            merged["domains"]   = [d for d in merged["domains"] if isinstance(d, str)]
            merged["allowlist"] = [r for r in merged["allowlist"] if isinstance(r, str)]
            return merged
        except Exception as e:
            warn(f"Config {path} unreadable ({e}) — using defaults "
                 f"(file left untouched until you change a setting)")
    return copy.deepcopy(_DEFAULT_CFG)


def save_config():
    path = _cfg_path()
    ensure_parent(path)
    # Owner-only permissions: the SMTP password / webhook are stored here.
    atomic_write_json(path, _cfg, mode=0o600)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _compiled_allowlist() -> List[Any]:
    out = []
    for r in _cfg.get("allowlist", []):
        try:
            out.append(re.compile(r, re.IGNORECASE))
        except Exception:
            pass
    return out




import fcntl


_lock_fd = None


def acquire_lock() -> bool:
    global _lock_fd
    lock_path = str(data_dir() / LOCK_FILE_NAME)
    if _lock_fd:
        return True
    try:
        # "a+" — opening must not wipe the PID written by the lock holder
        fd = open(lock_path, "a+")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fd.close()
            return False
        fd.seek(0); fd.truncate()
        fd.write(str(os.getpid()))
        fd.flush()
        _lock_fd = fd
        return True
    except OSError:
        return False


def release_lock():
    global _lock_fd
    if _lock_fd:
        try:
            fcntl.flock(_lock_fd, fcntl.LOCK_UN)
            _lock_fd.close()
        except Exception:
            pass
        _lock_fd = None




import sys

NO_COLOR = (
    not sys.stdout.isatty()
    or os.environ.get("NO_COLOR")
    or os.environ.get("TERM") == "dumb"
)


class C:
    RED     = "" if NO_COLOR else "\033[91m"
    GREEN   = "" if NO_COLOR else "\033[92m"
    YELLOW  = "" if NO_COLOR else "\033[93m"
    CYAN    = "" if NO_COLOR else "\033[96m"
    WHITE   = "" if NO_COLOR else "\033[97m"
    BOLD    = "" if NO_COLOR else "\033[1m"
    RESET   = "" if NO_COLOR else "\033[0m"
    MAGENTA = "" if NO_COLOR else "\033[95m"
    DIM     = "" if NO_COLOR else "\033[2m"
    ORANGE  = "" if NO_COLOR else "\033[38;5;208m"
    BLUE    = "" if NO_COLOR else "\033[94m"
    UNDER   = "" if NO_COLOR else "\033[4m"
    BLINK   = "" if NO_COLOR else "\033[5m"


def color(text: str, *codes: str) -> str:
    if NO_COLOR:
        return str(text)
    return "".join(codes) + str(text) + C.RESET


def strip_ansi(text: str) -> str:
    return re.sub(r"\033\[[0-9;]*m", "", text)





import time
from typing import Any, Optional



def clear():
    os.system("clear" if sys.platform != "win32" else "cls")


def _input(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:                      # stdin closed — leave cleanly
        print()
        raise SystemExit(0)


def pause():
    _input(color("\n  [↩] Press Enter to return to main menu…", C.YELLOW))


_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean_text(v: Any, limit: int = 512) -> str:
    """Strip control characters (incl. ANSI ESC) from untrusted CT data so
    certificate fields can never inject terminal escape sequences."""
    return _CTRL_RE.sub("", str(v or ""))[:limit]


def clean_path(p: str) -> str:
    p = (p or "").strip()
    if len(p) >= 2 and p[0] == p[-1] and p[0] in "'\"":
        p = p[1:-1]
    return os.path.expanduser(os.path.expandvars(p)) if p else ""


def print_header(title: str):
    print()
    print(color("─" * 68, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 68, C.CYAN))


def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val: str, width: int = 26, val_color: str = None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print(
        "  " + color("│", C.YELLOW) + "  " +
        color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
        color(str(val), vc)
    )


def ok(msg: str):   print("  " + color("[✔]", C.GREEN)   + "  " + color(str(msg), C.WHITE))


def err(msg: str):  print("  " + color("[✘]", C.RED)     + "  " + color(str(msg), C.RED))


def warn(msg: str): print("  " + color("[!]", C.ORANGE)  + "  " + color(str(msg), C.YELLOW))


def nfo(msg: str):  print("  " + color("[*]", C.CYAN)    + "  " + color(str(msg), C.DIM + C.WHITE))


def dbg(msg: str):
    if core._cfg.get("verbose"):
        print("  " + color("[~]", C.DIM) + "  " + color(str(msg), C.DIM))


def _spinner_worker(msg: str, stop_ev: threading.Event):
    braille = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    i = 0
    while not stop_ev.is_set():
        frame = color(f"  [{braille[i % len(braille)]}] ", C.CYAN) + color(msg, C.DIM + C.WHITE)
        sys.stdout.write(frame + "\r")
        sys.stdout.flush()
        time.sleep(0.08)
        i += 1
    sys.stdout.write(" " * (len(strip_ansi(msg)) + 14) + "\r")
    sys.stdout.flush()


class Spinner:
    """Context manager for animated spinner."""
    def __init__(self, msg: str, silent: bool = False):
        self.msg    = msg
        self.silent = silent
        self._stop  = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def __enter__(self):
        if not self.silent and sys.stdout.isatty():
            self._stop.clear()
            self._thread = threading.Thread(
                target=_spinner_worker, args=(self.msg, self._stop), daemon=True
            )
            self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)


def suspicion_color(label: str) -> str:
    lbl = label.lower()
    if "allowlist" in lbl:                        return C.DIM + C.GREEN
    if "legitimate" in lbl:                       return C.GREEN
    if "subdomain" in lbl and "idn" not in lbl:   return C.YELLOW
    if "typosquat" in lbl:                        return C.ORANGE
    if "idn" in lbl or "punycode" in lbl:         return C.MAGENTA
    return C.RED + C.BOLD


def score_bar(score: int, width: int = 20) -> str:
    filled = max(0, min(width, round(score / 100 * width)))
    if score < 20:    clr = C.GREEN
    elif score < 40:  clr = C.CYAN
    elif score < 70:  clr = C.YELLOW
    elif score < 90:  clr = C.ORANGE
    else:             clr = C.RED
    bar = "█" * filled + "░" * (width - filled)
    return color(bar, clr) + color(f" {score:3d}/100", clr)


def confirm(prompt: str, default: bool = False) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    raw  = _input(color(f"  [?] {prompt} {hint}: ", C.YELLOW)).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes")


def ask(prompt: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    raw  = _input(color(f"  [»] {prompt}{hint}: ", C.YELLOW)).strip()
    return raw if raw else default


def ask_int(prompt: str, default: int, lo: int = 0, hi: int = 9999) -> int:
    raw = ask(prompt, str(default))
    try:
        v = int(raw)
    except ValueError:
        warn(f"Not a number — keeping {default}")
        return default
    if not lo <= v <= hi:
        warn(f"Out of range ({lo}-{hi}) — clamped")
    return max(lo, min(hi, v))


def ask_float(prompt: str, default: float, lo: float, hi: float) -> float:
    raw = ask(prompt, str(default))
    try:
        v = float(raw)
    except ValueError:
        warn(f"Not a number — keeping {default}")
        return default
    if not lo <= v <= hi:
        warn(f"Out of range ({lo}-{hi}) — clamped")
    return max(lo, min(hi, v))


def progress_bar(current: int, total: int, width: int = 30, label: str = "") -> str:
    if total == 0:
        return ""
    pct    = current / total
    filled = round(pct * width)
    bar    = "█" * filled + "░" * (width - filled)
    return color(f"  [{bar}] {current}/{total} {label}", C.CYAN)





APP_NAME        = "OCertMonitor"


VERSION         = "3.0"


SCHEMA_VERSION  = 2


AUTHOR          = "khaled.s.haddad"


WEBSITE         = "owlsec.org"


CONFIG_DIR_NAME = ".ocertificate"   # kept for compatibility with existing installs


CONFIG_FILE     = "config.json"


DEFAULT_DB_NAME = "ocert_seen.json"


DEFAULT_LOG_NAME= "ocert_alerts.log"


DEFAULT_JSONL   = "ocert_alerts.jsonl"


LOCK_FILE_NAME  = "ocert.lock"


LOG_MAX_BYTES   = 5 * 1024 * 1024   # 5 MB


LOG_BACKUP_COUNT= 5
