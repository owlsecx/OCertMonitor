from __future__ import annotations

from . import core

from . import core

from . import core

import smtplib
import ssl
import threading
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Dict, List

from .app import REQUESTS_OK
if REQUESTS_OK:
    from .app import requests

from .scoring import threat_label
from .core import dbg
from .core import APP_NAME

def notify_desktop(title: str, body: str, urgency: str = "normal"):
    """Send desktop notification via notify-send (Linux/Debian)."""
    if not core._cfg.get("notify_desktop"):
        return
    try:
        import subprocess
        subprocess.run(
            ["notify-send", "--app-name", APP_NAME,
             f"--urgency={urgency}", title, body[:256]],
            check=False, timeout=3,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def notify_webhook(alert_obj: Dict):
    """POST alert to Slack/Discord/generic webhook URL."""
    url = core._cfg.get("notify_webhook", "")
    if not url or not REQUESTS_OK:
        return
    score      = alert_obj.get("threat_score", 0)
    t_lbl, _   = threat_label(score)
    domain     = alert_obj.get("domain", "")
    label      = alert_obj.get("label", "")
    text       = (
        f"*[{APP_NAME} Alert]* {t_lbl} — `{domain}`\n"
        f"Label: {label} | Score: {score}/100\n"
        f"Issuer: {alert_obj.get('issuer', '')[:60]}\n"
        f"Source: {alert_obj.get('source', '')}"
    )
    # "text" = Slack / Mattermost / generic, "content" = Discord
    payload    = {"text": text, "content": text[:2000]}
    proxy      = core._cfg.get("proxy", "")
    try:
        r = requests.post(url, json=payload, timeout=10,
                          proxies={"http": proxy, "https": proxy} if proxy else None)
        if r.status_code >= 400:
            dbg(f"Webhook returned HTTP {r.status_code}")
    except Exception as e:
        dbg(f"Webhook failed: {e}")


def notify_email(alert_obj: Dict):
    """Send email alert via SMTP."""
    ecfg = core._cfg.get("notify_email", {})
    if not ecfg.get("enabled"):
        return
    score = alert_obj.get("threat_score", 0)
    if score < ecfg.get("min_score", 40):
        return
    if not ecfg.get("smtp_host") or not ecfg.get("to_addrs"):
        dbg("Email enabled but SMTP host / recipients not configured")
        return
    try:
        msg           = MIMEMultipart("alternative")
        msg["Subject"] = f"[{APP_NAME}] {threat_label(score)[0]} Alert — {alert_obj.get('domain', '')}"
        msg["From"]   = ecfg.get("from_addr") or f"{APP_NAME.lower()}@localhost"
        msg["To"]     = ", ".join(ecfg.get("to_addrs", []))

        text_body = (
            f"{APP_NAME} Alert\n"
            f"{'='*40}\n"
            f"Domain    : {alert_obj.get('domain')}\n"
            f"Label     : {alert_obj.get('label')}\n"
            f"Score     : {score}/100  ({threat_label(score)[0]})\n"
            f"Issuer    : {alert_obj.get('issuer', '')}\n"
            f"Not Before: {alert_obj.get('not_before', '')}\n"
            f"Source    : {alert_obj.get('source', '')}\n"
            f"URL       : {alert_obj.get('entry_url', 'N/A')}\n"
        )
        msg.attach(MIMEText(text_body, "plain"))

        # Verified TLS: STARTTLS on 587/25, implicit TLS on 465.
        ctx  = _tls_context()
        port = int(ecfg.get("smtp_port", 587))
        if port == 465:
            smtp = smtplib.SMTP_SSL(ecfg["smtp_host"], port, timeout=15, context=ctx)
        else:
            smtp = smtplib.SMTP(ecfg["smtp_host"], port, timeout=15)
        with smtp as s:
            if port != 465 and ecfg.get("use_tls"):
                s.starttls(context=ctx)
            if ecfg.get("username"):
                if port != 465 and not ecfg.get("use_tls"):
                    raise RuntimeError("refusing to send SMTP password without TLS")
                s.login(ecfg["username"], ecfg.get("password", ""))
            s.send_message(msg)
    except Exception as e:
        dbg(f"Email notification failed: {e}")


_notify_threads: List[threading.Thread] = []


def _tls_context() -> ssl.SSLContext:
    """Verifying TLS context; prefers certifi's CA bundle when available
    (needed inside the frozen binary, where system CA paths may differ)."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def fire_notifications(alert_obj: Dict):
    """Desktop + webhook + email — only for suspicious certs at or above the
    configured notification threshold (legitimate certs never notify)."""
    score    = alert_obj.get("threat_score", 0)
    if not alert_obj.get("suspicious") or score < int(core._cfg.get("notify_min_score", 40)):
        return
    t_lbl, _ = threat_label(score)
    urgency  = "critical" if score >= 70 else ("normal" if score >= 40 else "low")
    notify_desktop(
        f"{APP_NAME} — {t_lbl}",
        f"{alert_obj.get('domain', '')} | {alert_obj.get('label', '')}",
        urgency,
    )
    # Webhook and email in background to avoid blocking scan
    for fn in (notify_webhook, notify_email):
        try:
            t = threading.Thread(target=fn, args=(alert_obj,), daemon=True)
            t.start()
            _notify_threads.append(t)
        except Exception:
            pass


def wait_notifications(timeout: float = 20.0):
    """Give in-flight webhook/email sends a bounded chance to finish
    (otherwise a CLI run could exit and kill them mid-send)."""
    deadline = time.monotonic() + timeout
    while _notify_threads:
        t = _notify_threads.pop()
        t.join(max(0.0, deadline - time.monotonic()))
