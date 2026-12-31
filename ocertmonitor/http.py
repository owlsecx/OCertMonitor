from __future__ import annotations

from . import core

import random
import threading
import time
from typing import Any, Dict, Optional, Tuple

from .app import REQUESTS_OK
if REQUESTS_OK:
    from .app import HTTPAdapter, Retry, requests
from .core import APP_NAME, VERSION, WEBSITE

_UA = f"{APP_NAME}/{VERSION} (+https://{WEBSITE})"


class HttpClient:
    def __init__(
        self,
        timeout:    float = 15.0,
        retries:    int   = 3,
        backoff:    float = 1.5,
        rate_limit: float = 0.3,
        proxy:      str   = "",
    ):
        self.timeout    = timeout
        self.retries    = retries
        self.backoff    = backoff
        self.rate_limit = rate_limit
        self._last      = 0.0
        self._lock      = threading.Lock()
        self._sess: Optional[requests.Session] = None

        if REQUESTS_OK:
            self._sess = requests.Session()
            # Mount retry adapter
            adapter = HTTPAdapter(
                max_retries=Retry(
                    total=retries,
                    backoff_factor=backoff,
                    status_forcelist=[429, 500, 502, 503, 504],
                    allowed_methods=["GET"],
                    raise_on_status=False,
                )
            )
            self._sess.mount("https://", adapter)
            self._sess.mount("http://",  adapter)
            if proxy:
                self._sess.proxies = {"http": proxy, "https": proxy}

    def _throttle(self):
        """Enforce per-request rate limiting with small random jitter."""
        if self.rate_limit <= 0:
            return
        with self._lock:
            elapsed = time.monotonic() - self._last
            gap     = self.rate_limit + random.uniform(0, self.rate_limit * 0.2)
            if elapsed < gap:
                time.sleep(gap - elapsed)
            self._last = time.monotonic()

    def get(self, url: str, headers: Optional[Dict] = None) -> Tuple[Optional[requests.Response], Optional[str]]:
        if not self._sess:
            return None, "requests library not installed"
        h = {"User-Agent": _UA}
        if headers:
            h.update(headers)
        self._throttle()
        try:
            resp = self._sess.get(url, headers=h, timeout=self.timeout)
            return resp, None
        except requests.exceptions.SSLError as e:
            return None, f"SSL error: {e}"
        except requests.exceptions.ConnectionError as e:
            return None, f"Connection error: {e}"
        except requests.exceptions.Timeout:
            return None, f"Timeout after {self.timeout}s"
        except Exception as e:
            return None, str(e)

    def get_json(self, url: str, headers: Optional[Dict] = None) -> Tuple[Any, Optional[str]]:
        resp, err_msg = self.get(url, headers)
        if err_msg:
            return None, err_msg
        if resp is None:
            return None, "no response"
        if resp.status_code == 429:
            return None, "Rate limited (429)"
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}"
        try:
            return resp.json(), None
        except Exception as e:
            return None, f"JSON decode: {e}"

    def close(self):
        try:
            if self._sess:
                self._sess.close()
        except Exception:
            pass
