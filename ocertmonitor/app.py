from __future__ import annotations

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    REQUESTS_OK = True
except ImportError:
    requests = HTTPAdapter = Retry = None
    REQUESTS_OK = False
