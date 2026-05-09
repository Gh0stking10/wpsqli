"""HTTP session factory with sane defaults for security testing."""
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) "
    "Gecko/20100101 Firefox/124.0 wpsqli/0.1"
)


def build_session(proxy=None, cookie=None, user_agent=None, timeout=15):
    s = requests.Session()
    s.headers.update({"User-Agent": user_agent or DEFAULT_UA})
    if cookie:
        s.headers["Cookie"] = cookie
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    s.verify = False  # research targets often use self-signed certs

    retry = Retry(total=2, backoff_factor=0.3, status_forcelist=[502, 503, 504])
    adapter = HTTPAdapter(max_retries=retry, pool_connections=20, pool_maxsize=20)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    s.request_timeout = timeout
    return s
