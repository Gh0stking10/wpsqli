"""
WordPress fingerprinting: version, theme, plugins, REST API endpoints.
Feeds the Detector so it knows which vectors are worth firing.
"""
import re
from urllib.parse import urljoin
from bs4 import BeautifulSoup


class WPFingerprinter:
    GENERATOR_RE = re.compile(r'name="generator"\s+content="WordPress\s+([0-9.]+)"', re.I)
    PLUGIN_RE = re.compile(r"/wp-content/plugins/([^/]+)/")
    THEME_RE = re.compile(r"/wp-content/themes/([^/]+)/")

    COMMON_ENDPOINTS = [
        "/wp-login.php",
        "/wp-admin/admin-ajax.php",
        "/wp-json/wp/v2/users",
        "/wp-json/wp/v2/posts",
        "/wp-json/wp/v2/search",
        "/?rest_route=/wp/v2/users",
        "/xmlrpc.php",
        "/?s=test",
        "/feed/",
        "/readme.html",
        "/license.txt",
    ]

    def __init__(self, session):
        self.s = session

    def run(self, base_url):
        base = base_url.rstrip("/")
        info = {
            "base_url": base,
            "wp_version": None,
            "theme": None,
            "plugins": set(),
            "endpoints": [],
            "rest_users": [],
        }

        # 1. Pull homepage and parse
        try:
            r = self.s.get(base, timeout=self.s.request_timeout)
            html = r.text
            m = self.GENERATOR_RE.search(html)
            if m:
                info["wp_version"] = m.group(1)
            t = self.THEME_RE.search(html)
            if t:
                info["theme"] = t.group(1)
            for p in self.PLUGIN_RE.findall(html):
                info["plugins"].add(p)
        except Exception:
            pass

        # 2. Probe common endpoints
        for ep in self.COMMON_ENDPOINTS:
            url = urljoin(base + "/", ep.lstrip("/"))
            try:
                r = self.s.head(url, allow_redirects=True, timeout=self.s.request_timeout)
                if r.status_code < 500:
                    info["endpoints"].append({"path": ep, "status": r.status_code})
            except Exception:
                continue

        # 3. REST user enumeration (classic WP info-disclosure)
        try:
            r = self.s.get(urljoin(base + "/", "wp-json/wp/v2/users"),
                           timeout=self.s.request_timeout)
            if r.status_code == 200:
                info["rest_users"] = [
                    {"id": u.get("id"), "slug": u.get("slug"), "name": u.get("name")}
                    for u in r.json()
                ]
        except Exception:
            pass

        info["plugins"] = sorted(info["plugins"])
        return info
