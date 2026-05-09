"""
Deeper enumeration: users (REST + author scan), plugins, themes, version brute.
Goes beyond the first-pass fingerprint.
"""
import re
from urllib.parse import urljoin


class Enumerator:
    AUTHOR_REDIRECT_RE = re.compile(r"/author/([^/?]+)")

    COMMON_PLUGINS = [
        "akismet", "elementor", "woocommerce", "yoast-seo", "contact-form-7",
        "wpforms-lite", "jetpack", "wordfence", "all-in-one-seo-pack",
        "duplicator", "updraftplus", "really-simple-ssl", "wp-super-cache",
        "wp-rocket", "litespeed-cache", "redirection", "classic-editor",
    ]

    COMMON_THEMES = [
        "twentytwentyfour", "twentytwentythree", "twentytwentytwo",
        "twentytwentyone", "twentytwenty", "astra", "oceanwp", "generatepress",
        "divi", "avada", "kadence", "neve", "hello-elementor",
    ]

    def __init__(self, session):
        self.s = session

    def users_rest(self, base):
        try:
            r = self.s.get(urljoin(base + "/", "wp-json/wp/v2/users?per_page=100"),
                           timeout=self.s.request_timeout)
            if r.status_code == 200:
                return [{"id": u.get("id"), "slug": u.get("slug"),
                         "name": u.get("name")} for u in r.json()]
        except Exception:
            pass
        return []

    def users_author_scan(self, base, max_id=20):
        """Hit /?author=N and follow redirect to /author/<slug>."""
        found = []
        for i in range(1, max_id + 1):
            try:
                r = self.s.get(f"{base.rstrip('/')}/?author={i}",
                               allow_redirects=False, timeout=self.s.request_timeout)
                loc = r.headers.get("Location", "")
                m = self.AUTHOR_REDIRECT_RE.search(loc)
                if m:
                    found.append({"id": i, "slug": m.group(1)})
            except Exception:
                continue
        return found

    def plugins(self, base):
        found = []
        for slug in self.COMMON_PLUGINS:
            url = urljoin(base + "/", f"wp-content/plugins/{slug}/readme.txt")
            try:
                r = self.s.get(url, timeout=self.s.request_timeout)
                if r.status_code == 200 and "stable" in r.text.lower():
                    ver = re.search(r"Stable tag:\s*([0-9.]+)", r.text)
                    found.append({"slug": slug,
                                  "version": ver.group(1) if ver else "unknown"})
            except Exception:
                continue
        return found

    def themes(self, base):
        found = []
        for slug in self.COMMON_THEMES:
            url = urljoin(base + "/", f"wp-content/themes/{slug}/style.css")
            try:
                r = self.s.get(url, timeout=self.s.request_timeout)
                if r.status_code == 200 and "Theme Name" in r.text:
                    ver = re.search(r"Version:\s*([0-9.]+)", r.text)
                    found.append({"slug": slug,
                                  "version": ver.group(1) if ver else "unknown"})
            except Exception:
                continue
        return found

    def run(self, base):
        return {
            "users_rest": self.users_rest(base),
            "users_author": self.users_author_scan(base),
            "plugins": self.plugins(base),
            "themes": self.themes(base),
        }
