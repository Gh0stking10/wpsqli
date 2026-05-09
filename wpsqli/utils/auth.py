"""
Authenticated session helper. Logs into WP normally and stashes the
auth cookie on the shared session — for testing endpoints behind login.
"""
from urllib.parse import urljoin
from bs4 import BeautifulSoup


class WPAuthenticator:
    def __init__(self, session):
        self.s = session

    def login(self, base, username, password):
        login_url = urljoin(base.rstrip("/") + "/", "wp-login.php")
        # GET to pick up any nonce/cookies
        try:
            self.s.get(login_url, timeout=self.s.request_timeout)
        except Exception:
            return False, "GET wp-login failed"

        data = {
            "log": username,
            "pwd": password,
            "wp-submit": "Log In",
            "redirect_to": urljoin(base.rstrip("/") + "/", "wp-admin/"),
            "testcookie": "1",
        }
        try:
            r = self.s.post(login_url, data=data, allow_redirects=True,
                            timeout=self.s.request_timeout)
        except Exception as e:
            return False, str(e)

        cookies = self.s.cookies.get_dict()
        logged_in = any(k.startswith("wordpress_logged_in_") for k in cookies)
        if logged_in:
            return True, {k: v for k, v in cookies.items() if "wordpress" in k}
        return False, "no wordpress_logged_in_ cookie set"

    def get_nonce(self, base, action):
        """Scrape an admin page for a wpnonce field tied to `action`."""
        url = urljoin(base.rstrip("/") + "/", f"wp-admin/admin.php?page={action}")
        try:
            r = self.s.get(url, timeout=self.s.request_timeout)
            soup = BeautifulSoup(r.text, "html.parser")
            nonce = soup.find("input", {"name": "_wpnonce"})
            return nonce.get("value") if nonce else None
        except Exception:
            return None
