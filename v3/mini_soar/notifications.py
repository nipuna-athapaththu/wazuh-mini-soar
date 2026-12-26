"""Explicit opt-in Discord notification. No traffic is sent by default."""
import json
import os
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("redirect refused")


def notify_discord(incident):
    url = os.environ.get("SOAR_DISCORD_WEBHOOK", "")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc != "discord.com" or parts.query or parts.fragment or not re.fullmatch(
        r"/api/webhooks/[0-9]+/[A-Za-z0-9_-]+", parts.path
    ):
        raise ValueError("configure a valid HTTPS discord.com webhook in SOAR_DISCORD_WEBHOOK")
    content = (f"Mini-SOAR | {incident['state']} | Agent {incident['agent']} | "
               f"Source {incident['source']} | T1110 | Incident {incident['id']}")
    req = Request(url, data=json.dumps({"content": content, "allowed_mentions": {"parse": []}}).encode(),
                  headers={"Content-Type": "application/json", "User-Agent": "MiniSOAR-Lab/3"}, method="POST")
    try:
        with build_opener(NoRedirect()).open(req, timeout=10) as r:
            if not 200 <= r.status < 300:
                raise RuntimeError("notification failed")
    except Exception:
        raise ValueError("Discord notification failed; check configuration without logging the webhook") from None
