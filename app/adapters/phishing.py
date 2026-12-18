import re

from app.adapters.base import NormalizedAlert, clean_ip, clip, defang, parse_time, require
from app.models.enums import AlertSource

DOMAIN = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,24}$", re.IGNORECASE)


def parse(payload):
    require(payload, "received", "from", "to", "subject")
    when = parse_time(payload["received"], "received")
    warnings, indicators = [], []
    sender = str(payload["from"]).strip().lower()
    domain = sender.rsplit("@", 1)[-1] if "@" in sender else ""
    if DOMAIN.match(domain):
        indicators.append(defang(domain))
    else:
        warnings.append("sender address has no valid domain")
    urls = payload.get("urls") or []
    if not isinstance(urls, list):
        warnings.append("urls was not a list and was ignored")
        urls = []
    indicators += [defang(clip(u, 200)) for u in urls[:20]]
    recipient = payload["to"]
    if isinstance(recipient, list):
        recipient = ", ".join(str(r) for r in recipient[:5])
    auth = payload.get("auth_results") or {}
    auth_text = ", ".join(f"{k.upper()}={clip(auth[k], 20)}" for k in ("spf", "dkim", "dmarc") if auth.get(k))
    description = f"From {clip(sender, 120)}; subject: {clip(payload['subject'], 150)}"
    if auth_text:
        description += f"; {auth_text}"
    return NormalizedAlert(
        source=AlertSource.PHISHING, title=clip("Reported email: " + str(payload["subject"]), 200),
        description=clip(description, 500), detected_at=when, affected_user=clip(recipient, 128),
        source_ip=clean_ip(payload.get("sending_ip"), warnings, "sending_ip"),
        indicators=indicators, warnings=warnings)
