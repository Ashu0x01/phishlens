"""Inspect an email locally, without loading external content."""
from __future__ import annotations

import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
import ipaddress

MAX_BYTES = 20 * 1024 * 1024
MAX_URLS = 200
URL_RE = re.compile(r'https?://[^\s<>"\']+', re.I)
RISKY_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".lnk", ".hta", ".iso"}

def clean(value: str) -> str:
    return "".join(c if c.isprintable() else " " for c in value)[:2048]

def domain(address: str) -> str:
    return address.rpartition("@")[2].lower().rstrip(".") if "@" in address else ""

def addresses(message, key):
    return [clean(a) for _, a in getaddresses([str(v) for v in message.get_all(key, [])]) if a]

def defang(url: str) -> str:
    return clean(re.sub(r"^http(s?)://", lambda m: "hxxp" + m.group(1).lower() + "://", url, flags=re.I).replace(".", "[.]"))

class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.urls = []
    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key in {"href", "src", "action"} and value and value.lower().startswith(("http://", "https://")):
                if len(self.urls) < MAX_URLS:
                    self.urls.append(value)

def analyze(path: Path) -> dict:
    with path.open("rb") as file:
        raw = file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("email exceeds 20 MiB limit")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    findings, urls, attachments = [], [], []
    def flag(code, weight, detail):
        if not any(f["code"] == code for f in findings):
            findings.append({"code": code, "weight": weight, "detail": detail})
    sender, reply = addresses(message, "From"), addresses(message, "Reply-To")
    if not sender:
        flag("missing_sender", 15, "No parsed From address.")
    if reply and sender and {domain(a) for a in sender} != {domain(a) for a in reply}:
        flag("reply_domain_mismatch", 20, "From and Reply-To domains differ; legitimate forwarding or services may also do this.")
    auth = [clean(str(v)) for v in message.get_all("Authentication-Results", [])]
    reported = {k: sorted({v.lower() for h in auth for v in re.findall(rf"\b{k}\s*=\s*([a-z]+)", h, re.I)}) for k in ("spf", "dkim", "dmarc")}
    for key, weight in (("spf", 10), ("dkim", 10), ("dmarc", 20)):
        if "fail" in reported[key]:
            flag(f"{key}_reported_fail", weight, f"Header reports {key.upper()} failure; not independently verified.")
    if not auth:
        flag("authentication_unknown", 5, "Authentication-Results is missing; authenticity is unknown.")
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            name = clean(filename or "(unnamed)")
            attachments.append({"name": name, "content_type": part.get_content_type()})
            if Path(name.lower()).suffix in RISKY_EXTENSIONS:
                flag("executable_attachment", 30, "An attachment filename has an executable or script extension.")
            continue
        if part.get_content_type() not in {"text/plain", "text/html"}:
            continue
        data = part.get_payload(decode=True) or b""
        try:
            body = data.decode(part.get_content_charset() or "utf-8", errors="replace")
        except LookupError:
            body = data.decode("utf-8", errors="replace")
        candidates = URL_RE.findall(body)
        if part.get_content_type() == "text/html":
            parser = Links()
            parser.feed(body)
            candidates += parser.urls
        for url in candidates:
            url = url.rstrip(".,);")
            if len(urls) < MAX_URLS and len(url) <= 2048 and url not in urls:
                urls.append(url)
    results = []
    for url in urls:
        try:
            parsed = urlsplit(url)
            host = parsed.hostname or ""
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            if is_ip:
                flag("ip_literal_url", 15, "A link uses an IP literal rather than a DNS hostname.")
            if parsed.username or parsed.password:
                flag("url_userinfo", 20, "A link contains user-info before the destination host.")
            if parsed.scheme.lower() == "http":
                flag("cleartext_link", 5, "At least one link uses cleartext HTTP.")
            results.append({"url": defang(url), "host": clean(host).replace(".", "[.]")})
        except ValueError:
            flag("malformed_url", 5, "A link could not be parsed.")
    score = min(100, sum(f["weight"] for f in findings))
    return {"subject": clean(str(message.get("Subject", ""))), "from": sender, "reply_to": reply,
            "reported_authentication": reported, "authentication_note": "Headers are untrusted claims, not verified authentication.",
            "attachments": attachments, "urls": results, "findings": findings, "risk_score": score,
            "risk": "high" if score >= 60 else "medium" if score >= 25 else "low",
            "note": "Heuristic triage only; no verdict and no network requests."}
