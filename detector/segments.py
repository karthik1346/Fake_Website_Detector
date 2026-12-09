"""segment_url — split a URL into display tokens with suspicious-fragment labels.

Used only by the result page's URL hero. Returns a list of dicts:
    {"text": str, "suspicious": bool, "label": str}
"""
import ipaddress
import re
from urllib.parse import urlparse

from . import config

_IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def _is_ip(host: str) -> bool:
    h = host.strip("[]")
    if _IPV4_RE.match(h):
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _keywords_in(text: str) -> list[str]:
    low = text.lower()
    return [k for k in config.SUSPICIOUS_KEYWORDS if k in low]


def _tok(text, label=""):
    return {"text": text, "suspicious": bool(label), "label": label}


def segment_url(url: str) -> list[dict]:
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    p = urlparse(url)
    out = []

    # scheme
    out.append(_tok(f"{p.scheme}://", "" if p.scheme.lower() == "https" else "no HTTPS"))

    # userinfo@ (the '@' trick)
    netloc = p.netloc
    if "@" in netloc:
        userinfo, netloc = netloc.rsplit("@", 1)
        out.append(_tok(userinfo + "@", "'@' redirect"))

    # host (+ optional port)
    host, port = (netloc.rsplit(":", 1) + [""])[:2] if re.search(r":\d+$", netloc) else (netloc, "")
    host_l = host.lower()
    bare = host_l[4:] if host_l.startswith("www.") else host_l

    if _is_ip(host_l):
        out.append(_tok(host, "raw IP address"))
    elif bare in config.SHORTENERS:
        out.append(_tok(host, "URL shortener"))
    else:
        labels = host.split(".")
        n = len(labels)
        sub_count = max(0, n - 2 - (1 if labels[0].lower() == "www" else 0))
        for i, lab in enumerate(labels):
            reasons = []
            if "-" in lab:
                reasons.append("hyphen")
            if _keywords_in(lab):
                reasons.append("keyword")
            if "https" in lab.lower():
                reasons.append("fake https")
            if i == 0 and lab.lower() != "www" and sub_count > config.EXCESSIVE_SUBDOMAIN_LEVELS:
                reasons.append("many sub-domains")
            out.append(_tok(lab, " and ".join(reasons)))
            if i < n - 1:
                out.append(_tok("."))
    if port:
        out.append(_tok(":" + port))

    # path — one token per segment, keep the leading slash
    path = p.path or ""
    if path and path != "/":
        for seg in re.findall(r"/+[^/]*", path):
            reasons = []
            if seg.startswith("//"):
                reasons.append("redirect")
            if _keywords_in(seg):
                reasons.append("keyword")
            out.append(_tok(seg, " and ".join(reasons)))
    elif path == "/":
        out.append(_tok("/"))

    # query and fragment
    if p.query:
        out.append(_tok("?" + p.query, "keyword" if _keywords_in(p.query) else ""))
    if p.fragment:
        out.append(_tok("#" + p.fragment))

    return out
