"""FeatureExtractor — decomposes a URL into the 8 features used by the ML model.

Each feature is encoded following the UCI Phishing Websites dataset convention
(verified against the dataset itself):
     1 = legitimate indicator,  0 = suspicious,  -1 = phishing indicator
"""
import ipaddress
import re
from urllib.parse import urlparse, ParseResult

import pandas as pd

from . import config

_IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_HEX_IP_RE = re.compile(r"^0x[0-9a-f]{8}$", re.I)


class FeatureExtractor:
    """Compute URL/domain features for a single URL."""

    def __init__(self, url: str):
        self.raw_url = url.strip()
        self.normalized_url = self._normalize(self.raw_url)
        self.parsed: ParseResult = urlparse(self.normalized_url)
        self.host = (self.parsed.hostname or "").lower()

    # ------------------------------------------------------------ helpers
    @staticmethod
    def _normalize(url: str) -> str:
        """Add a scheme if missing so urlparse fills hostname correctly."""
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
            url = "http://" + url
        return url

    def _domain_without_www(self) -> str:
        return self.host[4:] if self.host.startswith("www.") else self.host

    # ------------------------------------------------------------ features
    def having_ip_address(self) -> int:
        """1 if the host is a raw IP (dotted, hex or IPv6), else -1."""
        h = self.host.strip("[]")
        if _IPV4_RE.match(h) or _HEX_IP_RE.match(h):
            return -1
        try:
            ipaddress.ip_address(h)
            return -1
        except ValueError:
            return 1

    def url_length(self) -> int:
        n = len(self.normalized_url)
        if n < config.URL_LEN_LEGIT_MAX:
            return 1
        if n <= config.URL_LEN_SUSPICIOUS_MAX:
            return 0
        return -1

    def shortening_service(self) -> int:
        return -1 if self._domain_without_www() in config.SHORTENERS else 1

    def having_at_symbol(self) -> int:
        return -1 if "@" in self.normalized_url else 1

    def double_slash_redirecting(self) -> int:
        """-1 if '//' appears after the scheme (position > 7), else 1."""
        idx = self.normalized_url.rfind("//")
        return -1 if idx > 7 else 1

    def prefix_suffix(self) -> int:
        return -1 if "-" in self.host else 1

    def having_sub_domain(self) -> int:
        """Count dots in the domain, ignoring 'www.' and a known two-part
        public suffix such as .ac.in or .co.uk (UCI methodology).
        <=1 dot -> 1 (legit), 2 dots -> 0 (suspicious), >2 -> -1 (phishing)."""
        if self.having_ip_address() == -1:
            return -1
        domain = self._domain_without_www()
        for suffix in config.TWO_PART_SUFFIXES:
            if domain.endswith("." + suffix):
                domain = domain[: -len(suffix) - 1] + ".x"   # collapse suffix to one label
                break
        dots = domain.count(".")
        if dots <= 1:
            return 1
        if dots == 2:
            return 0
        return -1

    def https_token(self) -> int:
        """-1 if 'https' is used as a token inside the host (e.g. https-paypal.com)
        or the connection is not HTTPS, else 1."""
        if "https" in self.host:
            return -1
        if self.parsed.scheme.lower() != "https":
            return -1
        return 1

    # ------------------------------------------------------------ output
    def as_dict(self) -> dict:
        return {
            "having_IP_Address": self.having_ip_address(),
            "URL_Length": self.url_length(),
            "Shortining_Service": self.shortening_service(),
            "having_At_Symbol": self.having_at_symbol(),
            "double_slash_redirecting": self.double_slash_redirecting(),
            "Prefix_Suffix": self.prefix_suffix(),
            "having_Sub_Domain": self.having_sub_domain(),
            "HTTPS_token": self.https_token(),
        }

    def to_dataframe(self) -> pd.DataFrame:
        d = self.as_dict()
        return pd.DataFrame([[d[c] for c in config.FEATURE_COLUMNS]],
                            columns=config.FEATURE_COLUMNS)
