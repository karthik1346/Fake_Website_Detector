"""SecurityRuleEngine — deterministic checks that complement the ML model.

Each triggered rule adds a fixed contribution (config.RULE_WEIGHTS) to the
rule score and emits a plain-language warning shown to the user.
"""
import ipaddress
import re
from urllib.parse import ParseResult

from . import config

_IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


class SecurityRuleEngine:
    def __init__(self, url: str, parsed: ParseResult):
        self.url = url
        self.parsed = parsed
        self.host = (parsed.hostname or "").lower()
        self.warnings: list[str] = []
        self.flags: dict[str, bool] = {
            "ip_host": False,
            "at_symbol": False,
            "hyphen_domain": False,
            "excessive_subdomains": False,
            "http_unencrypted": False,
            "url_shortener": False,
            "double_slash_redirect": False,
            "suspicious_keyword": False,
        }
        self.matched_keywords: list[str] = []

    # ------------------------------------------------------------ rules
    def check_ip_host(self) -> int:
        h = self.host.strip("[]")
        is_ip = bool(_IPV4_RE.match(h))
        if not is_ip:
            try:
                ipaddress.ip_address(h)
                is_ip = True
            except ValueError:
                pass
        if is_ip:
            self.flags["ip_host"] = True
            self.warnings.append(
                "The website address is a raw IP address instead of a domain name — "
                "legitimate services almost never do this.")
            return config.RULE_WEIGHTS["ip_host"]
        return 0

    def check_at_symbol(self) -> int:
        if "@" in self.url:
            self.flags["at_symbol"] = True
            self.warnings.append(
                "The URL contains an '@' symbol — browsers ignore everything before it, "
                "so the real destination may be hidden.")
            return config.RULE_WEIGHTS["at_symbol"]
        return 0

    def check_hyphen(self) -> int:
        if "-" in self.host:
            self.flags["hyphen_domain"] = True
            self.warnings.append(
                "The domain name contains a hyphen — a common trick to imitate a brand "
                "(e.g. secure-bank-login.com).")
            return config.RULE_WEIGHTS["hyphen_domain"]
        return 0

    def check_subdomains(self) -> int:
        if self.flags["ip_host"]:
            return 0
        domain = self.host[4:] if self.host.startswith("www.") else self.host
        levels = domain.count(".") - 1  # dots beyond the registered domain
        if levels > config.EXCESSIVE_SUBDOMAIN_LEVELS:
            self.flags["excessive_subdomains"] = True
            self.warnings.append(
                f"The address has {levels} nested sub-domains — attackers hide brand "
                "names inside long sub-domain chains.")
            return config.RULE_WEIGHTS["excessive_subdomains"]
        return 0

    def check_http(self) -> int:
        if self.parsed.scheme.lower() != "https":
            self.flags["http_unencrypted"] = True
            self.warnings.append(
                "The connection is not encrypted (HTTP instead of HTTPS) — data you "
                "enter can be intercepted.")
            return config.RULE_WEIGHTS["http_unencrypted"]
        return 0

    def check_shortener(self) -> int:
        domain = self.host[4:] if self.host.startswith("www.") else self.host
        if domain in config.SHORTENERS:
            self.flags["url_shortener"] = True
            self.warnings.append(
                "The address uses a URL-shortening service — the real destination is hidden "
                "until you click.")
            return config.RULE_WEIGHTS["url_shortener"]
        return 0

    def check_double_slash(self) -> int:
        if self.url.rfind("//") > 7:
            self.flags["double_slash_redirect"] = True
            self.warnings.append(
                "The address contains a second '//' after the domain — a pattern used to "
                "redirect to another site.")
            return config.RULE_WEIGHTS["double_slash_redirect"]
        return 0

    def scan_keywords(self) -> int:
        lowered = self.url.lower()
        self.matched_keywords = [k for k in config.SUSPICIOUS_KEYWORDS if k in lowered]
        if not self.matched_keywords:
            return 0
        self.flags["suspicious_keyword"] = True
        self.warnings.append(
            "Suspicious keyword(s) found in the URL: "
            + ", ".join(self.matched_keywords)
            + " — credential-harvesting pages often advertise their purpose.")
        score = config.RULE_WEIGHTS["suspicious_keyword"] * len(self.matched_keywords)
        return min(score, config.MAX_KEYWORD_CONTRIBUTION)

    # ------------------------------------------------------------ driver
    def evaluate(self) -> tuple[float, list[str], dict[str, bool]]:
        """Run all rules. Returns (rule_score 0-100, warnings, flags)."""
        total = 0
        total += self.check_ip_host()
        total += self.check_at_symbol()
        total += self.check_hyphen()
        total += self.check_subdomains()
        total += self.check_http()
        total += self.check_shortener()
        total += self.check_double_slash()
        total += self.scan_keywords()
        return float(min(total, 100)), self.warnings, self.flags

    def rule_score(self) -> float:
        return self.evaluate()[0]
