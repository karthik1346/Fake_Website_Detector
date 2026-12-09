"""Unit tests for SecurityRuleEngine and HybridScorer."""
from urllib.parse import urlparse

from detector.rules import SecurityRuleEngine
from detector.scorer import HybridScorer
from detector import config


def run(url):
    return SecurityRuleEngine(url, urlparse(url)).evaluate()


def test_clean_https_url_triggers_nothing():
    score, warnings, flags = run("https://www.vit.ac.in/")
    assert score == 0 and warnings == [] and not any(flags.values())


def test_ip_host_and_keyword():
    score, warnings, flags = run("http://10.0.0.5/secure-login")
    assert flags["ip_host"] and flags["suspicious_keyword"] and flags["http_unencrypted"]
    assert score >= config.RULE_WEIGHTS["ip_host"] + config.RULE_WEIGHTS["http_unencrypted"]


def test_keyword_cap():
    score, _, _ = run("https://x.com/login/signin/verify/account/password")
    # 5 keywords × 10 would be 50, capped at 30
    assert score == config.MAX_KEYWORD_CONTRIBUTION


def test_excessive_subdomains():
    _, _, flags = run("https://a.b.c.d.example.com")
    assert flags["excessive_subdomains"]


def test_override_at_symbol_forces_floor():
    _, warnings, flags = run("http://google.com@evil.com")
    r = HybridScorer().compute("http://google.com@evil.com", ml_risk=5.0,
                               rule_score=25.0, warnings=warnings, flags=flags)
    assert r.risk_score >= config.OVERRIDES["at_symbol"]
    assert r.is_phishing and r.overrides_applied


def test_weighted_formula_without_overrides():
    r = HybridScorer().compute("https://x.com", ml_risk=40.0, rule_score=20.0,
                               warnings=[], flags={})
    assert r.risk_score == round(0.7 * 40 + 0.3 * 20, 2)
    assert not r.is_phishing


def test_threshold_boundary():
    r = HybridScorer().compute("https://x.com", ml_risk=50.0, rule_score=50.0,
                               warnings=[], flags={})
    assert r.is_phishing  # exactly 50 → phishing
