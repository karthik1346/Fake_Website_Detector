"""Real-Time Fake Website Detection — hybrid ML + rule-based URL analysis.

Public API:
    from detector import analyze_url
    result = analyze_url("http://paypal-secure-login.example.com/verify")
"""
from .features import FeatureExtractor
from .classifier import PhishingClassifier
from .rules import SecurityRuleEngine
from .scorer import HybridScorer, AnalysisResult

__all__ = ["FeatureExtractor", "PhishingClassifier", "SecurityRuleEngine",
           "HybridScorer", "AnalysisResult", "analyze_url"]

_classifier = None


def analyze_url(url: str) -> AnalysisResult:
    """Run the full pipeline on one URL and return an AnalysisResult."""
    global _classifier
    if _classifier is None:
        _classifier = PhishingClassifier()
    features = FeatureExtractor(url)
    ml_risk = _classifier.ml_risk(features.to_dataframe())
    rules = SecurityRuleEngine(features.normalized_url, features.parsed)
    rule_score, warnings, flags = rules.evaluate()
    return HybridScorer().compute(
        url=features.normalized_url, ml_risk=ml_risk, rule_score=rule_score,
        warnings=warnings, flags=flags, feature_vector=features.as_dict(),
    )
