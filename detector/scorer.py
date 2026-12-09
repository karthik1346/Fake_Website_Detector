"""HybridScorer — fuses ML risk and rule score into one verdict.

    Risk Score = (ML Risk × ML_WEIGHT) + (Rule Score × RULE_WEIGHT)

Override thresholds force a minimum score when strong indicator
combinations are present, so a confident-but-wrong model prediction
cannot mask a well-known attack pattern.
"""
from dataclasses import dataclass, field, asdict

from . import config


@dataclass
class AnalysisResult:
    url: str
    risk_score: float
    verdict: str
    is_phishing: bool
    ml_risk: float
    rule_score: float
    warnings: list[str] = field(default_factory=list)
    overrides_applied: list[str] = field(default_factory=list)
    feature_vector: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class HybridScorer:
    ML_WEIGHT = config.ML_WEIGHT
    RULE_WEIGHT = config.RULE_WEIGHT
    THRESHOLD = config.PHISHING_THRESHOLD

    def weighted(self, ml_risk: float, rule_score: float) -> float:
        return self.ML_WEIGHT * ml_risk + self.RULE_WEIGHT * rule_score

    def apply_overrides(self, score: float, flags: dict) -> tuple[float, list[str]]:
        applied = []
        if flags.get("ip_host") and flags.get("suspicious_keyword"):
            floor = config.OVERRIDES["ip_host_and_keyword"]
            if score < floor:
                score, applied = floor, applied + ["IP address host + suspicious keyword"]
        if flags.get("at_symbol"):
            floor = config.OVERRIDES["at_symbol"]
            if score < floor:
                score, applied = floor, applied + ["'@' symbol in URL"]
        if flags.get("hyphen_domain") and flags.get("suspicious_keyword"):
            floor = config.OVERRIDES["hyphen_and_keyword"]
            if score < floor:
                score, applied = floor, applied + ["Hyphenated domain + suspicious keyword"]
        if flags.get("url_shortener") and flags.get("suspicious_keyword"):
            floor = config.OVERRIDES["shortener_and_keyword"]
            if score < floor:
                score, applied = floor, applied + ["URL shortener + suspicious keyword"]
        return score, applied

    def classify(self, score: float) -> str:
        return config.VERDICT_PHISHING if score >= self.THRESHOLD else config.VERDICT_LEGIT

    def compute(self, url: str, ml_risk: float, rule_score: float,
                warnings: list[str], flags: dict,
                feature_vector: dict | None = None) -> AnalysisResult:
        score = self.weighted(ml_risk, rule_score)
        score, applied = self.apply_overrides(score, flags)
        score = round(min(max(score, 0.0), 100.0), 2)
        verdict = self.classify(score)
        return AnalysisResult(
            url=url, risk_score=score, verdict=verdict,
            is_phishing=score >= self.THRESHOLD,
            ml_risk=round(ml_risk, 2), rule_score=round(rule_score, 2),
            warnings=list(warnings), overrides_applied=applied,
            feature_vector=feature_vector or {},
        )
