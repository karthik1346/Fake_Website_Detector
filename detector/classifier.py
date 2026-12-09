"""PhishingClassifier — thin wrapper around the persisted scikit-learn model.

Label convention (set in train_model.py):
    class 0 = phishing,  class 1 = legitimate
The probability of class 0 is the ML risk.
"""
from pathlib import Path

import joblib
import pandas as pd

from . import config


class ModelNotFoundError(RuntimeError):
    pass


class PhishingClassifier:
    def __init__(self, model_path: Path | str = config.MODEL_PATH):
        self.model_path = Path(model_path)
        self.model = None

    def load(self) -> None:
        if not self.model_path.exists():
            raise ModelNotFoundError(
                f"Model not found at {self.model_path}. "
                "Run `python train_model.py --data <dataset>` first."
            )
        self.model = joblib.load(self.model_path)

    def predict_proba(self, df: pd.DataFrame) -> float:
        """Return P(phishing) in [0, 1] for a single-row feature DataFrame."""
        if self.model is None:
            self.load()
        proba = self.model.predict_proba(df[config.FEATURE_COLUMNS])[0]
        classes = list(self.model.classes_)
        return float(proba[classes.index(0)])

    def ml_risk(self, df: pd.DataFrame) -> float:
        """ML risk as a percentage (0-100)."""
        return round(self.predict_proba(df) * 100.0, 2)
