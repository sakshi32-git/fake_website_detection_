"""
XGBoost Phishing Model Loader and Prediction Service.

Label convention (LegitPhish dataset, confirmed empirically):
  model.predict() == 0  → Phishing
  model.predict() == 1  → Legitimate
"""

import json
import logging
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

from backend.services.url_feature_extractor import extract_features, FEATURE_COLUMNS

logger = logging.getLogger(__name__)

# Silence joblib XGBoost version-mismatch pickle warning (cosmetic only)
warnings.filterwarnings("ignore", category=UserWarning, module="xgboost")

_MODEL_DIR = Path(__file__).resolve().parent.parent  # backend/
_MODEL_PATH = _MODEL_DIR / "xgboost_phishing_model.joblib"
_META_PATH = _MODEL_DIR / "model_metadata.json"

# LegitPhish dataset label semantics (empirically verified)
LABEL_MAP = {0: "Phishing", 1: "Legitimate"}
PHISHING_CLASS = 0
LEGIT_CLASS = 1


class PhishingPredictor:
    """
    Singleton wrapper around the trained XGBoost classifier.
    Loads once on first call; reused for all subsequent requests.
    """

    _instance: Optional["PhishingPredictor"] = None

    def __init__(self) -> None:
        logger.info("Loading XGBoost phishing model from %s", _MODEL_PATH)
        self.model = joblib.load(_MODEL_PATH)
        self.feature_columns: List[str] = FEATURE_COLUMNS

        # Load metadata for reference / reporting
        if _META_PATH.exists():
            with open(_META_PATH, "r", encoding="utf-8") as f:
                self.metadata: Dict[str, Any] = json.load(f)
        else:
            self.metadata = {}

        # Sanity-check feature count
        if self.model.n_features_in_ != len(self.feature_columns):
            raise ValueError(
                f"Model expects {self.model.n_features_in_} features; "
                f"extractor provides {len(self.feature_columns)}."
            )

        logger.info(
            "XGBoost model loaded. n_features=%d, classes=%s",
            self.model.n_features_in_,
            self.model.classes_,
        )

    @classmethod
    def get_instance(cls) -> "PhishingPredictor":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def predict(self, url: str) -> Dict[str, Any]:
        """
        Run the full prediction pipeline for one URL.

        Returns a dict with:
          url              – sanitised input
          label            – "Legitimate" or "Phishing"
          is_phishing      – bool
          confidence       – float [0, 1] confidence in the returned label
          phishing_prob    – float probability of class 0 (Phishing)
          legit_prob       – float probability of class 1 (Legitimate)
          risk_level       – "Low" | "Medium" | "High" | "Critical"
          features_used    – dict of extracted feature values (for transparency)
          model_accuracy   – reported test accuracy from metadata
        """
        try:
            features = extract_features(url)
        except Exception as exc:
            raise ValueError(f"Feature extraction failed: {exc}") from exc

        arr = np.array([features], dtype=float)
        raw_pred: int = int(self.model.predict(arr)[0])
        proba: np.ndarray = self.model.predict_proba(arr)[0]

        phishing_prob: float = float(proba[PHISHING_CLASS])
        legit_prob: float = float(proba[LEGIT_CLASS])

        is_phishing: bool = raw_pred == PHISHING_CLASS
        label: str = LABEL_MAP[raw_pred]
        confidence: float = phishing_prob if is_phishing else legit_prob

        # Risk level based on phishing probability
        if phishing_prob >= 0.90:
            risk_level = "Critical"
        elif phishing_prob >= 0.70:
            risk_level = "High"
        elif phishing_prob >= 0.40:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        from backend.services.url_feature_extractor import feature_dict
        features_map = feature_dict(url)

        return {
            "url": url,
            "label": label,
            "is_phishing": is_phishing,
            "confidence": round(confidence, 4),
            "phishing_prob": round(phishing_prob, 4),
            "legit_prob": round(legit_prob, 4),
            "risk_level": risk_level,
            "features_used": {k: (round(v, 4) if isinstance(v, float) else v) for k, v in features_map.items()},
            "model_accuracy": self.metadata.get("evaluation", {}).get("accuracy", None),
        }

