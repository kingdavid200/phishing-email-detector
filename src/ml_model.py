"""ML model loading and inference."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import joblib
import numpy as np

MODEL_DIR = Path(__file__).parent.parent / "models"
MODEL_PATH = MODEL_DIR / "phishing_classifier.joblib"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.joblib"


@dataclass
class MLResult:
    phishing_probability: float
    legitimate_probability: float
    prediction: str
    confidence: float
    model_available: bool


def load_model() -> tuple[object, object] | tuple[None, None]:
    """Load saved model and vectorizer. Returns (None, None) if not found."""
    if MODEL_PATH.exists() and VECTORIZER_PATH.exists():
        model = joblib.load(MODEL_PATH)
        vectorizer = joblib.load(VECTORIZER_PATH)
        return model, vectorizer
    return None, None


def predict(text: str) -> MLResult:
    """Run phishing classification on cleaned text."""
    model, vectorizer = load_model()

    if model is None or vectorizer is None:
        return MLResult(
            phishing_probability=0.5,
            legitimate_probability=0.5,
            prediction="unknown",
            confidence=0.0,
            model_available=False,
        )

    try:
        vec = vectorizer.transform([text])
        proba = model.predict_proba(vec)[0]

        # Classes may be ordered [0=legit, 1=phish] or inverse depending on training
        classes = list(model.classes_)
        phish_idx = classes.index(1) if 1 in classes else 1
        legit_idx = 1 - phish_idx

        phish_prob = float(proba[phish_idx])
        legit_prob = float(proba[legit_idx])
        prediction = "phishing" if phish_prob > 0.5 else "legitimate"
        confidence = max(phish_prob, legit_prob)

        return MLResult(
            phishing_probability=round(phish_prob, 4),
            legitimate_probability=round(legit_prob, 4),
            prediction=prediction,
            confidence=round(confidence, 4),
            model_available=True,
        )
    except Exception as e:
        return MLResult(
            phishing_probability=0.5,
            legitimate_probability=0.5,
            prediction="error",
            confidence=0.0,
            model_available=False,
        )
