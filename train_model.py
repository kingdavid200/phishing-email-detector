#!/usr/bin/env python3
"""
Train the phishing email classifier.

Uses TF-IDF features with Logistic Regression. Saves model artifacts to models/.

Usage:
    python train_model.py                          # train on bundled sample data
    python train_model.py --data path/to/data.csv  # train on custom dataset
    python train_model.py --evaluate               # print full evaluation metrics

Dataset format (CSV): two columns — 'label' (0=legit, 1=phishing) and 'text'.
Kaggle datasets that work directly:
    - Phishing Email Detection (PromptCloud)
    - Spam/Ham Email Classification
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).parent
MODEL_DIR = ROOT / "models"
SAMPLE_DATA = ROOT / "data" / "samples" / "sample_emails.csv"

MODEL_PATH = MODEL_DIR / "phishing_classifier.joblib"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.joblib"
METRICS_PATH = MODEL_DIR / "training_metrics.txt"


def load_data(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path)
    if "label" not in df.columns or "text" not in df.columns:
        # Try common alternative column names
        for label_col in ("Label", "Class", "class", "Category", "spam"):
            for text_col in ("Text", "Email", "email", "Body", "message"):
                if label_col in df.columns and text_col in df.columns:
                    df = df.rename(columns={label_col: "label", text_col: "text"})
                    break

    if "label" not in df.columns or "text" not in df.columns:
        print(f"ERROR: CSV must have 'label' and 'text' columns. Found: {list(df.columns)}")
        sys.exit(1)

    df = df.dropna(subset=["label", "text"])
    df["text"] = df["text"].astype(str)
    df["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)
    return df


def preprocess(text: str) -> str:
    import re
    import string

    text = re.sub(r"<[^>]+>", " ", text)
    text = text.lower()
    text = re.sub(r"http\S+|www\.\S+", " url ", text)
    text = re.sub(r"\S+@\S+", " email ", text)
    text = re.sub(r"\d+", " num ", text)
    text = text.translate(str.maketrans(string.punctuation, " " * len(string.punctuation)))
    text = re.sub(r"\s+", " ", text).strip()
    return text


def train(data_path: Path, evaluate: bool = False) -> None:
    print(f"Loading data from {data_path}...")
    df = load_data(data_path)
    print(f"  {len(df)} samples | phishing: {df['label'].sum()} | legit: {(df['label'] == 0).sum()}")

    df["text"] = df["text"].apply(preprocess)

    X = df["text"].values
    y = df["label"].values

    test_size = 0.2 if len(df) >= 10 else 0.0

    if test_size > 0:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
    else:
        X_train, X_test, y_train, y_test = X, X, y, y

    print("Training TF-IDF + Logistic Regression pipeline...")
    vectorizer = TfidfVectorizer(
        max_features=20_000,
        ngram_range=(1, 2),
        sublinear_tf=True,
        min_df=1,
        strip_accents="unicode",
    )
    model = LogisticRegression(
        max_iter=1000,
        C=1.0,
        class_weight="balanced",
        random_state=42,
        solver="lbfgs",
    )

    X_train_vec = vectorizer.fit_transform(X_train)

    if evaluate and len(df) >= 10:
        pipeline = Pipeline([("tfidf", vectorizer), ("clf", model)])
        cv_scores = cross_val_score(pipeline, X, y, cv=min(5, len(df) // 2), scoring="f1")
        print(f"  Cross-validation F1: {cv_scores.mean():.3f} ± {cv_scores.std():.3f}")

    model.fit(X_train_vec, y_train)

    MODEL_DIR.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    print(f"  Model saved   → {MODEL_PATH}")
    print(f"  Vectorizer    → {VECTORIZER_PATH}")

    if test_size > 0:
        X_test_vec = vectorizer.transform(X_test)
        y_pred = model.predict(X_test_vec)

        accuracy = (y_pred == y_test).mean()
        precision = precision_score(y_test, y_pred, zero_division=0)
        recall = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)

        print(f"\nTest-set performance ({len(y_test)} samples):")
        print(f"  Accuracy : {accuracy:.3f}")
        print(f"  Precision: {precision:.3f}")
        print(f"  Recall   : {recall:.3f}")
        print(f"  F1 Score : {f1:.3f}")

        if evaluate:
            print("\nClassification Report:")
            print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))
            print("Confusion Matrix:")
            print(confusion_matrix(y_test, y_pred))

        metrics_text = (
            f"Training date: {pd.Timestamp.now()}\n"
            f"Data: {data_path}\n"
            f"Samples: {len(df)}\n"
            f"Accuracy: {accuracy:.4f}\n"
            f"Precision: {precision:.4f}\n"
            f"Recall: {recall:.4f}\n"
            f"F1 Score: {f1:.4f}\n"
        )
        METRICS_PATH.write_text(metrics_text)
        print(f"\nMetrics saved → {METRICS_PATH}")
    else:
        print("  (Dataset too small for a separate test split — trained on full data)")

    print("\nTraining complete.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train phishing email classifier")
    parser.add_argument("--data", type=Path, default=SAMPLE_DATA, help="Path to CSV dataset")
    parser.add_argument("--evaluate", action="store_true", help="Print detailed evaluation")
    args = parser.parse_args()

    if not args.data.exists():
        print(f"Dataset not found: {args.data}")
        print("Place a CSV with 'label' and 'text' columns at that path.")
        sys.exit(1)

    train(args.data, evaluate=args.evaluate)


if __name__ == "__main__":
    main()
