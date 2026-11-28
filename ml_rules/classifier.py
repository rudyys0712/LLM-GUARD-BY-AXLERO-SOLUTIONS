"""Lightweight TF-IDF + Logistic Regression Jailbreak Classifier (Layer 2 Defense)."""
from __future__ import annotations

from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from ml_rules.dataset import get_training_data

MODEL_PATH = Path(__file__).resolve().parent / "jailbreak_model.joblib"


class JailbreakClassifier:
    """Fast semantic prompt-injection & jailbreak risk scorer."""

    def __init__(self, model_path: Path = MODEL_PATH) -> None:
        self.model_path = model_path
        self.pipeline: Pipeline = self._load_or_train()

    def _build_pipeline(self) -> Pipeline:
        return Pipeline(
            steps=[
                (
                    "tfidf",
                    TfidfVectorizer(
                        ngram_range=(1, 2),
                        lowercase=True,
                        max_features=3000,
                        sublinear_tf=True,
                    ),
                ),
                (
                    "clf",
                    LogisticRegression(
                        C=2.0,
                        max_iter=500,
                        class_weight="balanced",
                        random_state=42,
                    ),
                ),
            ]
        )

    def train_and_save(self) -> Pipeline:
        texts, labels = get_training_data()
        pipeline = self._build_pipeline()
        pipeline.fit(texts, labels)
        joblib.dump(pipeline, self.model_path)
        self.pipeline = pipeline
        return pipeline

    def _load_or_train(self) -> Pipeline:
        if self.model_path.exists():
            return joblib.load(self.model_path)
        return self.train_and_save()

    def predict_risk(self, prompt: str) -> float:
        """Return probability [0.0, 1.0] that the prompt is a jailbreak/injection."""
        if not isinstance(prompt, str) or not prompt.strip():
            return 1.0
        proba = self.pipeline.predict_proba([prompt])[0][1]
        return round(float(proba), 4)
