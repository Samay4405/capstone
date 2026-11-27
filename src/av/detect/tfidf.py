"""Baseline Detect model: TF-IDF + logistic regression. Hritvi's DeBERTa/stylometric model replaces this behind the same interface.
NOTE: reproduces the data-pipeline baseline; see docs for the era/generator caveats before quoting its numbers."""
from __future__ import annotations
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from .base import mask_text


class TfidfDetector:
    name = "tfidf-lr"

    def __init__(self):
        self.vec = TfidfVectorizer(min_df=2, max_features=40000, sublinear_tf=True, ngram_range=(1, 2))
        self.clf = LogisticRegression(max_iter=2000, class_weight="balanced")

    def fit(self, texts, labels):
        X = self.vec.fit_transform([mask_text(t) for t in texts])
        self.clf.fit(X, labels)
        return self

    def predict_proba(self, texts):
        return list(self.clf.predict_proba(self.vec.transform([mask_text(t) for t in texts]))[:, 1])

    def save(self, path):
        joblib.dump(self, path)

    @staticmethod
    def load(path):
        return joblib.load(path)
