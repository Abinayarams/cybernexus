import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from typing import Dict, Any, List
import joblib
import os
import structlog

logger = structlog.get_logger()

MODEL_DIR = os.path.join(os.path.dirname(__file__), "saved_models")
os.makedirs(MODEL_DIR, exist_ok=True)


class AnomalyDetector:
    def __init__(self):
        self.isolation_forest = IsolationForest(
            n_estimators=100,
            contamination=0.1,
            random_state=42,
            n_jobs=-1,
        )
        self.scaler = StandardScaler()
        self.is_fitted = False

    def extract_features(self, event: Dict[str, Any]) -> np.ndarray:
        features = [
            event.get("bytes_sent", 0),
            event.get("bytes_received", 0),
            event.get("packet_count", 0),
            event.get("duration_ms", 0),
            event.get("port", 0),
            event.get("failed_attempts", 0),
            event.get("unique_ips", 0),
            event.get("requests_per_minute", 0),
            1 if event.get("is_external_ip") else 0,
            1 if event.get("is_known_bad_ip") else 0,
            int(event.get("hour_of_day", 12)),
            1 if event.get("is_weekend") else 0,
        ]
        return np.array(features, dtype=float)

    def fit(self, events: List[Dict[str, Any]]) -> None:
        if not events:
            logger.warning("No events provided for training")
            return

        X = np.array([self.extract_features(e) for e in events])
        X_scaled = self.scaler.fit_transform(X)
        self.isolation_forest.fit(X_scaled)
        self.is_fitted = True
        logger.info("Anomaly detector trained", n_samples=len(events))

    def predict(self, event: Dict[str, Any]) -> Dict[str, Any]:
        features = self.extract_features(event).reshape(1, -1)

        if not self.is_fitted:
            return self._default_prediction(event)

        scaled = self.scaler.transform(features)
        prediction = self.isolation_forest.predict(scaled)[0]
        anomaly_score = self.isolation_forest.score_samples(scaled)[0]
        # Normalize score to 0-1 range (more positive = more anomalous)
        normalized_score = 1 / (1 + np.exp(anomaly_score))

        is_anomaly = prediction == -1
        confidence = normalized_score * 100

        severity = "low"
        if confidence > 90:
            severity = "critical"
        elif confidence > 75:
            severity = "high"
        elif confidence > 60:
            severity = "medium"

        return {
            "is_anomaly": is_anomaly,
            "anomaly_score": float(normalized_score),
            "confidence": float(confidence),
            "severity": severity,
            "model": "isolation_forest",
            "recommended_actions": self._get_recommendations(event, severity),
        }

    def _default_prediction(self, event: Dict) -> Dict:
        score = self._rule_based_score(event)
        is_anomaly = score > 60

        severity = "low"
        if score > 90:
            severity = "critical"
        elif score > 70:
            severity = "high"
        elif score > 50:
            severity = "medium"

        return {
            "is_anomaly": is_anomaly,
            "anomaly_score": score / 100,
            "confidence": float(score),
            "severity": severity,
            "model": "rule_based",
            "recommended_actions": self._get_recommendations(event, severity),
        }

    def _rule_based_score(self, event: Dict) -> float:
        score = 0.0
        if event.get("failed_attempts", 0) > 10:
            score += 30
        if event.get("requests_per_minute", 0) > 1000:
            score += 25
        if event.get("is_known_bad_ip"):
            score += 40
        if event.get("bytes_sent", 0) > 1_000_000:
            score += 15
        hour = event.get("hour_of_day", 12)
        if hour < 6 or hour > 22:
            score += 10
        return min(score, 100)

    def _get_recommendations(self, event: Dict, severity: str) -> List[str]:
        recommendations = []
        if event.get("is_known_bad_ip"):
            recommendations.append("Block source IP immediately")
        if event.get("failed_attempts", 0) > 5:
            recommendations.append("Implement rate limiting for this source")
            recommendations.append("Review authentication logs")
        if severity in ["critical", "high"]:
            recommendations.append("Escalate to security analyst")
            recommendations.append("Create incident ticket")
        if event.get("requests_per_minute", 0) > 500:
            recommendations.append("Consider DDoS mitigation")
        return recommendations

    def save(self) -> None:
        if self.is_fitted:
            joblib.dump(self.isolation_forest, os.path.join(MODEL_DIR, "isolation_forest.pkl"))
            joblib.dump(self.scaler, os.path.join(MODEL_DIR, "scaler.pkl"))
            logger.info("Models saved")

    def load(self) -> bool:
        iso_path = os.path.join(MODEL_DIR, "isolation_forest.pkl")
        scaler_path = os.path.join(MODEL_DIR, "scaler.pkl")
        if os.path.exists(iso_path) and os.path.exists(scaler_path):
            self.isolation_forest = joblib.load(iso_path)
            self.scaler = joblib.load(scaler_path)
            self.is_fitted = True
            logger.info("Models loaded from disk")
            return True
        return False


class BruteForceDetector:
    def __init__(self, threshold: int = 5, window_seconds: int = 60):
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._attempts: dict = {}

    def check(self, source_ip: str, target: str, timestamp: float) -> Dict[str, Any]:
        key = f"{source_ip}:{target}"
        now = timestamp

        if key not in self._attempts:
            self._attempts[key] = []

        self._attempts[key] = [
            t for t in self._attempts[key]
            if now - t < self.window_seconds
        ]
        self._attempts[key].append(now)

        count = len(self._attempts[key])
        is_brute_force = count >= self.threshold

        return {
            "is_brute_force": is_brute_force,
            "attempt_count": count,
            "confidence": min(count / self.threshold * 100, 100),
            "severity": "high" if is_brute_force else "low",
        }


detector = AnomalyDetector()
detector.load()
brute_force_detector = BruteForceDetector()
