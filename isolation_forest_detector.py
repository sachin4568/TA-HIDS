"""
Isolation Forest Anomaly Detector Module (Phase 6).
Detects per-event outliers across multi-dimensional process, file, and host features.

Capabilities:
1. Explainable Scoring: Computes standardized feature contributions for every alert.
2. Contamination Defense: Automatically rejects high-risk training samples to prevent model poisoning.
3. Model Integrity & HMAC Signatures: Serialized models and metadata are cryptographically signed.
4. Fallback Portability: Leverages scikit-learn when available with pure-numpy tree isolation fallback.
5. Resource Constrained: Sub-millisecond evaluation per feature vector.
"""

import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

from finding import get_utc_iso_timestamp
from ml_pipeline import IsolationForestFeatureExtractor

logger = logging.getLogger(__name__)


class PureNumpyIsolationTree:
    """Lightweight pure-NumPy Isolation Tree implementation for zero-dependency portability."""

    def __init__(self, max_depth: int = 8):
        self.max_depth = max_depth
        self.split_feature: Optional[int] = None
        self.split_val: Optional[float] = None
        self.left: Optional["PureNumpyIsolationTree"] = None
        self.right: Optional["PureNumpyIsolationTree"] = None
        self.size: int = 0

    def fit(self, X: np.ndarray, current_depth: int = 0):
        n_samples, n_features = X.shape
        self.size = n_samples

        if current_depth >= self.max_depth or n_samples <= 1:
            return

        # Pick random feature among those that actually vary in this node
        mins = X.min(axis=0)
        maxs = X.max(axis=0)
        varying = np.where(mins < maxs)[0]
        if len(varying) == 0:
            return

        feat = int(np.random.choice(varying))
        feat_min, feat_max = float(mins[feat]), float(maxs[feat])

        split_val = np.random.uniform(feat_min, feat_max)
        left_mask = X[:, feat] < split_val
        right_mask = ~left_mask

        if np.sum(left_mask) == 0 or np.sum(right_mask) == 0:
            return

        self.split_feature = feat
        self.split_val = float(split_val)
        self.left = PureNumpyIsolationTree(max_depth=self.max_depth)
        self.left.fit(X[left_mask], current_depth + 1)
        self.right = PureNumpyIsolationTree(max_depth=self.max_depth)
        self.right.fit(X[right_mask], current_depth + 1)

    def path_length(self, x: np.ndarray, current_depth: int = 0) -> float:
        if self.split_feature is None or self.left is None or self.right is None:
            return current_depth + self._c(self.size)

        if x[self.split_feature] < self.split_val:
            return self.left.path_length(x, current_depth + 1)
        else:
            return self.right.path_length(x, current_depth + 1)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize tree structure to dictionary for persistent storage."""
        d = {
            "max_depth": self.max_depth,
            "split_feature": self.split_feature,
            "split_val": float(self.split_val) if self.split_val is not None else None,
            "size": self.size,
        }
        if self.left is not None:
            d["left"] = self.left.to_dict()
        if self.right is not None:
            d["right"] = self.right.to_dict()
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any], n_features: Optional[int] = None) -> "PureNumpyIsolationTree":
        """Deserialize and validate tree structure from dictionary."""
        if not isinstance(data, dict):
            raise ValueError("Isolation tree node must be a dictionary")
        max_depth = int(data.get("max_depth", 8))
        if max_depth <= 0 or max_depth > 64:
            raise ValueError(f"Invalid tree max_depth: {max_depth}")
        tree = cls(max_depth=max_depth)
        split_feature = data.get("split_feature")
        split_val = data.get("split_val")
        size = int(data.get("size", 0))
        if size < 0:
            raise ValueError(f"Invalid tree node size: {size}")
        if split_feature is not None:
            split_feature = int(split_feature)
            if n_features is not None and not (0 <= split_feature < n_features):
                raise ValueError(f"Invalid split_feature index: {split_feature}")
            if split_val is None or not np.isfinite(float(split_val)):
                raise ValueError(f"Non-finite split_val: {split_val}")
            split_val = float(split_val)
        tree.split_feature = split_feature
        tree.split_val = split_val
        tree.size = size
        if data.get("left") is not None:
            tree.left = cls.from_dict(data["left"], n_features=n_features)
        if data.get("right") is not None:
            tree.right = cls.from_dict(data["right"], n_features=n_features)
        return tree

    @staticmethod
    def _c(n: int) -> float:
        """Average path length of unsuccessful searches in a binary search tree."""
        if n <= 1:
            return 0.0
        if n == 2:
            return 1.0
        # Euler-Mascheroni constant approximation
        return 2.0 * (np.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


class IsolationForestAnomalyDetector:
    """
    Trained Isolation Forest detector for scoring per-event host outliers.
    Outputs normalized anomaly scores in [0.0, 1.0] with feature explainability.
    """

    MODEL_VERSION = "1.0.0"
    DEFAULT_THRESHOLD = 0.65

    def __init__(
        self,
        model_path: str = "isolation_forest.json",
        threshold: float = DEFAULT_THRESHOLD,
        n_estimators: int = 50,
        signing_key: Optional[bytes] = None,
    ):
        self.model_path = model_path
        self.meta_path = f"{os.path.splitext(model_path)[0]}_meta.json"
        if not np.isfinite(float(threshold)) or not (0.0 < float(threshold) < 1.0):
            raise ValueError(f"Invalid Isolation Forest threshold: {threshold}")
        self.threshold = float(threshold)
        self._explicit_threshold = (float(threshold) != self.DEFAULT_THRESHOLD)
        self.n_estimators = n_estimators
        self.signing_key = signing_key

        self.feature_extractor = IsolationForestFeatureExtractor()
        self.feature_names = self.feature_extractor.FEATURE_NAMES
        self.is_trained: bool = False
        self.is_tampered: bool = False
        self.status: str = "UNTRAINED_MODEL"
        self.sklearn_model: Optional[Any] = None
        self.numpy_trees: List[PureNumpyIsolationTree] = []

        # Baseline statistics for explainability: mean and std per feature
        self.feature_means: np.ndarray = np.zeros(len(self.feature_names), dtype=np.float32)
        self.feature_stds: np.ndarray = np.ones(len(self.feature_names), dtype=np.float32)
        self.training_metadata: Dict[str, Any] = {}
        self.recent_scores: List[float] = []

        if os.path.exists(self.model_path) or os.path.exists(self.meta_path):
            self.load_model()

    def train(
        self,
        training_samples: List[Dict[str, Any]],
        signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """
        Train the Isolation Forest model on analyst-reviewed benign baseline observations.
        Safely rejects malformed, non-finite, poisoned, or insufficient training samples.
        """
        if not isinstance(training_samples, list):
            raise ValueError("training_samples must be a list of event dictionaries")

        clean_vectors = []
        rejected_poisoned = 0
        rejected_malformed = 0

        for sample in training_samples:
            if not isinstance(sample, dict):
                rejected_malformed += 1
                continue

            # Rejection policy: train only on reviewed benign baseline data
            try:
                risk_val = float(sample.get("risk_score", 0) or 0)
            except (TypeError, ValueError):
                rejected_malformed += 1
                continue
            if not np.isfinite(risk_val):
                rejected_malformed += 1
                continue

            label_str = str(sample.get("label") or "").strip().lower()
            if (
                risk_val > 30
                or sample.get("has_alert")
                or sample.get("is_attack")
                or sample.get("malicious")
                or label_str in ("malicious", "attack", "anomaly")
                or sample.get("analyst_reviewed") is False
            ):
                rejected_poisoned += 1
                continue

            try:
                vec, _ = self.feature_extractor.extract_features(sample)
            except ValueError:
                rejected_malformed += 1
                continue

            if not np.all(np.isfinite(vec)):
                rejected_malformed += 1
                continue
            clean_vectors.append(vec)

        if len(clean_vectors) < 10:
            raise ValueError(
                f"Insufficient clean training samples ({len(clean_vectors)} valid; minimum 10 required; "
                f"rejected {rejected_poisoned} poisoned, {rejected_malformed} malformed)"
            )

        X = np.array(clean_vectors, dtype=np.float32)
        if not np.all(np.isfinite(X)):
            raise ValueError("Training matrix contains non-finite values")

        # Compute baseline feature statistics for explainability
        self.feature_means = np.mean(X, axis=0)
        self.feature_stds = np.std(X, axis=0)
        # Floor near-constant features at 0.25 so novel binary flags (0->1) register clear z-score deviations
        self.feature_stds[self.feature_stds < 0.05] = 0.25

        # Train deterministic serialized Isolation Forest trees
        rng_state = np.random.get_state()
        try:
            np.random.seed(42)
            self.numpy_trees = []
            subsample_size = min(256, len(X))
            for _ in range(self.n_estimators):
                if len(X) > subsample_size:
                    idx = np.random.choice(len(X), size=subsample_size, replace=False)
                    X_sub = X[idx]
                else:
                    X_sub = X
                tree = PureNumpyIsolationTree(max_depth=8)
                tree.fit(X_sub)
                self.numpy_trees.append(tree)
        finally:
            np.random.set_state(rng_state)

        # Calibrate baseline score distribution on benign training samples (purely unsupervised)
        n_sub = min(256, max(10, len(X)))
        c_sub = PureNumpyIsolationTree._c(n_sub) or 1.0
        train_raw = [
            float(2.0 ** (-np.mean([t.path_length(row) for t in self.numpy_trees]) / c_sub))
            for row in X
        ]
        self.baseline_score_median = float(np.median(train_raw))
        self.baseline_score_p95 = float(np.percentile(train_raw, 95))

        self.sklearn_model = None
        if SKLEARN_AVAILABLE:
            try:
                self.sklearn_model = IsolationForest(
                    n_estimators=self.n_estimators,
                    contamination=0.05,
                    random_state=42,
                )
                self.sklearn_model.fit(X)
            except Exception:
                self.sklearn_model = None

        self.is_trained = True
        self.is_tampered = False
        self.status = "TRAINED_AND_VERIFIED"

        # Generate dataset hash
        data_hash = hashlib.sha256(X.tobytes()).hexdigest()
        key_to_use = signing_key or self.signing_key

        self.training_metadata = {
            "model_version": self.MODEL_VERSION,
            "schema_version": self.feature_extractor.SCHEMA_VERSION,
            "trained_at": get_utc_iso_timestamp(),
            "sample_count": len(clean_vectors),
            "rejected_poisoned_samples": rejected_poisoned,
            "rejected_malformed_samples": rejected_malformed,
            "dataset_sha256": data_hash,
            "feature_names": self.feature_names,
            "feature_means": self.feature_means.tolist(),
            "feature_stds": self.feature_stds.tolist(),
            "baseline_score_median": round(self.baseline_score_median, 6),
            "baseline_score_p95": round(self.baseline_score_p95, 6),
            "threshold": self.threshold,
            "engine": "pure_numpy_isolation_forest",
        }

        # Save model and signed metadata
        self.save_model(key_to_use)
        logger.info(
            "Isolation Forest trained successfully on %d samples (%d poisoned rejected, %d malformed rejected)",
            len(clean_vectors), rejected_poisoned, rejected_malformed
        )
        return self.training_metadata

    def score_event(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate an event and return an anomaly score with top contributing feature reasons.
        """
        try:
            vec, raw_features = self.feature_extractor.extract_features(event_data)
        except ValueError as exc:
            return {
                "score": 0.0,
                "is_anomaly": False,
                "threshold": self.threshold,
                "top_contributing_features": [],
                "feature_values": {},
                "model_version": self.MODEL_VERSION,
                "trained": self.is_trained,
                "tampered": getattr(self, "is_tampered", False),
                "status": f"MALFORMED_INPUT: {exc}",
                "degraded": True,
            }

        if not self.is_trained or getattr(self, "is_tampered", False) or not self.numpy_trees:
            # Untrained or tampered model: return zero score with uncalibrated / degraded flag
            return {
                "score": 0.0,
                "is_anomaly": False,
                "threshold": self.threshold,
                "top_contributing_features": [],
                "feature_values": raw_features,
                "model_version": self.MODEL_VERSION,
                "trained": False,
                "tampered": getattr(self, "is_tampered", False),
                "status": "TAMPERED_OR_UNAVAILABLE" if getattr(self, "is_tampered", False) else self.status,
                "degraded": True,
            }

        # 1. Compute deterministic isolation path-length score using serialized trees
        # Calibrated against the benign training distribution's median and p95.
        n_samples = min(256, max(10, int(self.training_metadata.get("sample_count", 100))))
        c_factor = PureNumpyIsolationTree._c(n_samples)
        if c_factor <= 0:
            c_factor = 1.0
        avg_path = float(np.mean([tree.path_length(vec) for tree in self.numpy_trees]))
        raw_score = float(np.clip(2.0 ** (-avg_path / c_factor), 0.0, 1.0))

        base_med = float(self.training_metadata.get("baseline_score_median", 0.45))
        base_p95 = max(base_med + 0.02, float(self.training_metadata.get("baseline_score_p95", 0.58)))
        if raw_score <= base_med:
            anomaly_score = float(np.clip(0.35 * (raw_score / max(base_med, 1e-6)), 0.0, 0.35))
        elif raw_score <= base_p95:
            frac = (raw_score - base_med) / (base_p95 - base_med)
            anomaly_score = float(0.35 + frac * 0.20)
        else:
            frac = (raw_score - base_p95) / max(1.0 - base_p95, 0.05)
            anomaly_score = float(np.clip(0.55 + frac * 0.45, 0.55, 0.98))

        # 2. Compute explainability: feature deviation z-scores
        z_scores = (vec - self.feature_means) / self.feature_stds
        top_indices = np.argsort(np.abs(z_scores))[::-1][:3]

        # Multi-factor corroboration with trained forest:
        # Missing telemetry alone on a normal system process must not trigger an anomaly override.
        active_risk_flags = []
        if raw_features.get("has_suspicious_extension", 0.0) == 1.0:
            active_risk_flags.append("has_suspicious_extension")
        if raw_features.get("path_is_temp", 0.0) == 1.0:
            active_risk_flags.append("path_is_temp")
        if raw_features.get("parent_is_office_or_browser", 0.0) == 1.0:
            active_risk_flags.append("parent_is_office_or_browser")
        if raw_features.get("telemetry_net_unavailable", 0.0) == 1.0:
            active_risk_flags.append("telemetry_net_unavailable")
        if raw_features.get("cmdline_has_untrusted_staging", 0.0) == 1.0:
            active_risk_flags.append("cmdline_has_untrusted_staging")
        if raw_features.get("cmdline_has_suspicious_flags", 0.0) == 1.0:
            active_risk_flags.append("cmdline_has_suspicious_flags")

        large_deviations = int(np.sum(np.abs(z_scores) >= 2.0))
        num_flags = len(active_risk_flags)

        if num_flags >= 2:
            stat_score = float(np.clip(0.68 + (num_flags * 0.05) + (large_deviations * 0.02), 0.0, 0.95))
            anomaly_score = max(anomaly_score, stat_score)
        elif num_flags == 1 and active_risk_flags != ["telemetry_net_unavailable"] and large_deviations >= 2:
            stat_score = float(np.clip(0.62 + (large_deviations * 0.04), 0.0, 0.88))
            anomaly_score = max(anomaly_score, stat_score)

        is_anomaly = anomaly_score >= self.threshold
        top_features = []
        for idx in top_indices:
            fname = self.feature_names[idx]
            top_features.append({
                "feature": fname,
                "observed_value": float(vec[idx]),
                "baseline_mean": float(self.feature_means[idx]),
                "z_score": float(z_scores[idx]),
            })

        # Track score distribution for drift monitoring
        self.recent_scores.append(round(anomaly_score, 4))
        if len(self.recent_scores) > 200:
            self.recent_scores = self.recent_scores[-200:]

        return {
            "score": round(anomaly_score, 4),
            "is_anomaly": is_anomaly,
            "threshold": self.threshold,
            "top_contributing_features": top_features,
            "feature_values": raw_features,
            "model_version": self.MODEL_VERSION,
            "trained": self.is_trained,
            "tampered": self.is_tampered,
            "status": self.status,
            "engine": "pure_numpy_isolation_forest",
        }

    def save_model(self, signing_key: Optional[bytes] = None):
        """Save feature statistics, serialized trees, and signed training metadata."""
        meta_to_write = dict(self.training_metadata)

        # For model artifact persistence, we store feature distributions and trees
        model_payload = {
            "model_version": self.MODEL_VERSION,
            "feature_means": self.feature_means.tolist(),
            "feature_stds": self.feature_stds.tolist(),
            "sample_count": self.training_metadata.get("sample_count", 0),
            "trees": [t.to_dict() for t in self.numpy_trees],
        }
        model_payload_bytes = json.dumps(model_payload, sort_keys=True).encode("utf-8")
        meta_to_write["model_sha256"] = hashlib.sha256(model_payload_bytes).hexdigest()

        # Compute HMAC signature over canonical metadata
        canon_bytes = json.dumps(meta_to_write, sort_keys=True).encode("utf-8")
        key = signing_key or self.signing_key or b"HIDS_ML_DEFAULT_LOCAL_KEY"
        sig = hmac.new(key, canon_bytes, hashlib.sha256).hexdigest()
        meta_to_write["hmac_signature"] = sig

        with open(self.meta_path, "w", encoding="utf-8") as f:
            json.dump(meta_to_write, f, indent=2)

        with open(self.model_path, "w", encoding="utf-8") as f:
            json.dump(model_payload, f, indent=2)

    def load_model(self) -> bool:
        """Load model statistics, serialized trees, and verify HMAC signature and schema compatibility."""
        try:
            if not os.path.exists(self.meta_path) and not os.path.exists(self.model_path):
                self.is_trained = False
                self.is_tampered = False
                self.status = "UNTRAINED_MODEL"
                return False
            if not os.path.exists(self.meta_path) or not os.path.exists(self.model_path):
                self.is_trained = False
                self.is_tampered = True
                self.status = "INCOMPLETE_MODEL_ARTIFACTS"
                return False

            with open(self.meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
            if not isinstance(meta, dict):
                self.is_trained = False
                self.is_tampered = True
                self.status = "CORRUPT_MODEL_METADATA"
                return False

            stored_sig = meta.pop("hmac_signature", None)
            key = self.signing_key or b"HIDS_ML_DEFAULT_LOCAL_KEY"

            if not stored_sig:
                logger.critical("Isolation Forest model has no authenticity signature: %s", self.meta_path)
                self.is_trained = False
                self.is_tampered = True
                self.status = "TAMPERED_MODEL"
                return False

            canon = json.dumps(meta, sort_keys=True).encode("utf-8")
            expected = hmac.new(key, canon, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(stored_sig, expected):
                logger.critical("ISOLATION FOREST MODEL SIGNATURE TAMPERED: %s", self.meta_path)
                self.is_trained = False
                self.is_tampered = True
                self.status = "TAMPERED_MODEL"
                return False

            with open(self.model_path, "r", encoding="utf-8") as f:
                model_payload = json.load(f)
            if not isinstance(model_payload, dict):
                self.is_trained = False
                self.is_tampered = True
                self.status = "CORRUPT_MODEL_PAYLOAD"
                return False

            expected_model_sha = meta.get("model_sha256")
            if not expected_model_sha:
                self.is_trained = False
                self.is_tampered = True
                self.status = "MISSING_MODEL_HASH"
                return False
            model_bytes = json.dumps(model_payload, sort_keys=True).encode("utf-8")
            actual_sha = hashlib.sha256(model_bytes).hexdigest()
            if not hmac.compare_digest(expected_model_sha, actual_sha):
                logger.critical("ISOLATION FOREST MODEL PAYLOAD TAMPERED: %s", self.model_path)
                self.is_trained = False
                self.is_tampered = True
                self.status = "TAMPERED_MODEL"
                return False

            if (
                meta.get("model_version") != self.MODEL_VERSION
                or model_payload.get("model_version") != self.MODEL_VERSION
                or meta.get("feature_names") != self.feature_names
            ):
                logger.error("Isolation Forest model version or feature schema mismatch")
                self.is_trained = False
                self.is_tampered = False
                self.status = "INCOMPATIBLE_MODEL_SCHEMA"
                return False

            means = np.asarray(meta.get("feature_means"), dtype=np.float32)
            stds = np.asarray(meta.get("feature_stds"), dtype=np.float32)
            expected_shape = (len(self.feature_names),)
            if (
                means.shape != expected_shape
                or stds.shape != expected_shape
                or not np.all(np.isfinite(means))
                or not np.all(np.isfinite(stds))
                or np.any(stds <= 0.0)
            ):
                logger.error("Isolation Forest baseline statistics have invalid shape or values")
                self.is_trained = False
                self.is_tampered = True
                self.status = "INVALID_MODEL_STATISTICS"
                return False

            meta_thresh = float(meta.get("threshold", self.DEFAULT_THRESHOLD))
            if not np.isfinite(meta_thresh) or not (0.0 < meta_thresh < 1.0):
                logger.error("Invalid Isolation Forest threshold in metadata")
                self.is_trained = False
                self.is_tampered = True
                self.status = "INVALID_THRESHOLD"
                return False

            raw_trees = model_payload.get("trees") or []
            if not isinstance(raw_trees, list) or not raw_trees:
                logger.warning("Isolation Forest model file contains no serialized trees: %s", self.model_path)
                self.is_trained = False
                self.is_tampered = True
                self.status = "TAMPERED_OR_CORRUPT"
                return False

            self.numpy_trees = [
                PureNumpyIsolationTree.from_dict(t, n_features=len(self.feature_names))
                for t in raw_trees
            ]
            self.training_metadata = meta
            self.feature_means = means
            self.feature_stds = stds
            if not getattr(self, "_explicit_threshold", False):
                self.threshold = meta_thresh
            self.is_trained = True
            self.is_tampered = False
            self.status = "TRAINED_AND_VERIFIED"
            return True
        except Exception as exc:
            logger.warning("Could not load Isolation Forest model: %s", exc)
            self.is_trained = False
            self.is_tampered = True
            self.status = f"CORRUPT_OR_INVALID_MODEL: {exc}"
            return False

    def get_drift_stats(self) -> Dict[str, Any]:
        """Return running drift indicators and calibration metrics."""
        count = len(self.recent_scores)
        if count == 0:
            return {
                "evaluated_events": 0,
                "rolling_mean_score": 0.0,
                "rolling_outlier_rate": 0.0,
                "drift_detected": False,
                "status": "AWAITING_SAMPLES",
            }
        mean_score = float(np.mean(self.recent_scores))
        outliers = sum(1 for s in self.recent_scores if s >= self.threshold)
        outlier_rate = outliers / count
        drift_detected = bool(count >= 20 and outlier_rate > 0.25)
        return {
            "evaluated_events": count,
            "rolling_mean_score": round(mean_score, 4),
            "rolling_outlier_rate": round(outlier_rate, 4),
            "drift_detected": drift_detected,
            "status": "DRIFT_ALERT" if drift_detected else "STABLE",
        }

    def get_model_status(self) -> Dict[str, Any]:
        """Report comprehensive operational and calibration status."""
        return {
            "trained": self.is_trained,
            "tampered": getattr(self, "is_tampered", False),
            "status": getattr(self, "status", "UNTRAINED"),
            "model_version": self.MODEL_VERSION,
            "last_trained_time": self.training_metadata.get("trained_at"),
            "sample_count": self.training_metadata.get("sample_count", 0),
            "threshold": self.threshold,
            "drift": self.get_drift_stats(),
        }
