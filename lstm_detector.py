"""
LSTM Sequence Anomaly Detector Module (Phase 6).
Evaluates time-ordered behavioral chains (e.g. Office process spawning PowerShell,
followed by registry persistence and network activity) for sequential deviations.

Key Features:
1. Recurrent Sequence Scoring: Uses a pure-NumPy LSTM model to predict transition probabilities
   over behavioral event vocabularies without multi-gigabyte heavy framework dependencies.
2. Negative Log-Likelihood (NLL) Metric: Scores unexpected transitions where observed events
   deviate significantly from learned benign execution patterns.
3. Transition Explainability: Pinpoints the specific transition pair that triggered the alert.
4. Session Boundaries & Timeouts: Maintains bounded per-session/per-ancestry event histories
   with session expiration (300s) and sequence truncation (max 16 events).
5. Signed Model Artifacts: Serialized weights and metadata are protected by HMAC signatures.
"""

import hashlib
import hmac
import json
import logging
import math
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from finding import get_utc_iso_timestamp
from ml_pipeline import LSTMSequenceFeatureExtractor

logger = logging.getLogger(__name__)


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -15.0, 15.0)))


def softmax(x: np.ndarray) -> np.ndarray:
    exps = np.exp(x - np.max(x))
    return exps / np.sum(exps)


class NumpyLSTMCell:
    """Pure-NumPy implementation of a standard LSTM Cell."""

    def __init__(self, input_dim: int, hidden_dim: int):
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim

        # Xavier/Glorot weight initialization
        scale = 1.0 / np.sqrt(hidden_dim)
        # Concatenated weights for forget, input, candidate, output gates: 4 * hidden_dim
        self.W = np.random.uniform(-scale, scale, (4 * hidden_dim, input_dim)).astype(np.float32)
        self.U = np.random.uniform(-scale, scale, (4 * hidden_dim, hidden_dim)).astype(np.float32)
        self.b = np.zeros((4 * hidden_dim, 1), dtype=np.float32)
        # Initialize forget gate bias to 1.0 for better long-term memory
        self.b[:hidden_dim] = 1.0

    def forward(
        self, x: np.ndarray, h_prev: np.ndarray, c_prev: np.ndarray
    ) -> Tuple[np.ndarray, np.ndarray]:
        """Compute one LSTM step: returns (h_next, c_next)."""
        x_col = x.reshape(-1, 1)
        h_col = h_prev.reshape(-1, 1)

        gates = np.dot(self.W, x_col) + np.dot(self.U, h_col) + self.b
        H = self.hidden_dim

        f = sigmoid(gates[0:H])
        i = sigmoid(gates[H:2*H])
        c_tilde = np.tanh(gates[2*H:3*H])
        o = sigmoid(gates[3*H:4*H])

        c_next = f * c_prev.reshape(-1, 1) + i * c_tilde
        h_next = o * np.tanh(c_next)

        return h_next.flatten(), c_next.flatten()


class LSTMSequenceAnomalyDetector:
    """
    Sequence anomaly detector tracking multi-step behavioral execution chains.
    """

    MODEL_VERSION = "1.0.0"
    DEFAULT_THRESHOLD = 0.70
    EMBEDDING_DIM = 16
    HIDDEN_DIM = 32
    MAX_TRACKED_SESSIONS = 2000

    def __init__(
        self,
        model_path: str = "lstm_sequence.json",
        threshold: float = DEFAULT_THRESHOLD,
        session_timeout_seconds: float = 300.0,
        signing_key: Optional[bytes] = None,
    ):
        self.model_path = model_path
        self.meta_path = f"{os.path.splitext(model_path)[0]}_meta.json"
        if not math.isfinite(float(threshold)) or not (0.0 < float(threshold) < 1.0):
            raise ValueError(f"Invalid LSTM threshold: {threshold}")
        self.threshold = float(threshold)
        self._explicit_threshold = (float(threshold) != self.DEFAULT_THRESHOLD)
        self.session_timeout_seconds = max(0.1, float(session_timeout_seconds))
        self.signing_key = signing_key

        self.vocab = LSTMSequenceFeatureExtractor.EVENT_VOCAB
        self.vocab_size = len(self.vocab)

        self._initialize_network()

        # Learned benign transition matrix for quick prior checks
        self.transition_counts = np.full((self.vocab_size, self.vocab_size), 0.25, dtype=np.float32)
        self.is_trained: bool = False
        self.is_tampered: bool = False
        self.status: str = "UNTRAINED_MODEL"
        self.training_metadata: Dict[str, Any] = {}
        self.recent_scores: List[float] = []

        # Bounded session tracking: session_id -> List[Tuple[token_id, timestamp]]
        self.sessions: Dict[str, List[Tuple[int, float]]] = {}

        if os.path.exists(self.model_path) or os.path.exists(self.meta_path):
            self.load_model()

    def train(
        self,
        training_sequences: List[List[Dict[str, Any]]],
        signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Fit next-event prediction on analyst-reviewed benign workflows using truncated BPTT."""
        if not isinstance(training_sequences, list):
            raise ValueError("training_sequences must be a list of event sequences")

        token_sequences = []
        rejected_poisoned = 0
        rejected_malformed = 0
        max_len = LSTMSequenceFeatureExtractor.MAX_SEQ_LENGTH
        for seq in training_sequences:
            if not isinstance(seq, list) or len(seq) < 2 or any(not isinstance(ev, dict) for ev in seq):
                rejected_malformed += 1
                continue

            is_poisoned = False
            for ev in seq:
                try:
                    risk_val = float(ev.get("risk_score", 0) or 0)
                except (TypeError, ValueError):
                    rejected_malformed += 1
                    is_poisoned = True
                    break
                label_str = str(ev.get("label") or "").strip().lower()
                if (
                    not math.isfinite(risk_val)
                    or risk_val > 30
                    or ev.get("has_alert")
                    or ev.get("is_attack")
                    or ev.get("malicious")
                    or label_str in ("malicious", "attack", "anomaly")
                    or ev.get("analyst_reviewed") is False
                ):
                    is_poisoned = True
                    rejected_poisoned += 1
                    break
            if is_poisoned:
                continue

            tokens = [
                LSTMSequenceFeatureExtractor.token_to_id(LSTMSequenceFeatureExtractor.classify_event(ev))
                for ev in seq[-max_len:]
            ]
            if len(tokens) >= 2:
                token_sequences.append(tokens)
        if not token_sequences:
            raise ValueError(
                f"No clean sequences available for LSTM training "
                f"(rejected {rejected_poisoned} poisoned, {rejected_malformed} malformed)"
            )

        self._initialize_network()
        self.transition_counts = np.full((self.vocab_size, self.vocab_size), 0.25, dtype=np.float32)
        total_transitions = 0
        for tokens in token_sequences:
            for current, following in zip(tokens[:-1], tokens[1:]):
                self.transition_counts[current, following] += 1.0
                total_transitions += 1

        epochs, learning_rate = 30, 0.035
        final_loss = 0.0
        for _ in range(epochs):
            epoch_loss = 0.0
            for tokens in token_sequences:
                h = np.zeros(self.HIDDEN_DIM, dtype=np.float32)
                c = np.zeros(self.HIDDEN_DIM, dtype=np.float32)
                caches = []
                for current, target in zip(tokens[:-1], tokens[1:]):
                    x = self.embeddings[current].copy()
                    h_prev, c_prev = h.copy(), c.copy()
                    gates = self.cell.W @ x.reshape(-1, 1) + self.cell.U @ h_prev.reshape(-1, 1) + self.cell.b
                    size = self.HIDDEN_DIM
                    f = sigmoid(gates[:size])
                    i = sigmoid(gates[size:2 * size])
                    g = np.tanh(gates[2 * size:3 * size])
                    o = sigmoid(gates[3 * size:])
                    c_col = f * c_prev.reshape(-1, 1) + i * g
                    h_col = o * np.tanh(c_col)
                    h, c = h_col.ravel(), c_col.ravel()
                    probs = softmax(self.W_out @ h + self.b_out)
                    epoch_loss -= float(np.log(max(float(probs[target]), 1e-9)))
                    caches.append((current, target, x, h_prev, c_prev, f, i, g, o, c, h, probs))

                grad_wout, grad_bout = np.zeros_like(self.W_out), np.zeros_like(self.b_out)
                grad_w, grad_u, grad_b = np.zeros_like(self.cell.W), np.zeros_like(self.cell.U), np.zeros_like(self.cell.b)
                grad_embeddings = np.zeros_like(self.embeddings)
                dh_next = np.zeros(self.HIDDEN_DIM, dtype=np.float32)
                dc_next = np.zeros(self.HIDDEN_DIM, dtype=np.float32)
                for current, target, x, h_prev, c_prev, f, i, g, o, c_now, h_now, probs in reversed(caches):
                    dy = probs.copy()
                    dy[target] -= 1.0
                    grad_wout += np.outer(dy, h_now)
                    grad_bout += dy
                    dh = self.W_out.T @ dy + dh_next
                    f, i, g, o = (v.reshape(-1, 1) for v in (f, i, g, o))
                    tanh_c = np.tanh(c_now).reshape(-1, 1)
                    dc = dc_next.reshape(-1, 1) + dh.reshape(-1, 1) * o * (1.0 - tanh_c * tanh_c)
                    do = dh.reshape(-1, 1) * tanh_c * o * (1.0 - o)
                    df = dc * c_prev.reshape(-1, 1) * f * (1.0 - f)
                    di = dc * g * i * (1.0 - i)
                    dg = dc * i * (1.0 - g * g)
                    d_gates = np.vstack((df, di, dg, do))
                    grad_w += d_gates @ x.reshape(1, -1)
                    grad_u += d_gates @ h_prev.reshape(1, -1)
                    grad_b += d_gates
                    grad_embeddings[current] += (self.cell.W.T @ d_gates).ravel()
                    dh_next = (self.cell.U.T @ d_gates).ravel()
                    dc_next = (dc * f).ravel()

                steps = max(1, len(caches))
                gradients = (grad_wout, grad_bout, grad_w, grad_u, grad_b, grad_embeddings)
                norm = float(np.sqrt(sum(float(np.sum(gv * gv)) for gv in gradients)))
                scale = min(1.0, 5.0 / max(norm, 1e-8)) / steps
                self.W_out -= learning_rate * grad_wout * scale
                self.b_out -= learning_rate * grad_bout * scale
                self.cell.W -= learning_rate * grad_w * scale
                self.cell.U -= learning_rate * grad_u * scale
                self.cell.b -= learning_rate * grad_b * scale
                self.embeddings -= learning_rate * grad_embeddings * scale
            final_loss = epoch_loss / max(1, total_transitions)

        for arr in (self.embeddings, self.cell.W, self.cell.U, self.cell.b, self.W_out, self.b_out):
            if not np.all(np.isfinite(arr)):
                raise ValueError("LSTM training produced non-finite weights")

        self.is_trained = True
        self.is_tampered = False
        self.status = "TRAINED_AND_VERIFIED"
        key = signing_key or self.signing_key
        self.training_metadata = {
            "model_version": self.MODEL_VERSION,
            "trained_at": get_utc_iso_timestamp(),
            "sequences_trained": len(token_sequences),
            "rejected_poisoned_sequences": rejected_poisoned,
            "rejected_malformed_sequences": rejected_malformed,
            "transitions_observed": total_transitions,
            "epochs": epochs,
            "training_loss": round(final_loss, 6),
            "threshold": self.threshold,
            "hidden_dim": self.HIDDEN_DIM,
            "embedding_dim": self.EMBEDDING_DIM,
            "vocab": self.vocab,
        }
        self.save_model(key)
        logger.info("LSTM trained on %d benign sequences (%d transitions, loss %.4f)", len(token_sequences), total_transitions, final_loss)
        return self.training_metadata

    def _initialize_network(self):
        """Initialize embeddings and trainable recurrent and output weights deterministically."""
        prior_state = np.random.get_state()
        try:
            np.random.seed(42)
            self.embeddings = np.random.normal(0, 0.1, (self.vocab_size, self.EMBEDDING_DIM)).astype(np.float32)
            self.cell = NumpyLSTMCell(input_dim=self.EMBEDDING_DIM, hidden_dim=self.HIDDEN_DIM)
            self.W_out = np.random.normal(0, 0.1, (self.vocab_size, self.HIDDEN_DIM)).astype(np.float32)
            self.b_out = np.zeros(self.vocab_size, dtype=np.float32)
        finally:
            np.random.set_state(prior_state)

    def score_sequence(self, token_ids: List[int]) -> Tuple[float, List[Dict[str, Any]]]:
        """
        Compute sequence anomaly score using negative log-likelihood (NLL) of transitions
        predicted by the trained recurrent LSTM weights and empirical transition priors.
        Returns: (normalized_score [0.0, 1.0], unexpected_transitions_list).
        """
        if not isinstance(token_ids, list):
            raise ValueError("token_ids must be a list")
        if len(token_ids) > LSTMSequenceFeatureExtractor.MAX_SEQ_LENGTH:
            raise ValueError("token_ids exceeds the maximum sequence length")
        if any(type(token_id) is not int or not 0 <= token_id < self.vocab_size for token_id in token_ids):
            raise ValueError("token_ids contains an invalid vocabulary index")
        if not self.is_trained or getattr(self, "is_tampered", False) or len(token_ids) < 2:
            return 0.0, []

        h = np.zeros(self.HIDDEN_DIM, dtype=np.float32)
        c = np.zeros(self.HIDDEN_DIM, dtype=np.float32)

        total_nll = 0.0
        unexpected_transitions = []

        # Row-normalized transition probability matrix
        trans_prob_matrix = self.transition_counts / np.sum(self.transition_counts, axis=1, keepdims=True)

        for t in range(len(token_ids) - 1):
            curr_token = token_ids[t]
            next_token = token_ids[t + 1]

            # Forward pass through trained LSTM cell
            x_t = self.embeddings[curr_token]
            h, c = self.cell.forward(x_t, h, c)

            # Next token probability distribution from trained output head
            logits = np.dot(self.W_out, h) + self.b_out
            pred_probs = softmax(logits)

            # Blend recurrent prediction with empirical transition probability
            emp_prob = float(trans_prob_matrix[curr_token, next_token])
            lstm_prob = float(pred_probs[next_token])
            combined_prob = max(1e-4, 0.4 * emp_prob + 0.6 * lstm_prob)

            nll = -math.log(combined_prob)
            total_nll += nll

            # Flag unexpected transitions where combined or recurrent prediction probability is very low
            if combined_prob < 0.10 or lstm_prob < 0.05:
                curr_name = LSTMSequenceFeatureExtractor.id_to_token(curr_token)
                next_name = LSTMSequenceFeatureExtractor.id_to_token(next_token)
                unexpected_transitions.append({
                    "from_token": curr_name,
                    "to_token": next_name,
                    "transition_probability": round(combined_prob, 4),
                    "lstm_probability": round(lstm_prob, 4),
                    "step": t + 1,
                })

        avg_nll = total_nll / (len(token_ids) - 1)
        # Map NLL to [0.0, 1.0] using sigmoid scaling
        normalized_score = float(1.0 / (1.0 + math.exp(-1.5 * (avg_nll - 1.8))))
        if unexpected_transitions:
            normalized_score = max(normalized_score, 0.75)
        return round(normalized_score, 4), unexpected_transitions

    def _prune_sessions(self, now: float, reserve_slot: bool = False):
        """Expire timed-out sessions and bound tracked session count to prevent unbounded memory growth."""
        expired = [
            sid for sid, hist in self.sessions.items()
            if not hist or (now - hist[-1][1] > self.session_timeout_seconds)
        ]
        for sid in expired:
            self.sessions.pop(sid, None)
        max_allowed = self.MAX_TRACKED_SESSIONS - (1 if reserve_slot else 0)
        if len(self.sessions) > max_allowed:
            # Evict oldest sessions by last activity timestamp
            sorted_sids = sorted(self.sessions.items(), key=lambda kv: kv[1][-1][1] if kv[1] else 0.0)
            to_drop = len(self.sessions) - max_allowed
            for sid, _ in sorted_sids[:to_drop]:
                self.sessions.pop(sid, None)

    def _invalid_input_result(self, status: str) -> Dict[str, Any]:
        return {
            "score": 0.0,
            "is_anomaly": False,
            "threshold": self.threshold,
            "sequence_tokens": [],
            "unexpected_transitions": [],
            "model_version": self.MODEL_VERSION,
            "trained": self.is_trained,
            "tampered": self.is_tampered,
            "status": status,
            "degraded": True,
        }

    def record_and_score_event(self, session_key: str, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Update the session event history with a new event and compute sequence anomaly score.
        """
        if not isinstance(session_key, str) or not session_key.strip() or len(session_key) > 256:
            return self._invalid_input_result("INVALID_SESSION_KEY")
        if not isinstance(raw_event, dict):
            return self._invalid_input_result("INVALID_EVENT")
        try:
            risk_score = float(raw_event.get("risk_score", 0) or 0)
        except (TypeError, ValueError):
            return self._invalid_input_result("INVALID_EVENT")
        if not math.isfinite(risk_score):
            return self._invalid_input_result("INVALID_EVENT")

        token_name = LSTMSequenceFeatureExtractor.classify_event(raw_event)
        token_id = LSTMSequenceFeatureExtractor.token_to_id(token_name)
        now = time.time()

        self._prune_sessions(now, reserve_slot=session_key not in self.sessions)

        # Clean expired session or reset if timeout
        history = self.sessions.get(session_key, [])
        if history and (now - history[-1][1] > self.session_timeout_seconds):
            history = []

        history.append((token_id, now))
        # Bounded sequence length (keep most recent 16)
        if len(history) > LSTMSequenceFeatureExtractor.MAX_SEQ_LENGTH:
            history = history[-LSTMSequenceFeatureExtractor.MAX_SEQ_LENGTH:]

        self.sessions[session_key] = history
        token_seq = [t[0] for t in history]

        if not self.is_trained or getattr(self, "is_tampered", False):
            return {
                "score": 0.0,
                "is_anomaly": False,
                "threshold": self.threshold,
                "sequence_tokens": [LSTMSequenceFeatureExtractor.id_to_token(t) for t in token_seq],
                "unexpected_transitions": [],
                "model_version": self.MODEL_VERSION,
                "trained": False,
                "tampered": getattr(self, "is_tampered", False),
                "status": "TAMPERED_OR_UNAVAILABLE" if getattr(self, "is_tampered", False) else self.status,
                "degraded": True,
            }

        if len(token_seq) < 2:
            return {
                "score": 0.0,
                "is_anomaly": False,
                "threshold": self.threshold,
                "sequence_tokens": [LSTMSequenceFeatureExtractor.id_to_token(t) for t in token_seq],
                "unexpected_transitions": [],
                "model_version": self.MODEL_VERSION,
                "trained": True,
                "tampered": False,
                "status": "INSUFFICIENT_SEQUENCE_LENGTH",
                "degraded": False,
            }

        start_infer = time.perf_counter()
        score, rare_transitions = self.score_sequence(token_seq)
        infer_latency_ms = (time.perf_counter() - start_infer) * 1000.0

        is_anomaly = score >= self.threshold

        self.recent_scores.append(round(score, 4))
        if len(self.recent_scores) > 200:
            self.recent_scores = self.recent_scores[-200:]

        return {
            "score": score,
            "is_anomaly": is_anomaly,
            "threshold": self.threshold,
            "sequence_tokens": [LSTMSequenceFeatureExtractor.id_to_token(t) for t in token_seq],
            "unexpected_transitions": rare_transitions,
            "inference_latency_ms": round(infer_latency_ms, 2),
            "model_version": self.MODEL_VERSION,
            "trained": self.is_trained,
            "tampered": self.is_tampered,
            "status": self.status,
            "degraded": False,
        }

    def save_model(self, signing_key: Optional[bytes] = None):
        """Save model parameters and signed metadata."""
        meta_to_write = dict(self.training_metadata)
        meta_to_write["transition_counts"] = self.transition_counts.tolist()
        meta_to_write["network"] = {
            "embeddings": self.embeddings.tolist(),
            "cell_w": self.cell.W.tolist(),
            "cell_u": self.cell.U.tolist(),
            "cell_b": self.cell.b.tolist(),
            "output_w": self.W_out.tolist(),
            "output_b": self.b_out.tolist(),
        }

        canon = json.dumps(meta_to_write, sort_keys=True).encode("utf-8")
        key = signing_key or self.signing_key or b"HIDS_ML_DEFAULT_LOCAL_KEY"
        sig = hmac.new(key, canon, hashlib.sha256).hexdigest()
        meta_to_write["hmac_signature"] = sig

        with open(self.meta_path, "w", encoding="utf-8") as f:
            json.dump(meta_to_write, f, indent=2)

        model_payload = {
            "model_version": self.MODEL_VERSION,
            "vocab_size": self.vocab_size,
            "hidden_dim": self.HIDDEN_DIM,
            "embedding_dim": self.EMBEDDING_DIM,
            "trained": self.is_trained,
        }
        with open(self.model_path, "w", encoding="utf-8") as f:
            json.dump(model_payload, f, indent=2)

    def load_model(self) -> bool:
        """Load model parameters and verify HMAC signature, weight shapes, values, and training provenance."""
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
                logger.critical("LSTM model has no authenticity signature: %s", self.meta_path)
                self.is_trained = False
                self.is_tampered = True
                self.status = "TAMPERED_MODEL"
                return False
            canon = json.dumps(meta, sort_keys=True).encode("utf-8")
            expected = hmac.new(key, canon, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(stored_sig, expected):
                logger.critical("LSTM MODEL SIGNATURE TAMPERED: %s", self.meta_path)
                self.is_trained = False
                self.is_tampered = True
                self.status = "TAMPERED_MODEL"
                return False

            with open(self.model_path, "r", encoding="utf-8") as f:
                descriptor = json.load(f)
            if (
                not isinstance(descriptor, dict)
                or descriptor.get("model_version") != self.MODEL_VERSION
                or descriptor.get("vocab_size") != self.vocab_size
                or descriptor.get("hidden_dim") != self.HIDDEN_DIM
                or descriptor.get("embedding_dim") != self.EMBEDDING_DIM
                or descriptor.get("trained") is not True
                or meta.get("model_version") != self.MODEL_VERSION
                or meta.get("hidden_dim") != self.HIDDEN_DIM
                or meta.get("embedding_dim") != self.EMBEDDING_DIM
                or int(meta.get("epochs", 0) or 0) <= 0
                or int(meta.get("sequences_trained", 0) or 0) <= 0
            ):
                logger.error("LSTM model descriptor is incompatible or is not trained")
                self.is_trained = False
                self.is_tampered = False
                self.status = "INCOMPATIBLE_DESCRIPTOR"
                return False
            network = meta.pop("network", None)
            if not isinstance(network, dict) or meta.get("vocab") != self.vocab:
                logger.error("LSTM model is missing trained weights or has an incompatible vocabulary")
                self.is_trained = False
                self.is_tampered = True
                self.status = "MISSING_WEIGHTS"
                return False
            weights = {
                "embeddings": (network.get("embeddings"), (self.vocab_size, self.EMBEDDING_DIM)),
                "cell_w": (network.get("cell_w"), self.cell.W.shape),
                "cell_u": (network.get("cell_u"), self.cell.U.shape),
                "cell_b": (network.get("cell_b"), self.cell.b.shape),
                "output_w": (network.get("output_w"), self.W_out.shape),
                "output_b": (network.get("output_b"), self.b_out.shape),
            }
            loaded = {}
            for name, (raw, shape) in weights.items():
                arr = np.asarray(raw, dtype=np.float32)
                if arr.shape != shape or not np.all(np.isfinite(arr)):
                    logger.error("Invalid LSTM model weight shape/value: %s", name)
                    self.is_trained = False
                    self.is_tampered = True
                    self.status = "INVALID_WEIGHT_VALUES"
                    return False
                loaded[name] = arr
            counts = np.asarray(meta.get("transition_counts"), dtype=np.float32)
            if counts.shape != (self.vocab_size, self.vocab_size) or not np.all(np.isfinite(counts)) or np.any(counts < 0):
                logger.error("Invalid LSTM transition model")
                self.is_trained = False
                self.is_tampered = True
                self.status = "INVALID_TRANSITION_COUNTS"
                return False
            threshold = float(meta.get("threshold", self.DEFAULT_THRESHOLD))
            if not math.isfinite(threshold) or not 0.0 < threshold < 1.0:
                logger.error("Invalid LSTM anomaly threshold")
                self.is_trained = False
                self.is_tampered = True
                self.status = "INVALID_THRESHOLD"
                return False
            self.embeddings = loaded["embeddings"]
            self.cell.W, self.cell.U, self.cell.b = loaded["cell_w"], loaded["cell_u"], loaded["cell_b"]
            self.W_out, self.b_out = loaded["output_w"], loaded["output_b"]
            self.transition_counts = counts
            self.training_metadata = meta
            if not getattr(self, "_explicit_threshold", False):
                self.threshold = threshold
            self.is_trained = True
            self.is_tampered = False
            self.status = "TRAINED_AND_VERIFIED"
            return True
        except Exception as exc:
            logger.warning("Could not load LSTM sequence model: %s", exc)
            self.is_trained = False
            self.is_tampered = True
            self.status = f"CORRUPT_OR_INVALID_MODEL: {exc}"
            return False

    def get_drift_stats(self) -> Dict[str, Any]:
        """Return running drift indicators and calibration metrics for sequences."""
        count = len(self.recent_scores)
        if count == 0:
            return {
                "evaluated_sequences": 0,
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
            "evaluated_sequences": count,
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
            "sample_count": self.training_metadata.get("sequences_trained", 0),
            "threshold": self.threshold,
            "drift": self.get_drift_stats(),
        }
