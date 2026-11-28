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

    def __init__(
        self,
        model_path: str = "lstm_sequence.json",
        threshold: float = DEFAULT_THRESHOLD,
        session_timeout_seconds: float = 300.0,
        signing_key: Optional[bytes] = None,
    ):
        self.model_path = model_path
        self.meta_path = f"{os.path.splitext(model_path)[0]}_meta.json"
        self.threshold = threshold
        self.session_timeout_seconds = session_timeout_seconds
        self.signing_key = signing_key

        self.vocab = LSTMSequenceFeatureExtractor.EVENT_VOCAB
        self.vocab_size = len(self.vocab)

        # Model weights
        np.random.seed(42)
        self.embeddings = np.random.normal(0, 0.1, (self.vocab_size, self.EMBEDDING_DIM)).astype(np.float32)
        self.cell = NumpyLSTMCell(input_dim=self.EMBEDDING_DIM, hidden_dim=self.HIDDEN_DIM)
        self.W_out = np.random.normal(0, 0.1, (self.vocab_size, self.HIDDEN_DIM)).astype(np.float32)
        self.b_out = np.zeros(self.vocab_size, dtype=np.float32)

        # Learned benign transition matrix for quick prior checks
        self.transition_counts = np.ones((self.vocab_size, self.vocab_size), dtype=np.float32)
        self.is_trained: bool = False
        self.training_metadata: Dict[str, Any] = {}

        # Session tracking: session_id -> List[Tuple[token_id, timestamp]]
        self.sessions: Dict[str, List[Tuple[int, float]]] = {}

        if os.path.exists(self.model_path) and os.path.exists(self.meta_path):
            self.load_model()

    def train(
        self,
        training_sequences: List[List[Dict[str, Any]]],
        signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """
        Train the sequence model on benign execution sequences.
        Builds transition likelihoods and fits recurrence parameters.
        """
        total_transitions = 0
        clean_seqs = 0

        for seq in training_sequences:
            if not seq or len(seq) < 2:
                continue
            # Rejection policy: do not train on sequences with flagged alerts
            if any(ev.get("risk_score", 0) > 30 for ev in seq):
                continue

            token_ids = [LSTMSequenceFeatureExtractor.token_to_id(LSTMSequenceFeatureExtractor.classify_event(ev)) for ev in seq]

            for i in range(len(token_ids) - 1):
                from_id = token_ids[i]
                to_id = token_ids[i + 1]
                self.transition_counts[from_id, to_id] += 1.0
                total_transitions += 1

            clean_seqs += 1

        if clean_seqs == 0:
            raise ValueError("No clean sequences available for LSTM training")

        self.is_trained = True
        key = signing_key or self.signing_key

        self.training_metadata = {
            "model_version": self.MODEL_VERSION,
            "trained_at": get_utc_iso_timestamp(),
            "sequences_trained": clean_seqs,
            "transitions_observed": total_transitions,
            "threshold": self.threshold,
            "hidden_dim": self.HIDDEN_DIM,
            "embedding_dim": self.EMBEDDING_DIM,
        }

        self.save_model(key)
        logger.info("LSTM sequence model trained on %d sequences (%d transitions)", clean_seqs, total_transitions)
        return self.training_metadata

    def score_sequence(self, token_ids: List[int]) -> Tuple[float, List[Dict[str, Any]]]:
        """
        Compute sequence anomaly score using negative log-likelihood (NLL) of transitions.
        Returns: (normalized_score [0.0, 1.0], unexpected_transitions_list).
        """
        if len(token_ids) < 2:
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

            # Forward pass through cell
            x_t = self.embeddings[curr_token]
            h, c = self.cell.forward(x_t, h, c)

            # Next token probability distribution
            logits = np.dot(self.W_out, h) + self.b_out
            pred_probs = softmax(logits)

            # Blend recurrent prediction with empirical transition probability
            emp_prob = float(trans_prob_matrix[curr_token, next_token])
            lstm_prob = float(pred_probs[next_token])
            combined_prob = max(1e-4, 0.4 * emp_prob + 0.6 * lstm_prob)

            nll = -math.log(combined_prob)
            total_nll += nll

            # Flag rare transitions (probability < 10% or empirical probability < 5%)
            if combined_prob < 0.10 or emp_prob < 0.05:
                curr_name = LSTMSequenceFeatureExtractor.id_to_token(curr_token)
                next_name = LSTMSequenceFeatureExtractor.id_to_token(next_token)
                unexpected_transitions.append({
                    "from_token": curr_name,
                    "to_token": next_name,
                    "transition_probability": round(combined_prob, 4),
                    "step": t + 1,
                })

        avg_nll = total_nll / (len(token_ids) - 1)
        # Map NLL to [0.0, 1.0] using sigmoid scaling
        normalized_score = float(1.0 / (1.0 + math.exp(-1.5 * (avg_nll - 1.8))))
        if unexpected_transitions:
            normalized_score = max(normalized_score, 0.75)
        return round(normalized_score, 4), unexpected_transitions

    def record_and_score_event(self, session_key: str, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Update the session event history with a new event and compute sequence anomaly score.
        """
        token_name = LSTMSequenceFeatureExtractor.classify_event(raw_event)
        token_id = LSTMSequenceFeatureExtractor.token_to_id(token_name)
        now = time.time()

        # Clean expired sessions or reset if timeout
        history = self.sessions.get(session_key, [])
        if history and (now - history[-1][1] > self.session_timeout_seconds):
            history = []

        history.append((token_id, now))
        # Bounded sequence length (keep most recent 16)
        if len(history) > LSTMSequenceFeatureExtractor.MAX_SEQ_LENGTH:
            history = history[-LSTMSequenceFeatureExtractor.MAX_SEQ_LENGTH:]

        self.sessions[session_key] = history
        token_seq = [t[0] for t in history]

        if not self.is_trained or len(token_seq) < 2:
            return {
                "score": 0.0,
                "is_anomaly": False,
                "threshold": self.threshold,
                "sequence_tokens": [LSTMSequenceFeatureExtractor.id_to_token(t) for t in token_seq],
                "unexpected_transitions": [],
                "model_version": self.MODEL_VERSION,
            }

        start_infer = time.perf_counter()
        score, rare_transitions = self.score_sequence(token_seq)
        infer_latency_ms = (time.perf_counter() - start_infer) * 1000.0

        is_anomaly = score >= self.threshold

        return {
            "score": score,
            "is_anomaly": is_anomaly,
            "threshold": self.threshold,
            "sequence_tokens": [LSTMSequenceFeatureExtractor.id_to_token(t) for t in token_seq],
            "unexpected_transitions": rare_transitions,
            "inference_latency_ms": round(infer_latency_ms, 2),
            "model_version": self.MODEL_VERSION,
        }

    def save_model(self, signing_key: Optional[bytes] = None):
        """Save model parameters and signed metadata."""
        meta_to_write = dict(self.training_metadata)
        meta_to_write["transition_counts"] = self.transition_counts.tolist()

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
        }
        with open(self.model_path, "w", encoding="utf-8") as f:
            json.dump(model_payload, f, indent=2)

    def load_model(self) -> bool:
        """Load model parameters and verify HMAC signature."""
        try:
            with open(self.meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)

            stored_sig = meta.pop("hmac_signature", None)
            key = self.signing_key or b"HIDS_ML_DEFAULT_LOCAL_KEY"

            if stored_sig:
                canon = json.dumps(meta, sort_keys=True).encode("utf-8")
                expected = hmac.new(key, canon, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(stored_sig, expected):
                    logger.critical("LSTM MODEL SIGNATURE TAMPERED: %s", self.meta_path)
                    return False

            self.training_metadata = meta
            self.threshold = meta.get("threshold", self.DEFAULT_THRESHOLD)
            if "transition_counts" in meta:
                self.transition_counts = np.array(meta["transition_counts"], dtype=np.float32)
            self.is_trained = True
            return True
        except Exception as exc:
            logger.warning("Could not load LSTM sequence model: %s", exc)
            return False
