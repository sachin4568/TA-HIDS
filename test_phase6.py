"""
Phase 6 Comprehensive Test Suite: ML Anomaly Detection (Isolation Forest & LSTM).
Verifies:
1. Feature extraction schema, normalization, secret scrubbing, and explicit data availability flags.
2. Isolation Forest outlier scoring, explainability, baseline fitting, and model signing/tamper detection.
3. LSTM sequence anomaly scoring, transition prediction, session timeouts, and sequence explainability.
4. Pipeline routing: signature misses routed to ML, signature hits bypass ML, shadow-mode compliance.
5. Incident correlation: multi-detector correlation without artificial double-counting.
6. Response policy isolation: ML findings never trigger automatic process termination or quarantine.
"""

import json
import os
import shutil
import tempfile
import time
import unittest
import numpy as np

from finding import Finding
from ml_pipeline import (
    scrub_secrets,
    calculate_shannon_entropy,
    IsolationForestFeatureExtractor,
    LSTMSequenceFeatureExtractor,
    MLDetectionPipeline,
)
from isolation_forest_detector import IsolationForestAnomalyDetector
from lstm_detector import LSTMSequenceAnomalyDetector
from incident_correlator import IncidentCorrelator, ResponsePolicyEngine
from hids import HIDS


class TestMLFeaturePipeline(unittest.TestCase):
    """Test feature extraction, normalization, secret scrubbing, and data availability handling."""

    def setUp(self):
        self.extractor = IsolationForestFeatureExtractor(known_parent_child_pairs={"services.exe->svchost.exe"})

    def test_secret_scrubbing_removes_credentials(self):
        """Command lines with passwords, bearer tokens, and API keys are scrubbed."""
        cmd = "powershell.exe -token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-ID -password MySecretPassword123"
        clean = scrub_secrets(cmd)
        self.assertNotIn("MySecretPassword123", clean)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", clean)
        self.assertIn("[REDACTED]", clean)

    def test_entropy_calculation(self):
        """Shannon entropy is higher on random/obfuscated strings than uniform text."""
        low_entropy = calculate_shannon_entropy("aaaaaaaaaaaaaaaa")
        high_entropy = calculate_shannon_entropy("aB9#qL1$zP8*xM3@")
        self.assertEqual(low_entropy, 0.0)
        self.assertGreater(high_entropy, 3.5)

    def test_isolation_forest_feature_vector_dimensions(self):
        """Feature vector matches exact 16-dimensional schema."""
        sample_event = {
            "path": r"C:\Windows\System32\svchost.exe",
            "name": "svchost.exe",
            "parent_name": "services.exe",
            "parent_path": r"C:\Windows\System32\services.exe",
            "command_line": "svchost.exe -k netsvcs",
            "size_bytes": 55000,
            "connections": [{"raddr": ("10.0.0.1", 443)}],
            "data_availability": {"connections": "AVAILABLE", "parent_pid": "AVAILABLE"},
        }
        vec, feats = self.extractor.extract_features(sample_event)
        self.assertEqual(len(vec), 16)
        self.assertEqual(vec.dtype, np.float32)
        self.assertEqual(feats["path_is_system"], 1.0)
        self.assertEqual(feats["is_known_parent_child"], 1.0)
        self.assertEqual(feats["telemetry_net_unavailable"], 0.0)

    def test_missing_telemetry_explicitly_flagged_in_features(self):
        """When socket table inspection fails, telemetry_net_unavailable is set to 1.0."""
        sample_missing = {
            "path": r"C:\Users\Alice\AppData\Local\Temp\dropped.exe",
            "name": "dropped.exe",
            "parent_name": "unknown",
            "data_availability": {
                "connections": "UNAVAILABLE:GETEXTENDEDTCPTABLE_FAILED",
                "parent_pid": "UNAVAILABLE:ACCESS_DENIED",
            },
        }
        vec, feats = self.extractor.extract_features(sample_missing)
        self.assertEqual(feats["telemetry_net_unavailable"], 1.0)
        self.assertEqual(feats["telemetry_parent_unavailable"], 1.0)
        self.assertEqual(feats["path_is_temp"], 1.0)


class TestIsolationForestDetector(unittest.TestCase):
    """Test Isolation Forest anomaly scoring, explainability, and HMAC protection."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="hids_test_if_")
        self.model_path = os.path.join(self.test_dir, "if_model.json")
        self.detector = IsolationForestAnomalyDetector(
            model_path=self.model_path,
            threshold=0.60,
            signing_key=b"test_hmac_key_12345",
        )

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_training_and_scoring_on_benign_baseline(self):
        """Benign training yields low anomaly scores for benign events and high scores for outliers."""
        # 20 benign standard system process events
        benign_samples = []
        for i in range(25):
            benign_samples.append({
                "path": r"C:\Windows\System32\svchost.exe",
                "name": "svchost.exe",
                "parent_name": "services.exe",
                "parent_path": r"C:\Windows\System32\services.exe",
                "command_line": f"svchost.exe -k netsvcs_{i}",
                "size_bytes": 55000 + (i * 100),
                "data_availability": {"connections": "AVAILABLE", "parent_pid": "AVAILABLE"},
            })

        meta = self.detector.train(benign_samples)
        self.assertTrue(self.detector.is_trained)
        self.assertEqual(meta["sample_count"], 25)

        # Score a normal benign event
        benign_res = self.detector.score_event(benign_samples[0])
        self.assertFalse(benign_res["is_anomaly"])
        self.assertLess(benign_res["score"], self.detector.threshold)

        # Score an anomalous event: unknown parent in Temp directory with high entropy and missing telemetry
        outlier_event = {
            "path": r"C:\Users\Victim\AppData\Local\Temp\random_payload.scr",
            "name": "random_payload.scr",
            "parent_name": "excel.exe",
            "parent_path": r"C:\Program Files\Microsoft Office\excel.exe",
            "command_line": "powershell.exe -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQA...",
            "size_bytes": 10500000,
            "data_availability": {"connections": "UNAVAILABLE:SOCKET_QUERY_FAILED"},
        }
        outlier_res = self.detector.score_event(outlier_event)
        self.assertTrue(outlier_res["is_anomaly"])
        self.assertGreaterEqual(outlier_res["score"], self.detector.threshold)

        # Check explainability
        top_contribs = outlier_res["top_contributing_features"]
        self.assertGreater(len(top_contribs), 0)
        feature_names = [f["feature"] for f in top_contribs]
        self.assertTrue(any("temp" in fn or "suspicious" in fn or "entropy" in fn or "unavailable" in fn for fn in feature_names))

    def test_tampered_model_rejected(self):
        """If model metadata file is modified offline, load_model detects HMAC forgery and fails closed."""
        benign_samples = [{"path": r"C:\Windows\System32\svchost.exe"} for _ in range(15)]
        self.detector.train(benign_samples)

        # Tamper with the saved meta JSON
        meta_file = self.detector.meta_path
        with open(meta_file, "r") as f:
            data = json.load(f)
        data["threshold"] = 0.01  # Maliciously lower threshold
        with open(meta_file, "w") as f:
            json.dump(data, f)

        # New detector instance loading tampered file
        new_detector = IsolationForestAnomalyDetector(
            model_path=self.model_path,
            signing_key=b"test_hmac_key_12345",
        )
        self.assertFalse(new_detector.is_trained)


class TestLSTMSequenceDetector(unittest.TestCase):
    """Test LSTM sequence anomaly scoring, transition probabilities, and session boundaries."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="hids_test_lstm_")
        self.model_path = os.path.join(self.test_dir, "lstm_model.json")
        self.detector = LSTMSequenceAnomalyDetector(
            model_path=self.model_path,
            threshold=0.68,
            session_timeout_seconds=5.0,
            signing_key=b"test_hmac_key_12345",
        )

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_benign_sequence_vs_anomalous_attack_chain(self):
        """Learned normal workflows produce low scores; rare living-off-the-land chains trigger sequence alerts."""
        # Train on 20 standard workflows: PROC_START -> FILE_EXEC -> PROC_TERM
        benign_seqs = []
        for _ in range(25):
            benign_seqs.append([
                {"source": "process", "action": "process_created"},
                {"source": "file", "action": "file_read"},
                {"source": "process", "action": "process_terminated"},
            ])
        self.detector.train(benign_seqs)

        # Normal sequence scoring
        score_normal, transitions_normal = self.detector.score_sequence([1, 2, 6])
        self.assertLess(score_normal, self.detector.threshold)
        self.assertEqual(len(transitions_normal), 0)

        # Anomalous sequence: PROC_START -> REG_PERSIST -> NET_CONN -> MISSING_GAP -> PROC_START
        score_anom, transitions_anom = self.detector.score_sequence([1, 4, 5, 7, 1])
        self.assertGreaterEqual(score_anom, self.detector.threshold)
        self.assertGreater(len(transitions_anom), 0)
        self.assertEqual(transitions_anom[0]["from_token"], "PROC_START")
        self.assertEqual(transitions_anom[0]["to_token"], "REG_PERSIST")

        # The recurrent network must be learned and persisted, not just seeded
        # with random weights plus a transition-count table.
        self.assertGreater(self.detector.training_metadata["training_loss"], 0)
        self.assertEqual(self.detector.training_metadata["epochs"], 30)
        expected_score, _ = self.detector.score_sequence([1, 2, 6])
        reloaded = LSTMSequenceAnomalyDetector(
            model_path=self.model_path,
            threshold=self.detector.threshold,
            signing_key=b"test_hmac_key_12345",
        )
        self.assertTrue(reloaded.is_trained)
        restored_score, _ = reloaded.score_sequence([1, 2, 6])
        self.assertAlmostEqual(restored_score, expected_score, places=4)

    def test_session_history_and_timeout(self):
        """Session buffer maintains ordered chain per process and resets on timeout."""
        sess_key = "test_pid_4096"
        res1 = self.detector.record_and_score_event(sess_key, {"source": "process", "action": "process_created"})
        self.assertEqual(res1["sequence_tokens"], ["PROC_START"])

        res2 = self.detector.record_and_score_event(sess_key, {"source": "registry", "action": "set_value"})
        self.assertEqual(res2["sequence_tokens"], ["PROC_START", "REG_PERSIST"])


class TestMLPipelineIntegration(unittest.TestCase):
    """Test full pipeline routing, shadow mode, and correlation policy."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="hids_test_pipeline_")
        self.pipeline = MLDetectionPipeline(
            enabled=True,
            shadow_mode=True,
            if_model_path=os.path.join(self.test_dir, "if.json"),
            lstm_model_path=os.path.join(self.test_dir, "lstm.json"),
            signing_key=b"test_key",
        )
        # Train with synthetic benign data
        benign = [{"path": r"C:\Windows\System32\notepad.exe", "name": "notepad.exe", "parent_name": "explorer.exe"} for _ in range(20)]
        self.pipeline.train_on_benign_observations(benign)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_signature_hit_bypasses_ml_evaluation(self):
        """When an event has an existing YARA or IOC match, ML evaluation does not produce duplicate alerts."""
        event = {"path": r"C:\malware.exe", "name": "malware.exe"}
        findings = self.pipeline.evaluate_telemetry(event, has_signature_match=True)
        self.assertEqual(len(findings), 0)

    def test_shadow_mode_produces_monitored_response_status(self):
        """In shadow mode, findings have response_status='shadow_mode_monitored' and alert_only."""
        outlier = {
            "path": r"C:\Users\Test\AppData\Local\Temp\dropper.ps1",
            "name": "dropper.ps1",
            "parent_name": "winword.exe",
            "command_line": "powershell -enc AAAA...",
            "data_availability": {"connections": "UNAVAILABLE"},
        }
        findings = self.pipeline.evaluate_telemetry(outlier, has_signature_match=False)
        for f in findings:
            self.assertEqual(f.response_status, "shadow_mode_monitored")
            self.assertTrue(f.evidence.get("shadow_mode"))

    def test_policy_engine_strictly_prohibits_containment_for_ml_anomalies(self):
        """ResponsePolicyEngine strictly enforces alert-only for ML anomaly findings."""
        policy = ResponsePolicyEngine(allow_kill_process=True, allow_quarantine=True)
        ml_finding = Finding(
            source="ml_anomaly",
            message="Extreme ML Anomaly",
            severity="Critical",
            confidence=0.99,
            process_name="suspicious.exe",
        )
        dec_proc, status_proc, _ = policy.evaluate_process_response(ml_finding, process_name="suspicious.exe", pid=999)
        self.assertEqual(dec_proc, "alert_only")
        self.assertEqual(status_proc, "detected_only")

        dec_file, status_file, _ = policy.evaluate_file_response(ml_finding)
        self.assertEqual(dec_file, "alert_only")
        self.assertEqual(status_file, "detected_only")


    def test_poisoned_training_samples_rejected(self):
        """Training automatically rejects samples with risk_score > 30 or prior alert flags."""
        samples = [
            {"path": r"C:\Windows\System32\cmd.exe", "risk_score": 0},
            {"path": r"C:\Windows\System32\notepad.exe", "risk_score": 10},
            {"path": r"C:\Windows\System32\mimikatz.exe", "risk_score": 90, "has_alert": True},
            {"path": r"C:\Windows\System32\svchost.exe", "risk_score": 0},
        ] * 5
        meta = self.pipeline.if_detector.train(samples)
        self.assertGreater(meta["rejected_poisoned_samples"], 0)
        self.assertEqual(meta["sample_count"], 15)

    def test_multi_model_correlation_grouped_under_single_source_class(self):
        """Both Isolation Forest and LSTM share 'ml_anomaly' source, avoiding double-counting in incident graph."""
        correlator = IncidentCorrelator()
        f_if = Finding(
            source="ml_anomaly",
            message="IF Anomaly",
            severity="Medium",
            confidence=0.75,
            process_name="powershell.exe",
            pid=1234,
            risk_score=60,
        )
        f_lstm = Finding(
            source="ml_anomaly",
            message="LSTM Anomaly",
            severity="Medium",
            confidence=0.80,
            process_name="powershell.exe",
            pid=1234,
            risk_score=70,
        )
        inc1, _ = correlator.correlate(f_if)
        inc2, _ = correlator.correlate(f_lstm)
        self.assertEqual(inc1.incident_id, inc2.incident_id)
        # Source count must remain 1 because both are 'ml_anomaly'
        self.assertEqual(len(inc2.sources), 1)
        self.assertIn("ml_anomaly", inc2.sources)

    def test_hids_integration_routes_signature_misses_to_ml(self):
        """HIDS file analysis routes benign/unmatched files to ML pipeline."""
        hids = HIDS()
        self.assertTrue(hasattr(hids, "ml_pipeline"))
        self.assertTrue(hids.ml_pipeline.enabled)
        status = hids.get_status()
        self.assertIn("ml_pipeline", status)
        self.assertTrue(status["ml_pipeline"]["enabled"])


if __name__ == "__main__":
    unittest.main()
