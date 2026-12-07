"""Isolated end-to-end unit & integration test suite for HIDS.

SAFETY GUARANTEES:
- Every test runs inside its own tempfile.TemporaryDirectory().
- Uses isolated config.ini, SQLite DB, audit ledger, checkpoint key, rules/manifest,
  baseline/seal files, and ML model artifacts.
- Uses ONLY synthetic, inert test fixtures; never touches workspace real files,
  audit_ledger.jsonl, system_logs.db, or workspace ML models.
"""

from __future__ import annotations

import copy
import json
import math
import os
import secrets
import shutil
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import yara

from eval_pipeline import _write_isolated_config
from evaluation.synthetic_dataset import (
    build_dataset_manifest,
    build_group_a_yara_positives,
    build_group_b_yara_hard_negatives,
    build_group_c_ml_positives,
    build_group_d_ml_hard_negatives,
    build_ml_training_baseline,
    detect_train_eval_leakage,
)
from file_integrity import FileIntegrityManager
from finding import Finding
import hids as hids_module
from internal_integrity import InternalIntegrityMonitor
from isolation_forest_detector import IsolationForestAnomalyDetector
from lstm_detector import LSTMSequenceAnomalyDetector
from ml_pipeline import LSTMSequenceFeatureExtractor, MLDetectionPipeline
from quarantine_manager import QuarantineManager
from signature_manager import SignatureManager
from tamper_evident_log import AuditLedger, LedgerCompromisedError


class IsolatedHIDSTestCase(unittest.TestCase):
    """Base test case providing clean temporary workspace isolation."""

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="hids_e2e_test_")
        self._prev_hids = object.__getattribute__(hids_module.hids, "_instance")
        self._active_instances = []

    def tearDown(self):
        for inst in reversed(self._active_instances):
            try:
                inst.close()
            except Exception:
                pass
        hids_module.set_active_hids(self._prev_hids)
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _create_isolated_hids(self, mutate_config=None) -> hids_module.HIDS:
        sub_dir = tempfile.mkdtemp(dir=self.tmp_dir, prefix="inst_")
        cfg_path = _write_isolated_config(sub_dir)
        if mutate_config:
            mutate_config(cfg_path, sub_dir)
        inst = hids_module.HIDS(config_file=cfg_path)
        hids_module.set_active_hids(inst)
        inst.suspicious_activities.clear()
        self._active_instances.append(inst)
        return inst


class TestSyntheticDatasetLeakageAndManifest(IsolatedHIDSTestCase):
    def test_dataset_manifest_versioned_and_zero_leakage(self):
        manifest = build_dataset_manifest()
        self.assertEqual(manifest["dataset_version"], "1.0.0")
        self.assertIn("content_sha256", manifest)
        self.assertIn("validation_disclaimer", manifest)
        counts = manifest["group_counts"]
        for key in (
            "training_baseline",
            "A_yara_positives",
            "B_yara_hard_negatives",
            "C_ml_anomaly_positives",
            "D_ml_hard_negatives",
            "E_file_integrity",
            "F_end_to_end",
        ):
            self.assertGreater(counts[key], 0, f"Missing group {key}")

        leakage = detect_train_eval_leakage(manifest)
        self.assertFalse(leakage["leakage_detected"], f"Unexpected leakage: {leakage}")
        self.assertEqual(leakage["host_overlap"], [])
        self.assertEqual(leakage["period_overlap"], [])

    def test_leakage_detector_catches_duplicate_or_near_duplicate_overlap(self):
        manifest = copy.deepcopy(build_dataset_manifest())
        train_if = next(r for r in manifest["records"] if r.get("partition") == "train" and "sample" in r)
        # Inject identical workflow sample into eval partition -> must be flagged
        manifest["records"].append({
            "id": "EVAL-LEAK-DUP",
            "group": "D_ml_hard_negatives",
            "partition": "eval",
            "host_group": "Host-Eval-B",
            "time_period": "T2_eval",
            "event": dict(train_if["sample"]),
        })
        leakage = detect_train_eval_leakage(manifest)
        self.assertTrue(leakage["leakage_detected"])
        self.assertGreater(len(leakage["if_near_duplicate_overlap"]), 0)


class TestYARASignaturesAndUpdates(IsolatedHIDSTestCase):
    def test_initial_rule_persistence_failure_is_degraded(self):
        with patch("signature_manager.os.replace", side_effect=OSError("synthetic persistence failure")):
            sm = SignatureManager(
                signatures_path=os.path.join(self.tmp_dir, "no_persist.yara"),
                manifest_path=os.path.join(self.tmp_dir, "no_persist_manifest.json"),
                signing_key=secrets.token_bytes(32),
            )
        status = sm.get_status()
        self.assertFalse(status["healthy"])
        self.assertEqual(status["status"], "RULE_PERSISTENCE_FAILED")
        self.assertIn("synthetic persistence failure", status["persistence_error"])

    def test_invalid_disk_rules_and_tampered_manifest_report_degraded_state(self):
        rules_path = os.path.join(self.tmp_dir, "bad.yara")
        manifest_path = os.path.join(self.tmp_dir, "bad_manifest.json")
        key = secrets.token_bytes(32)
        with open(rules_path, "w", encoding="utf-8") as fh:
            fh.write("rule BROKEN_RULE { syntax error !!! }")
        sm = SignatureManager(
            signatures_path=rules_path,
            manifest_path=manifest_path,
            signing_key=key,
        )
        st = sm.get_status()
        self.assertFalse(st["healthy"])
        self.assertFalse(st["rules_valid"])
        self.assertIsNotNone(st["compile_error"])

        # Valid rules with stripped manifest_signature -> manifest_tampered
        good_rules = os.path.join(self.tmp_dir, "good.yara")
        good_manifest = os.path.join(self.tmp_dir, "good_manifest.json")
        sm2 = SignatureManager(
            signatures_path=good_rules,
            manifest_path=good_manifest,
            signing_key=key,
        )
        with open(good_manifest, "r", encoding="utf-8") as fh:
            m_data = json.load(fh)
        m_data.pop("manifest_signature", None)
        with open(good_manifest, "w", encoding="utf-8") as fh:
            json.dump(m_data, fh)
        sm2_reloaded = SignatureManager(
            signatures_path=good_rules,
            manifest_path=good_manifest,
            signing_key=key,
        )
        self.assertTrue(sm2_reloaded.manifest_tampered)
        self.assertFalse(sm2_reloaded.get_status()["healthy"])

        # Also verify HIDS readiness exposes degraded signature status
        def _break_rules(_cfg, base_dir):
            with open(os.path.join(base_dir, "signatures_active.yara"), "w", encoding="utf-8") as f:
                f.write("rule BROKEN_ON_STARTUP { broken }")
        h = self._create_isolated_hids(mutate_config=_break_rules)
        client = hids_module.app.test_client()
        readiness = client.get("/api/readiness").get_json()
        self.assertEqual(readiness["subsystems"]["signatures"]["status"], "INVALID_DISK_RULES_FALLBACK")
        self.assertFalse(readiness["subsystems"]["signatures"]["rules_valid"])

    def test_yara_update_validation_atomic_and_rollback(self):
        h = self._create_isolated_hids()
        orig_ver = h.sig_manager.active_version
        # Reject empty & broken rule source without mutating active rules
        ok_empty, _ = h.update_signatures("   ", "2.1.0")
        self.assertFalse(ok_empty)
        ok_bad, _ = h.update_signatures("rule BAD { broken ", "2.1.0")
        self.assertFalse(ok_bad)
        self.assertEqual(h.sig_manager.active_version, orig_ver)

        # Valid update
        valid_rule = '''
rule RULE_TEST_CUSTOM_SYNTHETIC_01 {
    meta:
        version = "2.5.0"
        severity = "High"
        confidence = "0.91"
        category = "test_only"
    strings:
        $m = "HIDS_SYNTHETIC_TEST_MARKER_XYZ_991" ascii
    condition:
        $m
}
'''
        ok_upd, msg_upd = h.update_signatures(valid_rule, "2.5.0", category="test_only", analyst_id="sec_op")
        self.assertTrue(ok_upd, msg_upd)
        self.assertEqual(h.sig_manager.active_version, "2.5.0")

        test_file = os.path.join(self.tmp_dir, "custom_marker.txt")
        with open(test_file, "w", encoding="utf-8") as fh:
            fh.write("benign prefix HIDS_SYNTHETIC_TEST_MARKER_XYZ_991")
        hits = h.sig_manager.active_rules.match(test_file)
        self.assertTrue(any(m.rule == "RULE_TEST_CUSTOM_SYNTHETIC_01" for m in hits))

        # Rollback restores previous version cleanly
        ok_rb, msg_rb = h.rollback_signatures(analyst_id="sec_op")
        self.assertTrue(ok_rb, msg_rb)
        self.assertEqual(h.sig_manager.active_version, orig_ver)
        hits_after = h.sig_manager.active_rules.match(test_file)
        self.assertFalse(any(m.rule == "RULE_TEST_CUSTOM_SYNTHETIC_01" for m in hits_after))

    def test_yara_hit_full_provenance_skips_ml_and_hard_negatives_clean(self):
        h = self._create_isolated_hids()
        if_train, lstm_train, _ = build_ml_training_baseline()
        h.ml_pipeline.train_on_benign_observations(if_train, benign_sequences=lstm_train)

        watch_dir = h.config.get("PATHS", "watch_paths")
        # Positive YARA file
        pos = build_group_a_yara_positives()[0]
        pos_path = os.path.join(watch_dir, pos["filename"])
        with open(pos_path, "w", encoding="utf-8") as fh:
            fh.write(pos["content"])
        matches = h.analyze_file(pos_path, "SCAN")
        self.assertTrue(matches)
        yara_findings = [f for f in h.suspicious_activities if pos["filename"] in (f.process_path or f.message)]
        self.assertEqual(len(yara_findings), 1)
        yf = yara_findings[0]
        self.assertEqual(yf.detection_source, "yara")
        self.assertEqual(yf.detection_methods, ["yara"])
        self.assertIn(pos["expected_rule"], yf.yara_rules)
        details = yf.evidence.get("yara_matches_detail", [])
        self.assertTrue(details)
        self.assertEqual(details[0]["category"], pos["expected_category"])
        self.assertEqual(details[0]["matched_target"].lower(), os.path.abspath(pos_path).lower())
        self.assertIn("timestamp", details[0])
        self.assertGreater(yf.confidence, 0.0)

        # Group B Hard Negatives -> 0 YARA matches and 0 alerts
        for neg in build_group_b_yara_hard_negatives():
            neg_path = os.path.join(watch_dir, neg["filename"])
            with open(neg_path, "w", encoding="utf-8") as fh:
                fh.write(neg["content"])
            before = len(h.suspicious_activities)
            neg_matches = h.analyze_file(neg_path, "SCAN")
            self.assertEqual(len(neg_matches), 0, f"Unexpected YARA match on {neg['id']}")
            self.assertEqual(len(h.suspicious_activities), before, f"Unexpected finding on {neg['id']}")

    def test_analyze_process_yara_hit_skips_ml_and_miss_routes_to_ml(self):
        h = self._create_isolated_hids()
        if_train, lstm_train, _ = build_ml_training_baseline()
        h.ml_pipeline.train_on_benign_observations(if_train, benign_sequences=lstm_train)

        # Signature hit in process command line -> 1 alert, no duplicate ML finding
        before = len(h.suspicious_activities)
        h.analyze_process(
            name="powershell.exe",
            pid=77101,
            path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            command_line="powershell.exe -WindowStyle Hidden -EncodedCommand UABhAHkAbABvAGEAZAA=",
            parent_pid=4,
            parent_name="winword.exe",
        )
        new_proc_findings = h.suspicious_activities[before:]
        self.assertTrue(any(f.detection_source == "yara" for f in new_proc_findings))
        self.assertFalse(any(f.detection_source in ("isolation_forest", "lstm") for f in new_proc_findings))

        # Signature miss in analyze_process routes event directly to ML pipeline
        observed_calls = []
        orig_eval = h.ml_pipeline.evaluate_telemetry
        def _spy_eval(event_dict, has_signature_match=False, session_key=None):
            observed_calls.append((event_dict.get("name"), has_signature_match))
            return orig_eval(event_dict, has_signature_match=has_signature_match, session_key=session_key)
        h.ml_pipeline.evaluate_telemetry = _spy_eval
        try:
            h.analyze_process(
                name="benign_miss_probe.exe",
                pid=77102,
                path=r"C:\Program Files\Eval\benign_miss_probe.exe",
                command_line="benign_miss_probe.exe --status",
                parent_pid=4,
                parent_name="explorer.exe",
            )
            self.assertIn(("benign_miss_probe.exe", False), observed_calls)
        finally:
            h.ml_pipeline.evaluate_telemetry = orig_eval

        # Anomalous non-YARA process traits raise Isolation Forest finding (alert-only)
        ml_findings = h.ml_pipeline.evaluate_telemetry(
            build_group_c_ml_positives()[0]["event"],
            has_signature_match=False,
        )
        self.assertTrue(any(f.detection_source == "isolation_forest" for f in ml_findings))


class TestIsolationForestAndLSTMHardening(IsolatedHIDSTestCase):
    def test_rejects_malformed_poisoned_nonfinite_and_insufficient_training_input(self):
        key = secrets.token_bytes(32)
        if_det = IsolationForestAnomalyDetector(
            model_path=os.path.join(self.tmp_dir, "if.json"),
            signing_key=key,
        )
        lstm_det = LSTMSequenceAnomalyDetector(
            model_path=os.path.join(self.tmp_dir, "lstm.json"),
            signing_key=key,
        )
        # Insufficient samples
        with self.assertRaises(ValueError):
            if_det.train([{"process_name": "a.exe", "risk_score": 0}] * 3)
        with self.assertRaises(ValueError):
            lstm_det.train([])

        # Malformed + poisoned + non-finite inputs mixed with valid baseline
        valid_if, valid_seqs, _ = build_ml_training_baseline()
        bad_if = valid_if[:25] + [
            "not_a_dict",
            {"process_name": "poison.exe", "risk_score": 85},
            {"process_name": "attack.exe", "has_alert": True, "risk_score": 5},
            {"process_name": "unreviewed.exe", "analyst_reviewed": False, "risk_score": 0},
            {"process_name": "nan.exe", "size_bytes": float("nan"), "risk_score": 0},
        ]
        meta_if = if_det.train(bad_if)
        self.assertEqual(meta_if["sample_count"], 25)
        self.assertEqual(meta_if["rejected_poisoned_samples"], 3)
        self.assertEqual(meta_if["rejected_malformed_samples"], 2)

        # LSTM rejects poisoned sequence completely while training on clean ones
        poisoned_seq = [{"source": "process", "action": "process_created", "is_attack": True}, {"source": "file", "action": "file_created"}]
        meta_lstm = lstm_det.train(valid_seqs[:10] + [poisoned_seq])
        self.assertEqual(meta_lstm["sequences_trained"], 10)
        self.assertGreaterEqual(meta_lstm["rejected_poisoned_sequences"], 1)

    def test_trained_weights_persistence_tamper_rejection_and_reload_parity(self):
        key = secrets.token_bytes(32)
        if_path = os.path.join(self.tmp_dir, "if_model.json")
        lstm_path = os.path.join(self.tmp_dir, "lstm_model.json")
        pipe = MLDetectionPipeline(
            enabled=True,
            shadow_mode=True,
            if_model_path=if_path,
            lstm_model_path=lstm_path,
            signing_key=key,
        )
        if_train, lstm_train, _ = build_ml_training_baseline()
        pipe.train_on_benign_observations(if_train, benign_sequences=lstm_train)

        # Confirm LSTM recurrent weights are non-trivial and actually trained
        self.assertTrue(pipe.lstm_detector.is_trained)
        self.assertGreater(float(abs(pipe.lstm_detector.cell.W).sum()), 0.0)
        self.assertGreater(float(abs(pipe.lstm_detector.cell.U).sum()), 0.0)

        # Verify score parity across save/load
        ev = build_group_c_ml_positives()[0]["event"]
        before_res = pipe.if_detector.score_event(ev)
        self.assertTrue(before_res["trained"])
        self.assertIn("top_contributing_features", before_res)

        pipe_reloaded = MLDetectionPipeline(
            enabled=True,
            shadow_mode=True,
            if_model_path=if_path,
            lstm_model_path=lstm_path,
            signing_key=key,
        )
        self.assertTrue(pipe_reloaded.if_detector.is_trained)
        self.assertTrue(pipe_reloaded.lstm_detector.is_trained)
        after_res = pipe_reloaded.if_detector.score_event(ev)
        self.assertEqual(before_res["score"], after_res["score"])

        # Tamper model metadata HMAC -> both detectors must reject and report TAMPERED_UNAVAILABLE
        for mpath in (pipe.if_detector.meta_path, pipe.lstm_detector.meta_path):
            with open(mpath, "r", encoding="utf-8") as fh:
                blob = json.load(fh)
            blob["threshold"] = 0.11  # silent unauthorized change
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(blob, fh)

        pipe_tampered = MLDetectionPipeline(
            enabled=True,
            shadow_mode=True,
            if_model_path=if_path,
            lstm_model_path=lstm_path,
            signing_key=key,
        )
        st = pipe_tampered.get_model_status()
        self.assertEqual(st["overall_status"], "TAMPERED_UNAVAILABLE")
        self.assertFalse(st["unknown_behavior_detection_active"])
        self.assertTrue(st["tampered"])
        self.assertEqual(pipe_tampered.evaluate_telemetry(ev, has_signature_match=False), [])

        # Also verify tampered / corrupt model artifacts are surfaced truthfully through HIDS Flask APIs
        def _inject_tampered_ml(_cfg, base_dir):
            h_tmp = hids_module.HIDS(_cfg)
            try:
                h_tmp.ml_pipeline.train_on_benign_observations(if_train, benign_sequences=lstm_train)
                if_meta = h_tmp.ml_pipeline.if_detector.meta_path
                lstm_meta = h_tmp.ml_pipeline.lstm_detector.meta_path
            finally:
                h_tmp.close()
            with open(if_meta, "r", encoding="utf-8") as fh:
                b = json.load(fh)
            b["threshold"] = 0.05
            with open(if_meta, "w", encoding="utf-8") as fh:
                json.dump(b, fh)
            with open(lstm_meta, "w", encoding="utf-8") as fh:
                fh.write("{corrupt-json")

        h_bad_ml = self._create_isolated_hids(mutate_config=_inject_tampered_ml)
        client = hids_module.app.test_client()
        ml_api = client.get("/api/ml/status").get_json()
        ml_st = ml_api["status"]
        self.assertEqual(ml_st["overall_status"], "TAMPERED_UNAVAILABLE")
        self.assertFalse(ml_st["unknown_behavior_detection_active"])
        self.assertTrue(ml_st["tampered"])
        readiness = client.get("/api/readiness").get_json()
        self.assertEqual(readiness["subsystems"]["anomaly_models"]["status"], "TAMPERED_UNAVAILABLE")
        self.assertEqual(readiness["deployment_state"], "DEGRADED_UNHEALTHY")

    def test_lstm_session_timeout_and_bounded_memory(self):
        key = secrets.token_bytes(32)
        det = LSTMSequenceAnomalyDetector(
            model_path=os.path.join(self.tmp_dir, "lstm_bound.json"),
            session_timeout_seconds=0.1,
            signing_key=key,
        )
        _, seqs, _ = build_ml_training_baseline()
        det.train(seqs[:10])

        ev = {"source": "process", "action": "process_created"}
        det.record_and_score_event("sess_timeout", ev)
        self.assertEqual(len(det.sessions["sess_timeout"]), 1)
        time.sleep(0.15)
        res_after = det.record_and_score_event("sess_timeout", ev)
        # Session timed out and reset -> back to length 1
        self.assertEqual(res_after["status"], "INSUFFICIENT_SEQUENCE_LENGTH")
        self.assertEqual(len(det.sessions["sess_timeout"]), 1)

        # Verify bounded session count
        det.session_timeout_seconds = 300.0
        for i in range(det.MAX_TRACKED_SESSIONS + 50):
            det.record_and_score_event(f"sess_{i}", ev)
        self.assertLessEqual(len(det.sessions), det.MAX_TRACKED_SESSIONS)

    def test_configurable_thresholds_honored(self):
        key = secrets.token_bytes(32)
        if_path = os.path.join(self.tmp_dir, "if_thresh.json")
        det_strict = IsolationForestAnomalyDetector(model_path=if_path, threshold=0.25, signing_key=key)
        if_train, _, _ = build_ml_training_baseline()
        det_strict.train(if_train)
        det_relaxed = IsolationForestAnomalyDetector(model_path=if_path, threshold=0.99, signing_key=key)
        ev = build_group_d_ml_hard_negatives()[0]["event"]
        res_strict = det_strict.score_event(ev)
        res_relaxed = det_relaxed.score_event(ev)
        self.assertEqual(res_strict["threshold"], 0.25)
        self.assertEqual(res_relaxed["threshold"], 0.99)
        self.assertFalse(res_relaxed["is_anomaly"])

    def test_every_yara_rule_has_five_inert_positive_variants(self):
        import re
        rules_path = os.path.join(os.path.dirname(__file__), "signatures_active.yara")
        with open(rules_path, "r", encoding="utf-8") as fh:
            yara_text = fh.read()
        rule_names = re.findall(r"^rule\s+(\w+)\s*\{", yara_text, flags=re.MULTILINE)
        positives = build_group_a_yara_positives()
        compiled_rules = yara.compile(filepath=rules_path)
        self.assertEqual(len(positives), len(rule_names) * 5)
        self.assertEqual({record["expected_rule"] for record in positives}, set(rule_names))
        for rule_name in rule_names:
            variants = [r for r in positives if r["expected_rule"] == rule_name]
            self.assertEqual(len(variants), 5, f"Rule {rule_name} must have exactly five positive fixtures")
            for variant in variants:
                self.assertEqual(variant["label"], "malicious_synthetic_marker")
                self.assertIn("SYNTHETIC INERT", variant["content"])
                matches = compiled_rules.match(data=variant["content"].encode("utf-8"))
                matched_rules = {match.rule for match in matches}
                self.assertIn(
                    rule_name,
                    matched_rules,
                    f"Fixture {variant['id']} did not match expected YARA rule {rule_name}",
                )

    def test_malformed_and_nonfinite_isolation_forest_events_fail_closed(self):
        key = secrets.token_bytes(32)
        det = IsolationForestAnomalyDetector(model_path=os.path.join(self.tmp_dir, "if_hardened.json"), signing_key=key)
        if_train, _, _ = build_ml_training_baseline()
        det.train(if_train)

        for bad_event in (
            None,
            "not-an-event",
            {"process_name": "nan.exe", "size_bytes": float("nan")},
            {"process_name": "inf.exe", "size_bytes": float("inf")},
        ):
            result = det.score_event(bad_event)
            self.assertFalse(result["is_anomaly"])
            self.assertIn("status", result)

    def test_synthetic_anomaly_corpus_detects_positives_and_rejects_hard_negatives(self):
        key = secrets.token_bytes(32)
        if_det = IsolationForestAnomalyDetector(
            model_path=os.path.join(self.tmp_dir, "if_corpus.json"), signing_key=key
        )
        lstm_det = LSTMSequenceAnomalyDetector(
            model_path=os.path.join(self.tmp_dir, "lstm_corpus.json"), signing_key=key
        )
        if_training, lstm_training, _ = build_ml_training_baseline()
        if_det.train(if_training)
        lstm_det.train(lstm_training)

        records = build_group_c_ml_positives() + build_group_d_ml_hard_negatives()
        self.assertEqual(len(build_group_c_ml_positives()), 5)
        self.assertEqual(len(build_group_d_ml_hard_negatives()), 6)
        for record in records:
            expected_anomaly = record["label"] == "anomalous"
            with self.subTest(sample=record["id"]):
                if "event" in record:
                    result = if_det.score_event(record["event"])
                    self.assertTrue(math.isfinite(result["score"]))
                    self.assertEqual(result["is_anomaly"], expected_anomaly)
                else:
                    token_ids = [
                        LSTMSequenceFeatureExtractor.token_to_id(
                            LSTMSequenceFeatureExtractor.classify_event(event)
                        )
                        for event in record["sequence"]
                    ]
                    score, _ = lstm_det.score_sequence(token_ids)
                    self.assertTrue(math.isfinite(score))
                    self.assertEqual(score >= lstm_det.threshold, expected_anomaly)

    def test_lstm_hardened_weight_threshold_and_drift_bounds(self):
        key = secrets.token_bytes(32)
        det = LSTMSequenceAnomalyDetector(model_path=os.path.join(self.tmp_dir, "lstm_hardened.json"), threshold=0.70, signing_key=key)
        _, sequences, _ = build_ml_training_baseline()
        det.train(sequences)

        normal = det.score_sequence([1, 2, 6])[0]
        attack = det.score_sequence([1, 4, 5, 7, 1])[0]
        self.assertTrue(math.isfinite(normal) and 0.0 <= normal <= 1.0)
        self.assertTrue(math.isfinite(attack) and 0.0 <= attack <= 1.0)

        for i in range(30):
            det.recent_scores.append(0.95)
        drift = det.get_drift_stats()
        self.assertTrue(drift["drift_detected"])
        self.assertEqual(drift["status"], "DRIFT_ALERT")

        invalid_session_event = {"source": "process", "action": "process_created", "risk_score": float("nan")}
        result = det.record_and_score_event("malformed_session", invalid_session_event)
        self.assertEqual(result["status"], "INVALID_EVENT")
        self.assertNotIn("malformed_session", det.sessions)
        valid_event = {"source": "process", "action": "process_created"}
        self.assertEqual(det.record_and_score_event("", valid_event)["status"], "INVALID_SESSION_KEY")
        self.assertEqual(det.record_and_score_event("malformed_type", None)["status"], "INVALID_EVENT")

        for invalid_tokens in ([1, det.vocab_size], [1, True], [1, 2] * 9, "not-a-sequence"):
            with self.assertRaises(ValueError):
                det.score_sequence(invalid_tokens)

    def test_audit_ledger_rejects_unknown_security_mode_fail_closed(self):
        ledger = AuditLedger(
            ledger_path=os.path.join(self.tmp_dir, "invalid_mode.jsonl"),
            checkpoint_path=os.path.join(self.tmp_dir, "invalid_mode.json"),
            key_path=os.path.join(self.tmp_dir, "invalid_mode.key"),
            security_mode="totally_untrusted_mode",
        )
        self.assertFalse(ledger.is_operational())
        self.assertTrue(ledger.is_compromised)
        self.assertIn("FAILED_CLOSED_INVALID_SECURITY_MODE", ledger.protection_status)
        with self.assertRaises(LedgerCompromisedError):
            ledger.append_record("SHOULD_NOT_WRITE", {"test": True})

    def test_windows_enforced_ledger_refuses_external_key_without_protections(self):
        with patch.dict(os.environ, {"HIDS_CHECKPOINT_KEY": "synthetic-test-key"}):
            ledger = AuditLedger(
                ledger_path=os.path.join(self.tmp_dir, "external_key.jsonl"),
                checkpoint_path=os.path.join(self.tmp_dir, "external_key_checkpoint.json"),
                key_path=os.path.join(self.tmp_dir, "external_key.key"),
                security_mode="windows_enforced",
            )
        self.assertFalse(ledger.is_operational())
        with self.assertRaises(LedgerCompromisedError):
            ledger.append_record("UNPROTECTED_WRITE", {"test": True})


class TestAuditLedgerAndFileIntegrity(IsolatedHIDSTestCase):
    def test_append_rechecks_full_chain_and_rejects_malformed_record_shapes(self):
        ledger_file = os.path.join(self.tmp_dir, "middle_tamper.jsonl")
        ledger = AuditLedger(
            ledger_path=ledger_file,
            checkpoint_path=os.path.join(self.tmp_dir, "middle_tamper_checkpoint.json"),
            key_path=os.path.join(self.tmp_dir, "middle_tamper.key"),
            security_mode="portable_dev",
        )
        ledger.append_record("FIRST", {"value": 1})
        ledger.append_record("SECOND", {"value": 2})
        with open(ledger_file, "r+", encoding="utf-8") as fh:
            contents = fh.read().replace('"value": 1', '"value": 9', 1)
            fh.seek(0)
            fh.write(contents)
            fh.truncate()
        with self.assertRaises(LedgerCompromisedError):
            ledger.append_record("AFTER_TAMPER", {"value": 3})
        self.assertTrue(ledger.is_compromised)

        malformed = AuditLedger(
            ledger_path=os.path.join(self.tmp_dir, "malformed_record.jsonl"),
            checkpoint_path=os.path.join(self.tmp_dir, "malformed_checkpoint.json"),
            key_path=os.path.join(self.tmp_dir, "malformed.key"),
            security_mode="portable_dev",
        )
        with open(malformed.ledger_path, "w", encoding="utf-8") as fh:
            fh.write("[]\n")
        with self.assertRaises(LedgerCompromisedError):
            malformed.append_record("AFTER_MALFORMED", {"value": 1})

    def test_checkpoint_write_failure_blocks_followup_writes(self):
        ledger = AuditLedger(
            ledger_path=os.path.join(self.tmp_dir, "checkpoint_failure.jsonl"),
            checkpoint_path=os.path.join(self.tmp_dir, "checkpoint_failure.json"),
            key_path=os.path.join(self.tmp_dir, "checkpoint_failure.key"),
            security_mode="portable_dev",
        )
        with patch.object(ledger, "_write_checkpoint", side_effect=OSError("synthetic checkpoint failure")):
            with self.assertRaises(LedgerCompromisedError):
                ledger.append_record("CHECKPOINT_FAILURE", {"value": 1})
        self.assertTrue(ledger.is_compromised)
        with self.assertRaises(LedgerCompromisedError):
            ledger.append_record("FOLLOWUP", {"value": 2})

    def test_concurrent_multi_instance_ledger_writers_remain_chain_valid(self):
        ledger_file = os.path.join(self.tmp_dir, "conc_audit.jsonl")
        cp_file = os.path.join(self.tmp_dir, "conc_cp.json")
        key_file = os.path.join(self.tmp_dir, "conc.key")
        errors = []

        def _writer(tid: int):
            try:
                inst = AuditLedger(
                    ledger_path=ledger_file,
                    checkpoint_path=cp_file,
                    key_path=key_file,
                    security_mode="portable_dev",
                )
                for j in range(15):
                    inst.append_record("CONCURRENT_TEST", {"thread": tid, "idx": j})
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_writer, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(errors, [])
        verifier = AuditLedger(
            ledger_path=ledger_file,
            checkpoint_path=cp_file,
            key_path=key_file,
            security_mode="portable_dev",
        )
        ok, ver_errors = verifier.verify_integrity()
        self.assertTrue(ok, f"Concurrent ledger integrity errors: {ver_errors}")
        with open(ledger_file, "r", encoding="utf-8") as fh:
            written_records = [line for line in fh if line.strip()]
        self.assertEqual(len(written_records), 60)

    def test_tampered_ledger_fails_closed_and_surfaces_recovery_to_api(self):
        h = self._create_isolated_hids()
        h.audit_ledger.append_record("BOOT_CHECK", {"ok": True})
        # Corrupt ledger record on disk -> fails closed
        with open(h.audit_ledger.ledger_path, "r+", encoding="utf-8") as fh:
            raw = fh.readline()
            fh.seek(0)
            fh.write(raw.replace('"ok": true', '"ok": false'))
            fh.truncate()

        with self.assertRaises(LedgerCompromisedError):
            h.audit_ledger.append_record("POST_TAMPER", {"should_fail": True})
        self.assertFalse(h.audit_ledger.is_operational())
        self.assertTrue(h.audit_ledger.get_recovery_action())

        # Security-sensitive actions refuse closed via API / methods
        client = hids_module.app.test_client()
        tok = client.get("/api/csrf-token").get_json()["csrf_token"]
        readiness = client.get("/api/readiness").get_json()
        self.assertFalse(readiness["subsystems"]["audit_ledger"]["operational"])
        self.assertTrue(readiness["subsystems"]["audit_ledger"]["recovery_action"])

        ok_sig, msg_sig = h.update_signatures("rule R { condition: true }", "9.9.9")
        self.assertFalse(ok_sig)
        self.assertIn("ledger", msg_sig.lower())

        r_restore = client.post(
            "/api/permissions/restore",
            headers={"X-CSRF-Token": tok},
            json={
                "filename": "none.txt",
                "destination_path": os.path.join(self.tmp_dir, "restored.txt"),
                "analyst_id": "op1",
                "confirmation": True,
                "justification": "Testing fail-closed ledger guard",
            },
        )
        self.assertEqual(r_restore.status_code, 503)
        r_purge = client.post(
            "/api/permissions/purge",
            headers={"X-CSRF-Token": tok},
            json={
                "filename": "none.txt",
                "analyst_id": "op1",
                "confirmation": True,
                "justification": "Testing fail-closed ledger guard",
            },
        )
        self.assertEqual(r_purge.status_code, 503)

    def test_quarantine_honest_acl_reporting_and_audit_provenance(self):
        ledger = AuditLedger(
            ledger_path=os.path.join(self.tmp_dir, "q_audit.jsonl"),
            checkpoint_path=os.path.join(self.tmp_dir, "q_cp.json"),
            key_path=os.path.join(self.tmp_dir, "q.key"),
            security_mode="portable_dev",
        )
        qm = QuarantineManager(
            quarantine_dir=os.path.join(self.tmp_dir, "q_dir"),
            audit_ledger=ledger,
        )
        src_file = os.path.join(self.tmp_dir, "inert_quarantine_target.txt")
        with open(src_file, "w", encoding="utf-8") as fh:
            fh.write("SYNTHETIC_QUARANTINE_PAYLOAD")

        q_path = qm.quarantine_file(src_file, reason="YARA match", analyst_id="op1", finding_id="fid-123")
        self.assertIsNotNone(q_path)
        self.assertEqual(qm.last_audit_record["payload"]["finding_id"], "fid-123")
        self.assertEqual(qm.last_audit_record["payload"]["analyst_id"], "op1")
        self.assertIsInstance(qm.acl_protected, bool)

        q_name = os.path.basename(q_path)
        ok_r, msg_r = qm.restore_file(q_name, analyst_id="op1", justification="False positive verified")
        self.assertTrue(ok_r, msg_r)
        self.assertTrue(os.path.exists(src_file))
        # Re-quarantine then purge
        q_path2 = qm.quarantine_file(src_file, reason="Confirmed", analyst_id="op1", finding_id="fid-124")
        self.assertIsNotNone(q_path2)
        ok_p, msg_p = qm.purge_quarantined_file(os.path.basename(q_path2), analyst_id="op1", justification="Retention policy")
        self.assertTrue(ok_p, msg_p)

    def test_file_integrity_and_internal_seal_tamper_controls(self):
        int_dir = os.path.join(self.tmp_dir, "int_controls")
        os.makedirs(int_dir, exist_ok=True)
        target = os.path.join(int_dir, "critical.cfg")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("v=1\n")
        fim = FileIntegrityManager(baseline_path=os.path.join(int_dir, "fim.json"))
        fim.check_file_and_update(target, record_new=True, auto_update_baseline=True)
        fim.save_baseline()
        self.assertIsNone(fim.check_file_and_update(target, record_new=False, auto_update_baseline=False)[0])

        # Modification records expected + observed SHA-256
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("v=2\n")
        mod_finding, _ = fim.check_file_and_update(target, record_new=False, auto_update_baseline=False)
        self.assertIsNotNone(mod_finding)
        self.assertNotEqual(mod_finding.evidence["expected_sha256"], mod_finding.evidence["observed_sha256"])

        # Deletion / missing file reports expected baseline hash
        os.remove(target)
        missing = fim.check_missing_files(set())
        self.assertEqual(len(missing), 1)
        self.assertTrue(missing[0].evidence.get("expected_sha256"))

        # Unexpected new file flags when flag_unexpected=True
        unexpected = os.path.join(int_dir, "unexpected_drop.cfg")
        with open(unexpected, "w", encoding="utf-8") as fh:
            fh.write("unexpected=1\n")
        unexp_finding, _ = fim.check_file_and_update(unexpected, record_new=False, flag_unexpected=True, auto_update_baseline=False)
        self.assertIsNotNone(unexp_finding)
        self.assertIn("UNEXPECTED FILE", unexp_finding.message)

        # Signed internal seal tamper rejection and selective authorized reseal
        seal_file = os.path.join(int_dir, "internal_seal.json")
        key = secrets.token_bytes(32)
        with open(unexpected, "w", encoding="utf-8") as fh:
            fh.write("sealed_v=1\n")
        iim = InternalIntegrityMonitor(
            critical_files=[unexpected],
            seal_path=seal_file,
            auto_seal_if_missing=True,
            signing_key=key,
            security_mode="portable_dev",
        )
        self.assertEqual(iim.check_internal_integrity(), [])

        with open(unexpected, "w", encoding="utf-8") as fh:
            fh.write("sealed_v=2_authorized\n")
        self.assertTrue(iim.update_component_seal(unexpected))
        self.assertEqual(iim.check_internal_integrity(), [])

        # Stripped seal signature fails closed and blocks future update_component_seal
        with open(seal_file, "r", encoding="utf-8") as fh:
            raw_seal = json.load(fh)
        raw_seal.pop("seal_signature", None)
        with open(seal_file, "w", encoding="utf-8") as fh:
            json.dump(raw_seal, fh)
        iim_tampered = InternalIntegrityMonitor(
            critical_files=[unexpected],
            seal_path=seal_file,
            auto_seal_if_missing=False,
            signing_key=key,
            security_mode="portable_dev",
        )
        self.assertTrue(iim_tampered.seal_tampered)
        self.assertFalse(iim_tampered.update_component_seal(unexpected))
        self.assertTrue(iim_tampered.check_internal_integrity())


class TestAlertPersistencePollingAndGuardrails(IsolatedHIDSTestCase):
    def test_alert_end_to_end_cursor_polling_and_ack_sync(self):
        h = self._create_isolated_hids()
        watch_dir = h.config.get("PATHS", "watch_paths")
        pos_file = os.path.join(watch_dir, "api_yara_test.txt")
        with open(pos_file, "w", encoding="utf-8") as fh:
            fh.write("vssadmin.exe delete shadows /all /quiet\n")
        h.analyze_file(pos_file, "API_SCAN")
        h.log_database.flush(timeout=3.0)

        client = hids_module.app.test_client()
        tok = client.get("/api/csrf-token").get_json()["csrf_token"]

        recent1 = client.get("/api/alerts/recent").get_json()
        self.assertTrue(recent1["success"])
        matches = [a for a in recent1["alerts"] if "api_yara_test.txt" in (a.get("file_path") or a.get("message") or "")]
        self.assertEqual(len(matches), 1)
        alert_obj = matches[0]
        self.assertEqual(alert_obj["detection_source"], "yara")
        self.assertTrue(alert_obj["sha256"])

        # Repeated poll with next_cursor returns 0 alerts
        recent2 = client.get(f"/api/alerts/recent?cursor={recent1['next_cursor']}").get_json()
        self.assertEqual(recent2["count"], 0)

        # Acknowledge alert -> updates both SQLite DB and memory
        fid = alert_obj["finding_id"]
        ack_res = client.post(
            f"/api/findings/{fid}/acknowledge",
            headers={"X-CSRF-Token": tok},
            json={"analyst_id": "soc_analyst"},
        )
        self.assertEqual(ack_res.status_code, 200)
        db_row = h.log_database.get_event_by_id(fid)
        self.assertTrue(db_row["acknowledged"])
        self.assertEqual(db_row["acknowledged_by"], "soc_analyst")

        # Unknown finding ID returns 404 honestly
        missing_ack = client.post(
            "/api/findings/nonexistent-id-000/acknowledge",
            headers={"X-CSRF-Token": tok},
            json={"analyst_id": "soc_analyst"},
        )
        self.assertEqual(missing_ack.status_code, 404)

    def test_db_write_failure_is_reported_honestly(self):
        h = self._create_isolated_hids()
        # Simulate SQLite batch write failure
        orig_db_path = h.log_database.db_path
        h.log_database.db_path = os.path.join(self.tmp_dir, "nonexistent_dir_blocked", "\x00bad.db")
        f = Finding(source="file", message="Test DB Failure", severity="High")
        h.record_finding(f)
        h.log_database.flush(timeout=2.0)
        self.assertGreater(h.log_database.write_failure_count, 0)
        self.assertIsNotNone(h.log_database.last_write_error)

        status = h.get_status()
        self.assertGreater(status["database_status"]["write_failure_count"], 0)
        h.log_database.db_path = orig_db_path

        # Failed DB acknowledgement returns 500 rather than silent 200 and does not mutate memory
        orig_ack = h.log_database.acknowledge_alert
        def _fail_ack(*_args, **_kwargs):
            raise RuntimeError("Simulated SQLite write failure")
        h.log_database.acknowledge_alert = _fail_ack
        try:
            client = hids_module.app.test_client()
            tok = client.get("/api/csrf-token").get_json()["csrf_token"]
            res = client.post(
                f"/api/findings/{f.finding_id}/acknowledge",
                headers={"X-CSRF-Token": tok},
                json={"analyst_id": "soc_analyst"},
            )
            self.assertEqual(res.status_code, 500)
            self.assertFalse(res.get_json().get("persisted_to_db", True))
            self.assertFalse(f.acknowledged)
        finally:
            h.log_database.acknowledge_alert = orig_ack

    def test_ml_only_containment_blocked_even_on_db_fallback(self):
        h = self._create_isolated_hids()
        if_train, lstm_train, _ = build_ml_training_baseline()
        h.ml_pipeline.train_on_benign_observations(if_train, benign_sequences=lstm_train)

        ml_f = h.ml_pipeline.evaluate_telemetry(build_group_c_ml_positives()[0]["event"], False)[0]
        ml_f.pid = 88991
        h.record_finding(ml_f)
        h.log_database.flush(timeout=3.0)

        # Clear in-memory cache to force SQLite fallback resolution
        h.suspicious_activities.clear()
        h.config.set("RESPONSE", "kill_process", "true")
        h.config.set("RESPONSE", "quarantine", "true")

        client = hids_module.app.test_client()
        tok = client.get("/api/csrf-token").get_json()["csrf_token"]

        watch_file = os.path.join(h.config.get("PATHS", "watch_paths"), "dummy_ml.txt")
        with open(watch_file, "w", encoding="utf-8") as fh:
            fh.write("inert")

        r_term = client.post(
            "/api/permissions/terminate",
            headers={"X-CSRF-Token": tok},
            json={
                "pid": 88991,
                "finding_id": ml_f.finding_id,
                "analyst_id": "op1",
                "confirmation": True,
                "justification": "Testing ML containment safeguard",
            },
        )
        self.assertEqual(r_term.status_code, 403)
        self.assertIn("ML anomaly", r_term.get_json()["error"])

        r_quar = client.post(
            "/api/permissions/quarantine",
            headers={"X-CSRF-Token": tok},
            json={
                "file_path": watch_file,
                "finding_id": ml_f.finding_id,
                "analyst_id": "op1",
                "confirmation": True,
                "justification": "Testing ML containment safeguard",
            },
        )
        self.assertEqual(r_quar.status_code, 403)
        self.assertIn("ML anomaly", r_quar.get_json()["error"])
