"""Isolated end-to-end evaluation runner for HIDS Groups A-F.

Executes inside an isolated temporary directory so it never touches the
workspace config.ini, SQLite DB, audit ledger, signing key, or ML artifacts.
Outputs deterministic metrics and saves evaluation/eval_report.json.
"""

from __future__ import annotations

import configparser
import hashlib
import json
import os
import secrets
import shutil
import statistics
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from evaluation.synthetic_dataset import (
    VALIDATION_DISCLAIMER,
    build_ml_training_baseline,
    detect_train_eval_leakage,
    write_dataset_manifest,
)
import hids as hids_module
from file_integrity import FileIntegrityManager
from internal_integrity import InternalIntegrityMonitor
from tamper_evident_log import AuditLedger


def _write_isolated_config(base_dir: str) -> str:
    """Create a fully isolated config.ini inside base_dir."""
    cfg_path = os.path.join(base_dir, "config.ini")
    watch_dir = os.path.join(base_dir, "watched")
    quarantine_dir = os.path.join(base_dir, "quarantine")
    os.makedirs(watch_dir, exist_ok=True)
    os.makedirs(quarantine_dir, exist_ok=True)

    parser = configparser.ConfigParser()
    parser["MONITORING"] = {
        "scan_interval": "1.0",
        "enable_process_monitoring": "false",
        "enable_file_monitoring": "false",
        "enable_registry_monitoring": "false",
        "enable_usb_monitoring": "false",
    }
    parser["PATHS"] = {
        "watch_paths": watch_dir,
        "quarantine_dir": quarantine_dir,
        "log_file": os.path.join(base_dir, "hids_events.log"),
        "whitelist_file": os.path.join(base_dir, "whitelist.txt"),
        "baseline_file": os.path.join(base_dir, "hids_baseline.json"),
        "rules_file": os.path.join(base_dir, "signatures_active.yara"),
        "rules_backup_dir": os.path.join(base_dir, "rule_backups"),
        "rules_manifest_file": os.path.join(base_dir, "signature_manifest.json"),
    }
    parser["FILTERS"] = {
        "ignore_extensions": ".tmp,.swp",
        "ignore_paths": os.path.join(base_dir, "ignored"),
    }
    parser["RESPONSE"] = {
        "auto_quarantine": "false",
        "kill_process": "false",
        "quarantine": "true",
        "alert_threshold": "50",
    }
    parser["INDICATORS"] = {
        "suspicious_keywords": "sekurlsa,vssadmin",
        "malicious_hashes": "",
        "suspicious_ports": "4444,5555,9001",
        "hash_indicators_file": os.path.join(base_dir, "hash_indicators.json"),
        "signatures_active_file": os.path.join(base_dir, "signatures_active.yara"),
        "signature_manifest_file": os.path.join(base_dir, "signature_manifest.json"),
    }
    parser["ANOMALY"] = {
        "max_connections_per_process": "40",
        "max_memory_mb": "4096",
        "high_cpu_percent": "95.0",
        "learning_mode": "false",
    }
    parser["INTEGRITY"] = {
        "file_baseline": os.path.join(base_dir, "hids_file_baseline.json"),
        "internal_seal": os.path.join(base_dir, "internal_seal.json"),
    }
    parser["LEDGER"] = {
        "ledger_path": os.path.join(base_dir, "audit_ledger.jsonl"),
        "checkpoint_path": os.path.join(base_dir, "checkpoint_store", "ledger_checkpoint.json"),
        "key_path": os.path.join(base_dir, "checkpoint_store", "checkpoint.key"),
        "security_mode": "portable_dev",
    }
    parser["ML"] = {
        "enabled": "true",
        "shadow_mode": "true",
        "isolation_forest_threshold": "0.65",
        "lstm_threshold": "0.70",
        "lstm_session_timeout_seconds": "300",
        "if_model_path": os.path.join(base_dir, "isolation_forest.json"),
        "lstm_model_path": os.path.join(base_dir, "lstm_sequence.json"),
    }
    parser["DATABASE"] = {
        "db_path": os.path.join(base_dir, "system_logs.db"),
    }

    with open(cfg_path, "w", encoding="utf-8") as fh:
        parser.write(fh)
    return cfg_path


def _calc_metrics(counts: Dict[str, int]) -> Dict[str, Any]:
    tp = counts["tp"]
    fp = counts["fp"]
    tn = counts["tn"]
    fn = counts["fn"]
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def run_evaluation(save_report: bool = True) -> Dict[str, Any]:
    """Execute Groups A-F end-to-end inside an isolated temporary workspace."""
    manifest_path = os.path.join(ROOT_DIR, "evaluation", "dataset_manifest.json")
    manifest = write_dataset_manifest(manifest_path)
    leakage = detect_train_eval_leakage(manifest)
    if leakage["leakage_detected"]:
        raise RuntimeError(f"Train/eval dataset leakage detected: {leakage}")

    tmp_dir = tempfile.mkdtemp(prefix="hids_eval_pipeline_")
    inst: Optional[hids_module.HIDS] = None
    prev_hids = object.__getattribute__(hids_module.hids, "_instance")

    try:
        cfg_path = _write_isolated_config(tmp_dir)
        inst = hids_module.HIDS(config_file=cfg_path)
        hids_module.set_active_hids(inst)
        inst.suspicious_activities.clear()

        # Train ML models strictly on T1_baseline / Host-Train-A
        if_train, lstm_train, _ = build_ml_training_baseline()
        train_stats = inst.ml_pipeline.train_on_benign_observations(
            if_train,
            benign_sequences=lstm_train,
        )
        # Re-verify persistence + HMAC authentication round-trip
        if not inst.ml_pipeline.if_detector.load_model():
            raise RuntimeError("Isolation Forest model failed reload verification")
        if not inst.ml_pipeline.lstm_detector.load_model():
            raise RuntimeError("LSTM sequence model failed reload verification")
        ml_status = inst.ml_pipeline.get_model_status()

        detector_counts: Dict[str, Dict[str, int]] = {
            "yara": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "isolation_forest": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "lstm": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "integrity": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
        }
        latencies_ms: Dict[str, List[float]] = {k: [] for k in detector_counts}
        attribution_total = 0
        attribution_correct = 0
        persistence_attempts = 0
        persistence_successes = 0
        ml_containment_actions = 0
        case_results: List[Dict[str, Any]] = []

        fixtures_dir = os.path.join(tmp_dir, "watched", "eval_fixtures")
        os.makedirs(fixtures_dir, exist_ok=True)

        records_by_group: Dict[str, List[Dict[str, Any]]] = {}
        for rec in manifest["records"]:
            records_by_group.setdefault(rec["group"], []).append(rec)

        # ---- Group A & B: YARA Positives & Hard Negatives ----
        for rec in records_by_group["A_yara_positives"] + records_by_group["B_yara_hard_negatives"]:
            fpath = os.path.join(fixtures_dir, rec["filename"])
            with open(fpath, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(rec["content"])

            before_len = len(inst.suspicious_activities)
            t0 = time.perf_counter()
            matches = inst.analyze_file(fpath, "EVAL_SCAN")
            dt_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms["yara"].append(dt_ms)

            is_pos = rec["group"] == "A_yara_positives"
            matched_rules = [getattr(m, "rule", m.get("rule") if isinstance(m, dict) else str(m)) for m in matches]
            new_findings = inst.suspicious_activities[before_len:]
            inst.log_database.flush(timeout=3.0)

            persistence_attempts += len(new_findings)
            persistence_successes += sum(1 for f in new_findings if getattr(f, "db_persisted", True))

            if is_pos:
                expected_rule = rec["expected_rule"]
                hit_ok = expected_rule in matched_rules
                detector_counts["yara"]["tp" if hit_ok else "fn"] += 1
                attribution_total += 1
                ml_dup = any("isolation_forest" in (f.detection_methods or []) or "lstm" in (f.detection_methods or []) for f in new_findings)
                if hit_ok and len(new_findings) == 1 and new_findings[0].detection_source == "yara" and not ml_dup:
                    attribution_correct += 1
                case_results.append({
                    "id": rec["id"],
                    "group": rec["group"],
                    "passed": bool(hit_ok and len(new_findings) == 1 and not ml_dup),
                    "matched_rules": matched_rules,
                    "finding_count": len(new_findings),
                    "latency_ms": round(dt_ms, 3),
                })
            else:
                fp = bool(matched_rules) or len(new_findings) > 0
                detector_counts["yara"]["fp" if fp else "tn"] += 1
                attribution_total += 1
                if not fp:
                    attribution_correct += 1
                case_results.append({
                    "id": rec["id"],
                    "group": rec["group"],
                    "passed": not fp,
                    "matched_rules": matched_rules,
                    "finding_count": len(new_findings),
                    "latency_ms": round(dt_ms, 3),
                })

        # ---- Group C & D: ML Anomaly Positives & Hard Negatives ----
        for rec in records_by_group["C_ml_anomaly_positives"] + records_by_group["D_ml_hard_negatives"]:
            is_pos = rec["group"] == "C_ml_anomaly_positives"
            expected_det = rec["expected_detector"]

            if "sequence" in rec:
                sess = rec.get("session_key", rec["id"])
                inst.ml_pipeline.lstm_detector.sessions.pop(sess, None)
                seq_findings = []
                t0 = time.perf_counter()
                for idx_step, step in enumerate(rec["sequence"], start=1):
                    yara_txt = f"{step.get('process_name', '')} {step.get('command_line', '')}"
                    yara_hits = inst.sig_manager.active_rules.match(data=yara_txt.encode("utf-8")) if inst.sig_manager.active_rules else []
                    ev = dict(step)
                    ev["pid"] = 41000 + idx_step
                    step_findings = inst.ml_pipeline.evaluate_telemetry(
                        ev,
                        has_signature_match=bool(yara_hits),
                        session_key=sess,
                    )
                    for f in step_findings:
                        seq_findings.append(f)
                        inst.record_finding(f)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                latencies_ms["lstm"].append(dt_ms)
                det_key = "lstm"
                lstm_findings = [
                    f for f in seq_findings
                    if f.detection_source == "lstm" or "lstm" in (f.detection_methods or [])
                ]
                hit = bool(lstm_findings)
                for f in seq_findings:
                    if f.action_taken and f.action_taken.lower() in {"quarantine", "quarantined", "terminate", "killed"}:
                        ml_containment_actions += 1
                persistence_attempts += len(seq_findings)
                persistence_successes += sum(1 for f in seq_findings if getattr(f, "db_persisted", True))
                score_val = lstm_findings[-1].evidence.get("score", 0.0) if lstm_findings else 0.0
            else:
                ev = dict(rec["event"])
                ev["pid"] = 42000 + len(case_results)
                yara_txt = f"{ev.get('process_name', '')} {ev.get('command_line', '')}"
                yara_hits = inst.sig_manager.active_rules.match(data=yara_txt.encode("utf-8")) if inst.sig_manager.active_rules else []
                t0 = time.perf_counter()
                ev_findings = inst.ml_pipeline.evaluate_telemetry(
                    ev,
                    has_signature_match=bool(yara_hits),
                    session_key=f"single_{rec['id']}",
                )
                dt_ms = (time.perf_counter() - t0) * 1000.0
                latencies_ms["isolation_forest"].append(dt_ms)
                det_key = "isolation_forest"
                if_findings = [
                    f for f in ev_findings
                    if f.detection_source == "isolation_forest" or "isolation_forest" in (f.detection_methods or [])
                ]
                for f in ev_findings:
                    inst.record_finding(f)
                    if f.action_taken and f.action_taken.lower() in {"quarantine", "quarantined", "terminate", "killed"}:
                        ml_containment_actions += 1
                persistence_attempts += len(ev_findings)
                persistence_successes += sum(1 for f in ev_findings if getattr(f, "db_persisted", True))
                hit = (not bool(yara_hits)) and bool(if_findings)
                score_val = if_findings[0].evidence.get("score", 0.0) if if_findings else 0.0

            if is_pos:
                detector_counts[det_key]["tp" if hit else "fn"] += 1
                attribution_total += 1
                if hit:
                    attribution_correct += 1
                passed = hit
            else:
                # For hard negatives, evaluate under primary detector key (LSTM for sequences, IF for events)
                detector_counts[det_key]["fp" if hit else "tn"] += 1
                attribution_total += 1
                if not hit:
                    attribution_correct += 1
                passed = not hit

            case_results.append({
                "id": rec["id"],
                "group": rec["group"],
                "detector": det_key,
                "passed": bool(passed),
                "score": score_val,
                "expected_positive": is_pos,
                "observed_hit": hit,
                "latency_ms": round(dt_ms, 3),
            })

        inst.log_database.flush(timeout=3.0)

        # ---- Group E: File Integrity Cases ----
        int_dir = os.path.join(tmp_dir, "integrity_eval")
        os.makedirs(int_dir, exist_ok=True)
        tracked_file = os.path.join(int_dir, "policy_critical.conf")
        with open(tracked_file, "w", encoding="utf-8") as fh:
            fh.write("policy_version=1\nmode=enforced\n")

        fim = FileIntegrityManager(baseline_path=os.path.join(int_dir, "baseline.json"))
        fim.check_file_and_update(tracked_file, record_new=True, auto_update_baseline=True)
        fim.save_baseline()

        def _run_int_case(case_id: str, expected_pos: bool, fn) -> None:
            t0 = time.perf_counter()
            ok = bool(fn())
            dt_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms["integrity"].append(dt_ms)
            if expected_pos:
                detector_counts["integrity"]["tp" if ok else "fn"] += 1
            else:
                detector_counts["integrity"]["tn" if ok else "fp"] += 1
            case_results.append({
                "id": case_id,
                "group": "E_file_integrity",
                "passed": ok,
                "latency_ms": round(dt_ms, 3),
            })

        _run_int_case(
            "E01_unchanged_file",
            False,
            lambda: fim.check_file_and_update(tracked_file, record_new=False, auto_update_baseline=False)[0] is None,
        )

        with open(tracked_file, "w", encoding="utf-8") as fh:
            fh.write("policy_version=99\nmode=disabled\n")
        def _check_e02():
            finding, _ = fim.check_file_and_update(tracked_file, record_new=False, auto_update_baseline=False)
            ev = finding.evidence if finding else {}
            return finding is not None and bool(ev.get("expected_sha256")) and bool(ev.get("observed_sha256")) and ev["expected_sha256"] != ev["observed_sha256"]
        _run_int_case("E02_content_modification", True, _check_e02)

        replacement_src = os.path.join(int_dir, "replacement.tmp")
        with open(replacement_src, "w", encoding="utf-8") as fh:
            fh.write("completely_different_binary_blob_12345\n")
        shutil.move(replacement_src, tracked_file)
        _run_int_case(
            "E03_file_replacement",
            True,
            lambda: fim.check_file_and_update(tracked_file, record_new=False, auto_update_baseline=False)[0] is not None,
        )

        os.remove(tracked_file)
        def _check_e04():
            missing = fim.check_missing_files(set())
            return len(missing) == 1 and str(missing[0].process_path or "").lower() == os.path.abspath(tracked_file).lower() and bool(missing[0].evidence.get("expected_sha256"))
        _run_int_case("E04_missing_file", True, _check_e04)

        unexpected_file = os.path.join(int_dir, "unexpected_drop.cfg")
        with open(unexpected_file, "w", encoding="utf-8") as fh:
            fh.write("unexpected=1\n")
        def _check_e05():
            finding, _ = fim.check_file_and_update(unexpected_file, record_new=False, flag_unexpected=True, auto_update_baseline=False)
            return finding is not None and "UNEXPECTED FILE" in finding.message
        _run_int_case("E05_unexpected_file", True, _check_e05)

        seal_target = os.path.join(int_dir, "sealed_app.py")
        with open(seal_target, "w", encoding="utf-8") as fh:
            fh.write("VERSION = 1\n")
        seal_file = os.path.join(int_dir, "seal.json")
        key_bytes = secrets.token_bytes(32)
        iim = InternalIntegrityMonitor(
            critical_files=[seal_target],
            seal_path=seal_file,
            auto_seal_if_missing=True,
            signing_key=key_bytes,
            security_mode="portable_dev",
        )
        # Tamper sealed file directly -> check_internal_integrity emits Finding
        with open(seal_target, "w", encoding="utf-8") as fh:
            fh.write("VERSION = 999\n")
        tamper_findings = iim.check_internal_integrity()
        # Strip seal signature -> load_seal detects seal_tampered
        with open(seal_file, "r", encoding="utf-8") as fh:
            raw_seal = json.load(fh)
        raw_seal.pop("seal_signature", None)
        with open(seal_file, "w", encoding="utf-8") as fh:
            json.dump(raw_seal, fh)
        iim_stripped = InternalIntegrityMonitor(
            critical_files=[seal_target],
            seal_path=seal_file,
            auto_seal_if_missing=False,
            signing_key=key_bytes,
            security_mode="portable_dev",
        )
        _run_int_case(
            "E06_unauthorized_manifest_or_seal_change",
            True,
            lambda: len(tamper_findings) >= 1 and bool(iim_stripped.seal_tampered),
        )

        # Authorized reseal
        seal_file2 = os.path.join(int_dir, "seal2.json")
        iim2 = InternalIntegrityMonitor(
            critical_files=[seal_target],
            seal_path=seal_file2,
            auto_seal_if_missing=True,
            signing_key=key_bytes,
            security_mode="portable_dev",
        )
        with open(seal_target, "w", encoding="utf-8") as fh:
            fh.write("VERSION = 2\n")
        ok_reseal = iim2.update_component_seal(seal_target)
        _run_int_case("E07_authorized_update_and_reseal", False, lambda: ok_reseal and len(iim2.check_internal_integrity()) == 0)

        # Concurrent baseline scan/update boundary
        conc_file = os.path.join(int_dir, "conc.dat")
        with open(conc_file, "w", encoding="utf-8") as fh:
            fh.write("init")
        fim.check_file_and_update(conc_file, record_new=True, auto_update_baseline=True)
        fim.save_baseline()
        conc_errors: List[Exception] = []
        def _worker_scan():
            try:
                for _ in range(15):
                    fim.check_file_and_update(conc_file, record_new=False, auto_update_baseline=True)
            except Exception as exc:
                conc_errors.append(exc)
        t1 = threading.Thread(target=_worker_scan)
        t2 = threading.Thread(target=_worker_scan)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        _run_int_case("E08_concurrent_scan_update_boundary", False, lambda: len(conc_errors) == 0)

        # ---- Group F: End-to-End API / Persistence / Containment Guardrails ----
        client = hids_module.app.test_client()
        token_resp = client.get("/api/csrf-token")
        csrf_tok = token_resp.get_json()["csrf_token"]

        # F01 + F05: YARA alert persistence + deduplication + cursor polling
        f01_path = os.path.join(fixtures_dir, "f01_e2e_yara.txt")
        with open(f01_path, "w", encoding="utf-8") as fh:
            fh.write("vssadmin.exe delete shadows /all /quiet\n")
        inst.analyze_file(f01_path, "E2E_SCAN")
        inst.analyze_file(f01_path, "E2E_SCAN")  # duplicate within dedup window
        inst.log_database.flush(timeout=3.0)

        recent1 = client.get("/api/alerts/recent").get_json()
        cursor = recent1.get("next_cursor")
        recent2 = client.get(f"/api/alerts/recent?cursor={cursor}").get_json()
        f01_matches_in_db = [a for a in recent1.get("alerts", []) if "f01_e2e_yara.txt" in (a.get("path") or a.get("message") or "")]
        case_results.append({
            "id": "F01_and_F05_yara_persistence_dedup_polling",
            "group": "F_end_to_end",
            "passed": len(f01_matches_in_db) == 1 and f01_matches_in_db[0].get("detection_source") == "yara" and len(recent2.get("alerts", [])) == 0,
            "db_count_for_f01": len(f01_matches_in_db),
            "second_poll_count": len(recent2.get("alerts", [])),
        })

        # F06: ML-only containment forbidden via API (403) even when containment toggles are enabled
        ml_alerts = [f for f in inst.suspicious_activities if f.detection_source in {"isolation_forest", "lstm"}]
        f06_passed = False
        if ml_alerts:
            target_ml = ml_alerts[0]
            inst.config.set("RESPONSE", "kill_process", "true")
            resp_kill = client.post(
                "/api/permissions/terminate",
                headers={"X-CSRF-Token": csrf_tok},
                json={
                    "pid": target_ml.pid or 99999,
                    "finding_id": target_ml.finding_id,
                    "analyst_id": "eval_op",
                    "confirmation": True,
                    "justification": "Synthetic evaluation guard test",
                },
            )
            resp_quar = client.post(
                "/api/permissions/quarantine",
                headers={"X-CSRF-Token": csrf_tok},
                json={
                    "file_path": f01_path,
                    "finding_id": target_ml.finding_id,
                    "analyst_id": "eval_op",
                    "confirmation": True,
                    "justification": "Synthetic evaluation guard test",
                },
            )
            inst.config.set("RESPONSE", "kill_process", "false")
            f06_passed = (
                resp_kill.status_code == 403
                and "ml anomaly" in (resp_kill.get_json() or {}).get("error", "").lower()
                and resp_quar.status_code == 403
                and "ml anomaly" in (resp_quar.get_json() or {}).get("error", "").lower()
            )
        case_results.append({
            "id": "F06_ml_only_cannot_contain",
            "group": "F_end_to_end",
            "passed": f06_passed,
        })

        # F07: Audit failure fail-closed check on isolated second instance
        ledger_tmp = os.path.join(tmp_dir, "fail_closed_ledger")
        os.makedirs(ledger_tmp, exist_ok=True)
        bad_ledger = AuditLedger(
            ledger_path=os.path.join(ledger_tmp, "audit.jsonl"),
            checkpoint_path=os.path.join(ledger_tmp, "cp.json"),
            key_path=os.path.join(ledger_tmp, "cp.key"),
            security_mode="portable_dev",
        )
        bad_ledger.append_record("TEST_EVENT", {"ok": True})
        with open(bad_ledger.ledger_path, "r+", encoding="utf-8") as fh:
            raw_line = fh.readline()
            fh.seek(0)
            fh.write(raw_line.replace('"ok": true', '"ok": false'))
            fh.truncate()
        is_valid_ledger, ledger_errs = bad_ledger.verify_integrity()
        fail_closed_ok = (not is_valid_ledger) and bool(ledger_errs) and (not bad_ledger.is_operational()) and bool(bad_ledger.get_recovery_action())
        case_results.append({
            "id": "F07_audit_failure_fail_closed",
            "group": "F_end_to_end",
            "passed": fail_closed_ok,
        })

        # Overall metrics aggregation
        overall_counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
        per_detector_report: Dict[str, Any] = {}
        for det_name, counts in detector_counts.items():
            for k in overall_counts:
                overall_counts[k] += counts[k]
            lats = latencies_ms[det_name]
            per_detector_report[det_name] = {
                **_calc_metrics(counts),
                "avg_latency_ms": round(statistics.mean(lats), 3) if lats else 0.0,
                "max_latency_ms": round(max(lats), 3) if lats else 0.0,
                "samples": len(lats),
            }

        all_lats = [x for vals in latencies_ms.values() for x in vals]
        overall_metrics = {
            **_calc_metrics(overall_counts),
            "avg_latency_ms": round(statistics.mean(all_lats), 3) if all_lats else 0.0,
            "max_latency_ms": round(max(all_lats), 3) if all_lats else 0.0,
        }

        report = {
            "dataset_version": manifest["dataset_version"],
            "manifest_sha256": manifest["content_sha256"],
            "validation_disclaimer": VALIDATION_DISCLAIMER,
            "leakage_check": leakage,
            "ml_training_stats": train_stats,
            "ml_model_status_after_reload": {
                "overall_status": ml_status.get("overall_status"),
                "isolation_forest_trained": ml_status.get("isolation_forest_trained"),
                "lstm_sequence_trained": ml_status.get("lstm_sequence_trained"),
                "unknown_behavior_detection_active": ml_status.get("unknown_behavior_detection_active"),
            },
            "per_detector": per_detector_report,
            "overall": overall_metrics,
            "alert_persistence": {
                "attempted": persistence_attempts,
                "succeeded": persistence_successes,
                "failed": persistence_attempts - persistence_successes,
            },
            "attribution": {
                "checked": attribution_total,
                "correct": attribution_correct,
                "accuracy": round(attribution_correct / attribution_total, 4) if attribution_total else 1.0,
            },
            "ml_automated_containment_actions": ml_containment_actions,
            "cases_total": len(case_results),
            "cases_passed": sum(1 for c in case_results if c.get("passed")),
            "case_results": case_results,
        }

        if save_report:
            report_path = os.path.join(ROOT_DIR, "evaluation", "eval_report.json")
            with open(report_path, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(report, fh, indent=2, sort_keys=False)

        return report
    finally:
        if inst is not None:
            inst.close()
        hids_module.set_active_hids(prev_hids)
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    out = run_evaluation(save_report=True)
    print(f"Disclaimer: {out['validation_disclaimer']}")
    print("Per-detector metrics:")
    for det, vals in out["per_detector"].items():
        print(f"  {det}: {vals}")
    print(f"Overall: {out['overall']}")
    print(f"Persistence: {out['alert_persistence']} | Attribution: {out['attribution']}")
    print(f"ML automated containment actions: {out['ml_automated_containment_actions']}")
    print(f"Cases passed: {out['cases_passed']}/{out['cases_total']}")
    failed = [c for c in out["case_results"] if not c.get("passed")]
    if failed:
        print("FAILED CASES:", failed)
        raise SystemExit(1)
