"""
Threat Scoring, Evidence Corroboration, and Alert Deduplication Engine.
- Maps YARA rule metadata, hash indicators, and APK metrics into standardized scoring.
- Implements independent corroboration: single weak indicators remain low-risk;
  multiple independent categories systematically escalate severity and confidence.
- Deduplicates repeat alerts for identical file hashes while preserving scan times
  and cumulative evidence.
"""

import time
from typing import Any, Dict, List, Optional, Set, Tuple

from finding import Finding, get_utc_iso_timestamp


class ThreatScorer:
    """
    Deterministic threat scoring with multi-source corroboration logic.
    """

    @staticmethod
    def calculate_score_and_severity(
        matched_rules: Optional[List[Dict[str, Any]]] = None,
        known_hash_match: Optional[Dict[str, Any]] = None,
        apk_info: Optional[Dict[str, Any]] = None,
        zero_day_markers: Optional[List[str]] = None,
        custom_markers: Optional[List[str]] = None,
    ) -> Tuple[int, str, float]:
        """
        Calculate calibrated risk_score (0-100), severity, and confidence.
        Guarantees:
        - Identical evidence produces identical scores.
        - Single weak indicators produce Low/Informational severity.
        - Multiple independent categories corroborate and escalate score.
        """
        matched_rules = matched_rules or []
        zero_day_markers = zero_day_markers or []
        custom_markers = custom_markers or []

        # Track independent evidence categories
        independent_sources: Set[str] = set()
        base_score = 0
        conf_values = []

        # 1. Known malicious hash indicator
        if known_hash_match:
            independent_sources.add("known_hash")
            base_score = max(base_score, 95)
            conf_values.append(float(known_hash_match.get("confidence", 1.0)))

        # 2. YARA behavior rules
        if matched_rules:
            independent_sources.add("yara_signature")
            highest_rule_score = 0
            for r in matched_rules:
                sev = r.get("severity", "Medium").capitalize()
                rule_conf = float(r.get("confidence", 0.8))
                conf_values.append(rule_conf)
                if sev == "Critical":
                    highest_rule_score = max(highest_rule_score, 85)
                elif sev == "High":
                    highest_rule_score = max(highest_rule_score, 70)
                elif sev == "Medium":
                    highest_rule_score = max(highest_rule_score, 45)
                else:
                    highest_rule_score = max(highest_rule_score, 25)
            base_score = max(base_score, highest_rule_score)

        # 3. APK structural & permission inspection
        if apk_info and apk_info.get("is_apk"):
            apk_score = apk_info.get("risk_score", 0)
            if apk_score > 0:
                independent_sources.add("apk_inspection")
                conf_values.append(float(apk_info.get("confidence", 0.7)))
                base_score = max(base_score, apk_score)

        # 4. Zero-day behavioral heuristics
        if zero_day_markers:
            independent_sources.add("zero_day_heuristic")
            heuristic_weight = min(50, len(zero_day_markers) * 15)
            base_score = max(base_score, heuristic_weight)
            conf_values.append(0.65)

        # 5. Weak standalone script/header markers
        if custom_markers:
            independent_sources.add("script_markers")
            marker_weight = min(30, len(custom_markers) * 10)
            base_score = max(base_score, marker_weight)
            conf_values.append(0.50)

        # Multi-source corroboration boost
        # Single source without strong signal remains unescalated
        num_independent = len(independent_sources)
        final_score = base_score

        if num_independent >= 3:
            final_score = min(100, base_score + 20)
        elif num_independent == 2 and base_score >= 40:
            final_score = min(100, base_score + 10)

        # Calibrate overall confidence
        if conf_values:
            # Corroborating sources never dilute a high-confidence signal
            max_conf = max(conf_values)
            final_conf = min(1.0, max_conf + (0.05 * max(0, num_independent - 1)))
        else:
            final_conf = 0.5

        # Standard severity threshold mapping
        if final_score >= 80:
            severity = "Critical"
        elif final_score >= 60:
            severity = "High"
        elif final_score >= 30:
            severity = "Medium"
        elif final_score >= 10:
            severity = "Low"
        else:
            severity = "Informational"

        return final_score, severity, round(final_conf, 2)


class AlertDeduplicator:
    """
    Deduplicates repeat alerts for identical file hashes while retaining
    first seen, last seen, encounter counts, and cumulative evidence.
    """

    def __init__(self):
        self._seen: Dict[str, Dict[str, Any]] = {}

    def process(
        self,
        finding: Finding,
        file_hash: Optional[str] = None,
    ) -> Tuple[bool, Finding]:
        """
        Returns (is_new: bool, processed_finding: Finding).
        If repeat alert: increments encounter_count, updates timestamps,
        merges new evidence, and marks repeat metadata.
        """
        dedup_key = file_hash.lower() if file_hash else (finding.process_path or finding.message)
        now_ts = get_utc_iso_timestamp()

        if dedup_key not in self._seen:
            if len(self._seen) >= 2000:
                keys_to_remove = list(self._seen.keys())[:500]
                for k in keys_to_remove:
                    self._seen.pop(k, None)
            self._seen[dedup_key] = {
                "finding_id": finding.finding_id,
                "first_seen": now_ts,
                "last_seen": now_ts,
                "encounter_count": 1,
                "latest_finding": finding,
            }
            finding.evidence["encounter_count"] = 1
            finding.evidence["first_seen"] = now_ts
            finding.evidence["last_seen"] = now_ts
            return True, finding

        # Existing detection: inspect for changed response results or novel evidence
        entry = self._seen[dedup_key]
        prev_finding = entry["latest_finding"]

        response_changed = (
            finding.response_status != prev_finding.response_status
            or getattr(finding, "action_result", None) != getattr(prev_finding, "action_result", None)
            or finding.action_taken != prev_finding.action_taken
        )

        # Check if evidence has meaningfully changed
        evidence_changed = False
        prev_yara = set(prev_finding.yara_rules or [])
        curr_yara = set(finding.yara_rules or [])
        if curr_yara - prev_yara:
            evidence_changed = True

        prev_methods = set(getattr(prev_finding, "detection_methods", []) or [])
        curr_methods = set(getattr(finding, "detection_methods", []) or [])
        if curr_methods - prev_methods:
            evidence_changed = True

        if finding.risk_score != prev_finding.risk_score and abs((finding.risk_score or 0) - (prev_finding.risk_score or 0)) >= 15:
            evidence_changed = True

        prev_risk_factors = set(prev_finding.evidence.get("risk_factors") or [])
        curr_risk_factors = set(finding.evidence.get("risk_factors") or [])
        if curr_risk_factors - prev_risk_factors:
            evidence_changed = True

        if response_changed or evidence_changed:
            # Do not suppress: changed evidence or altered response action
            entry["encounter_count"] += 1
            entry["last_seen"] = now_ts
            finding.evidence["encounter_count"] = entry["encounter_count"]
            finding.evidence["first_seen"] = entry["first_seen"]
            finding.evidence["last_seen"] = now_ts
            if response_changed:
                finding.evidence["previous_response_status"] = prev_finding.response_status
                finding.evidence["response_status_changed"] = True
            if evidence_changed:
                finding.evidence["evidence_updated"] = True
            entry["latest_finding"] = finding
            return True, finding

        # True repeat polling detection without new evidence
        entry["encounter_count"] += 1
        entry["last_seen"] = now_ts
        prev_finding.timestamp = now_ts
        # Merge newly presented evidence fields without overwriting established baseline keys
        for k, v in finding.evidence.items():
            if k not in prev_finding.evidence:
                prev_finding.evidence[k] = v
        prev_finding.evidence["encounter_count"] = entry["encounter_count"]
        prev_finding.evidence["last_seen"] = now_ts
        return False, prev_finding

    def get_summary(self) -> Dict[str, Any]:
        """Return deduplication summary metrics."""
        return {
            "unique_tracked_targets": len(self._seen),
            "total_encounters": sum(e["encounter_count"] for e in self._seen.values()),
        }
