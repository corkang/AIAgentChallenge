"""Report WARN/BLOCK incidents to the ContextGuard dashboard backend.

Uses only stdlib (urllib) to avoid adding dependencies.
Posts are fire-and-forget in a background thread so they never block the watcher.
"""

from __future__ import annotations

import json
import threading
import urllib.request
import urllib.error


# Default dashboard backend running alongside the chrome extension.
DEFAULT_DASHBOARD_URL = "http://127.0.0.1:8765"


class DashboardReporter:
    def __init__(self, base_url: str = DEFAULT_DASHBOARD_URL, timeout: float = 3.0):
        self.endpoint = f"{base_url.rstrip('/')}/incidents"
        self.timeout = timeout

    def report(self, local_event: dict) -> None:
        """Convert a local watcher incident dict and POST it to the dashboard.

        Only WARN and BLOCK events are forwarded. The call is non-blocking.
        """
        decision = local_event.get("decision", "ALLOW")
        if decision not in ("WARN", "BLOCK"):
            return

        incident = _to_dashboard_incident(local_event)
        threading.Thread(
            target=self._post,
            args=(incident,),
            daemon=True,
        ).start()

    def _post(self, incident: dict) -> None:
        body = json.dumps(incident, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                result = json.loads(resp.read().decode())
                iid = result.get("incident_id", "?")
                print(f"[ContextGuard] dashboard: reported {incident.get('decision')} -> {iid}")
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"[ContextGuard] dashboard: failed to report ({e})")


def _to_dashboard_incident(ev: dict) -> dict:
    """Map a local-watcher incident record to the chrome extension Incident schema."""
    decision = ev.get("decision", "ALLOW")
    # Map ALLOW -> PASS for the chrome extension schema.
    dash_decision = "PASS" if decision == "ALLOW" else decision

    classifier = "none"
    snippet = ""
    evidence_dict = ev.get("evidence") or {}
    if isinstance(evidence_dict, dict):
        classifier = evidence_dict.get("classifier", "none")
        snippet = evidence_dict.get("snippet", "")

    # Derive rule_decision / ai_decision from the classifier source.
    if classifier == "ai":
        rule_decision = "PASS"
        ai_decision = dash_decision
    elif classifier == "rules":
        rule_decision = dash_decision
        ai_decision = dash_decision
    else:
        rule_decision = "PASS"
        ai_decision = "PASS"

    # Derive risk_level from confidentiality.
    conf = (ev.get("confidentiality") or "").upper()
    risk_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "NONE": "low"}
    risk_level = risk_map.get(conf, "medium")
    if dash_decision == "BLOCK" and risk_level in ("low", "medium"):
        risk_level = "high"

    # Determine productivity impact.
    if rule_decision == "PASS" and ai_decision == "BLOCK":
        impact_type = "prevented_false_negative"
    elif rule_decision == "BLOCK" and ai_decision in ("PASS", "WARN"):
        impact_type = "prevented_false_positive"
    else:
        impact_type = "none"

    # Map source / surface / event_type.
    source = ev.get("source", "local_agent")
    action = ev.get("action", "")
    if "clipboard" in action:
        surface = "clipboard"
        event_type = "clipboard_change"
    elif "external" in action or "folder" in source:
        surface = "external_upload"
        event_type = "folder_file_created"
    else:
        surface = "local_agent"
        event_type = action or "unknown"

    # Build evidence list (dashboard expects list[str]).
    evidence_list: list[str] = []
    label = ev.get("label")
    if label:
        evidence_list.append(f"label: {label}")
    data_type = ev.get("data_type")
    if data_type:
        evidence_list.append(f"data_type: {data_type}")
    owner = evidence_dict.get("owner_team") if isinstance(evidence_dict, dict) else None
    if owner:
        evidence_list.append(f"owner: {owner}")
    doc_id = ev.get("matched_doc_id")
    if doc_id:
        evidence_list.append(f"matched: {doc_id}")

    reason = ev.get("reason", "")
    file_name = ev.get("file_name") or ""

    if dash_decision == "BLOCK":
        title = "Risky local action blocked"
    elif dash_decision == "WARN":
        title = "Sensitive local action requires review"
    else:
        title = "Action passed"

    summary = (
        f"{source} detected {event_type} on {surface}; "
        f"ContextGuard decided {dash_decision}."
    )
    if file_name:
        summary = f"{source} detected {event_type} for {file_name}; ContextGuard decided {dash_decision}."

    return {
        "source": source,
        "surface": surface,
        "event_type": event_type,
        "decision": dash_decision,
        "risk_level": risk_level,
        "rule_decision": rule_decision,
        "ai_decision": ai_decision,
        "title": title,
        "summary": summary,
        "evidence": evidence_list,
        "final_reason": reason,
        "productivity_impact": {
            "rule_only_outcome": rule_decision,
            "contextguard_outcome": dash_decision,
            "impact_type": impact_type,
        },
        "raw_sample_redacted": snippet[:240] if snippet else (file_name or ""),
    }
