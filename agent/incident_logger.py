"""Append-only JSONL incident logger for ContextGuard Local."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path


class IncidentLogger:
    def __init__(self, incident_path: str, dashboard_reporter=None):
        self.incident_path = Path(incident_path)
        self.incident_path.parent.mkdir(parents=True, exist_ok=True)
        # Writes happen from both watcher threads; serialize them.
        self._lock = threading.Lock()
        self._dashboard = dashboard_reporter

    def log_event(self, event: dict) -> dict:
        """Normalize, persist, and print a single incident.

        Returns the final stored event (with event_id and timestamp filled in).
        """
        record = dict(event) if event else {}
        record.setdefault("event_id", f"evt_{uuid.uuid4().hex[:12]}")
        record.setdefault(
            "timestamp",
            datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        )
        # Default optional fields so downstream consumers see a stable shape.
        record.setdefault("source", "")
        record.setdefault("action", "")
        record.setdefault("file_name", None)
        record.setdefault("matched_doc_id", None)
        record.setdefault("label", None)
        record.setdefault("confidentiality", None)
        record.setdefault("data_type", None)
        record.setdefault("decision", "ALLOW")
        record.setdefault("action_taken", "none")
        record.setdefault("reason", "")
        record.setdefault("evidence", {})
        record.setdefault("original_path", None)
        record.setdefault("quarantine_path", None)

        line = json.dumps(record, ensure_ascii=False)

        with self._lock:
            try:
                with self.incident_path.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError as e:
                print(f"[ContextGuard] failed to write incident: {e}")

        decision = record.get("decision", "ALLOW")
        action = record.get("action", "")
        name = record.get("file_name") or record.get("label") or "-"
        taken = record.get("action_taken", "none")
        print(f"[ContextGuard] {decision} {action} {name} -> {taken}")

        # Forward WARN/BLOCK incidents to the dashboard backend.
        if self._dashboard is not None:
            self._dashboard.report(record)

        return record
