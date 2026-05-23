"""Folder watcher for the external-upload destination.

Uses watchdog to detect new files appearing in watched/ExternalUpload, then
classifies and (if BLOCKed) moves them to watched/Quarantine.
"""

from __future__ import annotations

import shutil
import time
from datetime import datetime
from pathlib import Path

from typing import Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .ai_classifier import AIClassifier
from .incident_logger import IncidentLogger
from .label_registry import LabelRegistry
from .notifier import notify, popup


def _wait_for_stable_file(path: Path, attempts: int = 6, delay: float = 0.5) -> bool:
    """Wait until a file's size stops changing. Returns True when stable, False otherwise."""
    last_size = -1
    for _ in range(attempts):
        try:
            if not path.exists() or not path.is_file():
                time.sleep(delay)
                continue
            size = path.stat().st_size
            if size == last_size and size >= 0:
                return True
            last_size = size
        except OSError:
            pass
        time.sleep(delay)
    return path.exists() and path.is_file()


def _unique_quarantine_path(quarantine_dir: Path, src_name: str) -> Path:
    """Build a non-colliding path inside the quarantine directory."""
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(src_name).stem
    suffix = Path(src_name).suffix
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = quarantine_dir / f"{stem}__{ts}{suffix}"
    counter = 1
    while candidate.exists():
        candidate = quarantine_dir / f"{stem}__{ts}_{counter}{suffix}"
        counter += 1
    return candidate


class ExternalCopyHandler(FileSystemEventHandler):
    def __init__(
        self,
        registry: LabelRegistry,
        logger: IncidentLogger,
        watch_dir: Path,
        quarantine_dir: Path,
        ai: Optional[AIClassifier] = None,
        verbose: bool = False,
    ):
        super().__init__()
        self.registry = registry
        self.logger = logger
        self.watch_dir = Path(watch_dir).resolve()
        self.quarantine_dir = Path(quarantine_dir).resolve()
        self.ai = ai
        self.verbose = verbose

    # Treat created and moved-in events the same way.
    def on_created(self, event):
        if event.is_directory:
            return
        self._handle(event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        # dest_path is the path inside the watched dir; src_path may be outside.
        dest = getattr(event, "dest_path", None) or event.src_path
        self._handle(dest)

    def _handle(self, raw_path: str) -> None:
        path = Path(raw_path)
        try:
            path_resolved = path.resolve()
        except OSError:
            path_resolved = path

        # Ignore events from the quarantine folder itself (we move files there).
        try:
            if self.quarantine_dir in path_resolved.parents:
                return
        except Exception:
            pass

        if not _wait_for_stable_file(path):
            if self.verbose:
                print(f"[ContextGuard] file not stable, skipping: {path}")
            return

        # Step 1: fast deterministic match by sha256 / filename.
        doc = self.registry.classify_file(str(path))
        classifier = "rules" if doc else "none"
        reason_detail = ""

        # Step 2: if unlabeled and AI is available, ask Claude to inspect contents.
        if doc is None and self.ai is not None and self.ai.available:
            ai_result = self.ai.classify_file(str(path), action="external_copy")
            if ai_result is not None:
                doc = ai_result.get("doc")
                ai_decision = ai_result.get("decision", "ALLOW")
                reason_detail = ai_result.get("reason", "")
                classifier = "ai"
                if self.verbose:
                    doc_id = doc.get("doc_id") if doc else "none"
                    print(
                        f"[ContextGuard] AI external_copy decision={ai_decision} "
                        f"doc={doc_id} file={path.name}"
                    )
                # If AI returned a decision without a registry doc match, honor it directly.
                if doc is None and ai_decision in {"WARN", "BLOCK"}:
                    self._apply_decision(
                        path=path,
                        doc=None,
                        decision=ai_decision,
                        classifier="ai",
                        reason=reason_detail or "AI judged sensitive",
                    )
                    return

        decision = (
            self.registry.get_policy(doc, "external_copy") if doc else "ALLOW"
        )

        if doc is None:
            print(f"[ContextGuard] external_copy unlabeled file allowed: {path.name}")
            if self.verbose:
                self.logger.log_event(
                    {
                        "source": "folder_watcher",
                        "action": "external_copy",
                        "file_name": path.name,
                        "decision": "ALLOW",
                        "action_taken": "allowed_unlabeled",
                        "reason": reason_detail or "no label match",
                        "original_path": str(path),
                        "evidence": {"unlabeled": True, "classifier": classifier},
                    }
                )
            return

        self._apply_decision(
            path=path,
            doc=doc,
            decision=decision,
            classifier=classifier,
            reason=reason_detail
            or f"policy={decision} for {doc.get('label')} on external_copy",
        )

    def _apply_decision(
        self,
        path: Path,
        doc: Optional[dict],
        decision: str,
        classifier: str,
        reason: str,
    ) -> None:
        common = {
            "source": "folder_watcher",
            "action": "external_copy",
            "file_name": path.name,
            "matched_doc_id": doc.get("doc_id") if doc else None,
            "label": doc.get("label") if doc else None,
            "confidentiality": doc.get("confidentiality") if doc else None,
            "data_type": doc.get("data_type") if doc else None,
            "original_path": str(path),
            "evidence": {
                "owner_team": doc.get("owner_team") if doc else None,
                "classifier": classifier,
            },
        }

        label = (doc.get("label") if doc else None) or "Sensitive"

        if decision == "BLOCK":
            quarantine_path = _unique_quarantine_path(self.quarantine_dir, path.name)
            moved = False
            try:
                shutil.move(str(path), str(quarantine_path))
                moved = True
            except (OSError, shutil.Error) as e:
                print(f"[ContextGuard] failed to quarantine {path}: {e}")

            event = {
                **common,
                "decision": "BLOCK",
                "action_taken": "moved_to_quarantine" if moved else "quarantine_failed",
                "reason": reason,
                "quarantine_path": str(quarantine_path) if moved else None,
            }
            self.logger.log_event(event)
            notify(
                "ContextGuard: external copy blocked",
                f"{path.name} ({label}) was quarantined.",
            )
            popup(
                "ContextGuard - External Copy BLOCKED",
                f"{path.name} ({label}) was quarantined.\n\n"
                f"Moved to: {quarantine_path if moved else '(move failed)'}\n\n"
                f"Reason: {reason}",
                level="critical",
            )

        elif decision == "WARN":
            event = {
                **common,
                "decision": "WARN",
                "action_taken": "warned_only",
                "reason": reason,
            }
            self.logger.log_event(event)
            notify(
                "ContextGuard: sensitive file copied",
                f"{path.name} ({label}) - please review.",
            )
            popup(
                "ContextGuard - Sensitive File Copied",
                f"{path.name} ({label}) was placed in {self.watch_dir.name}.\n\n"
                f"Reason: {reason}\n\n"
                "Allowed but logged. Please confirm this is intentional.",
                level="warning",
            )

        else:
            if self.verbose:
                event = {
                    **common,
                    "decision": "ALLOW",
                    "action_taken": "allowed",
                    "reason": reason,
                }
                self.logger.log_event(event)


def start_folder_watcher(
    registry: LabelRegistry,
    logger: IncidentLogger,
    watch_dir: str,
    quarantine_dir: str,
    ai: Optional[AIClassifier] = None,
    verbose: bool = False,
) -> Observer:
    """Start a watchdog Observer on watch_dir and return it (already started)."""
    watch_path = Path(watch_dir)
    quarantine_path = Path(quarantine_dir)
    watch_path.mkdir(parents=True, exist_ok=True)
    quarantine_path.mkdir(parents=True, exist_ok=True)

    handler = ExternalCopyHandler(
        registry=registry,
        logger=logger,
        watch_dir=watch_path,
        quarantine_dir=quarantine_path,
        ai=ai,
        verbose=verbose,
    )
    observer = Observer()
    observer.schedule(handler, str(watch_path), recursive=False)
    observer.daemon = True
    observer.start()
    return observer
