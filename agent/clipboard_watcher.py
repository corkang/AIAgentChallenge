"""Clipboard watcher using macOS NSPasteboard via PyObjC.

Polls the general pasteboard's changeCount. When it ticks, reads the string
contents and asks the AI classifier (Claude) for a decision. If the AI is
unavailable or fails, falls back to the rule-based registry match.
"""

from __future__ import annotations

import threading
import time
from typing import Optional

from .ai_classifier import AIClassifier
from .incident_logger import IncidentLogger
from .label_registry import LabelRegistry
from .notifier import notify, popup


WARNING_TEXT = "[ContextGuard] Confidential content was blocked from clipboard."

# Skip AI calls for trivially short clipboards (single words, single URLs, etc.).
MIN_AI_CHARS = 12


def _import_pasteboard():
    """Import NSPasteboard lazily so a missing pyobjc doesn't kill startup."""
    try:
        from AppKit import NSPasteboard, NSStringPboardType  # type: ignore
        return NSPasteboard, NSStringPboardType
    except Exception as e:  # ImportError or pyobjc runtime errors
        print(f"[ContextGuard] clipboard monitor unavailable (pyobjc not loaded): {e}")
        return None, None


def _read_clipboard_string(pasteboard) -> Optional[str]:
    try:
        s = pasteboard.stringForType_("public.utf8-plain-text")
        if s is None:
            return None
        return str(s)
    except Exception:
        return None


def _write_clipboard_string(pasteboard, text: str) -> None:
    try:
        pasteboard.clearContents()
        pasteboard.setString_forType_(text, "public.utf8-plain-text")
    except Exception as e:
        print(f"[ContextGuard] failed to overwrite clipboard: {e}")


def _classify(
    text: str,
    registry: LabelRegistry,
    ai: Optional[AIClassifier],
    verbose: bool,
) -> tuple[Optional[dict], str, str, str]:
    """Return (matched_doc, decision, reason, source).

    decision is ALLOW/WARN/BLOCK; source is "ai" or "rules" or "none".
    """
    # AI is the primary brain when available and the text is non-trivial.
    if ai is not None and ai.available and len(text) >= MIN_AI_CHARS:
        result = ai.classify_text(text, action="clipboard")
        if result is not None:
            doc = result.get("doc")
            decision = result.get("decision", "ALLOW")
            reason = result.get("reason") or "AI classification"
            if verbose:
                snippet = text[:60].replace("\n", " ")
                doc_id = doc.get("doc_id") if doc else "none"
                print(f"[ContextGuard] AI clipboard decision={decision} doc={doc_id} '{snippet}'")
            return doc, decision, reason, "ai"

    # Fallback: deterministic substring match.
    doc = registry.find_by_content(text)
    if doc is None:
        return None, "ALLOW", "no match", "none"
    decision = registry.get_policy(doc, "clipboard")
    return doc, decision, f"rule match on {doc.get('label')}", "rules"


def _watch_loop(
    registry: LabelRegistry,
    logger: IncidentLogger,
    ai: Optional[AIClassifier],
    poll_interval: float,
    stop_event: threading.Event,
    verbose: bool,
) -> None:
    NSPasteboard, _ = _import_pasteboard()
    if NSPasteboard is None:
        return

    pb = NSPasteboard.generalPasteboard()
    last_change_count = pb.changeCount()
    # Remember the last text we ourselves wrote so we don't react to it.
    self_written_text: Optional[str] = None

    while not stop_event.is_set():
        try:
            current = pb.changeCount()
            if current != last_change_count:
                last_change_count = current
                text = _read_clipboard_string(pb)
                if text is None or not text.strip():
                    time.sleep(poll_interval)
                    continue

                # Skip our own warning overwrite so we don't recurse.
                if self_written_text is not None and text == self_written_text:
                    if verbose:
                        print("[ContextGuard] ignored own clipboard write")
                    self_written_text = None
                    time.sleep(poll_interval)
                    continue
                if text == WARNING_TEXT:
                    time.sleep(poll_interval)
                    continue

                doc, decision, reason, source = _classify(text, registry, ai, verbose)
                snippet = text[:80].replace("\n", " ")

                if doc is None and decision == "ALLOW":
                    if verbose:
                        print(f"[ContextGuard] clipboard ALLOW ({source}): '{snippet[:40]}...'")
                    time.sleep(poll_interval)
                    continue

                common = {
                    "source": "clipboard_watcher",
                    "action": "clipboard_copy",
                    "file_name": doc.get("file_name") if doc else None,
                    "matched_doc_id": doc.get("doc_id") if doc else None,
                    "label": doc.get("label") if doc else None,
                    "confidentiality": doc.get("confidentiality") if doc else None,
                    "data_type": doc.get("data_type") if doc else None,
                    "evidence": {
                        "snippet": snippet,
                        "classifier": source,
                        "owner_team": doc.get("owner_team") if doc else None,
                    },
                }

                label = (doc.get("label") if doc else None) or "Confidential"

                if decision == "BLOCK":
                    _write_clipboard_string(pb, WARNING_TEXT)
                    self_written_text = WARNING_TEXT
                    last_change_count = pb.changeCount()
                    logger.log_event(
                        {
                            **common,
                            "decision": "BLOCK",
                            "action_taken": "clipboard_cleared",
                            "reason": reason,
                        }
                    )
                    notify(
                        "ContextGuard: clipboard blocked",
                        f"{label} content was cleared.",
                    )
                    popup(
                        "ContextGuard - Clipboard BLOCKED",
                        f"{label} content was detected and cleared from the clipboard.\n\n"
                        f"Snippet: {snippet[:120]}\n\n"
                        f"Reason: {reason}",
                        level="critical",
                    )
                elif decision == "WARN":
                    logger.log_event(
                        {
                            **common,
                            "decision": "WARN",
                            "action_taken": "warned_only",
                            "reason": reason,
                        }
                    )
                    notify(
                        "ContextGuard: sensitive clipboard",
                        f"{label} content detected.",
                    )
                    popup(
                        "ContextGuard - Sensitive Clipboard",
                        f"{label} content is on the clipboard.\n\n"
                        f"Snippet: {snippet[:120]}\n\n"
                        f"Reason: {reason}\n\n"
                        "Allowed but logged. Please be careful where you paste.",
                        level="warning",
                    )
                elif verbose:
                    logger.log_event(
                        {
                            **common,
                            "decision": "ALLOW",
                            "action_taken": "allowed",
                            "reason": reason,
                        }
                    )

        except Exception as e:
            # Never let one bad poll crash the watcher.
            print(f"[ContextGuard] clipboard poll error: {e}")

        time.sleep(poll_interval)


def start_clipboard_watcher(
    registry: LabelRegistry,
    logger: IncidentLogger,
    ai: Optional[AIClassifier] = None,
    poll_interval: float = 0.5,
    verbose: bool = False,
) -> tuple[threading.Thread, threading.Event]:
    """Start the clipboard watcher in a daemon thread. Returns (thread, stop_event)."""
    stop_event = threading.Event()
    thread = threading.Thread(
        target=_watch_loop,
        args=(registry, logger, ai, poll_interval, stop_event, verbose),
        daemon=True,
        name="ContextGuardClipboardWatcher",
    )
    thread.start()
    return thread, stop_event
