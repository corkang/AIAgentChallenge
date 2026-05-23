"""Document label registry for ContextGuard Local.

Loads labels.json, classifies files (by sha256 or filename), and matches
free-form text against content signatures for clipboard inspection.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Optional


class LabelRegistry:
    def __init__(self, labels_path: str, project_root: str):
        self.labels_path = Path(labels_path)
        self.project_root = Path(project_root)
        self.documents: list[dict] = []
        self.version: str = "0"

    def load(self) -> None:
        """Load labels.json into memory. Tolerant of missing/invalid JSON."""
        try:
            with self.labels_path.open("r", encoding="utf-8") as f:
                data = json.load(f)
            self.version = data.get("version", "0")
            self.documents = data.get("documents", [])
        except FileNotFoundError:
            print(f"[ContextGuard] labels.json not found at {self.labels_path}")
            self.documents = []
        except json.JSONDecodeError as e:
            print(f"[ContextGuard] labels.json is invalid JSON: {e}")
            self.documents = []

    @staticmethod
    def compute_sha256(file_path: str) -> str:
        """Compute SHA256 of a file. Returns '' on any error."""
        try:
            h = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (OSError, PermissionError):
            return ""

    def find_by_sha256(self, file_path: str) -> Optional[dict]:
        """Match a file's content hash against labels with a non-empty sha256."""
        digest = self.compute_sha256(file_path)
        if not digest:
            return None
        for doc in self.documents:
            doc_sha = (doc.get("sha256") or "").strip().lower()
            if doc_sha and doc_sha == digest.lower():
                return doc
        return None

    def find_by_filename(self, file_path: str) -> Optional[dict]:
        """Match by basename. Case-insensitive."""
        name = Path(file_path).name.lower()
        for doc in self.documents:
            doc_name = (doc.get("file_name") or "").lower()
            if doc_name and doc_name == name:
                return doc
        return None

    def find_by_content(self, text: str) -> Optional[dict]:
        """Match free text against any document's content_signatures.

        Case-insensitive substring search. Returns the first document that has
        at least one signature contained in the text. Returns None for empty
        or whitespace-only input.
        """
        if not text:
            return None
        haystack = text.lower()
        if not haystack.strip():
            return None
        for doc in self.documents:
            sigs = doc.get("content_signatures") or []
            for sig in sigs:
                if not sig:
                    continue
                if sig.lower() in haystack:
                    return doc
        return None

    def classify_file(self, file_path: str) -> Optional[dict]:
        """Classify a file: sha256 match first, then filename match."""
        match = self.find_by_sha256(file_path)
        if match:
            return match
        return self.find_by_filename(file_path)

    @staticmethod
    def get_policy(doc: dict, action: str) -> str:
        """Return the policy decision for an action. Defaults to ALLOW."""
        if not doc:
            return "ALLOW"
        policy = doc.get("policy") or {}
        return (policy.get(action) or "ALLOW").upper()
