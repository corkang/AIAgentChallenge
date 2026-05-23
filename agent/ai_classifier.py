"""Local LLM DLP classifier backed by Ollama (qwen3:8b by default).

Calls the local Ollama /api/chat endpoint with `think: false` and
`format: "json"` so the model returns a single parseable JSON object fast
enough for clipboard-rate decisions. No external network and no API keys.

On any failure (Ollama down, parse error, timeout) the methods return None,
and the watchers fall back to deterministic rule-based matching.
"""

from __future__ import annotations

import hashlib
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

from .label_registry import LabelRegistry


SYSTEM_PROMPT_TEMPLATE = """You are a Data Loss Prevention (DLP) classifier running locally on an employee's macOS device.

You receive either CLIPBOARD TEXT or FILE CONTENT (with the filename) and decide whether the data movement should be allowed off the device.

You have a registry of labeled internal documents. Each has a per-action policy ("clipboard", "external_copy", "usb_copy", "local_open"). Use the policy that matches the ACTION in the user message.

REGISTRY:
{labels_json}

DECISION RULES:
1. Determine semantically which registered document (if any) the input most likely came from. Consider data shape (CSV rows, source code, resume PII, public memo) and identifying tokens (proprietary names, internal hostnames, personal IDs, customer emails).
2. If matched, apply that document's policy for the given ACTION (ALLOW / WARN / BLOCK).
3. If no document is a plausible match, decision = "ALLOW" and matched_doc_id = null.
4. Be conservative: short, generic, or non-confidential inputs (shell commands, public URLs, ordinary English sentences) should be ALLOW.
5. "matched_doc_id" MUST be one of the doc_id values in the registry, or null. Never invent.

OUTPUT — return ONLY a single JSON object matching this schema. No prose, no markdown:
{{
  "decision": "ALLOW" | "WARN" | "BLOCK",
  "matched_doc_id": "<doc_id from registry, or null>",
  "reason": "<one short sentence>"
}}
"""


class AIClassifier:
    """Ollama-backed classifier. Safe to instantiate even if Ollama is offline."""

    def __init__(
        self,
        registry: LabelRegistry,
        endpoint: str = "http://localhost:11434/api/chat",
        model: str = "qwen3:8b",
        timeout: float = 10.0,
        max_input_chars: int = 4000,
        think: bool = False,
    ):
        self.registry = registry
        self.endpoint = endpoint
        self.model = model
        self.timeout = timeout
        self.max_input_chars = max_input_chars
        self.think = think
        self._cache: dict[str, dict] = {}
        self._cache_lock = threading.Lock()
        self.available = self._probe()

    def _probe(self) -> bool:
        """Hit Ollama's /api/tags to confirm the daemon is reachable.

        Cheap (no model load) and skips the wait if Ollama isn't running.
        """
        try:
            base = self.endpoint.split("/api/", 1)[0]
            probe_url = f"{base}/api/tags"
            req = urllib.request.Request(probe_url, method="GET")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status != 200:
                    print(
                        f"[ContextGuard] AI classifier disabled "
                        f"(Ollama probe returned {resp.status})"
                    )
                    return False
            print(
                f"[ContextGuard] AI classifier ready "
                f"(Ollama model={self.model} endpoint={self.endpoint} think={self.think})"
            )
            return True
        except Exception as e:
            print(f"[ContextGuard] AI classifier disabled (Ollama unreachable: {e})")
            return False

    def _system_prompt(self) -> str:
        labels = {
            "version": self.registry.version,
            "documents": self.registry.documents,
        }
        return SYSTEM_PROMPT_TEMPLATE.format(
            labels_json=json.dumps(labels, ensure_ascii=False, indent=2)
        )

    def _call_ollama(self, system: str, user: str) -> Optional[str]:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "think": self.think,
            "format": "json",
            "options": {
                # Keep output short and deterministic enough for repeated runs.
                "temperature": 0.0,
                "num_predict": 200,
            },
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8")
        except urllib.error.URLError as e:
            print(f"[ContextGuard] Ollama call failed: {e}")
            return None
        except Exception as e:
            print(f"[ContextGuard] Ollama unexpected error: {e}")
            return None

        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            print("[ContextGuard] Ollama returned non-JSON envelope")
            return None
        msg = obj.get("message") or {}
        return msg.get("content")

    @staticmethod
    def _extract_json(s: str) -> Optional[dict]:
        if not s:
            return None
        try:
            return json.loads(s)
        except Exception:
            pass
        start = s.find("{")
        end = s.rfind("}")
        if start >= 0 and end > start:
            try:
                return json.loads(s[start : end + 1])
            except Exception:
                return None
        return None

    def _lookup_doc(self, doc_id: Optional[str]) -> Optional[dict]:
        if not doc_id:
            return None
        for d in self.registry.documents:
            if d.get("doc_id") == doc_id:
                return d
        return None

    def classify_text(
        self,
        text: str,
        action: str,
        filename: Optional[str] = None,
    ) -> Optional[dict]:
        """Ask the local model to classify text. Returns dict or None on failure.

        Result shape:
        {
            "doc": <matched doc dict or None>,
            "decision": "ALLOW" | "WARN" | "BLOCK",
            "reason": "<short string>",
            "source": "ai"
        }
        """
        if not self.available or not text:
            return None

        clipped = text[: self.max_input_chars]
        cache_key = hashlib.sha256(
            f"{action}|{filename or ''}|{clipped}".encode("utf-8")
        ).hexdigest()
        with self._cache_lock:
            if cache_key in self._cache:
                return self._cache[cache_key]

        user_message = self._build_user_message(action, clipped, filename)
        content = self._call_ollama(self._system_prompt(), user_message)
        if not content:
            return None

        parsed = self._extract_json(content)
        if not parsed:
            print(f"[ContextGuard] Ollama response not parseable: {content[:120]!r}")
            return None

        decision = str(parsed.get("decision", "ALLOW")).upper()
        if decision not in {"ALLOW", "WARN", "BLOCK"}:
            decision = "ALLOW"

        doc = self._lookup_doc(parsed.get("matched_doc_id"))
        result = {
            "doc": doc,
            "decision": decision,
            "reason": str(parsed.get("reason", "")).strip(),
            "source": "ai",
        }
        with self._cache_lock:
            self._cache[cache_key] = result
        return result

    @staticmethod
    def _build_user_message(action: str, text: str, filename: Optional[str]) -> str:
        header = f"ACTION: {action}\n"
        if filename:
            header += f"FILENAME: {filename}\n"
        return (
            f"{header}\n"
            f"INPUT:\n"
            f"```\n{text}\n```\n\n"
            "Respond with the JSON decision object only."
        )

    def classify_file(self, file_path: str, action: str = "external_copy") -> Optional[dict]:
        """Read up to max_input_chars of the file and classify."""
        if not self.available:
            return None
        try:
            with open(file_path, "rb") as f:
                raw = f.read(self.max_input_chars)
            text = raw.decode("utf-8", errors="replace")
        except OSError as e:
            print(f"[ContextGuard] AI could not read {file_path}: {e}")
            return None
        return self.classify_text(text, action=action, filename=Path(file_path).name)
