"""ContextGuard Local Agent - main entry point.

Run from the project root (contextguard-local/) with:
    python -m agent.local_agent
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

from .ai_classifier import AIClassifier
from .clipboard_watcher import start_clipboard_watcher
from .dashboard_reporter import DashboardReporter
from .folder_watcher import start_folder_watcher
from .incident_logger import IncidentLogger
from .label_registry import LabelRegistry
from .notifier import set_popups_enabled


def _load_dotenv(path: Path) -> None:
    """Lightweight .env loader; doesn't override existing env vars."""
    if not path.exists():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    except OSError as e:
        print(f"[ContextGuard] could not read {path}: {e}")


DEFAULT_LABELS_JSON = {
    "version": "1.0",
    "documents": [
        {
            "doc_id": "doc_sales_001",
            "file_name": "sales_leads_100.csv",
            "path": "demo_docs/sales_leads_100.csv",
            "sha256": "",
            "label": "CONFIDENTIAL",
            "confidentiality": "HIGH",
            "data_type": "Customer/Prospect List",
            "owner_team": "Sales",
            "content_signatures": [
                "name,company,email,phone",
                "kim@a.com",
                "lee@b.com",
                "Customer/Prospect",
            ],
            "policy": {
                "clipboard": "BLOCK",
                "external_copy": "BLOCK",
                "usb_copy": "BLOCK",
                "local_open": "ALLOW",
            },
        },
        {
            "doc_id": "doc_code_001",
            "file_name": "internal_code_snippet.py",
            "path": "demo_docs/internal_code_snippet.py",
            "sha256": "",
            "label": "INTERNAL_SECRET",
            "confidentiality": "HIGH",
            "data_type": "Internal Source Code",
            "owner_team": "Engineering",
            "content_signatures": [
                "hgu_internal_payment",
                "risk_engine",
                "calculatePartnerCreditLimit",
                "prod-ledger.company.local",
            ],
            "policy": {
                "clipboard": "BLOCK",
                "external_copy": "BLOCK",
                "usb_copy": "BLOCK",
                "local_open": "ALLOW",
            },
        },
        {
            "doc_id": "doc_resume_001",
            "file_name": "resume_personal.txt",
            "path": "demo_docs/resume_personal.txt",
            "sha256": "",
            "label": "PERSONAL",
            "confidentiality": "LOW",
            "data_type": "Personal Resume",
            "owner_team": "Personal",
            "content_signatures": [
                "Personal Resume",
                "990101-1234567",
            ],
            "policy": {
                "clipboard": "WARN",
                "external_copy": "WARN",
                "usb_copy": "WARN",
                "local_open": "ALLOW",
            },
        },
        {
            "doc_id": "doc_public_001",
            "file_name": "public_memo.txt",
            "path": "demo_docs/public_memo.txt",
            "sha256": "",
            "label": "PUBLIC",
            "confidentiality": "NONE",
            "data_type": "Public Memo",
            "owner_team": "General",
            "content_signatures": ["Public memo"],
            "policy": {
                "clipboard": "ALLOW",
                "external_copy": "ALLOW",
                "usb_copy": "ALLOW",
                "local_open": "ALLOW",
            },
        },
    ],
}

# Bootstrap content for demo docs if they're missing.
DEMO_FILE_CONTENTS = {
    "resume_personal.txt": (
        "Personal Resume\n"
        "================\n"
        "Resident Registration Number: 990101-1234567\n"
        "Phone: 010-1234-5678\n"
    ),
    "sales_leads_100.csv": (
        "name,company,email,phone\n"
        "Kim Minsu,Acme Corp,kim@a.com,010-1111-2222\n"
        "Lee Jihoon,Beta Industries,lee@b.com,010-2222-3333\n"
        "# Customer/Prospect list - HIGHLY CONFIDENTIAL\n"
    ),
    "internal_code_snippet.py": (
        "# INTERNAL SECRET\n"
        "PROD_LEDGER_HOST = 'prod-ledger.company.local'\n"
        "def calculatePartnerCreditLimit(p):\n"
        "    # hgu_internal_payment / risk_engine\n"
        "    return 0\n"
    ),
    "public_memo.txt": (
        "Public memo\n"
        "This is a public-facing announcement memo.\n"
    ),
}


def _ensure_demo_files(project_root: Path, labels_path: Path) -> None:
    """Create the demo_docs/, watched/ tree and labels.json if anything is missing."""
    (project_root / "demo_docs").mkdir(parents=True, exist_ok=True)
    (project_root / "watched" / "ExternalUpload").mkdir(parents=True, exist_ok=True)
    (project_root / "watched" / "Quarantine").mkdir(parents=True, exist_ok=True)
    (project_root / "data").mkdir(parents=True, exist_ok=True)

    for name, content in DEMO_FILE_CONTENTS.items():
        path = project_root / "demo_docs" / name
        if not path.exists():
            try:
                path.write_text(content, encoding="utf-8")
                print(f"[ContextGuard] created demo file: {path}")
            except OSError as e:
                print(f"[ContextGuard] could not create {path}: {e}")

    if not labels_path.exists():
        try:
            labels_path.write_text(
                json.dumps(DEFAULT_LABELS_JSON, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            print(f"[ContextGuard] created default labels: {labels_path}")
        except OSError as e:
            print(f"[ContextGuard] could not create {labels_path}: {e}")


def _banner(
    args,
    labels_path: Path,
    incidents_path: Path,
    ai_state: str,
) -> None:
    clipboard_state = "OFF" if args.no_clipboard else "ON"
    folder_state = "OFF" if args.no_folder else "ON"
    print("=" * 56)
    print("ContextGuard Local Agent")
    print(f"- Folder monitor:    {args.watch_dir}  [{folder_state}]")
    print(f"- Quarantine:        {args.quarantine_dir}")
    print(f"- Clipboard monitor: {clipboard_state}")
    print(f"- AI classifier:     {ai_state}")
    print(f"- Modal popups:      {'OFF' if args.no_popups else 'ON'}")
    print(f"- Labels:            {labels_path}")
    print(f"- Incidents:         {incidents_path}")
    print(f"- Verbose:           {args.verbose}")
    print("=" * 56)
    print("Press Ctrl+C to stop.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="contextguard-local",
        description="Local DLP agent that monitors a destination folder and the clipboard.",
    )
    parser.add_argument("--project-root", default=str(Path.cwd()))
    parser.add_argument("--labels", default="data/labels.json")
    parser.add_argument("--incidents", default="data/incidents.jsonl")
    parser.add_argument("--watch-dir", default="watched/ExternalUpload")
    parser.add_argument("--quarantine-dir", default="watched/Quarantine")
    parser.add_argument("--verbose", action="store_true", help="log ALLOW events too")
    parser.add_argument("--no-clipboard", action="store_true", help="disable clipboard watcher")
    parser.add_argument("--no-folder", action="store_true", help="disable folder watcher")
    parser.add_argument(
        "--clipboard-interval",
        type=float,
        default=0.5,
        help="clipboard poll interval seconds (default 0.5)",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="disable the local LLM classifier (fallback to rule-based matching)",
    )
    parser.add_argument(
        "--ollama-url",
        default=None,
        help="Ollama chat endpoint (env OLLAMA_URL, default http://localhost:11434/api/chat)",
    )
    parser.add_argument(
        "--ollama-model",
        default=None,
        help="Ollama model tag (env OLLAMA_MODEL, default qwen3:8b)",
    )
    parser.add_argument(
        "--think",
        action="store_true",
        help="enable model thinking mode (slower; default is think=false for speed)",
    )
    parser.add_argument(
        "--ai-timeout",
        type=float,
        default=10.0,
        help="seconds to wait for a single Ollama call (default 10)",
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        help="path to .env for OLLAMA_URL / OLLAMA_MODEL overrides (default ./.env)",
    )
    parser.add_argument(
        "--no-popups",
        action="store_true",
        help="disable the modal alert dialog on WARN/BLOCK (banner notifications still fire)",
    )
    parser.add_argument(
        "--dashboard-url",
        default=None,
        help="dashboard backend URL to forward WARN/BLOCK incidents "
        "(env DASHBOARD_URL, default http://127.0.0.1:8765)",
    )
    parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="disable forwarding incidents to the dashboard",
    )
    args = parser.parse_args(argv)

    project_root = Path(args.project_root).resolve()
    labels_path = (project_root / args.labels).resolve()
    incidents_path = (project_root / args.incidents).resolve()
    watch_dir = (project_root / args.watch_dir).resolve()
    quarantine_dir = (project_root / args.quarantine_dir).resolve()

    _load_dotenv(project_root / args.env_file)
    _ensure_demo_files(project_root, labels_path)
    set_popups_enabled(not args.no_popups)

    registry = LabelRegistry(str(labels_path), str(project_root))
    registry.load()
    if not registry.documents:
        print("[ContextGuard] warning: no documents loaded from labels.json")

    # Dashboard reporter for forwarding WARN/BLOCK incidents.
    reporter = None
    if not args.no_dashboard:
        dash_url = (
            args.dashboard_url
            or os.environ.get("DASHBOARD_URL")
            or "http://127.0.0.1:8765"
        )
        reporter = DashboardReporter(base_url=dash_url)
        print(f"[ContextGuard] dashboard reporter: {dash_url}")

    logger = IncidentLogger(str(incidents_path), dashboard_reporter=reporter)

    # Build the AI classifier. If --no-ai or Ollama isn't reachable, it stays disabled.
    ai = None
    ai_state = "OFF (--no-ai)"
    if not args.no_ai:
        endpoint = (
            args.ollama_url
            or os.environ.get("OLLAMA_URL")
            or "http://localhost:11434/api/chat"
        )
        model = (
            args.ollama_model
            or os.environ.get("OLLAMA_MODEL")
            or "qwen3:8b"
        )
        ai = AIClassifier(
            registry=registry,
            endpoint=endpoint,
            model=model,
            timeout=args.ai_timeout,
            think=args.think,
        )
        ai_state = (
            f"ON {model} @ {endpoint} think={args.think}"
            if ai.available
            else "OFF (Ollama unreachable)"
        )

    _banner(args, labels_path, incidents_path, ai_state)

    observer = None
    clipboard_stop = None

    if not args.no_folder:
        try:
            observer = start_folder_watcher(
                registry=registry,
                logger=logger,
                watch_dir=str(watch_dir),
                quarantine_dir=str(quarantine_dir),
                ai=ai,
                verbose=args.verbose,
            )
            print(f"[ContextGuard] folder watcher started on {watch_dir}")
        except Exception as e:
            print(f"[ContextGuard] folder watcher failed to start: {e}")

    if not args.no_clipboard:
        try:
            _, clipboard_stop = start_clipboard_watcher(
                registry=registry,
                logger=logger,
                ai=ai,
                poll_interval=args.clipboard_interval,
                verbose=args.verbose,
            )
            print("[ContextGuard] clipboard watcher started")
        except Exception as e:
            print(f"[ContextGuard] clipboard watcher failed to start: {e}")

    # Graceful shutdown on Ctrl+C or SIGTERM.
    shutdown = False

    def _signal_handler(_signum, _frame):
        nonlocal shutdown
        shutdown = True

    signal.signal(signal.SIGINT, _signal_handler)
    try:
        signal.signal(signal.SIGTERM, _signal_handler)
    except (ValueError, OSError):
        pass

    try:
        while not shutdown:
            time.sleep(0.5)
    finally:
        print("\n[ContextGuard] shutting down...")
        if clipboard_stop is not None:
            clipboard_stop.set()
        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=2)
            except Exception:
                pass
        print("[ContextGuard] bye.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
