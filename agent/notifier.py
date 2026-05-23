"""macOS notification + modal popup helpers. All failures degrade to print."""

from __future__ import annotations

import subprocess
import threading


# Module-level toggle so the watchers don't have to thread a flag through.
_popups_enabled = True


def set_popups_enabled(enabled: bool) -> None:
    global _popups_enabled
    _popups_enabled = bool(enabled)


def _escape_for_applescript(s: str) -> str:
    # Strip characters that would break an AppleScript double-quoted string.
    return (s or "").replace("\\", "\\\\").replace('"', '\\"')


def notify(title: str, message: str) -> None:
    """Show a small banner notification. Non-blocking, best-effort."""
    safe_title = _escape_for_applescript(title)
    safe_message = _escape_for_applescript(message)
    script = f'display notification "{safe_message}" with title "{safe_title}"'
    try:
        subprocess.run(
            ["osascript", "-e", script],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        print(f"[ContextGuard][notify] {title}: {message}")


def popup(title: str, message: str, level: str = "warning") -> None:
    """Show a modal alert dialog. Non-blocking (runs in a daemon thread).

    level:
        "critical"      -> red stop icon (BLOCK)
        "warning"       -> yellow caution icon (WARN)
        "informational" -> blue note icon
    Auto-dismisses after 60s so popups don't pile up during a long demo.
    """
    if not _popups_enabled:
        return
    # Log up front so we can confirm popup() was reached even if osascript
    # fails or the dialog ends up hidden behind another window.
    print(f"[ContextGuard] popup-> {level.upper()}: {title}")
    threading.Thread(
        target=_run_alert,
        args=(title, message, level),
        daemon=True,
        name="ContextGuardPopup",
    ).start()


def _run_alert(title: str, message: str, level: str) -> None:
    alert_type = {
        "critical": "critical",
        "warning": "warning",
        "informational": "informational",
    }.get(level, "warning")

    safe_title = _escape_for_applescript(title)
    safe_message = _escape_for_applescript(message)

    # `display alert` is more reliable than `display dialog` at surfacing as a
    # true modal sheet. Activating osascript ("tell me to activate") brings the
    # alert to the front even when another app currently has focus.
    script = (
        "tell me to activate\n"
        f'display alert "{safe_title}" '
        f'message "{safe_message}" '
        f"as {alert_type} "
        'buttons {"OK"} default button "OK" '
        "giving up after 60"
    )

    try:
        result = subprocess.run(
            ["osascript", "-e", script],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError) as e:
        print(f"[ContextGuard][popup fallback] {title}: {message} ({e})")
        return

    if result.returncode != 0:
        err = result.stderr.decode("utf-8", errors="replace").strip()[:200]
        print(
            f"[ContextGuard][popup] osascript exited {result.returncode}: {err or '(no stderr)'}"
        )
