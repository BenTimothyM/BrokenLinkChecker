# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Minimal ANSI colour helper with graceful degradation."""

import os
import sys

_ENABLED = False


def _enable_windows_vt() -> None:
    """Turn on virtual terminal processing so ANSI codes work on Windows."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass


def init(no_color: bool = False) -> None:
    global _ENABLED
    _ENABLED = (
        not no_color
        and "NO_COLOR" not in os.environ
        and sys.stdout.isatty()
    )
    if _ENABLED:
        _enable_windows_vt()


def _paint(text: str, code: str) -> str:
    if not _ENABLED:
        return text
    return f"\033[{code}m{text}\033[0m"


def dim(text: str) -> str:
    return _paint(text, "2")


def bold(text: str) -> str:
    return _paint(text, "1")


def critical(text: str) -> str:
    return _paint(text, "1;91")


def high(text: str) -> str:
    return _paint(text, "1;93")


def medium(text: str) -> str:
    return _paint(text, "1;96")


def low(text: str) -> str:
    return _paint(text, "1;94")


def good(text: str) -> str:
    return _paint(text, "1;92")


def risk(text: str, level: str) -> str:
    return {
        "CRITICAL": critical,
        "HIGH": high,
        "MEDIUM-HIGH": medium,
        "MEDIUM": medium,
        "LOW": low,
    }.get(level, low)(text)