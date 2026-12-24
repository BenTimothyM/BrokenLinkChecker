# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Dual-target reporting: terminal output and optional report file."""

import os
from typing import Optional

from . import color, config


class Reporter:
    def __init__(self, output_path: Optional[str] = None) -> None:
        self.output_path = output_path
        self._handle = None

        if output_path:
            parent = os.path.dirname(os.path.abspath(output_path))
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            self._handle = open(output_path, "w", encoding="utf-8")

    # -- plumbing ---------------------------------------------------------
    def emit(self, text: str = "", plain: Optional[str] = None) -> None:
        print(text)
        if self._handle:
            self._handle.write((plain if plain is not None else _strip_ansi(text)) + "\n")

    def close(self) -> None:
        if self._handle:
            self._handle.close()
            self._handle = None

    # -- sections ---------------------------------------------------------
    def banner(self) -> None:
        from .banner import render

        self.emit(render(), config.BANNER)

    def progress(self, index: int, total: int, target: str) -> None:
        self.emit(
            color.dim(f"[{index}/{total}] ") + "Scanning: " + color.bold(target) + " ...",
            f"[{index}/{total}] Scanning: {target} ...",
        )

    def target_unreachable(self, target: str, error: str) -> None:
        self.emit(
            f"  {color.high('[WARN]')} Target unreachable -> {error}",
            f"  [WARN] Target unreachable -> {error}",
        )

    def target_clean(self) -> None:
        self.emit(
            color.good("  [INFO] No broken links or expired domains found on this target."),
            "  [INFO] No broken links or expired domains found on this target.",
        )

    def issue(self, target: str, issue) -> None:
        tag = color.risk(f"[{issue.risk}]", issue.risk)
        self.emit(
            f"  {tag} {color.bold(issue.context)}",
            f"  [{issue.risk}] {issue.context}",
        )
        self.emit(f"    Source Target : {target}", f"    Source Target : {target}")
        self.emit(f"    External URL  : {issue.url}", f"    External URL  : {issue.url}")
        self.emit(f"    Status        : {issue.detail}", f"    Status        : {issue.detail}")
        self.emit(f"    Risk Level    : {issue.risk}", f"    Risk Level    : {issue.risk}")
        self.emit()

    def summary(self, targets: int, checked: int, issues: int, elapsed: float) -> None:
        line = "-" * 60
        self.emit()
        self.emit(color.bold(line), line)
        self.emit(color.bold("FINAL SUMMARY"), "FINAL SUMMARY")
        self.emit(color.bold(line), line)
        self.emit(f"Targets scanned        : {targets}", f"Targets scanned        : {targets}")
        self.emit(
            f"External links checked : {checked}", f"External links checked : {checked}"
        )
        self.emit(f"Total issues found     : {issues}", f"Total issues found     : {issues}")
        if issues == 0:
            self.emit(color.good("Result                 : 0 issues found"), "Result                 : 0 issues found")
        else:
            self.emit(
                color.high("Result                 : action recommended"),
                "Result                 : action recommended",
            )
        self.emit(f"Elapsed                : {elapsed:.2f}s", f"Elapsed                : {elapsed:.2f}s")
        self.emit(color.bold(line), line)
        if self.output_path:
            self.emit(f"Report saved to        : {self.output_path}", f"Report saved to        : {self.output_path}")
            self.emit()


def _strip_ansi(text: str) -> str:
    out = []
    in_escape = False
    for char in text:
        if char == "\033":
            in_escape = True
        elif in_escape:
            if char == "m":
                in_escape = False
        else:
            out.append(char)
    return "".join(out)