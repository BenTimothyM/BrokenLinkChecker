# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Dual-target reporting: terminal output and findings-only report file."""

import os
from typing import Dict, Optional

from . import color, config

_SEVERITY_BUCKETS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _bucket(risk: str) -> str:
    if risk == config.RISK_MEDIUM_HIGH:
        return config.RISK_MEDIUM
    return risk if risk in _SEVERITY_BUCKETS else config.RISK_LOW


class Reporter:
    def __init__(self, output_path: Optional[str] = None) -> None:
        self.output_path = output_path
        self._handle = None
        self._counts: Dict[str, int] = {level: 0 for level in _SEVERITY_BUCKETS}

        if output_path:
            parent = os.path.dirname(os.path.abspath(output_path))
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            self._handle = open(output_path, "w", encoding="utf-8")

    # -- plumbing ---------------------------------------------------------
    def emit(self, text: str = "", plain: Optional[str] = None) -> None:
        """Write to both the terminal and the report file."""
        print(text)
        if self._handle:
            self._handle.write((plain if plain is not None else _strip_ansi(text)) + "\n")

    def term(self, text: str = "") -> None:
        """Write to the terminal only (never into the report file)."""
        print(text)

    def close(self) -> None:
        if self._handle:
            self._handle.close()
            self._handle = None

    # -- sections ---------------------------------------------------------
    def banner(self) -> None:
        from .banner import render

        self.emit(render(), config.BANNER)

    def progress(self, index: int, total: int, target: str) -> None:
        self.term(
            color.dim(f"[{index}/{total}] ") + "Scanning: " + color.bold(target) + " ..."
        )

    def target_unreachable(self, target: str, error: str) -> None:
        self.term(f"  {color.high('[WARN]')} Target unreachable -> {error}")

    def target_clean(self) -> None:
        self.term(
            color.good("  [INFO] No broken links or expired domains found on this target.")
        )

    def issue(self, target: str, issue) -> None:
        risk = _bucket(issue.risk)
        self._counts[risk] += 1
        tag = color.risk(f"[{risk}]", risk)
        self.emit(
            f"  {tag} {color.bold(issue.context)}",
            f"  [{risk}] {issue.context}",
        )
        self.emit(f"    Source Target : {target}", f"    Source Target : {target}")
        self.emit(f"    External URL  : {issue.url}", f"    External URL  : {issue.url}")
        self.emit(f"    Status        : {issue.detail}", f"    Status        : {issue.detail}")
        self.emit(f"    Risk Level    : {risk}", f"    Risk Level    : {risk}")
        self.emit()

    def summary(
        self,
        targets: int,
        checked: int,
        issues: int,
        elapsed: float,
        social_checked: int = 0,
        social_path: Optional[str] = None,
        social_count: Optional[int] = None,
    ) -> None:
        line = "-" * 60
        self.term()
        self.emit(color.bold(line), line)
        self.emit(color.bold("FINAL SUMMARY"), "FINAL SUMMARY")
        self.emit(color.bold(line), line)
        self.emit(f"Targets scanned        : {targets}", f"Targets scanned        : {targets}")
        self.emit(
            f"External links checked : {checked}", f"External links checked : {checked}"
        )
        self.emit(
            f"Social links checked   : {social_checked}",
            f"Social links checked   : {social_checked}",
        )
        self.emit(f"Total issues found     : {issues}", f"Total issues found     : {issues}")
        for level in _SEVERITY_BUCKETS:
            self.emit(
                f"  {level:<20} : {self._counts[level]}",
                f"  {level:<20} : {self._counts[level]}",
            )
        if social_path:
            self.emit(
                f"Unique social links    : {social_count if social_count is not None else 0}",
                f"Unique social links    : {social_count if social_count is not None else 0}",
            )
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
        if social_path:
            self.emit(f"Social links saved to  : {social_path}", f"Social links saved to  : {social_path}")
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
