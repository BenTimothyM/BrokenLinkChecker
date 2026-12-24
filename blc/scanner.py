# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Per-target orchestration: fetch, extract, validate."""

import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

import requests

from . import extractor, validator
from .config import USER_AGENT


@dataclass
class LinkIssue:
    url: str
    context: str
    risk: str
    detail: str


@dataclass
class TargetResult:
    target: str
    reachable: bool = True
    error: Optional[str] = None
    checked: int = 0
    issues: List[LinkIssue] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return self.reachable and not self.issues


def build_session(timeout: float) -> requests.Session:
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "keep-alive",
        }
    )
    session.max_redirects = 10
    session.request_timeout = timeout
    return session


def fetch_html(session: requests.Session, target: str, timeout: float) -> str:
    """Download the target document. Raises on failure (handled by caller)."""
    response = session.get(target, timeout=timeout, allow_redirects=True)
    response.raise_for_status()
    return response.text


def scan_target(
    target: str,
    session: requests.Session,
    timeout: float,
    req_delay: float,
    max_links: int,
) -> TargetResult:
    """Scan one target. All network faults are captured, never raised."""
    result = TargetResult(target=target)

    try:
        html = fetch_html(session, target, timeout)
    except requests.exceptions.RequestException as exc:
        result.reachable = False
        result.error = f"{type(exc).__name__}: {exc}"
        return result
    except Exception as exc:
        result.reachable = False
        result.error = f"{type(exc).__name__}: {exc}"
        return result

    try:
        findings = extractor.extract(html, target, max_links=max_links)
    except Exception as exc:
        result.reachable = False
        result.error = f"PARSE_ERROR: {exc}"
        return result

    for index, finding in enumerate(findings):
        status, detail = validator.validate(finding.url, session, timeout)
        result.checked += 1

        if status != validator.STATUS_ACTIVE:
            result.issues.append(
                LinkIssue(
                    url=finding.url,
                    context=finding.context_label,
                    risk=finding.risk,
                    detail=detail,
                )
            )

        if req_delay > 0 and index < len(findings) - 1:
            time.sleep(req_delay)

    return result