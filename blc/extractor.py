# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Extract external resource references from HTML and rank them by risk."""

from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .config import (
    ATTR_KEYS,
    LINK_REL_HIGH_RISK,
    RISK_HIGH,
    RISK_MEDIUM,
    RISK_WEIGHTS,
    SKIP_SCHEMES,
    TAG_RULES,
)


@dataclass
class Finding:
    """A unique external reference plus every place it was used."""

    url: str
    risk: str
    contexts: Set[Tuple[str, str]] = field(default_factory=set)

    @property
    def context_label(self) -> str:
        return ", ".join(f"<{tag} {attr}>" for tag, attr in sorted(self.contexts))


def _iter_raw_refs(soup: BeautifulSoup) -> Iterator[Tuple[str, str, str, str]]:
    """Yield (tag, attribute, raw value, risk) for every candidate reference."""
    for tag in soup.find_all(True):
        name = tag.name.lower()

        # srcset needs its own parser: comma separated candidate list
        if name in ("img", "source") and tag.has_attr("srcset"):
            for part in str(tag["srcset"]).split(","):
                tokens = part.strip().split()
                if tokens:
                    yield name, "srcset", tokens[0], RISK_MEDIUM

        for attr in ATTR_KEYS:
            if attr == "srcset":
                continue
            rule = TAG_RULES.get((name, attr))
            if rule is None or not tag.has_attr(attr):
                continue

            value = tag[attr]
            if isinstance(value, list):
                value = " ".join(str(v) for v in value)

            risk = rule
            if name == "link" and attr == "href":
                rels = {str(r).lower() for r in (tag.get("rel") or [])}
                risk = RISK_HIGH if rels & LINK_REL_HIGH_RISK else RISK_MEDIUM

            yield name, attr, str(value), risk


def _resolve(raw: str, base_url: str) -> Optional[str]:
    """Absolutise a reference and return a normalised http(s) URL."""
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return None

    try:
        joined = urljoin(base_url, raw)
    except ValueError:
        return None

    parts = urlsplit(joined)
    scheme = parts.scheme.lower()
    if scheme in SKIP_SCHEMES or scheme not in ("http", "https"):
        return None
    if not parts.hostname:
        return None

    return urlunsplit(
        (scheme, parts.netloc.lower(), parts.path or "/", parts.query, "")
    )


def _is_external(url: str, base_host: str) -> bool:
    """True when the URL leaves the target's own host/subdomain space."""
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return False

    host = host[4:] if host.startswith("www.") else host
    base = base_host[4:] if base_host.startswith("www.") else base_host
    if not base:
        return True

    return not (host == base or host.endswith("." + base) or base.endswith("." + host))


def extract(
    html: str, base_url: str, max_links: int = 500
) -> List[Finding]:
    """Parse HTML and return unique external findings, highest risk first."""
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return []

    base_host = (urlsplit(base_url).hostname or "").lower()
    findings: Dict[str, Finding] = {}

    for tag, attr, raw, risk in _iter_raw_refs(soup):
        url = _resolve(raw, base_url)
        if not url or not _is_external(url, base_host):
            continue

        existing = findings.get(url)
        if existing is None:
            findings[url] = Finding(url=url, risk=risk, contexts={(tag, attr)})
        else:
            existing.contexts.add((tag, attr))
            if RISK_WEIGHTS[risk] > RISK_WEIGHTS[existing.risk]:
                existing.risk = risk

    ordered = sorted(
        findings.values(), key=lambda f: (-RISK_WEIGHTS[f.risk], f.url)
    )
    return ordered[:max_links]