# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Social media link detection, normalisation and validation."""

import os
import re
import socket
from typing import Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

STATUS_VALID = "VALID"
STATUS_INVALID = "INVALID"
STATUS_UNVERIFIED = "UNVERIFIED"

MAX_BODY_BYTES = 200_000

# Platforms tracked by the dedicated social media detector.
PLATFORMS = {
    "facebook.com": "Facebook",
    "fb.com": "Facebook",
    "twitter.com": "Twitter/X",
    "x.com": "Twitter/X",
    "instagram.com": "Instagram",
    "youtube.com": "YouTube",
    "youtu.be": "YouTube",
    "linkedin.com": "LinkedIn",
    "tiktok.com": "TikTok",
    "github.com": "GitHub",
    "t.me": "Telegram",
    "telegram.me": "Telegram",
    "discord.gg": "Discord",
    "discord.com": "Discord",
}

# Attributes that can carry a social profile link.
_SOCIAL_ATTRS = ("href", "src", "action", "data")

_TRACKING_PARAMS = {
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "yclid",
    "igshid",
    "igsh",
    "mc_cid",
    "mc_eid",
    "ref",
    "ref_src",
    "ref_url",
    "referrer",
    "source",
    "feature",
    "si",
    "s",
    "t",
    "mibextid",
    "share",
    "share_id",
    "via",
    "xtref",
    "trk",
    "trackingid",
}

# Explicit "this profile is gone" wording in a 200 response body.
_NOT_FOUND_MARKERS = (
    "page not found",
    "user not found",
    "profile not found",
    "account not found",
    "channel not found",
    "video not found",
    "this page isn't available",
    "this page isn\u2019t available",
    "the link you followed may be broken",
    "sorry, this page isn't available",
    "sorry, this page isn\u2019t available",
    "this account doesn't exist",
    "this account doesn\u2019t exist",
    "this account does not exist",
    "this user doesn't exist",
    "this user doesn\u2019t exist",
    "this page doesn't exist",
    "this page doesn\u2019t exist",
    "account suspended",
    "account has been suspended",
    "this account has been suspended",
    "account has been disabled",
    "account has been flagged",
    "profile isn't available",
    "profile isn\u2019t available",
    "couldn't find this account",
    "couldn't find that page",
    "this video is unavailable",
    "video unavailable",
    "404 not found",
    "sorry, we couldn't find",
    "channel doesn't exist",
    "channel doesn\u2019t exist",
)

# Login / consent walls that must not be treated as broken profiles.
_LOGIN_URL_HINTS = (
    "/login",
    "/signin",
    "/sign-in",
    "/authwall",
    "/checkpoint",
    "/accounts/login",
    "/account/login",
    "/i/flow/login",
    "consent.",
)

_LOGIN_BODY_MARKERS = (
    "log in to continue",
    "login to continue",
    "log in to see",
    "sign in to continue",
    "sign in to view",
    "sign in to see",
    "you must log in",
    "you need to log in",
    "must be logged in",
    "log in or sign up",
    "join to view",
    "please log in",
)


def platform_for(url: str) -> Optional[str]:
    """Return the social platform name for a URL, or None if not social."""
    host = (urlsplit(url).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    for domain, name in PLATFORMS.items():
        if host == domain or host.endswith("." + domain):
            return name
    return None


def is_social(url: str) -> bool:
    return platform_for(url) is not None


def extract(html: str, base_url: str) -> List[str]:
    """Return deduplicated, normalised social links found in HTML."""
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return []

    base_parts = urlsplit(base_url)
    base_scheme = (base_parts.scheme or "https").lower()
    base_netloc = (base_parts.netloc or "").lower()
    base_host = (base_parts.hostname or "").lower()

    urls: List[str] = []
    for tag in soup.find_all(True):
        raw_values = []
        meta = tag.get("property") or tag.get("name") or ""
        if tag.name == "meta" and str(meta).lower() in ("og:url", "twitter:url"):
            content = tag.get("content")
            if content:
                raw_values.append(str(content))
        for attr in _SOCIAL_ATTRS:
            value = tag.get(attr) if tag.has_attr(attr) else []
            if isinstance(value, list):
                raw_values.extend(str(item) for item in value)
            elif value:
                raw_values.append(str(value))

        for raw in raw_values:
            raw = raw.strip()
            if not raw or raw.startswith("#"):
                continue
            try:
                absolute = urljoin(f"{base_scheme}://{base_netloc}/", raw)
                parts = urlsplit(absolute)
            except ValueError:
                continue
            scheme = parts.scheme.lower()
            if scheme not in ("http", "https"):
                continue
            host = (parts.hostname or "").lower()
            if not host:
                continue
            # drop self-references; the base host itself is not a third-party profile
            if base_host and (host == base_host or host.endswith("." + base_host)):
                continue
            if not is_social(absolute):
                continue
            canonical = normalize(absolute)
            if canonical:
                urls.append(canonical)

    return unique_normalized(urls)


def normalize(url: str) -> Optional[str]:
    """Canonicalise a social URL for de-duplication and storage."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None

    host = (parts.hostname or "").lower()
    if not host:
        return None

    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    else:
        netloc = host

    path = re.sub(r"/{2,}", "/", parts.path)
    path = path.rstrip("/")

    pairs = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if not key.lower().startswith("utm_") and key.lower() not in _TRACKING_PARAMS
    ]
    query = urlencode(sorted(pairs))

    return urlunsplit((scheme, netloc, path, query, ""))


def unique_normalized(urls: Iterable[str]) -> List[str]:
    """Normalise URLs and return them in first-seen order without duplicates."""
    seen = set()
    ordered: List[str] = []
    for raw in urls:
        canonical = normalize(raw)
        if not canonical or canonical in seen:
            continue
        seen.add(canonical)
        ordered.append(canonical)
    return ordered


def write_unique(path: str, urls: Iterable[str]) -> int:
    """Write one unique normalised social URL per line. Returns lines written."""
    links = unique_normalized(urls)
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for link in links:
            handle.write(link + "\n")
    return len(links)


def _resolve_host(host: str) -> Tuple[bool, str]:
    try:
        socket.getaddrinfo(host, None)
        return True, ""
    except socket.gaierror as exc:
        return False, f"DNS_ERROR ({exc.strerror or 'NXDOMAIN'})"
    except (socket.timeout, OSError) as exc:
        return False, f"DNS_ERROR (resolver failure: {exc})"
    except Exception as exc:
        return False, f"DNS_ERROR (unexpected: {exc})"


def _read_body(response, limit: int = MAX_BODY_BYTES) -> str:
    chunks: List[bytes] = []
    size = 0
    for chunk in response.iter_content(chunk_size=8192, decode_unicode=False):
        if not chunk:
            continue
        chunks.append(chunk)
        size += len(chunk)
        if size >= limit:
            break
    encoding = getattr(response, "encoding", None) or "utf-8"
    return b"".join(chunks).decode(encoding, errors="replace")


def _visible_text(html: str) -> str:
    try:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        return soup.get_text(" ", strip=True).lower()
    except Exception:
        return html.lower()


def validate(
    url: str, session: requests.Session, timeout: float
) -> Tuple[str, str]:
    """Return (status, detail) for one social URL. Never raises."""
    host = urlsplit(url).hostname
    if not host:
        return STATUS_INVALID, "INVALID_URL (no host)"

    resolved, detail = _resolve_host(host)
    if not resolved:
        return STATUS_INVALID, detail

    try:
        response = session.get(url, timeout=timeout, allow_redirects=True, stream=True)
    except requests.exceptions.SSLError:
        return STATUS_UNVERIFIED, "SSL_ERROR (UNVERIFIED)"
    except (
        requests.exceptions.Timeout,
        requests.exceptions.ConnectTimeout,
        requests.exceptions.ReadTimeout,
    ):
        return STATUS_UNVERIFIED, "TIMEOUT (UNVERIFIED)"
    except requests.exceptions.TooManyRedirects:
        return STATUS_UNVERIFIED, "TOO_MANY_REDIRECTS (UNVERIFIED)"
    except requests.exceptions.ConnectionError:
        return STATUS_UNVERIFIED, "CONNECTION_ERROR (UNVERIFIED)"
    except requests.exceptions.RequestException as exc:
        return STATUS_UNVERIFIED, f"REQUEST_ERROR ({type(exc).__name__})"
    except Exception as exc:
        return STATUS_UNVERIFIED, f"UNEXPECTED_ERROR ({type(exc).__name__})"

    code = response.status_code
    final_url = (getattr(response, "url", None) or url).lower()

    body = ""
    if 200 <= code < 300:
        try:
            body = _read_body(response)
        except Exception:
            body = ""
        finally:
            response.close()
    else:
        response.close()

    if code in (404, 410):
        return STATUS_INVALID, f"HTTP {code} (NOT_FOUND)"
    if code in (401, 403, 429, 999):
        if code == 401:
            return STATUS_UNVERIFIED, f"LOGIN_WALL (HTTP {code})"
        return STATUS_UNVERIFIED, f"BOT_PROTECTION (HTTP {code})"
    if code >= 400:
        return STATUS_UNVERIFIED, f"HTTP {code} (UNVERIFIED)"

    final_path = urlsplit(final_url).path
    if any(hint in final_url or hint in final_path for hint in _LOGIN_URL_HINTS):
        return STATUS_UNVERIFIED, "LOGIN_WALL (redirected to login)"

    text = _visible_text(body)
    for marker in _NOT_FOUND_MARKERS:
        if marker in text:
            return STATUS_INVALID, f"PROFILE_NOT_FOUND (HTTP {code})"
    for marker in _LOGIN_BODY_MARKERS:
        if marker in text:
            return STATUS_UNVERIFIED, f"LOGIN_WALL (HTTP {code})"

    if 200 <= code < 400:
        return STATUS_VALID, f"HTTP {code} (ACTIVE)"
    return STATUS_UNVERIFIED, f"HTTP {code} (UNVERIFIED)"
