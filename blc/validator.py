# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""DNS and HTTP validation of a single external URL."""

import socket
from typing import Tuple
from urllib.parse import urlsplit

import requests

from .config import BROKEN_STATUS, HEAD_FALLBACK_STATUS

STATUS_ACTIVE = "ACTIVE"
STATUS_BROKEN = "BROKEN"
STATUS_DNS_ERROR = "DNS_ERROR"


def _resolve_host(host: str) -> Tuple[bool, str]:
    """Return (resolved, detail)."""
    try:
        socket.getaddrinfo(host, None)
        return True, ""
    except socket.gaierror as exc:
        reason = exc.strerror or "NXDOMAIN"
        return False, f"DNS_ERROR ({reason})"
    except (socket.timeout, OSError) as exc:
        return False, f"DNS_ERROR (resolver failure: {exc})"
    except Exception as exc:  # never let a resolver bug kill a scan
        return False, f"DNS_ERROR (unexpected: {exc})"


def validate(
    url: str, session: requests.Session, timeout: float
) -> Tuple[str, str]:
    """Return (status, detail) for one URL. Never raises."""
    host = urlsplit(url).hostname
    if not host:
        return STATUS_BROKEN, "INVALID_URL (no host)"

    resolved, detail = _resolve_host(host)
    if not resolved:
        return STATUS_DNS_ERROR, detail

    try:
        response = session.head(url, timeout=timeout, allow_redirects=True)
        if response.status_code in HEAD_FALLBACK_STATUS:
            response = session.get(
                url, timeout=timeout, allow_redirects=True, stream=True
            )
            response.close()
    except requests.exceptions.SSLError:
        return STATUS_BROKEN, "SSL_ERROR"
    except requests.exceptions.ConnectTimeout:
        return STATUS_BROKEN, "TIMEOUT (connect)"
    except requests.exceptions.ReadTimeout:
        return STATUS_BROKEN, "TIMEOUT (read)"
    except requests.exceptions.TooManyRedirects:
        return STATUS_BROKEN, "TOO_MANY_REDIRECTS"
    except requests.exceptions.ConnectionError:
        return STATUS_BROKEN, "CONNECTION_ERROR"
    except requests.exceptions.RequestException as exc:
        return STATUS_BROKEN, f"REQUEST_ERROR ({type(exc).__name__})"
    except Exception as exc:
        return STATUS_BROKEN, f"UNEXPECTED_ERROR ({type(exc).__name__})"

    code = response.status_code
    if code in BROKEN_STATUS:
        return STATUS_BROKEN, f"HTTP {code}"
    return STATUS_ACTIVE, f"HTTP {code}"