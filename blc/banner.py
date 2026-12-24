# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Author credit banner."""

from . import color
from .config import BANNER


def render() -> str:
    """Return the banner with the title emphasised."""
    lines = []
    for line in BANNER.splitlines():
        stripped = line.strip()
        if stripped == "BrokenLinkChecker (BLC)":
            lines.append(color.bold(line))
        elif set(stripped) == {"="} or set(stripped) == {"-"}:
            lines.append(color.dim(line))
        else:
            lines.append(line)
    return "\n".join(lines)