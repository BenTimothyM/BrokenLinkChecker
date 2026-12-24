# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Entrypoint for the BrokenLinkChecker CLI."""

import sys

from blc.cli import main

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        sys.exit(130)