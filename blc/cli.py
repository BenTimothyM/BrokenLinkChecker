# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Argument parsing and the scan run loop."""

import argparse
import sys
import time
from typing import List, Optional

from . import __version__, color, config, scanner, social
from .reporter import Reporter


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blc",
        description=(
            "Detect potential Broken Link Hijacking and external resource "
            "hijacking on web targets (passive, rate-limited)."
        ),
        epilog=(
            "Examples:\n"
            "  python main.py -u https://example.com\n"
            "  python main.py -l targets.txt -o report.txt\n"
            "  python main.py -l targets.txt -o report.txt -s social_links.txt\n"
            "  python main.py -l targets.txt --delay 1.0 --timeout 15"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-u", "--url", help="scan a single target URL")
    parser.add_argument(
        "-l", "--list", dest="list_file", help="file with one target per line (sequential bulk scan)"
    )
    parser.add_argument("-o", "--output", help="write the report to this .txt file")
    parser.add_argument(
        "-s",
        "--social-output",
        dest="social_output",
        help="save unique social media links to this .txt file",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=config.DEFAULT_DELAY,
        help=f"seconds to wait between targets (default: {config.DEFAULT_DELAY})",
    )
    parser.add_argument(
        "--req-delay",
        type=float,
        default=config.DEFAULT_REQ_DELAY,
        help=f"seconds to wait between link checks (default: {config.DEFAULT_REQ_DELAY})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=config.DEFAULT_TIMEOUT,
        help=f"per-request timeout in seconds (default: {config.DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--max-links",
        type=int,
        default=config.MAX_LINKS_PER_TARGET,
        help=f"max external links checked per target (default: {config.MAX_LINKS_PER_TARGET})",
    )
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"BLC {__version__}")
    return parser


def _normalise(raw: str) -> Optional[str]:
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return None
    if "://" not in raw:
        raw = "https://" + raw
    return raw


def _load_targets(path: str) -> List[str]:
    targets: List[str] = []
    seen = set()
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            target = _normalise(line)
            if target and target not in seen:
                seen.add(target)
                targets.append(target)
    return targets


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.url and not args.list_file:
        parser.error("one of -u/--url or -l/--list is required")

    color.init(no_color=args.no_color)

    if args.url:
        target = _normalise(args.url)
        if not target:
            parser.error("empty value supplied to -u/--url")
        targets = [target]
    else:
        try:
            targets = _load_targets(args.list_file)
        except OSError as exc:
            print(f"[!] Cannot read list file: {exc}")
            return 2
        if not targets:
            print("[!] No usable targets found in the list file.")
            return 2

    reporter = Reporter(args.output)
    reporter.banner()

    session = scanner.build_session(args.timeout)
    total = len(targets)
    checked = 0
    social_checked = 0
    issues = 0
    scanned = 0
    social_links_db = []
    started = time.monotonic()

    try:
        for index, target in enumerate(targets, start=1):
            reporter.progress(index, total, target)

            result = scanner.scan_target(
                target,
                session,
                timeout=args.timeout,
                req_delay=args.req_delay,
                max_links=args.max_links,
            )

            scanned += 1
            checked += result.checked
            social_checked += result.social_checked
            issues += len(result.issues)
            social_links_db.extend(result.social_links)

            if not result.reachable:
                reporter.target_unreachable(target, result.error or "unknown error")
            elif not result.issues:
                reporter.target_clean()
            else:
                for issue in result.issues:
                    reporter.issue(target, issue)

            if index < total and args.delay > 0:
                time.sleep(args.delay)
    finally:
        elapsed = time.monotonic() - started
        saved_count = None
        if args.social_output:
            saved_count = social.write_unique(args.social_output, social_links_db)
        reporter.summary(
            scanned,
            checked,
            issues,
            elapsed,
            social_checked=social_checked,
            social_path=args.social_output,
            social_count=saved_count,
        )
        reporter.close()
        session.close()

    return 0 if issues == 0 else 1
