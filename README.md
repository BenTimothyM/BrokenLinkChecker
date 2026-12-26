![BrokenLinkChecker banner](public/banner.svg)
<!--
  BrokenLinkChecker (BLC)
  Created by Ben Timothy
  GitHub: https://github.com/BenTimothyM
  Portfolio: https://nneb.is-a.dev/
-->
# BrokenLinkChecker (BLC)

> A passive CLI that finds externally hosted scripts, stylesheets, frames, forms and media on a page, then checks whether those hosts still resolve and respond. A domain that has lapsed is a domain someone else can register.

Built by **[Ben Timothy](https://github.com/BenTimothyM)** · [GitHub](https://github.com/BenTimothyM) · [Portfolio](https://nneb.is-a.dev/)

**Stack:** Python 3.8+ · requests · BeautifulSoup4 · socket (DNS) · argparse

---

## What is this?

BLC parses one page, collects every external reference, and validates each unique URL twice: a DNS lookup, then a `HEAD` request (with a `GET` fallback on `405`/`501`). Anything that fails to resolve, returns `404`/`410`, or dies at the TLS/timeout/connection layer is reported with the tag it came from and a risk level.

The interesting case is an external `<script src>` pointing at a host that no longer exists. Anyone can register that domain and serve their own JavaScript into the page — effectively stored XSS without touching the target. `iframe`, `link` and `form action` follow close behind for phishing, CSS injection and credential exfiltration. Plain anchors are reported as LOW.

BLC is read-only. It does not submit forms, run JS, or fuzz anything. It fetches one page per target and paces its requests so a bulk run stays polite.

---

## Quickstart

```bash
git clone https://github.com/BenTimothyM/BrokenLinkChecker.git
cd BrokenLinkChecker

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

Then:

```bash
python main.py -u https://example.com
```

That's the whole setup. No API keys, no config file, no database.

To check it works, run it against a page you know has a dead external asset and confirm the finding prints with `DNS_ERROR` or `HTTP 404`.

---

## Usage

Single target:

```bash
python main.py -u https://example.com
```

Bulk scan, strictly one target at a time, report written to disk:

```bash
python main.py -l targets.txt -o report.txt
```

Bulk scan with the unique social media link export (`-s`):

```bash
python main.py -l targets.txt -o report.txt -s social_links.txt
```

Back off harder against a large list or a shared host:

```bash
python main.py -l targets.txt --delay 1.5 --req-delay 0.5 --timeout 15 -o slow.txt
```

Bare domains in a list are upgraded to `https://` for you. Blank lines and lines starting with `#` are skipped, so you can keep notes in the file.

| Flag | Meaning |
|---|---|
| `-u`, `--url` | scan a single target |
| `-l`, `--list` | read targets from a `.txt` file, sequentially |
| `-o`, `--output` | save findings-only report to a `.txt` file |
| `-s`, `--social-output` | save unique, normalised social media links to a `.txt` file |
| `--delay` | seconds between targets (default `0.5`) |
| `--req-delay` | seconds between link checks (default `0.25`) |
| `--timeout` | per-request timeout (default `10`) |
| `--max-links` | cap external links per target (default `500`) |
| `--no-color` | disable ANSI colours |
| `--version` | print version |

Exit codes: `0` clean, `1` issues found, `2` bad input, `130` interrupted. On Ctrl-C the partial report is still written and the summary still prints.

---

## How it works

1. **Fetch:** the target is requested once with a normal browser User-Agent and a hard timeout.
2. **Extract:** BeautifulSoup walks every tag and pulls `src`, `href`, `action`, `data` and `srcset`. Relative references are absolutised with `urljoin`.
3. **Filter:** `mailto:`, `tel:`, `javascript:`, `data:` and other non-HTTP schemes are dropped. So is anything on the target's own host or a subdomain of it — internal links are not the subject.
4. **Rank:** each reference inherits a risk from its tag and attribute. A URL used in several places keeps the worst context and is only validated once.
5. **Validate:** `getaddrinfo` first. On success, a `HEAD` request; a `405`/`501` triggers a `GET` retry. Every call is wrapped so one dead host cannot abort a bulk run.
6. **Social media:** extracted `facebook.com`, `twitter.com`/`x.com`, `instagram.com`, `youtube.com`, `linkedin.com`, `tiktok.com`, `github.com`, `t.me`, `discord.gg`/`discord.com` links are validated with `GET`. `404`/`410`, DNS failures and explicit "not found"/suspended markers are **INVALID**; `401`/`403`/`429`, login redirects and login walls are **UNVERIFIED (BOT_PROTECTION/LOGIN_WALL)**.
7. **Report:** findings (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) stream to the terminal and to the `-o` file. Clean targets, unreachable warnings and safe links stay terminal-only. Both end with the same summary block, and `-s` writes deduplicated normalised social links.

---

## Risk model

| Tag / attribute | Risk | Why |
|---|---|---|
| `<script src>` | CRITICAL | Attacker-controlled JS = stored XSS |
| `<iframe src>` | HIGH | Phishing frame, clickjacking overlay |
| `<link href>` (`stylesheet`, `preload`, `icon`, `manifest`) | HIGH | Full CSS control, favicon spoofing |
| `<form action>` | HIGH | Credentials and PII posted to a stranger |
| `<object data>`, `<embed src>` | MEDIUM-HIGH | Arbitrary external content |
| `<img src>`, `<source src>`, `<img srcset>` | MEDIUM | Defacement, tracking, layout break |
| `<a href>` | LOW | Dead outbound link, social profile takeover |

Statuses map as follows:

| Result | Meaning |
|---|---|
| `DNS_ERROR (NXDOMAIN …)` | Domain does not resolve — prime takeover candidate |
| `HTTP 404`, `HTTP 410` | Host alive, asset gone |
| `SSL_ERROR`, `TIMEOUT`, `CONNECTION_ERROR` | Host broken or hostile |
| `HTTP 200/301/302/403/…` | Active, including redirects and gated responses |

---

## Output

```
[1/3] Scanning: https://example.com ...
  [CRITICAL] <script src>, <link href>
    Source Target : https://example.com
    External URL  : https://cdn.lapsed-host.tld/app.js
    Status        : DNS_ERROR (Name or service not known)
    Risk Level    : CRITICAL

  [HIGH] <form action>
    Source Target : https://example.com
    External URL  : https://old-vendor.tld/subscribe
    Status        : HTTP 404
    Risk Level    : HIGH
```

A clean target prints one line and nothing else:

```
  [INFO] No broken links or expired domains found on this target.
```

Both the terminal session and the `-o` file close with a summary counting targets scanned, external links checked and issues found — `0 issues found` when there are none.

---

## Project structure

```
BrokenLinkChecker/
├── main.py
├── requirements.txt
├── README.md
├── targets.sample.txt
├── tests/
│   └── test_blc.py       # runnable self-checks
└── blc/
    ├── __init__.py
    ├── color.py        # ANSI helper, auto-disabled off-TTY
    ├── banner.py       # banner and author credits
    ├── config.py       # defaults, tag→risk rules
    ├── extractor.py    # parsing, dedupe, ranking
    ├── social.py       # social link detection, normalisation, validation
    ├── validator.py    # DNS + HTTP checks
    ├── scanner.py      # per-target orchestration
    ├── reporter.py     # terminal + findings-only file output
    └── cli.py          # argparse and run loop
```

---

## Ethics & safety

- **Passive only.** One document fetch per target, then `HEAD` per external link. Nothing is submitted or mutated.
- **Rate limited by default.** `0.5s` between targets, `0.25s` between links. Raise both for shared hosting.
- **Capped.** `--max-links` stops a single enormous page from turning into thousands of requests.
- **Honest about scope.** A `DNS_ERROR` means *potentially* registerable, not confirmed. Popular domains are often on registrar hold rather than free.
- **Your call on permission.** Public pages are generally fine, but check the target's policy before running a large list.

---

## Limitations

- Only the URL you supply is parsed. Assets injected at runtime by JavaScript are invisible without a headless browser.
- No whois, no registrar-availability check, no expiry dates — DNS plus HTTP status is the whole verdict.
- `403` counts as ACTIVE, so bot-walled hosts will not be flagged.
- Redirects are followed up to 10 hops; the final status is what gets recorded.
- No crawl mode. Bulk input is a list you build yourself.
- Not a substitute for a full asset inventory. It sees one page, once.

---

## Troubleshooting

| Symptom | Cause |
|---|---|
| `[WARN] Target unreachable` | DNS, TLS or timeout on the target itself — the rest of the list still runs |
| Zero findings on a page you know is broken | Assets loaded via JS, or all references are internal |
| Slow bulk runs | Lower `--req-delay`, or trim the list |
| No colours | Output is piped, or `NO_COLOR` is set |

---

## About

BrokenLinkChecker was created by **[Ben Timothy](https://github.com/BenTimothyM)**.

- **GitHub:** https://github.com/BenTimothyM
- **Portfolio:** https://nneb.is-a.dev/

Released under the MIT License. Use it on anything you are allowed to touch.
