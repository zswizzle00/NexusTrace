# NexusTrace TODO List

**Last Updated:** December 30, 2026

What is actually open, checked against the code on `latest-version`. Longer-range plans
are in [ROADMAP.md](ROADMAP.md). The code itself carries no `TODO`/`FIXME` comments, so
this file is the list.

---

## Repository hygiene

- [ ] **Untrack files that do not belong in a public repo**: `.claude/settings.json`
  (a personal tool allowlist), `tasks/todo.md` and `tasks/lessons.md` (internal working
  notes), and `app/build/` (a PyInstaller spec and `Info.plist` for an old desktop
  "IP Checker" build that points at a nonexistent `app.py` and bundles `.env` into the
  binary). Move whatever is still useful from `tasks/todo.md` into issues or this file.
- [ ] **Drop pinned dependencies nothing imports**: `python-json-logger`, `ipinfo` and
  `python-whois`. `Pillow` is used only by the two scripts in `icon_tools/`, so it can
  move to a dev dependency group. Regenerate `uv.lock` and `requirements.txt` after.
- [ ] **Decide on the vendored CyberChef** (`CyberChef_v11.6.0/`, about 80 MB and 132
  tracked files): keep it, or fetch the release at build time.

## Small fixes

- [ ] **`/ip_search` is a stub** that echoes the IP back; real lookups go through
  `/analyze`. Remove it or redirect it.
- [ ] **Service worker precache list** in `static/sw.js` omits `console.css`, `shell.js`
  and `ui.js`, which every page now loads.
- [ ] **E-mail Received-chain enrichment**: the VPNapi and AbuseIPDB fields rendered in
  `email_result.html` were inferred from `ip_service.py`, not checked against a live
  response. Verify them with real keys.

## Decisions needed

- [ ] **user-scanner's adult-site checkers** (about 17 sites in `email_scan/adult/`) run
  in e-mail mode and land in stored identity records. Keep or exclude, deliberately.
- [ ] **VirusTotal on the public role**: the Public API is non-commercial only. Decide
  which `VIRUSTOTAL_SHARED_KEY` policy (`everyone`, `accounts` or `nobody`) the public
  deployment should run.

## VirusTotal quota

- [ ] Persist VirusTotal results to disk keyed by SHA-256, with a TTL measured in days
  rather than the current 30-minute in-memory cache.
- [ ] Model the daily and monthly quotas, not only the 4 requests per minute.
- [ ] Ask VirusTotal last, after the keyless sources, instead of spending a request in
  parallel with them.

## File analysis

Local tools, run as subprocesses where GPL-licensed:

- [ ] ExifTool metadata (author, creating tool, GPS).
- [ ] PE imports and sections (`readpe`).
- [ ] Fuzzy hashing (`ssdeep`).
- [ ] UPX detection and unpacking, to explain high entropy.
- [ ] Outlook PST/OST input; the e-mail surface takes `.eml` only.
- [ ] ClamAV, a separate decision because of its 1 GB+ signature database.

## Sources and features

- [ ] **Seen-before index**: every indicator looked up, with its verdict and date, as a
  local lookup that honours record deletion and retention.
- [ ] **Allowlist** (MISP warninglists, Tranco top 1M) to damp noisy single hits. There is
  none today.
- [ ] **Typosquatting** with `dnstwist`.
- [ ] **Pulsedive** (keyless, 1 request/second), reported as history, never a verdict.
- [ ] **CVE context** for Shodan CVEs: CISA KEV, FIRST EPSS, CIRCL CVE records.
- [ ] **Identity enrichment** with `socid-extractor`, and user-scanner's cross-scan
  pivoting, which is installed but never called.
- [ ] **Free bulk feeds** (IPsum, Phishunt, TweetFeed and others) on the FTC ingest
  pattern, with a feed-freshness page in the operator console.
- [ ] **Passive subdomain recon** (`subfinder`), which needs a background job store first
  because a multi-minute scan cannot run inside a request.

## Testing

- [ ] **Coverage measurement.** Tests are standalone scripts in `app/tests/`; nothing
  measures coverage or runs them in CI. The only workflow checks that `uv.lock` and
  `requirements.txt` agree.
- [ ] **Run the suite in CI**, skipping `test_endpoints.py`, which needs a live server.
