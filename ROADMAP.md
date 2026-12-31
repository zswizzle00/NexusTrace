# NexusTrace Roadmap

Forward-looking plan for major capabilities, grouped by theme with the key technical
decisions involved. Short-term, concrete work is in [TODO.md](TODO.md). This is a living
document.

---

## Delivered

These were roadmap items and have shipped:

- **Accounts with per-user API keys.** Sign-in with GitHub or Google (no passwords
  stored), each user's own VirusTotal key encrypted with Fernet in a SQLite database,
  falling back to the shared key under `VIRUSTOTAL_SHARED_KEY`. See
  [docs/accounts.md](docs/accounts.md). The plan's SQLAlchemy/PostgreSQL stack and
  password login were not needed.
- **Keyless enrichment sources.** RDAP and the Internet Archive for domain age,
  GreyNoise Community, Shodan InternetDB, StopForumSpam and RIPEstat for IPs, URLhaus,
  MalwareBazaar and ThreatFox, CIRCL hashlookup and Team Cymru's Malware Hash Registry
  for hashes, and DNSBL checks (Spamhaus, SpamCop, Barracuda) for e-mail sender IPs.
- **Local YARA matching** against operator-supplied rules.
- **CyberChef refresh** to v11.6.0.
- **Phone and identity surfaces**: phone number lookup (libphonenumber, LocalCallingGuide,
  SkipCalls, local FTC Do Not Call store) and username/e-mail identity scans (Sherlock,
  user-scanner, Hudson Rock).
- **Operator console** with activity, accounts, sources and system pages, served by a
  separate admin process.

---

## 1. Caching + Shared State (Performance)

**Current state:** `app/utils/cache.py` is an in-process `timed_lru_cache` (per-function
TTLs of 10 to 60 minutes, swept every 30 minutes, max 1000 items). It is per-process and
lost on restart. The rate limiters in `app/utils/rate_limiter.py` are likewise
per-process, which is why the app runs a single gunicorn worker with threads.

**Goal:** faster repeat lookups and correct throttling across workers or instances.

### Plan
- Introduce **Redis** as a shared cache + rate-limit backend (a `redis` service in
  docker-compose).
- Cache external API responses keyed by `provider:indicator` with per-provider TTLs,
  through one `cache.get_or_set(key, ttl, fn)` helper.
- Move rate limiting to Redis (sliding window) so limits hold across workers. Until then,
  N workers would each get their own limiter.
- Add cache-hit/miss counters to `/api/health` or a `/metrics` endpoint.

---

## 2. CyberChef Update Cadence

**Current:** vendored `CyberChef_v11.6.0/` served as static files.

- Check for new CyberChef releases quarterly, sooner for a security fix.
- To update: replace the `CyberChef_vX.Y.Z/` folder, update the version references
  (`app/services/cyberchef.py`, README, this file), and smoke-test the embedded page.
- Automate the check with a scheduled GitHub Action that opens an issue when a newer
  release exists (Dependabot does not track a vendored folder). Not built yet.

---

## 3. More Enrichment Sources (free / scriptable)

Not yet integrated. (* = no API key required.)

### IP
- **RDAP*** for IP registration, alongside RIPEstat.
- **Team Cymru IP-to-ASN*** for bulk ASN/BGP origin.
- **ISC / DShield API***: attack/report counts.
- **Public blocklists***: Spamhaus DROP/EDROP, FireHOL, the Tor exit-node list, Feodo
  Tracker. Download and cache locally, then do membership checks.

### Domain / URL
- **OpenPhish / PhishTank*** as feeds. Today PhishTank and Google Safe Browsing appear
  only as pivot links on the result page, not as lookups.
- **Google Safe Browsing** API (free key): malware/phishing verdict.
- **Spamhaus DBL*** via DNS for domains.

### General
- **CISA Known Exploited Vulnerabilities*** to flag Shodan CVEs that are exploited in the
  wild.
- **MISP** feeds (self-hostable).
- **JA3/JARM** TLS fingerprinting.

**Approach:** each as its own service module behind the existing cache and rate-limiter
pattern, degrading gracefully when unavailable, and listed in `app/utils/disclosure.py`.

---

## Suggested order

1. Free no-key enrichment sources (section 3): high analyst value, low risk.
2. Shared cache + Redis rate limiting (section 1): needed only before running more than
   one worker or instance.
3. CyberChef release check (section 2): small, do alongside the above.
