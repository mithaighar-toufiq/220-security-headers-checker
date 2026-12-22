# 220 - Security Headers Checker

Cybersecurity project 220 of Boss's 280-project plan (152 + 48 Advanced + 50 Cybersecurity + 30 AI).

Built by MITHAIGHAR TOUFIQ

## What it does

Grades HTTP security response headers from text you paste, or from four
built-in fictional samples labelled SAMPLE (hardened bank, typical blog,
JSON API, legacy site). It never fetches a real website - there is no
network code in the page at all.

- Real header parser: status line, "Name: value" lines, curl verbose
  "< " prefixes stripped, folded continuation lines, duplicate headers
  (two Set-Cookie lines stay separate), invalid lines reported.
- 11 checks, 100 points: Content-Security-Policy (20),
  Strict-Transport-Security (15), X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy and Permissions-Policy (10 each),
  Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Cache-Control,
  server information disclosure and Set-Cookie flags (5 each).
- Value-aware verdicts, not just presence: short HSTS max-age, CSP with
  'unsafe-inline' or wildcards, Report-Only CSP, ALLOW-FROM framing,
  unsafe-url referrer, version banners (Server: Apache/2.4.41,
  X-Powered-By) and cookies missing Secure / HttpOnly / SameSite all
  lose points with an explanation.
- Per-header PASS / WARN / FAIL verdict, the exact value found, a
  plain-English explanation of the attack it prevents, and a copy-ready
  fix snippet. One button copies all fix snippets (clipboard API with
  fallback).
- Overall score computed from the findings and graded A+ (95+) to F
  (below 60). PASS earns full points, WARN half, FAIL none.
- Last paste remembered in localStorage (guarded with try/catch).
  All pasted text is HTML-escaped before display, so malicious header
  values cannot inject markup into the report.

To check your own site, run `curl -I your-own-site.example` in a
terminal and paste the output into the page.

## How to run

Open `index.html` in any browser by double-clicking it. It works fully
offline over file:// - no CDN, no external fonts or images, no network calls.

## Honest limits

- Sample data is fictional and labelled SAMPLE. The checker cannot see a
  live site; it only knows what you paste.
- Headers are one layer of defense. A grade of A+ does not mean a site is
  secure, and some warnings (for example public caching or
  Cross-Origin-Resource-Policy: cross-origin) are correct choices for
  public APIs and static assets.
- Cookie scoring counts Secure, HttpOnly and SameSite equally for every
  cookie, including harmless preference cookies.

## Safety

Defensive and educational only. Use it on your own system and your own
sites for learning. Never test other people's systems without written permission.

## Files

- `index.html` - page structure and inline SVG logo
- `style.css` - light report-card theme, responsive
- `script.js` - parser, 11 checks, scoring, samples

Built by MITHAIGHAR TOUFIQ
