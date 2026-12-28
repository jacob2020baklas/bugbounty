# DOM XSS analysis — Swisscom estate (deep pass, Dec 2026)

**Scope:** Swisscom Bug Bounty — `*.swisscom.ch` (incl. www.mycloud.swisscom.ch), `*.scsstatic.ch`, `*.local.ch`, `*.localsearch.ch`, `*.bluewin.ch`, `*.search.ch`, `*.wingo.ch`, `*.mycloud.ch`, `*.swisscom.com` (all in inscope.txt). Read-only GET probing with inert markers only; no state changes; no out-of-scope hosts touched (bcdn.codevelop.network, cdn.ringier-advertising.ch excluded).
**Analyzed:** 2026-12-24/25 (current builds; prior pass 2026-10-27) · **Analyst:** Madara_Haxor
**Assets:** 17 page collections across 9 hosts (105 unique external chunks + 12 lazy webpack chunks + 54 Stencil CDN components + 664 inline blocks). Workflow: 182 lead buckets (2,374 scanner leads) triaged → 15 escalations deep-traced; 7 holistic host audits; 8 guard-bypass agents; 20 unique NEEDS-BROWSER claims then verified by hand with live read-only probes.
**Browsers verified:** none required — no claim survived to a script-executing PoC.

---

## Summary

**0 confirmed DOM XSS.** Of 20 claims that reached NEEDS-BROWSER, 17 were killed by live probing / code reading; 3 remain *gadget- or account-dependent* (below). Nothing executes script in a target origin today.

| # | Item | Host | Source → sink | Status |
|---|---|---|---|---|
| 1 | **Live-tool loader CSPT** | www.swisscom.ch (ocfe-assurance, configurator-embedded) | `?<app>live=` → `fetch(/omni-live-tool/api/<app>/${r})` (`../` normalizes) → JSON `[].src` → `script.src` (scheme passthrough) | **Primitive confirmed; no same-origin JSON-array gadget found.** No `script-src` CSP on host. Reportable as CSPT (gadget-dependent). |
| 2 | **Listing description → `dangerouslySetInnerHTML` with client sanitizer removed** | www.local.ch | GraphQL `entry.description.html` → `__html` (sanitize-html present in Oct build, **gone in Dec build**) | **Stored, account-gated** — exploitable iff server does not sanitize owner-supplied description. Needs a business-owner account to test. |
| 3 | `bookingChannels[].link/url` → `window.open()` | www.local.ch | server field → `window.open(link)` (`javascript:` would run in opener origin) | Stored, account-gated; server-validation question. |
| 4 | UrlPlaceholders raw `link.href` | www.swisscom.ch | `?param=`→facts→`link.href` (sink A) | Latent — 600-page live crawl: 0 whole-href instances (unchanged). |
| 5 | `setBrandingDay bgImgUrl` → CSS `url('…')` | www.bluewin.ch | origin-unchecked postMessage → `<style>` text node | **CSS injection only** (`\27` escape); needs `?admmodules=` override. Low. |
| 6 | `SNA` fragment param → SCL login redirect | www.mycloud.swisscom.ch/broker | DOMPurify'd (HTML-only) then **unencoded** into `scl_login/login?SNA=…&RURL=…` → `location.replace` | Not XSS — **query-parameter injection into the login handoff**; OAuth/ATO lead. |
| 7 | `?admtmver/admtmenv` → third-party `atm.js` version pick | www.bluewin.ch | URL → `script.src` on fixed `cdn.ringier-advertising.ch` | Hardening (unvalidated version/env override); CDN out of scope. |

---

## Item 1 — Client-side path traversal in the omni-live-tool loader (www.swisscom.ch)

**Severity:** Medium-if-gadget / Low-as-primitive · **Interaction:** none (victim opens link) · **Auth:** none

### Affected
- `https://www.swisscom.ch/en/residential/help.html` (ocfe-assurance, `main-OZDXAIRZ.js`) and `/en/residential/internet.html` (configurator-embedded, `main-MRM6DNIF.js`) — identical gadget under app names `assurance-frontend` / `configurator-embedded`.

### Source → sink
| # | Location | Operation | Value after |
|---|---|---|---|
| 1 | `main-OZDXAIRZ.js` (fn `Xm`) | `new URLSearchParams(location.search).get('assurance-frontendlive')` | percent-**decoded** attacker string; also persisted to `sessionStorage` |
| 2 | `:2482` | ``fetch(`/omni-live-tool/api/${t}/${r}?inject=true&nocache=…`)`` | relative URL; `../` segments normalize → **any same-origin path** |
| 3 | `:2439-2441` (`Cl`) | `s.forEach(a => { n=createElement('script'); n.src = Zm(a.src); head.appendChild(n) })` | each array element's `src` loaded |
| 4 | `:2432` (`Zm`) | rewrites only strings starting `https://` to same-origin `/omni-live-tool/<pathname>`; **anything else passes through** | `//attacker/x.js`, `http://…`, `data:` would load |

### Guards and status
| Guard | Status |
|---|---|
| `/omni-live-tool/*` on the public internet | **403 Denied** for every path probed → the intended API is unreachable externally; only the traversal *out* of it matters |
| Same-origin JSON-array gadget with attacker-influenced `src` | **Not found** in bounded hunt: `/api/*` → 302 to fixed 404 page; Sling `.json`/`model.json` → 404/500; `/bin/*`, `/portal-services/search/*` → 403; `/portal-services/search/v1/fe/api/suggest` → HTML shell |
| CSP | `content-security-policy: frame-ancestors …` only — **no `script-src`**, so a passthrough `//attacker/x.js` would not be blocked |

### Remediation
Validate `r` against `^[A-Za-z0-9._-]+$` (no `/`, no `..`) before building the fetch URL; require `src` to be same-origin and `https:` after `new URL()` resolution; consider a `script-src` CSP.

### Why not a confirmed finding
No gadget reachable = no script execution demonstrated. It is a genuine CSPT-to-`script.src` primitive worth reporting as such; any future/unknown same-origin endpoint returning a top-level JSON array with a controllable `src` completes it.

---

## Items 2–3 — local.ch stored HTML sinks (account-gated)

- `9cfc1ef2_2867-…js:2895` — `dangerouslySetInnerHTML: { __html: e.description.html }` with **no client-side sanitizer** in the current build (the Oct build ran `hG(mv(text))` = sanitize-html; `allowedTags/disallowedTagsMode` no longer appear anywhere in the collected chunks). Content = business-owner-editable description (GraphQL `CustomerProvidedEntryDescription`).
- `c4ef5794_5020-…js:92` — `window.open(bookingChannel.link|url, …)` from server fields (External/OnlineShop/Email/WhatsApp channels).
- **To verify (user action):** with your own localsearch/local.ch business listing, set a description containing `<img src=x onerror=alert(document.domain)>` and a booking link `javascript:alert(document.domain)`; load the public `/en/d/<slug>` page. Exploitability depends entirely on server-side sanitization. If it fires, that is stored XSS on www.local.ch (high).

---

## Verified-dead claims (live probes, this pass)
- **search.ch `/api/loadmore.html` → jQuery `.after(data)`**: `was`/`wo`/`path` reflected but entity-encoded in text and percent-encoded in `href`; no `<script>`/attribute context. Dead.
- **search.ch `/api/completion.json` → `.html(item.html||item.label)` / `href` / `location=url`**: `html` is escaped and always present (so the **raw-reflected `label`** is never used as HTML); `href` = fixed path + encoded term; no URL prefill of the input → typing required. Dead (hardening: `label` reflects raw).
- **localsearch.ch `dp/v1/search-results` → template insert**: `rendered` = post content with SearchWP `<mark>` on matched words, never the query; query tag-stripped + entity-escaped; nonce-gated. Dead.
- **mycloud broker `#mismatch`/`#accountNotFound`/`#migrate*` → Knockout `html:`**: all bound params pass allowlist regex + entity-escape (`s()` / `_sanitizeInput`); `returnType` only switch/log. Dead.
- **ocfe/configurator live-tool JSON**: `/omni-live-tool/*` 403 externally (see Item 1 for the traversal residue).
- **deparam prototype pollution**: `__proto__`/`prototype` denylist + `Object.create(null)`. Dead. **FactsDebug**: escaped snabbdom text, author-only. Dead.
- Prior-pass items re-verified unchanged (UrlPlaceholders latent; IFrame; QR; datalayer; header; bluewin `mt`/connector; CDN `Xt`).

## Appendix — method
collect_js.py (17 pages/9 hosts) → sink_scan.py (merged 105 chunks + lazy + CDN + inline) → 182 buckets → Workflow: low-effort triage (1,559 leads: 1,018 FP / 541 dead-obvious / 15 escalations) → deep trace → 7 host audits → 8 guard-bypass agents (interrupted twice by the account's 5-hour usage limit; resumed from cache) → 20 claims verified manually with read-only probes (`/api/loadmore`, `/api/completion.json`, `dp/v1/search-results`, `/omni-live-tool/*`, broker SPA, CSP headers). Skeptic/PoC/critic agent phases were replaced by the manual verification above.

## Confirmed (unauthenticated) — auth-domain surface, 2025-12-25 evening pass

### A. Open redirect on the Swisscom portal OIDC callback — `https://www.swisscom.ch/portal-services/return-from-oidc?state=`
- **Source → sink:** `url.searchParams.get("state")` → `window.location.href = redirectLocation` in a `finally` block (`/portal-services/return-from-oidc/index.js` L96-97, L120-122). Runs even when `code` is absent ("No code given" is caught).
- **PoC (verified in headless Chromium, top-level navigation to attacker host):**
  `https://www.swisscom.ch/portal-services/return-from-oidc?state=%2F%2Fevil.invalid%2Fpwned`  (also `%5C%5Cevil.invalid%2F`, `https%3A%2F%2Fevil.invalid%2Fx`)
- **Guard:** none in code; F5 WAF blocks `javascript:` (18 encodings tried) so no XSS. Response `Referrer-Policy: origin`.
- **Impact:** open redirect on the login callback (phishing after a real SCL login: `state` is attacker-chosen in the authorize link and is echoed back by the AS). Medium.
- File: `scratchpad/sc2/oauth/poc/swisscom_open_redirect_poc.html`.

### B. Portal OAuth client secrets shipped in public JS
- `return-from-oidc/index.js` `CLIENTS.prod = ["76f86bef-4d97-452d-86fc-9e13c7813fbe","9e026b30008b48128df2dee3a6300bbd"]` (+ preprod/vega/dev pairs). Token endpoint `/scel/uber_oauth/token` (`template=uber`). With a bogus code the endpoint answers `invalid_grant` with, without, or with a wrong secret → client auth is not what protects the exchange; PKCE enforcement is the open question (needs a real code → handoff §7b).

### C. mycloud access token in a JS-readable parent-domain cookie (`mycloud-login_token`, Domain `.mycloud.swisscom.ch`)
- login SPA sets it via `document.cookie` with `GetDomain()` = host minus first label; `sub.`/`widget.` apps read `access_token` from it. Any XSS on any `*.mycloud.swisscom.ch` origin (wildcard DNS) = ATO. Zone apps inventoried: www (Knockout/jQuery), sub (Angular, no raw sinks), widget (Angular, `[innerHTML]` + `bypassSecurityTrustHtml` on notification messages), react (React; one `dangerouslySetInnerHTML` on a translation), cdn (static, 404s, nosniff), login (static). No unauthenticated DOM-XSS found in these; the authenticated tests are in `AUTH_SESSION_TESTS.md` §8.

### D. identity.prod.mdl.swisscom.ch redirect_uri check is host-suffix only
- Accepts any `https://*.mycloud.ch|*.mycloud.swisscom.ch/<anything>` (incl. nonexistent subdomains, any path/query/fragment/port); rejects foreign hosts and all authority-confusion payloads. Effect on where `code` is delivered needs a login (handoff §9).

## Run 2 addendum (2026-12-28, unauthenticated cloud re-hunt)
- localsearch OIDC v2 chain (ledger #11) now has its missing hop: `cap.app.localsearch.ch/oidc/clear-cookies?redirect=` open redirect (strips only the first `code=`). Draft report: REPORT_LOCALSEARCH_DRAFT.md on the researcher's machine; one own-account login left.
- blue TV TestPlatform SSO provider re-confirmed enabled on prod; Token = Ferrum AccountId; decisive own-account curl in RUN2_BLUETV_TEST.md.
- myCloud (#10): still no query-leaking page across 34 zone hosts + 50 prod.mdl hosts; identity allow-list wider than documented (*.prod.mdl.swisscom.ch); one session test left on identity's own /oidc/login.
- KILLs: portal callback javascript: WAF bypass; bwsso SNA/RURL; bwsso/login.scl code forwarding; sales static token; identity grants; all Spring AS instances; Payload CMS; aimo-dev; better-auth; WordPress; vendor hosts; takeovers.
