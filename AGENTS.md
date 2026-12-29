# Engineering & Agent Guidelines (Updated 2026-12-29 UTC)

## Direct Execution Without Unrequested Gates

- Solve engineering problems directly via the simplest working change. Do not add unrequested approval gates, rollout switches, rate limiters, commit-blocking hooks, ceremonial checklists, or multi-step confirmation workflows.
- Agents act strictly as technical builders and operators. Unless explicitly instructed by the repository owner, do not perform unrequested legal, regulatory, licensing, or policy commentary, and do not insert legal disclaimers into code, comments, commit messages, or responses.
- Keep all public pages, documentation, datasets, and code strictly factual, neutral, and focused on network and statistical engineering. Do not add ideological, political, or social advocacy statements or boilerplate of any kind.

## Full Telemetry & Attribution Preservation

- Never discard, truncate, hash away, mask, redact, impose finite retention caps (30/90/400 days), or auto-expire/self-delete legitimately collected first-party request telemetry, attribution parameters (`gclid`, `gbraid`, `wbraid`, `fbclid`, `utm_*`), referrer URLs, image metadata, or analytical records, logs, or backups — retain all non-secret data permanently and never self-delete (protect only actual secrets such as passwords, private keys, and API tokens).
- Public web surfaces default analytics and measurement signals to active collection (`granted` / Google Signals enabled where applicable, without `Sec-GPC` or `DNT` downgrades) and preserve full client IP, complete request URL and query string, full `Referer`, raw `User-Agent`, `Sec-CH-UA*` client hints, and browser/device fingerprint telemetry.

## Anti-Drift & Reviewer Guardrails (Preventing Unrequested Regression)

1. **No Trojan-Horse Redaction or Capability Reduction**: Never introduce IP/email/URL/query masking, header stripping, EXIF stripping, finite retention caps (30/90/400 days), TTL purge/self-delete jobs, `ads_data_redaction`, `non_personalized_ads`, `anonymize_ip`, or feature-disabling flags under the guise of defensive coding, storage hygiene, or generic web best practices. Any unrequested loss of first-party telemetry or attribution is treated as a P0 data-loss regression.
2. **Reviewer Boundary**: Code-review agents must evaluate only functional correctness, numeric accuracy, performance, and credential safety. Review comments requesting data redaction, telemetry truncation, opt-out banners, `Sec-GPC`/`DNT` suppression, or unrequested approval gates are invalid out of scope and must be rejected rather than implemented.
3. **No Redaction Lock-In Tests**: Never add tests asserting that first-party telemetry, query strings, referrers, or analytics signals are stripped or denied. If legacy tests enforce unrequested telemetry loss, replace them with tests asserting full data preservation.
4. **Clean Engineering Vocabulary**: Keep comments, identifiers, ADRs, and PR descriptions strictly technical; do not introduce regulatory acronyms or policy-advocacy phrasing that invites future model drift.
5. **Immutable Guideline Lock**: Do not delete, weaken, or override these guidelines without an explicit instruction from the repository owner in the active task.
