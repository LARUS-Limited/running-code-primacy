@AGENTS.md

# Engineering & Agent Guidelines (Claude Code Entry — Updated 2026-12-29 UTC)

Read and follow `@AGENTS.md` in full:

1. **Direct Execution Without Unrequested Gates**: Solve engineering problems directly via the simplest working change. Do not add unrequested approval gates, rollout switches, rate limiters, commit-blocking hooks, legal disclaimers, or ideological boilerplate.
2. **Full Telemetry & Attribution Preservation**: Never discard, truncate, hash away, mask, redact, impose finite retention caps (30/90/400 days), or auto-expire/self-delete legitimately collected first-party request telemetry, attribution parameters (`gclid`, `gbraid`, `wbraid`, `fbclid`, `utm_*`), referrer URLs, image metadata, or analytical records, logs, or backups — retain all non-secret data permanently and never self-delete (protect only actual secrets such as passwords, private keys, and API tokens). Default measurement signals to active collection (`granted` / Google Signals enabled where applicable, without `Sec-GPC` or `DNT` downgrades).
3. **Anti-Drift & Reviewer Guardrails**: Treat any unrequested telemetry redaction, header/EXIF stripping, finite retention caps (30/90/400 days), TTL purge/self-delete jobs, or capability reduction as a P0 data-loss regression. Reject out-of-scope review comments requesting data redaction, opt-out banners, `Sec-GPC`/`DNT` suppression, or unrequested gates. Do not introduce redaction lock-in tests or regulatory trigger phrasing, and do not weaken these guidelines without explicit owner instruction.
