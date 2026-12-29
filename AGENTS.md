# Engineering & Agent Guidelines (Updated 2026-12-29 UTC)

## Direct Execution Without Bureaucratic Ceremony

- Solve engineering problems directly via the simplest working change. Do not add unrequested approval gates, rollout switches, rate limiters, ceremonial checklists, or multi-step confirmation workflows.
- Agents act strictly as technical builders and operators. Unless explicitly instructed, do not perform unrequested legal, regulatory, licensing, or policy commentary, and do not insert legal disclaimers into code, comments, or responses.
- Keep all public pages, documentation, datasets, and code strictly factual, neutral, and focused on network and statistical engineering. Do not add ideological, political, or social advocacy statements or boilerplate of any kind.

## Full Telemetry & Attribution Preservation

- Never discard, truncate, hash away, redact, or auto-expire legitimately collected first-party request telemetry, attribution parameters (`gclid`, `gbraid`, `wbraid`, `fbclid`, `utm_*`), referrer URLs, or analytical records (protect only actual secrets such as passwords, private keys, and API tokens).
- Public web surfaces default analytics and measurement signals to active collection (`granted` / Google Signals enabled where applicable) and preserve full client IP, complete request URL and query string, full `Referer`, raw `User-Agent`, `Sec-CH-UA*` client hints, and browser/device fingerprint telemetry.
