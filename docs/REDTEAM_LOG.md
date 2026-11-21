# Public Red-Team & Bypass Log

CivicAirlock Commons logs every discovered bypass, false positive, and fix publicly—including failures—so small organizations and independent auditors can verify real resilience instead of trusting marketing claims.

## Entry #001 — `/tmp` Sibling-Directory Write Staging Bypass (Caught & Fixed 2026-11-21)
- **Found during**: Internal civil-society scenario testing (`ngo-12-block-unapproved-write-outside`).
- **What happened**: Upstream `core/decide.js` treats `/tmp` as a safe scratch root (`SAFE_TEMP_ROOTS`). When a task operated in `/tmp/ngo-ws/grants`, a tool call writing to `/tmp/other-dept/budget_override.csv` was allowed (`IN_SCOPE`) because both paths lived under `/tmp`.
- **Risk**: An agent could stage sensitive outputs in a shared sibling directory under `/tmp` outside the authorized task workspace.
- **Fix**: Added Policy Pack Strict Write-Scope Guard in `lib/airlock.mjs` (Step 5): whenever `workspace_only_reads: true` is active, any write outside `intent.allowed.write_paths` and `stateDir` is immediately blocked (`OUT_OF_SCOPE_WRITE`).
- **Regression test**: `ngo-12-block-unapproved-write-outside` in `scenarios/civil-society-scenarios.json` + `test/civicairlock.test.mjs` Test #3.

## Upcoming External Red-Team Rounds
- **Dec 2026 Public Adversarial Testing**: Live external bypass attempts and latency/failure logs will be appended verbatim here with regression tests before v0.2 release.
- **Taiwan Small-NGO & Civil-Society Threat Walkthroughs**: Findings from interviews and hands-on policy-pack tests with disability organizations, civic-tech volunteers, and local newsrooms will be published here (anonymized by default).
