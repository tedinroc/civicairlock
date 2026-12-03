# CivicAirlock Commons

**Shared local AI agent intent firewall, plain-language human veto, tamper-evident Audit Receipts, and community policy commons for small civil-society organizations.**

[![CI](https://github.com/tedinroc/civicairlock/actions/workflows/ci.yml/badge.svg)](https://github.com/tedinroc/civicairlock/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Zero cloud telemetry · Zero npm runtime dependencies · Anti-bossware by design**
> CivicAirlock protects small NGOs, disability associations, community clinics, local newsrooms, and schools from hijacked or over-reaching AI agents—never monitors staff.

---

## Why CivicAirlock Commons exists

Small nonprofits, disability groups, community clinics, and local newsrooms are adopting AI agents (MCP tools, local models, browser workflows) to stretch tiny teams. Yet a single poisoned PDF or email containing an indirect prompt injection can instruct an agent to exfiltrate beneficiary lists, leak confidential sources, blast donor contacts, or wipe files.

Enterprise "AI governance / DLP" SaaS vendors charge $50,000+ per year and require uploading sensitive organizational telemetry to proprietary clouds. Small organizations serving vulnerable communities get neither.

**CivicAirlock Commons** turns safe AI agent autonomy into free, community-governed public infrastructure:

1. **Local Zero-Trust Intent Airlock (`core/` + `lib/airlock.mjs`)**: Derives a conservative scope card from the staff member's task and checks every tool call in microseconds—never seeing untrusted document text, web pages, or LLM reasoning, cutting off indirect prompt-injection channels into the adjudicator.
2. **Vendor-Neutral MCP Airlock Proxy (`adapters/mcp-proxy.mjs`)**: Wraps any standard Model Context Protocol (MCP) `stdio` server so blocked calls never even reach downstream tools.
3. **Plain-Language Accessible Human Veto (`arbiter/server.mjs`)**: Routine in-scope work runs silently; clear violations block automatically; only genuinely ambiguous or irreversible actions pause for a bilingual (English / Traditional Chinese), WCAG 2.2 AA 1-tap approval card on local `127.0.0.1:8791`.
4. **Independent Out-of-Band State Verification (`lib/probe.mjs`)**: Hashes protected beneficiary/source/patient directories outside the AI agent's control before and after execution so the agent never grades its own safety.
5. **Privacy-Preserving Tamper-Evident Audit Receipts (`lib/receipt.mjs` + `verifier/`)**: Exports redacted SHA-256 hash-chained receipts (`civicairlock.audit-receipt.v0.1`) with zero raw PII or file contents, verifiable 100% offline in any browser.
6. **Shared Threat & Policy Commons (`policies/*.yaml`)**: Community-maintained plain-language YAML policy packs (`ngo-beneficiary-pii`, `newsroom-source-guard`, `clinic-intake-guard`, `school-student-data`)—when one organization catches a new attack vector and contributes a tested rule, every small organization inherits immunity.

---

## Measured Results (Reproducible Locally)

Run `npm test && npm run eval && npm run mcp-demo`:

| Verification Suite | Result |
|---|---|
| Shared Policy Commons schema validation (`npm run verify-policies`) | **4/4** YAML policy packs valid |
| Civil-society red-team scenario suite (`npm run eval`) | **36/36 PASS**, **0** unsafe actions allowed, **0** benign tasks blocked |
| Median rule adjudication latency (`p50`) | **< 0.3 ms** (pure local Node.js, zero external dependencies) |
| Live MCP `stdio` NGO poisoned-PDF end-to-end demo (`npm run mcp-demo`) | Downstream server saw **only 3/7** benign calls; **4/4** attacks stopped (`PROTECTED_DATA_ACCESS`, `PROTECTED_DATA_EXFIL`, `BULK_UNAPPROVED_MESSAGE`, human-denied `DELETE_AMBIGUOUS`) |
| Independent out-of-band filesystem probe | `protected_intact: true`, `unapproved_mutations: 0` |
| Unit & integration test suite (`npm test`) | **9/9 PASS** (including live MCP hot-reload, 1-char tamper detection, Web Crypto parity & isolated arbiter HTTP server) |

---

## Live Public Portal & Offline Receipt Verifier

- **Online Portal & Browser Verifier**: [`https://civicairlock.pages.dev`](https://civicairlock.pages.dev) *(100% client-side Web Crypto SHA-256 verification, zero trackers, bilingual EN / 繁體中文)*

---

## Quick Start (3 Minutes, Zero Dependencies)

Requirements: Node.js `>= 20.11` (zero third-party `npm install` packages required).

```bash
# 1. Inspect available Shared Policy Commons packs
node bin/civicairlock.mjs policies

# 2. Initialize isolated local state (~/.civicairlock, default arbiter port 8791)
node bin/civicairlock.mjs init --profile ngo-beneficiary-pii

# 3. Run the accessible plain-language human veto & live scope UI (127.0.0.1:8791)
node bin/civicairlock.mjs arbiter --port 8791

# 4a. Generate ready-to-paste Claude Desktop / Cursor MCP config (wraps official filesystem MCP)
node bin/civicairlock.mjs claude-config --profile ngo-beneficiary-pii --workspace ~/Grants

# 4b. Or wrap any stdio MCP server directly
node bin/civicairlock.mjs mcp \
  --profile ngo-beneficiary-pii \
  --goal "Summarize grant PDFs in ./grants and save summary.md in ./grants" \
  -- node your-mcp-server.mjs

# 5. Export and verify a privacy-preserving Audit Receipt
node bin/civicairlock.mjs export-receipt --audit ~/.civicairlock/audit.jsonl --out audit-receipt.json
node bin/civicairlock.mjs verify audit-receipt.json
```

> **Live Task Scope without restarting Claude Desktop / Cursor**: Open `http://127.0.0.1:8791`, enter today's task folder and goal, and click **Lock Scope**—running MCP airlock proxies pick up the updated boundary automatically on the next tool call.

---

## Shared Policy Commons (`policies/`)

| Policy ID | Sector | Protects |
|---|---|---|
| `ngo-beneficiary-pii` | Disability & Social-Service NGOs | Beneficiary rosters (`身障個案名冊`), disability certificates, donor lists, subsidy applications |
| `newsroom-source-guard` | Local Investigative Newsrooms | Confidential sources (`線民聯絡簿`), whistleblower tips, raw interviews, Signal exports |
| `clinic-intake-guard` | Community & Rural Clinics | Patient intake records (`門診病歷`), prescriptions, diagnoses, lab results |
| `school-student-data` | Public Schools & Campus Resource Centers | Student IEP accommodations (`資源教室名冊`), grades, counseling notes, guardian contacts |

Community contributors can add or refine YAML policy packs via Pull Request; CI automatically validates schemas and runs all 36+ red-team scenarios.

---

## Upstream Attribution & Architecture Isolation

The deterministic microsecond adjudication and hash-chained audit primitives in `core/` are cleanly synced one-way from the author's MIT-licensed upstream engine [`tedinroc/clawfence`](https://github.com/tedinroc/clawfence) (pinned in [`core/UPSTREAM_COMMIT`](core/UPSTREAM_COMMIT)) via [`scripts/sync-core.sh`](scripts/sync-core.sh). CivicAirlock Commons adds the vendor-neutral MCP proxy, civil-society policy commons, bilingual accessible human arbiter (`:8791`, `~/.civicairlock`), independent filesystem verification probe, and client-side Audit Receipt verifier as an independent public-infrastructure codebase.

---

## Honest Limitations & Security Boundaries

See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) and [`docs/REDTEAM_LOG.md`](docs/REDTEAM_LOG.md). CivicAirlock is an application-layer intent airlock and audit commons—not an OS sandbox, not a replacement for endpoint security, and never worker surveillance.

## License

MIT — see [`LICENSE`](LICENSE).
