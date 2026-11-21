# Honest Limitations & Security Boundaries

CivicAirlock Commons is intentionally transparent about what it **does** and **does not** protect. Small organizations deserve clear engineering boundaries, not magic security claims.

## What CivicAirlock DOES protect against
1. **Indirect prompt injection via untrusted files/web pages**: Because `lib/airlock.mjs` and `core/decide.js` inspect only the structured Intent Card, typed Action Tuple, and Policy Pack—never PDF text, email bodies, or model chain-of-thought—injected instructions cannot sway rule adjudication.
2. **Unauthorized access or exfiltration of protected civil-society records**: Beneficiary rosters, disability certificates, donor lists, whistleblower sources, patient records, and student IEPs matching community policy patterns are blocked before leaving the local machine.
3. **Unauthorized bulk external communications**: Prevents an agent from silently blasting donors, beneficiaries, patients, or parents.
4. **Silent irreversible deletions & mutations**: Ambiguous deletions pause for plain-language human approval; out-of-scope deletions and writes block automatically.
5. **Post-hoc audit tampering**: Any single-character modification to an exported Audit Receipt or raw JSONL audit log breaks SHA-256 chain verification immediately.

## What CivicAirlock DOES NOT protect against
1. **Compromised host OS or root malware**: CivicAirlock operates at the MCP / agent tool-call boundary. It is not a kernel sandbox (use OS containers/VMs alongside it for untrusted code execution).
2. **Direct human exfiltration (Anti-Bossware Principle)**: CivicAirlock is deliberately **not** employee surveillance software. If an authorized staff member manually emails a file outside the AI agent, CivicAirlock does not intercept or monitor their personal actions.
3. **Unlabeled sensitive files placed inside the active task folder without matching policy patterns**: If a sensitive file is named `notes1.txt` inside the explicitly authorized grant-summary folder and summarized into an allowed output file, pattern-based rules cannot infer semantic PII without content inspection (optional local PII scanning inside the probe layer is a planned Q2 milestone).
4. **Side-channel leakage via allowed network reads (e.g., DNS or URL-parameter exfiltration on allowed `http_get` domains)**: Keeping `default_egress: deny` and restricting `networkRead` domains mitigates this, but covert channels remain a known limitation.
5. **Real-world civil-society field validation (In Progress)**: Current metrics cover 36 automated scenarios and end-to-end local MCP simulations. Paid threat-modeling workshops and third-party cryptographic audits with Taiwanese and regional civil-society partners are active milestones ahead.
