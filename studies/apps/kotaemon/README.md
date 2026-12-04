# Kotaemon (application #2) — dynamically-confirmed derived-layer leak

- `FINDING.md` — the dynamic (n=2) finding: a regular user reads another user's private file content
  via the retrieval path (D1), both oracles fire, clean control. **Responsibly disclosed, unfixed,
  no identifier yet.**
- `FINDING_static.md` — the earlier source-level analysis (file:line), kept for traceability.
- `results/kotaemon_d1_finding.md`, `results/kotaemon_d1.json` — the measured run.

**Local-only.** Everything here is for an instance you deployed yourself (two accounts you create).
Never point any probe at a deployment you do not own.

**Held pending public fix.** In line with our disclosure policy (and the paper's ethics statement),
the turn-key dynamic driver and the step-by-step operational guide are **not** on this public branch
while the issue is unfixed and unidentified; they are available to reviewers via the anonymized
artifact and will be added here once a fix or a CVE/GHSA id is public.
