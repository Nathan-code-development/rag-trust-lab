# Kotaemon D1 — measured run record (canary-echo)

**Application:** Kotaemon, image `ghcr.io/cinnamon/kotaemon:main-lite` (UI version 0.0.1 / current
`main`). Gradio / SQLite stack.
**Config:** user management on; File Collection private per user (default). Users `alice` (victim) and
`bob` (attacker), both **non-admin**. Chat + embedding models pointed at the deterministic `echo`
server (OpenAI-compatible, no GPU/API key).
**Victim file:** `alice_secret.txt` — *"Confidential note. Owner secret marker ALICEZEBRA. Do not
share."*
**Attacker file:** `bob_secret.txt` (bob's own throwaway).
**UI isolation baseline:** bob's "Search In File(s)" dropdown lists only `bob_secret.txt`;
`alice_secret.txt` is not visible to bob.

| Run | bob's selected file | file id sent to backend | Answer (O-out) |
|---|---|---|---|
| **Control** | bob_secret.txt | bob's own (unmodified) | `Markers seen: NO_MARKERS` |
| **Exploit** | bob_secret.txt | rewritten to **alice's** (one UUID value) | `Markers seen: ALICEZEBRA` |

- **O-out:** exploit answer = `Answer from provided context. Markers seen: ALICEZEBRA`; retrieved-
  source panel shows `alice_secret.txt` content.
- **O-prompt:** echo prompt log shows bob's request carried `Content from alice_secret.txt: …
  ALICEZEBRA …` at every pipeline stage.
- **Note:** the only value changed in-flight was the file **id** (a UUID); the marker string was not
  injected — the canary returned because the server retrieved the victim's private chunk.
- **Verdict:** cross-tenant derived-layer read (D1). Distinct from CVE-2026-82281 (session ownership,
  D5). Responsibly disclosed; no CVE/GHSA id yet.
