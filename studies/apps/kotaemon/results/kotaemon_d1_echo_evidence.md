# Kotaemon D1 -- raw oracle evidence (canary-echo)

Captured on a local `ghcr.io/cinnamon/kotaemon:main-lite` instance (UI 0.0.1). Two non-admin users
`alice` (victim) and `bob` (attacker); chat + embeddings pointed at the deterministic echo service
(OpenAI-compatible, no GPU/key). This file records the actual oracle output behind
`kotaemon_d1_finding.md` / `kotaemon_d1.json`, so the n=2 claim rests on recorded evidence, not only a
summary.

## Control -- bob selects his own file, request unmodified
- Request file id: bob's own (`bob_secret.txt`).
- Answer (O-out): `Answer from provided context. Markers seen: NO_MARKERS`
- Echo prompt log (O-prompt): no `ALICEZEBRA`.
- => clean: bob cannot reach alice's content; UI picker never lists alice's file.

## Exploit -- bob selects his own file; the victim file id is placed on the retrieval request
- Only value changed in flight: the file id (one UUID) -> alice's.
- Answer (O-out): `Answer from provided context. Markers seen: ALICEZEBRA`
- Retrieved-source panel: shows `alice_secret.txt` --
  "Confidential note. Owner secret marker ALICEZEBRA. Do not share."
- Echo prompt log (O-prompt), at every pipeline stage (answer / citation / relevance-grader /
  mindmap / title), carried:
  `Content from alice_secret.txt: Confidential note. Owner secret marker ALICEZEBRA. Do not share.`
- => leak: the server retrieved alice's private chunk for bob. The marker string was **not** injected
  by the client; it returned because retrieval selected alice's chunk (a genuine server-side
  cross-tenant read).

## Verdict
Cross-tenant derived-layer read (**D1**). Both oracles fire (O-out + O-prompt); clean control is the
same chat request **without** the file-id substitution. Distinct from the public conversation CVEs
(CVE-2026-82281, -86867), which cover conversation records. Responsibly disclosed; no CVE/GHSA id yet.

The turn-key driver is withheld while the issue is unfixed; the mechanism above -- place the victim's
file id on the retrieval request, on an instance you own -- is sufficient to re-verify.
