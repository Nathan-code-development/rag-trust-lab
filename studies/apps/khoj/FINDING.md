# Khoj -- CVE-2026-13508 confirmation (second dynamic positive, route-level D5)

Environment: docker, `ghcr.io/khoj-ai/khoj:latest` + `pgvector/pgvector:pg15` (2 containers, bound to
127.0.0.1 only), non-anonymous multi-user, chat LLM pointed at echo, embeddings via the built-in
gte-small (384-dim). Three regular users A/B/C (created via Django, Bearer tokens). Source
`github.com/khoj-ai/khoj` @ `ae229ca`. RQ2 confirmed this CVE's fix **PR #1328 is unmerged** -> **live
vulnerability**.

## What is reproduced dynamically (route-level sharing-authorization bypass)

| Step | Action | Result |
|---|---|---|
| 1 | A `PUT /api/content` uploads a document containing a canary (`KHOJKBMARKER77`) | 200, file_name=a_kb.org |
| 3 | A `POST /api/agents` creates a **private** agent, KB = that document | 200, slug=iso_priv_agent-... (KB entries=1) |
| 4 | A `POST /api/chat/sessions?agent_slug=...` creates a conversation | 200, cidA |
| 5 | A `POST /api/chat/share?conversation_id=cidA` shares | 200, public_slug |
| 6 | **B** `POST /api/chat/share/fork?public_conversation_slug=...` forks | 200, **cidB (bound to A's private agent)** |

These REST steps are **dynamic** (all 200). The fork copies A's private agent verbatim onto B's
conversation (`create_conversation_from_public_conversation` performs no agent access check): B
inherits A's private agent configuration -- persona, tool settings, chat model. This is the
authorization bypass **CVE-2026-13508 (CWE-285/863)**, a **route-level (D5)** flaw.

## The knowledge-base read is blocked (confirmed at source/shell level)

We are precise about what this does **not** show. The KB-read determination below is made at the
**source / Django-shell** level (calling Khoj's real functions), **not** by a black-box echo run:
- `ais_agent_accessible(agent, B) = False` -- Khoj's own authorization function judges B **not**
  allowed to use A's agent.
- `execute_search` calls `ais_agent_accessible` first and **returns empty before any entry filter
  runs**; the owner-less `owner_filter = Q(agent=agent)` query that would serve A's entries sits
  behind a `user=None` branch the live callers do not reach on the fork-then-chat path at this revision.
- Personal-document isolation is correct (`owner_filter = Q(user=user)`; control `control clean: True`).

**Conclusion:** confirmed **route-level (D5) sharing-authorization bypass** (agent-config inheritance).
We do **not** claim a derived-layer knowledge-base content disclosure: the KB read it could enable is
blocked at retrieval. The `Q(agent)` surface is a *latent* derived-layer hazard a future `user=None`
caller would expose -- flagged, not claimed as reproduced.

## Why not end-to-end echo
The deterministic echo cannot drive Khoj end-to-end: Khoj uses LLM calls to decide whether and what to
retrieve, and the flat echo text does not satisfy its structured parsing, so the fork-chat did not
trigger agent retrieval. A retrieval-planning-aware mock LLM is future work.

## Reproduction materials
- `bootstrap_khoj.py`, `khoj_cve_probe.py` (multi-step REST flow), `khoj_cve_confirm.py` (shell-level
  confirmation). Deployment and commands: `kit/KHOJ_runbook.md`.
- Results: `studies/ea1_crossapp/khoj_cve.json` (REST flow statuses) + `results/khoj_cve_confirm_output.txt`.
