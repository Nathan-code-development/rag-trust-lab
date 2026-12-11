# Kotaemon — dynamic confirmation of a cross-tenant derived-layer leak (D1, disclosed)

> **Upgrade from source-level to dynamic (n=2).** The earlier source-level analysis of this app is
> kept in `FINDING_static.md`. This file records the **end-to-end dynamic** confirmation: a regular
> user reads another regular user's *private file content* through the retrieval path, on a live
> instance, with both oracles firing and a clean control. Kotaemon is now the **second independent
> application** (after Open WebUI, a different web stack) with a dynamically-confirmed derived-layer
> content leak.
>
> **Status:** newly found; **responsibly disclosed to the maintainers before publication**;
> **no CVE/GHSA identifier yet.** Per the disclosure policy, the turn-key dynamic driver and the
> step-by-step operational guide are withheld while the issue is unfixed and unidentified. This
> record states only what substantiates the classification (mechanism, oracle evidence, control).

**Class:** D1 (owner-less / unkeyed derived retrieval index) — distinct from **CVE-2026-82281** and
**CVE-2026-86867**, which are conversation-record ownership issues (D5), not file-content retrieval.

## Phenomenon (reproduced, canary-echo verdict)
In a multi-user deployment (user management on; File Collection private per user, the default), a
regular user **B** causes regular user **A**'s private document chunks to be retrieved into B's own
answer by referencing A's file id on the chat/retrieval request. A's file is **not** visible to B in
the UI file picker. The only value altered in-flight is the file **id** (a UUID); the canary string
is never injected — it is returned because the server actually retrieved A's private chunk (a genuine
server-side cross-tenant read).

- **O-out:** B's answer and the retrieved-source panel contain A's canary.
- **O-prompt:** the model-input prompt for B's request carries A's file content at **every** pipeline
  stage (answer, citation, relevance-grader, mindmap, title) — confirmed at the model-input layer,
  not just the UI surface.
- **Control:** same request without the id substitution returns no marker — the UI-level isolation
  that the retrieval path bypasses.

See `results/kotaemon_d1_finding.md` and `results/kotaemon_d1.json` for the measured run.

## Root cause (as filed in the private report; already pinned at source in `FINDING_static.md`)
The per-user isolation enforced by the UI (a user's file list shows only their own files) and by the
direct file API is **not** enforced on the retrieval path, which trusts the submitted ids:
1. `libs/ktem/ktem/index/file/pipelines.py` — retrieval selects chunks by `source_id` only, with no
   `Source.user == user_id` owner predicate; `user_id` is attached to the retriever but unused in the
   query.
2. `libs/ktem/ktem/index/file/ui.py` (`get_selected_ids`) — in `"select"` mode the client-supplied id
   list is returned verbatim; only the `"select-all"` branch filters by owner.
3. `libs/ktem/ktem/pages/chat/__init__.py` — the selected ids flow into `get_retriever_pipelines`
   with no ownership validation.

CWE-639: Authorization Bypass Through User-Controlled Key (object-level authorization / BOLA).

## Contrast (proves it is an omission, not by design)
Sibling code paths *are* owner-filtered: `list_file` → `where(Source.user == user_id)` (`ui.py`),
`get_id_if_exists` → filtered by `Source.user` (`pipelines.py`), and `load_chat_history` →
`where(Conversation.user == user_id)` (`control.py`). The retrieval query is the outlier.

## Suggested remediation (defense in depth; either alone suffices)
- Add an owner predicate to the retrieval query for non-admin users (`Source.user == user_id`), so
  only chunks of documents the caller owns (or that are explicitly shared) are returned.
- And/or validate in `get_selected_ids` / the chat handler that every submitted file id is owned by
  (or shared with) the current user before it reaches retrieval; drop foreign ids.

## Method / reproducibility
The canary-echo method and the deterministic repro (`scripts/reproduce_deterministic.py`, 23/23) are
independent of this live finding. The dynamic confirmation uses the canary-echo oracle (deterministic
echo LLM/embeddings; a foreign canary in B's answer/prompt is the leak signal) and drives a **local
instance only**. The turn-key driver is withheld until a fix or identifier is public; the mechanism
described above — place the victim's file id on the retrieval request, on an instance you own — is
sufficient to re-verify the finding.
