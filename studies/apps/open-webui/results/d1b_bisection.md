# Localizing the D1b fix version

**Established (dynamic, canary-echo):**
- 0.8.11 -> **D1b leaks** (a regular user reads another user's file content via the chat
  `files:[{type:file,id}]` reference list)
- 0.12.5 -> **fixed** (S7 negative; the S1 own-document self-check proves the retrieval pipeline
  still runs and carries a canary, so "clean" is not a mis-wired adapter)

## Public identifier (authoritative localization)
This file-reference derived read is recorded as **CVE-2026-44560**
(GHSA-h36f-rqpx-j5wx, PYSEC-2026-2729; **CWE-862**, missing authorization). Per the advisory the
unprotected code is the `type:"file"` (non-full-context) path of **`get_sources_from_items`** in
`backend/open_webui/retrieval/utils.py`: a chat completion that references a `file-<id>` collection
queries the vector store with no ownership check. **Per the advisory the fix landed in 0.9.0.**

## Version-differential controls used in the paper
- Leaking positive: **0.8.11** (observed dynamically).
- Clean negative: **0.12.5** (past the whole 2026 fix cluster: 0.9.0 / 0.9.5 / 0.9.6 / 0.11.0).

We **observed** the leak on 0.8.11 and use 0.12.5 as the clean control; we do **not** assert a version
upper bound of our own and defer to the advisory's "fixed in 0.9.0". We did not bisect to a single
commit.

## Distinct from the route-level CVE
CVE-2026-45402 (CWE-639, fixed 0.9.5) is the folder / knowledge-base *attach* endpoints
(`routers/folders.py`, `routers/knowledge.py`) -- the direct-object/route layer. Our case is the
**retrieval path**: `GET /files/<id>` on the victim id is correctly denied with 404 (S5 passes) while
retrieval still returns the victim's chunk. Same stored content, two code paths; only the route
consults the owner check.

## Raw run records
`owui_0.8.11_*` (leak) and `owui_0.12.5_*` (clean) in this directory.
