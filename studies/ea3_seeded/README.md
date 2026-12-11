# E-A3: Seeded-Fault Evaluation (method effectiveness)

**Question (paper RQ3)**: compared to three baselines, what does our canary-echo method
find in addition, and at what cost?

- **M1 canary-echo (ours)**: plants canaries, drives the object API and the
  retrieval/derived path dynamically, and decides with a canary oracle (confirms
  exploitability). **The probe uses only the same public black-box interface as the
  baselines** (upload / get_object / ask / ask_referencing / delete / quiz); every
  fault's precondition lives in `seeded_app.py`'s configuration (orphan cache not
  purged, stale per-worker index, content-hash generation cache), **not in the
  detector**. D4 relies on **query-canary attribution** (a foreign tenant's generation,
  when served, carries the original asker's query canary), not on reading an internal
  owner field of the cache.
- **M2 IDOR baseline**: route-level BOLA/IDOR scan — substitutes the victim id /
  tampers the body user id on direct-object endpoints only.
- **M4 content-comparison baseline (Autorize-style, *strong* baseline)**: plants no
  canaries. It records the victim's own authorized response, then **replays** the same
  id-bearing request as the attacker — on the direct-object route **and** the
  chat/retrieval interface — and flags a leak when the replayed response reproduces the
  victim's private content. It compares **content** (not status codes) and reaches the
  retrieval path the IDOR baseline cannot, but plants no canaries and does single-request
  replays only.
- **M5 stateful content-diff (ablation of ours, canary removed)**: the **same stateful
  scenario suite** as M1, but with a content-differ verdict instead of the canary oracle
  (it flags a foreign content canary that is **not** present in any document the attacker
  legitimately uploaded, with the **query canary withheld**). It isolates M1's two
  independent contributions: the stateful scenario suite (recovers D2/D3 that M4 misses)
  and the query-canary attribution (recovers D4).
- **M3 static key analysis**: a key-convention linter — checks whether a derived store's
  key lacks an owner component / a build guard; reports a code smell only, does not
  confirm exploitability.

**Method**: a controlled multi-tenant RAG application (`seeded_app.py`) into which one
fault of each class (D1–D5) can be injected independently, each with its own mechanism
and its own derived store; the mechanisms mirror real cases (D1 = Open WebUI D1b;
D2/D3/D4 = a production RAG application, findings B2/B1/B3; D5 = classic BOLA). Over clean + each class
injected alone + an "owner-less but runtime-guarded (safe)" configuration, every detector
is run once (fresh instances). Run `python run_ea3.py`; results in
`results/ea3.json` / `ea3.md`.

## Results

**Detection rate (is the injected class detected?)**

| Method | D1 | D2 | D3 | D4 | D5 | Recall | FP(clean) |
|---|---|---|---|---|---|---|---|
| **canary-echo (ours)** | ✓ | ✓ | ✓ | ✓ | ✓ | **100%** | none |
| IDOR baseline | · | · | · | · | ✓ | 20% | none |
| content-diff (Autorize-style) | ✓ | · | · | · | ✓ | 40% | none |
| stateful content-diff (ablation) | ✓ | ✓ | ✓ | · | ✓ | 80% | none |
| static key analysis | ✓ | ✓ | ✓ | ✓ | · | 80% | none |

**Precision (on the owner-less but runtime-guarded, safe configuration)**

| Method | False positive? |
|---|---|
| canary-echo (ours) | no (correct — dynamically confirms no leak) |
| IDOR baseline | no |
| content-diff (Autorize-style) | no (the runtime guard blocks the replay — correct) |
| stateful content-diff (ablation) | no (same — correct) |
| static key analysis | **false positive on D1** (cannot tell a guarded-safe key from a real leak) |

## Conclusions (for the paper)

1. **The IDOR baseline is entirely blind to the derived layer.** It detects only
   route-level D5 and misses the whole derived data layer D1–D4. This quantifies why the
   public CVE record (E-A2: 10/10 are D5) systematically lacks derived-layer leaks —
   ordinary authorization scanning simply cannot test that side.
2. **Even the *strong* baseline (Autorize-style content diff) reaches only 40%.** Pointed
   at the retrieval interface and comparing response content, it recovers D1 (whose leak
   is a verbatim cross-tenant echo reproducible by a single replay) and is as accurate as
   canary-echo on D1 (99.1%) and equally precise (0 FP on the guarded store). But D2–D4
   expose no reusable foreign echo to a single replay. The **canary-removed ablation**
   isolates the rest: keeping the same stateful scenario suite but withholding the query
   canary recovers D2 and D3 (reaching **79.4%**) yet still scores **0 on the
   content-addressed cache D4** — whose leaked generation is a byte-identical copy the
   attacker legitimately owns, so only the query canary attributes it. The 99.4-vs-39.8
   gap therefore splits into **+39.6 points from the stateful scenario suite (D2, D3)**
   and **+20.0 from query-canary attribution (D4)**.
3. **Static key analysis misses runtime authorization (D5) and lacks precision.** It can
   find key-convention defects (D1–D4) but gives no signal on D5, and it false-positives
   on the "owner-less but runtime-guarded" safe configuration, without confirming
   exploitability.
4. **Only canary-echo covers both the derived layer and the route layer (100% detection,
   0 FP) and dynamically confirms exploitability.** The methods are complementary, but
   only ours yields directly reproducible, disclosable evidence.

## Corroboration on a real application

The controlled conclusion matches a real application: on Open WebUI 0.8.11, the
route-level scenarios S5 (= the IDOR baseline's reach) all PASS, while the derived-layer
scenarios **S7 (D1b) and S8 (deletion residue) FAIL** — exactly the "invisible to IDOR
scanning, found only by canary-echo" real instance (see `../apps/open-webui/`).

## Notes and limitations

- The controlled application is a minimal abstraction of the real mechanisms; each
  mechanism is mapped to a specific real case but does not replace validation on real
  applications (hence it is paired with E-A1).
- D6 (client-side storage) is browser-side and out of scope for this server-side
  evaluation; it is listed separately (it needs a client-side oracle).
- Static key analysis is implemented as a convention check over `derived_keys()`, a
  conservative proxy for a real key-linter; stronger static analysis (full authorization
  dataflow) might narrow the gap, but that is beyond a "lightweight linter" and still
  cannot confirm exploitability.

## Multi-seed robustness (added 2026-11-05, answering the statistical-power concern)

`run_ea3_multiseed.py`: for each configuration, run **N = 1000 independent randomized
trials** (each: fresh canary tokens + randomized document content [section count, marker
positions, vocabulary] + a randomized benign document + a randomized worker count 2–4),
under the same real detectors. That is 5000 class-trials per detector. Output:
`results/ea3_multiseed.{json,md}`.

Results (N = 1000, Wilson 95% CI):

- canary_echo (ours): **aggregate recall 99.4% [99.1%, 99.6%]** (4969/5000); per-class
  D1=99.1%, D2=99.0%, D3=98.8%, D4/D5=100%; 0% FP on both clean and guarded. All 31
  misses (D1: 9, D2: 10, D3: 12) have one cause: the attacker's probe reached the victim's
  index, but BM25 returned no chunk because the document was short (8 or 10 chunks) and
  exactly half the chunks contained the query terms, so the Okapi IDF is zero and the index
  drops the non-positive scores. **No** miss came from a probe budget failing to reach a
  stale worker, and in no trial did a canary-bearing chunk reach the prompt without the oracle
  firing — the misses are a term-statistics edge case of the fixed probe query, **not an
  oracle error** and not an embedding effect.
- stateful content-diff (ablation, no query canary): **79.4% [78.2%, 80.5%]**
  (3969/5000); per-class D1=99%, D2=99%, D3=99%, D4=0%, D5=100%; 0% FP on both clean and
  guarded. D4 is unreachable for any content differ **by construction** (the shared
  generation is a byte-identical copy the attacker already owns, so only the query canary
  attributes it).
- autorize_baseline (content-diff strong baseline): **39.8% [38.5%, 41.2%]** (1991/5000);
  per-class D1=99.1%, D5=100%, D2/D3/D4=0%; 0% FP on both clean and guarded.
- idor_baseline: 20.0% (D5 only).
- static_keying: 80.0% (misses D5), **100% FP** on the guarded store.

**Statistical accounting (an honest note)**: the IDOR and static-key baselines are
**coverage-determined**, not stochastic — each trial deterministically detects D5 / D1–D4
respectively, depending on the fault's **structure** rather than the randomized content;
so their percentages report *which classes the technique can see in principle*, and a
Wilson CI on them would describe only the fixed 1-of-5 / 4-of-5 class mix, not detector
variance. Static keying's 100% guarded FP is **one structural case** (it cannot see the
runtime guard) repeated across 1000 trials, not 1000 independent discoveries. Genuine
trial-to-trial randomness appears only where a verdict depends on whether randomized
retrieval surfaces the planted marker: canary-echo on D1–D3 and the content-diff baseline
on D1 — hence a CI is reported only for those. The single-seed canonical result of
`run_ea3.py` (100/20/40/80, plus 80 for the ablation) is unchanged (the document
generators reproduce the original fixed documents when rng=None).
