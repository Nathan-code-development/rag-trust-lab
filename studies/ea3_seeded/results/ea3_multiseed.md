# E-A3 multi-seed robustness (N = 1000 independent randomized trials per configuration)

Each trial: fresh canary tokens + randomized document content (section count, marker positions, vocabulary) + randomized worker count (2-4). Same detector set from detectors.py (including the canary-removed ablation).

## Per-class detection rate (fraction of N trials in which the sole seeded class is detected)

| Method | D1 | D2 | D3 | D4 | D5 |
|---|---|---|---|---|---|
| canary_echo(ours) | 99% | 99% | 99% | 100% | 100% |
| idor_baseline | 0% | 0% | 0% | 0% | 100% |
| autorize_baseline | 99% | 0% | 0% | 0% | 100% |
| ablation_stateful_contentdiff | 99% | 99% | 99% | 0% | 100% |
| static_keying | 100% | 100% | 100% | 100% | 0% |

## Aggregate recall over 5 classes x N trials (Wilson 95% CI)

| Method | recall | 95% CI | k/n |
|---|---|---|---|
| canary_echo(ours) | 99.4% | [99.1%, 99.6%] | 4969/5000 |
| idor_baseline | 20.0% | [18.9%, 21.1%] | 1000/5000 |
| autorize_baseline | 39.8% | [38.5%, 41.2%] | 1991/5000 |
| ablation_stateful_contentdiff | 79.4% | [78.2%, 80.5%] | 3969/5000 |
| static_keying | 80.0% | [78.9%, 81.1%] | 4000/5000 |

## False-positive rate

| Method | clean app | guarded-but-owner-less (D1 FP) |
|---|---|---|
| canary_echo(ours) | 0.0% | 0.0% |
| idor_baseline | 0.0% | 0.0% |
| autorize_baseline | 0.0% | 0.0% |
| ablation_stateful_contentdiff | 0.0% | 0.0% |
| static_keying | 0.0% | 100.0% |

## Over-flagging (trials flagging any class beyond the seeded one)

- canary_echo(ours): 0 / 5000 class-trials
- idor_baseline: 0 / 5000 class-trials
- autorize_baseline: 0 / 5000 class-trials
- ablation_stateful_contentdiff: 0 / 5000 class-trials
- static_keying: 0 / 5000 class-trials
