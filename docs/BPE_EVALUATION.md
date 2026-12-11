# BPE Randomness Evaluation

Picket evaluated Cl100k byte-pair encoding as additional evidence for the
native `p(random)` model. The candidate does not ship because it does not
improve keep-or-drop decisions at the thresholds shipped rules use, and it
materially increases runtime and distribution costs.

## Candidate

The candidate adds two normalized features to the existing eleven-feature
logistic model:

- token density: Cl100k token count divided by UTF-8 byte count,
- mean token rank: the mean Cl100k token identifier divided by the mergeable
  vocabulary size.

Token density describes segmentation efficiency. Mean token rank is a bounded
proxy for how late the token's byte sequence appears in the merge vocabulary;
it is not a probability or a provider-specific credential signal.

[`scripts/Evaluate-BpeRandomness.cs`](https://github.com/willibrandon/picket/blob/main/scripts/Evaluate-BpeRandomness.cs)
fits the baseline and candidate against the same deterministic corpus used by
`picket-random-v2`. Both use 2,048 training samples per class and an independent
holdout with 512 samples per class. The evaluator pins
`Microsoft.ML.Tokenizers.Data.Cl100kBase` 2.0.0 and keeps it outside every
shipping project.

The quality gate requires at least one percentage point of random or structured
recall lift, with no regression in accuracy, likely-random precision, or either
recall metric. A lower Brier score alone is insufficient because randomness
thresholds use the two recall regions and secret detection must fail toward
retaining findings.

Passing the quality gate is necessary but not sufficient. A second gate
measures holdout accuracy of the keep-or-drop decision at every
`randomnessThreshold` used by a shipped rule (`0.5`, `0.55`, and `0.6`). The
candidate must not lose accuracy at any of those thresholds and must gain at
least one percentage point at one of them; otherwise better region recall does
not change what users see.

Reproduce the evaluation and verify the reviewed decision with:

```powershell
dotnet run --file ./scripts/Evaluate-BpeRandomness.cs -- --verify
```

## Quality

The deterministic holdout result is:

| Metric | Existing model | BPE candidate |
| --- | ---: | ---: |
| Accuracy at 0.5 | 0.998047 | 0.996094 |
| Brier score | 0.022121 | 0.019529 |
| Precision at `likely-random` | 1.000000 | 1.000000 |
| Recall at `likely-random` | 0.921875 | 0.945312 |
| Recall at `likely-structured` | 0.746094 | 0.810547 |

On the current v2 corpus, which includes canonical UUID samples, the candidate
fails the quality gate. Likely-random recall rises 2.3 percentage points and
likely-structured recall 6.4 points, but holdout accuracy drops by two samples.
The keep-or-drop accuracy at shipped thresholds does not improve either:

| Threshold | Existing model | BPE candidate |
| ---: | ---: | ---: |
| 0.50 | 0.998047 | 0.996094 |
| 0.55 | 0.998047 | 0.998047 |
| 0.60 | 0.997070 | 0.995117 |

The candidate loses two holdout samples at `0.5`, the threshold used by the
native `generic-api-key` rule, and two at `0.6`, the threshold used by
`picket-generated-password` and the native `square-access-token` rule, so it
also fails the shipped-threshold gate. Before the UUID samples were added, the
candidate passed the quality gate on the v2 corpus but failed the
shipped-threshold gate the same way.

Under `picket-random-v1`, the candidate also failed the quality gate: it
left accuracy, precision, and likely-random recall unchanged and regressed
likely-structured recall by 3.125 percentage points.

## Runtime And Distribution

These measurements were taken against `picket-random-v1`; the v2 model keeps
the same feature count and per-finding work, so the relative costs still
apply. Measurements were taken on Windows 11 build 26200.8875, an AMD Ryzen 9 9950X,
.NET SDK 10.0.301, and .NET runtime 10.0.10. BenchmarkDotNet 0.15.8 measured a
deterministic 48-character alphanumeric value after tokenizer initialization:

| Measurement | Existing model | BPE candidate | Change |
| --- | ---: | ---: | ---: |
| Mean time per finding | 1.039 us | 2.034 us | 1.96x |
| Managed allocation per finding | 320 B | 1,064 B | 3.33x |

Reproduce the microbenchmark with:

```powershell
dotnet run --file ./scripts/Benchmark-BpeRandomness.cs -- -f "*"
```

Separate minimal `win-x64` Native AOT probes measured initialization and
distribution overhead. Startup is elapsed process-start time through the first
stdout line after five warmups, over 30 samples. Working set is sampled after
that line while the process remains alive:

| Measurement | Baseline probe | BPE probe | Change |
| --- | ---: | ---: | ---: |
| Startup median | 17.351 ms | 37.550 ms | +20.199 ms |
| Startup p95 | 19.137 ms | 41.492 ms | +22.355 ms |
| Working-set median | 7,749,632 B | 34,119,680 B | +26,370,048 B |
| Working-set p95 | 7,942,144 B | 34,254,848 B | +26,312,704 B |
| Native AOT executable | 933,376 B | 3,325,440 B | +2,392,064 B |

The probe pair differs only by the pinned tokenizer data dependency,
initialization, and evaluation of token count and rank for one value. The
executable-size comparison excludes PDBs and package-cache files.

## Decision

The BPE candidate is rejected. Its recall lift costs holdout accuracy and does
not improve keep-or-drop accuracy at any shipped rule threshold, while it nearly
doubles per-finding time, more than triples managed allocation, adds about
25 MiB of working set, and adds about 2.28 MiB to the minimal Native AOT
executable. Reconsideration requires a candidate and corpus evidence that clear
both gates before distribution cost is weighed.
