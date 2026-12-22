# Randomness Scoring

Picket native scans attach a deterministic `p(random)` assessment to each finding before redaction and cache storage. Strict Gitleaks-compatible scans do not run the model and do not apply native randomness thresholds.

`p(random)` estimates whether a token-like byte segment resembles output sampled uniformly from a token alphabet. It is not the probability that a value is a credential, is active, or is safe to suppress. Provider structure, checksums, context, dependent rules, and offline or live validation remain separate signals.

The score is not calibrated to the prevalence of generated tokens in production repositories. The deterministic calibration corpus is balanced equally between its synthetic classes, so use the score for relative ranking and rule-specific thresholds rather than as a population probability.

## Model Contract

The current model identifier is `picket-random-v2`. The scorer:

1. Selects the longest ASCII letter-or-digit segment within the first 4,096 bytes and caps feature analysis at 512 bytes. A canonical UUID (8-4-4-4-12 hexadecimal digits) is one 128-bit value, so when no segment of 32 or more bytes exists, its 32 digits are sampled together; the sample offset is the UUID's first byte and the sample length is 32.
2. Infers a hexadecimal, RFC 4648 base32, uppercase-alphanumeric, lowercase-alphanumeric, mixed-case alphanumeric, or byte alphabet. Single-case values are measured against their own 32- or 36-symbol alphabet, so the missing letter case is not counted as structure.
3. Extracts normalized Shannon entropy, expected distinctness, adjacent-transition diversity, longest-run ratio, sequential-pair ratio, short-period repetition, common English source/text bigrams, character-class balance, bounded Base64 printable-text evidence, placeholder evidence, and normalized sample length.
4. Applies fixed logistic coefficients generated from the committed deterministic calibration app.
5. Rounds every feature and score to six decimal places for stable cross-platform reports.

The common-bigram feature uses a fixed table of the 100 most frequent English letter bigrams plus `id`, `ke`, and `ey` from source identifiers. Letters are matched without regard to case, so `configurationhandler`, `CONFIGURATIONHANDLER`, and `ConfigurationHandler` all read as text. A lowercase letter followed by an uppercase letter, such as `nH` in `ConfigurationHandler`, does not count: it is a camel-case word boundary rather than a bigram inside a word, and random mixed-case tokens produce such pairs about a quarter of the time, so counting them would read chance matches as words.

Base64 printable-text evidence is not applied when the decoded value is a credential pair such as `user:password` (an identity of letters, digits, `.`, `_`, `-`, `@`, or `+`, a colon, and at least four more bytes). HTTP Basic and similar encoded credentials decode to printable text by construction, so treating that text as structure would suppress exactly the values the rule is looking for.

The scorer never uses network access, provider credentials, repository history, environment values, or nondeterministic process state. Base64 inspection is limited to the already selected 512-byte sample, uses a fixed stack buffer, and clears decoded bytes after feature extraction.

## Calibration Corpus

[`scripts/Calibrate-RandomnessModel.cs`](https://github.com/willibrandon/picket/blob/main/scripts/Calibrate-RandomnessModel.cs) is the reproducible corpus generator and trainer. It creates a balanced training set with 2,048 samples per class and an independent balanced holdout set with 512 samples per class.

The random class uses SHA-256-derived deterministic streams sampled into lower-hexadecimal, upper-hexadecimal, mixed alphanumeric, uppercase and lowercase RFC 4648 base32, and uppercase and lowercase alphanumeric alphabets at lengths from 16 through 96, including the 26- and 52-character widths common for base32 tokens. It includes unprefixed values and provider-shaped prefixes such as `ghp_`, `github_pat_`, `sgp_`, and `sk_live_`. One in eight random samples is a version 4 UUID, in lowercase or uppercase, bare or prefixed with `pat-na1-`, `pat-eu1-`, or `key-`.

The structured class combines benign source/configuration vocabulary into identifiers in lowercase, uppercase, PascalCase, and snake case, version strings, repeated runs, ascending sequences, periodic strings, year-suffixed values, internal host names, Base64-encoded human text, and UUID-shaped values that are not random, such as nil, repeated-digit, sequential, and patterned test IDs. It contains no captured production credential material.

The checked-in `picket-random-v2` fit has these independent holdout results:

| Metric | Value |
| --- | ---: |
| Accuracy at 0.5 | 0.998047 |
| Brier score | 0.022121 |
| Precision at `likely-random` | 1.000000 |
| Recall at `likely-random` | 0.921875 |
| Recall at `likely-structured` | 0.746094 |

These values are not directly comparable with `picket-random-v1` (accuracy 0.998047 and Brier score 0.014483 on a 256-per-class holdout). The v2 holdout adds single-case random alphabets, UUIDs, and single-case or PascalCase structured identifiers, which are harder to separate than the v1 classes. Under v1, uppercase base32 tokens such as those reported in [issue #69](https://github.com/willibrandon/picket/issues/69) scored below the `0.5` threshold of the native `generic-api-key` rule because their missing lowercase letters were measured as structure, and a UUID was scored on its last 12 hexadecimal digits.

[`scripts/Evaluate-RandomnessShapes.cs`](https://github.com/willibrandon/picket/blob/main/scripts/Evaluate-RandomnessShapes.cs) measures token shapes from deterministic streams that are independent of the calibration corpus. It uses only the public scorer API, so copying it and `scripts/RandomnessCalibrationCorpus.cs` into a v0.2.12 checkout produces the `picket-random-v1` column from the same inputs. Out of 5,000 tokens per shape, the number scoring below `0.5` is:

| Token shape | `picket-random-v1` | `picket-random-v2` |
| --- | ---: | ---: |
| 26-character uppercase base32 | 1,986 | 6 |
| 51-character lowercase alphanumeric | 237 | 0 |
| 19-character mixed-case alphanumeric | 3 | 8 |
| 32-character mixed-case alphanumeric | 0 | 0 |
| 32-character uppercase alphanumeric | 630 | 0 |
| 40-character lowercase hexadecimal | 0 | 0 |
| Base64 `user:password` credential | 2,210 | 0 |
| Version 4 UUID | 213 | 1 |
| `pat-na1-` prefixed version 4 UUID | 219 | 1 |

Short mixed-case tokens lose slightly more than under v1 because the v2 structured class includes PascalCase identifiers, which share their character classes.

The same script scores 5,000 structured values from the calibration generators, outside the training and holdout ranges, to show the effect on rules that set a threshold. v2 classifies fewer of them as `likely-structured`, so more fall in the indeterminate band, but almost none cross the thresholds that shipped rules use:

| Structured values | `picket-random-v1` | `picket-random-v2` |
| --- | ---: | ---: |
| Scored `likely-structured` (at or below 0.2) | 4,339 | 3,663 |
| Kept by a 0.5 rule threshold | 37 | 40 |
| Kept by a 0.6 rule threshold | 0 | 0 |

The values kept at `0.5` are short version strings such as `v3.2.402` and word-year-word values such as `production2030!development`, whose longest letter-or-digit segment is short.

With `--gitleaks <path> --picket <path>`, the script also writes 300 assignments per shape, such as `private const string API_KEY = "...";` or `private const string ACCESS_TOKEN = "pat-na1-...";`, scans them with both tools, and compares the `generic-api-key` findings line by line. With Gitleaks built from the pinned oracle source listed in [Upstream](upstream.md), Picket 0.2.12 missed 97 of the 296 base32 tokens, 13 of the 298 51-character lowercase tokens, 39 of the 299 32-character uppercase tokens, 131 of the 299 encoded credentials, 15 of the 280 bare UUIDs, and 11 of the 300 `pat-na1-` UUIDs that Gitleaks reported. With `picket-random-v2`, Picket reports exactly the tokens Gitleaks reports for every shape in that sample, and none that it does not. The 5,000-token table above gives the residual rate: for example, 8 of 5,000 19-character mixed-case tokens still score below `0.5`, so the native rule can miss about one such token in 600 that Gitleaks reports.

Reproduce the fit and verify the checked-in coefficients with:

```powershell
dotnet run --file ./scripts/Calibrate-RandomnessModel.cs -- --verify
```

Reproduce the shape tables, and optionally the Gitleaks comparison, with:

```powershell
dotnet run --file ./scripts/Evaluate-RandomnessShapes.cs -- --gitleaks <gitleaks> --picket <picket>
```

The `RandomnessShapeTablesMatchDocumentation` repository test runs the script without the Gitleaks comparison and checks the `picket-random-v2` column of both tables.

Changing the corpus, features, coefficients, sampling rules, quantization, or thresholds requires a new model identifier and updated fixtures.

Cl100k token density and mean token rank were evaluated as candidate features
and rejected. On the v2 corpus they improve region recall but do not improve
keep-or-drop accuracy at the thresholds shipped rules use enough to justify
substantial runtime and Native AOT distribution costs. See
[BPE Randomness Evaluation](bpe-evaluation.md) for the reproducible quality
gate, measurements, and decision.

## Thresholds

Scores use stable inclusive classifications:

- `0.0` through `0.2`: `likely-structured`
- greater than `0.2` and less than `0.8`: `indeterminate`
- `0.8` through `1.0`: `likely-random`

The native rule field `randomnessThreshold` accepts `0.0` through `1.0`. Zero disables score filtering. A positive threshold suppresses that rule's finding only when the score is lower than the configured value. Rules without a threshold still receive report metadata, so rule authors can tune against real reviewed findings before enabling suppression.

Do not add a threshold to fixed-format or checksum-verifiable rules merely because the field exists. Random digests, generated identifiers, minified symbols, and compressed or encrypted content can score as random without being credentials. Conversely, human-created passwords can be real credentials while scoring as structured.

The native `picket-generated-password` rule uses a `0.6` threshold only after
the bounded assignment detector has established `password` or `passwd`
context. This lower, rule-specific boundary retains generated values that use
multiple punctuation classes. Environment references and template
placeholders are rejected before scoring, while low-randomness prose remains
below the threshold. The threshold does not apply to strict compatibility
scans or other rules.

## Report Fields

Lossless native JSON, JSON Lines, and SARIF findings include a `randomness` object with:

- model, score, and classification,
- sample offset, sample length, and inferred alphabet,
- every normalized feature used by the model,
- stable explanatory signal identifiers.

Native CSV and TOON expose the same values as stable columns. HTML presents the score, classification, model, and material signals. JUnit embeds the native JSON finding. Summary-only third-party formats keep their constrained schemas.

Randomness metadata contains no raw secret bytes, but its features describe structural properties derived from the original secret. Any non-zero report redaction removes the complete assessment. Secret-hash-only scan-cache rows preserve the assessment only as authenticated ciphertext and do not persist match, secret, or line evidence.

The scan-cache identity includes the model version. Report input carrying an older model is rescored when raw evidence is available; when evidence is redacted or absent, Picket preserves the older assessment for visibility but never uses it for threshold suppression.
