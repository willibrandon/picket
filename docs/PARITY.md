# Picket Compatibility Ledger

This ledger records intentional differences from the pinned Gitleaks reference.
Each entry must have an oracle or regression test before the behavior is treated
as deliberate.

## Native Contextual Predicates

- **Upstream behavior:** The pinned Gitleaks config schema has allowlists but
  does not provide source and finding expression predicates.
- **Picket behavior:** Native configs can define bounded global and per-rule
  `prefilter` and `filter` expressions over a closed field set. Strict
  Gitleaks-compatible scans preserve those config fields but leave them inert.
- **Mode/profile affected:** Picket-native `scan`, `rules check`, `rules test`,
  and compatibility commands only when `--profile picket` is selected.
- **Reason:** Native rule packs need deterministic contextual false-positive
  controls without introducing a scripting runtime or changing compatibility
  allowlist semantics.
- **User impact:** A native predicate can skip a source, skip one rule, or
  suppress a candidate. The same config field does not change strict scan
  results.
- **Test name:** `GlobalPrefilterAppliesOnlyWhenNativePredicatesAreEnabled`,
  `NativeFilterRunsBeforeRequiredRuleCorrelation`,
  `NativeScanEvaluatesPredicatesWithoutAffectingCompatibilityScan`.
- **Migration guidance:** Continue using Gitleaks allowlists for strict
  compatibility. Use predicates only in configs intended for Picket-native
  scans.

## Diagnostics Output

- **Upstream behavior:** Gitleaks `--diagnostics=cpu,mem,trace` writes Go
  profiler artifacts (`cpu.pprof`, `mem.pprof`, `trace.out`), and
  `--diagnostics=http` starts a local pprof server.
- **Picket behavior:** Picket `--diagnostics=cpu,mem,trace` writes AOT-safe
  structured diagnostics (`cpu.json`, `mem.json`, `trace.jsonl`) to
  `--diagnostics-dir` or the current directory. `--diagnostics=http` starts a
  loopback-only diagnostics server on a random local port and writes a tokened
  startup URL to stderr, but serves Picket JSON/JSONL snapshots instead of Go
  pprof profiles.
- **Mode/profile affected:** Gitleaks-compatible CLI commands.
- **Reason:** Go pprof artifacts are not a native .NET diagnostic format.
  Picket's default Native AOT artifact needs deterministic, trim-safe, low-risk
  diagnostics that do not require dynamic runtime infrastructure.
- **User impact:** Automation that only needs the flag to collect local
  diagnostics works, and `http` mode exposes live CPU, heap, and trace snapshots
  while the process is running to callers that use the printed URL. Consumers
  expecting Go pprof file or wire formats need to use Picket's JSON/JSONL
  diagnostics instead.
- **Test name:** `DirectoryScanWritesDiagnosticsArtifacts`,
  `StdinScanServesHttpDiagnostics`, `DirectoryScanRejectsHttpDiagnosticsDirectory`,
  `DirectoryScanRejectsMixedHttpDiagnostics`.
- **Migration guidance:** Use `--diagnostics=cpu,mem,trace` with
  `--diagnostics-dir <dir>` and collect `cpu.json`, `mem.json`, and
  `trace.jsonl`, or use `--diagnostics=http` and read
  the printed tokened URL, then follow the endpoint paths listed in the index.

## Native Google API Key Coverage

- **Upstream behavior:** The pinned Gitleaks `gcp-api-key` rule detects Google
  API key shapes but also carries rule allowlists for several example-looking
  values in the embedded Gitleaks config.
- **GitHub behavior:** GitHub Secret Protection is a hosted proprietary oracle.
  Its secret scanning alerts classify the same credential family as
  `google_api_key` and can flag values that Gitleaks suppresses as compatibility
  allowlist examples.
- **Picket behavior:** Strict Gitleaks-compatible scans keep the Gitleaks
  `gcp-api-key` rule and its allowlist behavior. Native scans include
  `picket-google-api-key` in the `picket-default` rule pack and `picket-*` rule
  packs do not inherit Gitleaks compatibility global allowlists. The embedded
  native default disables the inherited `gcp-api-key` rule, as it does for the
  GitHub token rules. `picket-google-api-key` matches every key that
  `gcp-api-key` matches: it accepts the same key shape and terminators plus `,`,
  `&`, `?`, and `#`, and has no entropy floor or allowlist.
- **Mode/profile affected:** Picket-native `scan` and `--profile picket`, when
  no target-local or environment config replaces the embedded native default.
- **Reason:** Native coverage should track modern hosted scanner expectations
  where that can be done locally and safely, while strict compatibility must not
  change Gitleaks results. One key should yield one native finding, not one per
  rule ID.
- **User impact:** Native scans may report Google API key examples that strict
  Gitleaks-compatible scans suppress through rule-specific or global
  compatibility allowlists. Each key is reported once, under
  `picket-google-api-key`, with provider metadata and offline structural
  validation. Native default scans no longer report the same key under
  `gcp-api-key` as well.
- **Test name:** `ScanSeparatesNativeGoogleApiKeyDetectionFromGitleaksAllowlist`,
  `NativeDefaultReportsGoogleApiKeyOnce`,
  `PicketConfigLoaderEmbeddedDefaultUsesNativeGitHubRules`,
  `NativeScanReportsSecondStrictReviewExamplesOncePerSecret`.
- **Migration guidance:** Use strict compatibility commands for Gitleaks byte
  parity. Use native `scan` when comparing to hosted GitHub secret scanning
  alerts or when richer Picket metadata is preferred.

## Native GitHub Token Coverage

- **Upstream behavior:** The pinned Gitleaks default config includes GitHub App,
  OAuth, refresh, fine-grained PAT, and classic PAT rules under `github-*` rule
  IDs, with Gitleaks metadata and selected compatibility allowlists.
- **Picket behavior:** Strict Gitleaks-compatible scans keep those upstream
  `github-*` rules unchanged. The embedded native default disables the inherited
  GitHub token rules and replaces them with `picket-github-*` rules in
  `picket-default`, including Picket provider metadata, remediation links, and
  offline/live validation support.
- **Mode/profile affected:** Picket-native `scan`, `verify`, and `analyze`
  when no target-local or environment config replaces the embedded native
  default.
- **Reason:** Native findings should be stable Picket records with Picket-owned
  rule IDs and metadata, while strict compatibility must continue to report the
  pinned Gitleaks IDs.
- **User impact:** Native default scans report GitHub token findings once under
  `picket-github-*` IDs instead of duplicating them under both native and
  compatibility IDs. Custom configs that explicitly define `github-*` rules are
  still validated and verified.
- **Test name:** `PicketConfigLoaderEmbeddedDefaultUsesNativeGitHubRules`,
  `NativeScanUsesEmbeddedGitHubPersonalAccessTokenRule`.
- **Migration guidance:** Use strict compatibility commands for exact Gitleaks
  rule identity. Use native `scan`, `verify`, or `analyze` for Picket metadata,
  validation states, and stable native rule IDs.

## Native Sourcegraph Token Coverage

- **Upstream behavior:** The pinned Gitleaks `sourcegraph-access-token` rule can
  report either prefixed `sgp_` Sourcegraph tokens or any 40-hex value when a
  Sourcegraph keyword appears in the same scan fragment.
- **Picket behavior:** Strict Gitleaks-compatible scans keep the inherited
  `sourcegraph-access-token` rule unchanged. The embedded native default
  disables that inherited rule and replaces it with
  `picket-sourcegraph-access-token`, which requires the `sgp_` token prefix.
- **Mode/profile affected:** Picket-native `scan`, `verify`, and `analyze`
  when no target-local or environment config replaces the embedded native
  default.
- **Reason:** Native defaults should avoid reporting ordinary commit hashes as
  access tokens while keeping strict Gitleaks compatibility intact.
- **User impact:** Native default scans no longer report bare 40-hex hashes as
  Sourcegraph credentials. Prefixed Sourcegraph access tokens still produce
  findings with Picket-owned rule metadata.
- **Test name:** `ScanUsesNativeSourcegraphAccessTokenRule`,
  `ScanSkipsBareCommitHashForNativeSourcegraphAccessTokenRule`,
  `ScanFindsNativeSourcegraphAccessToken`.
- **Migration guidance:** Use strict compatibility commands for pinned Gitleaks
  behavior. Use native `scan`, `verify`, or `analyze` for lower-noise
  Sourcegraph token detection.

## Native C# String-Literal Concatenation

- **Upstream behavior:** Gitleaks scans source bytes and does not evaluate C#
  string-literal concatenations before matching.
- **GitHub behavior:** GitHub Secret Protection can alert on credentials built
  from deterministic source-code string literals.
- **Picket behavior:** Strict Gitleaks-compatible scans keep byte-oriented
  Gitleaks behavior. Native `.cs` scans evaluate literal-only
  `string.Concat(...)` calls and binary `+` literal chains as derived input,
  folded into one quoted literal as the compiler folds a constant expression,
  then attach `csharp-string-concat` decode provenance to any findings. A
  joined value ends at its closing quote, so `Key = ("..." + "...")` reports
  the joined value once.
- **Mode/profile affected:** Picket-native `scan`, `verify`, `analyze`, and
  `rules test` when the logical path ends in `.cs`.
- **Reason:** Native hosted-alert parity should catch simple split literals
  without requiring live services, dynamic code, or a general C# compiler.
- **User impact:** Native scans can report additional findings in C# source when
  a credential is split across deterministic string literals. Findings point to
  the literal construction span; hosted scanners may report a downstream call
  site for the same secret. Hosted historical alerts should be compared against
  native git-history reports, not current-tree filesystem scans, because GitHub
  alert locations include the commit that introduced the secret.
- **Test name:** `ScanFindsNativeRuleMatchInCSharpStringConcat`,
  `NativeGenericRuleReportsJoinedConcatenationOnce`.
- **Migration guidance:** Use strict compatibility commands for Gitleaks byte
  parity. Use native `scan` when source-code literal normalization is desired.

## Native Duplicate Findings

- **Upstream behavior:** Gitleaks drops a finding whose rule ID contains
  `generic` when a rule whose ID does not contain `generic` reports, on the
  same start line and commit, a secret that contains it (`detect/utils.go`,
  `filter`). Other overlapping findings are all reported, including two
  specific rules for the same token and findings that start on different lines.
- **Picket behavior:** Strict Gitleaks-compatible scans keep the upstream
  filter. Native scans report each secret once, from the most specific rule:
  findings are compared by where the secret starts and ends in the source,
  escaped newlines count as newlines, a rule's `generic` key marks catch-all
  rules, and specific structured detectors outrank specific regex rules, which
  outrank generic rules. See `docs/RULES.md`, "Duplicate Findings".
- **Mode/profile affected:** Picket-native `scan`, `verify`, `analyze`, and
  `rules test`, and compatibility commands only when `--profile picket` is
  selected.
- **Reason:** One secret should produce one finding. Gitleaks' line-based,
  ID-based filter misses a key pair whose match starts on the line before its
  secret key, a JSON private key reported once escaped and once decoded, and a
  decoded Kubernetes Secret value.
- **User impact:** Native reports contain fewer findings for the same secret.
  For example, a Jira token in a password assignment is reported by
  `atlassian-api-token` only, an AWS key ID in a Kubernetes Secret by
  `aws-access-token` only, and a token in a curl command by its provider rule
  instead of `curl-auth-header`. Two specific rules for the same token, such
  as `artifactory-api-key` and `jfrog-api-key`, report it once, from the rule
  listed first.
- **Test name:** `NativeDefaultReportsJiraTokenOnce`,
  `NativeDefaultReportsAwsKeyIdInKubernetesSecretOnce`,
  `NativeDefaultReportsServiceAccountPrivateKeyOnce`,
  `NativeDefaultReportsAwsKeyPairSecretOnce`,
  `NativeDefaultReportsKubernetesSecretBase64ValueOnce`,
  `NativeScanTakesGenericFromRuleDefinition`,
  `NativeScanPrefersRuleMatchingTokenItself`,
  `NativeScanReportsThirdStrictReviewExamplesOncePerSecret`,
  `NativeDefaultReportsArtifactoryTokensOnce`,
  `NativeScanBreaksDuplicateTieByRuleOrder`; strict filter:
  `ScanFiltersGitleaksGenericDuplicateByReportedStartLine`.
- **Migration guidance:** Use strict compatibility commands for Gitleaks
  finding counts. Set `generic = true` on a custom catch-all rule whose ID does
  not contain `generic` so native scans let specific rules report its secrets.

## Native Decoding And Composite Rules

- **Upstream behavior:** Gitleaks decodes percent, Unicode, hex, and base64
  values found by one leftmost-first alternation, requires hex and base64 text
  to decode to printable ASCII, and maps a decoded match back to the source
  with `toOriginal` arithmetic (`detect/codec`). A match that runs past a
  decoded value is reported over neighboring text as if it were not encoded,
  so a decoded secret can be reported at text that is not its encoding.
  Composite rules correlate required evidence within one decoding pass, and
  `withinColumns` compares start columns on any line (`detect/detect.go`
  `processRequiredRules`, `withinProximity`).
- **Picket behavior:** Strict Gitleaks-compatible scans reproduce that decoder,
  its reported positions, tags, and line allowlist text, and its composite
  rules. Native scans use Picket's decoder: decoded text can be printable
  non-ASCII UTF-8 but no control characters, each finding is reported at the
  source span of its encoded value, hex and base64 tokens are probed once, C#
  string-literal concatenations decode in `.cs` files, composite evidence
  correlates across decoding passes, and `withinColumns` applies only on the
  same line.
- **Mode/profile affected:** Picket-native `scan`, `verify`, `analyze`, and
  `rules test`, and compatibility commands only when `--profile picket` is
  selected. Library callers choose with `ScanRequest.EnableNativeDecoding`.
- **Reason:** Native reports should point at the encoded secret and keep
  composite evidence found through different decoders; strict reports must
  match the pinned oracle.
- **User impact:** Native scans can report a decoded secret that strict scans
  miss or place elsewhere, and can satisfy a composite rule with evidence from
  another pass. Strict scans match Gitleaks 8.30.1 on every field over the
  public clones listed in `docs/UPSTREAM.md`.
- **Test name:** `DecodedCorpusFindingsMatchPromotedGitleaksOracle`,
  `DecodedPositionsReportsMatchPromotedGitleaksOracles`,
  `ScanDecodesPrintableUtf8Secret`,
  `ScanRejectsDecodedUtf8ControlCharacters`,
  `ScanCorrelatesGitleaksCompositeEvidenceWithinOneDecodingPass`,
  `ScanIgnoresGitleaksCompositeEvidenceFromEarlierPass`,
  `ScanFindsGitleaksRequiredEvidenceWithoutItsKeywords`,
  `ScanReportsCompositeFindingWithRequiredEvidenceFromDecodedPass`,
  `ScanSuppressesRequiredRuleColumnMatchOnAnotherLine`,
  `ScanAcceptsGitleaksRequiredRuleColumnMatchOnAnotherLine`.
- **Migration guidance:** Use strict compatibility commands when findings must
  match Gitleaks exactly.

## Native UTF-16 Input

- **Upstream behavior:** Gitleaks treats BOM-marked UTF-16 files as binary when
  its NUL-byte probe applies.
- **Picket behavior:** Native scans decode BOM-marked UTF-16 LE and BE with
  replacement fallback for malformed code units. Strict compatibility keeps
  Gitleaks binary-file behavior.
- **Mode/profile affected:** Picket-native filesystem, baseline, and standard
  input scans.
- **Reason:** Source files and generated configuration can use UTF-16 while
  native report coordinates still require decoded Unicode positions.
- **User impact:** Native scans can produce findings from UTF-16 sources.
  Report evidence is decoded text, while size limits and `blobSha256` use the
  original encoded bytes.
- **Test name:** `ScanDecodesBomMarkedUtf16OnlyInNativeMode`,
  `NativeScanDecodesSmallUtf16File`,
  `NativeFragmentedScanDecodesUtf16WithoutChangingCompatibility`.

## Native Git Working-Tree Changes

- **Upstream behavior:** Gitleaks exposes staged compatibility scanning but does
  not combine staged, unstaged, and untracked snapshots in one command.
- **Picket behavior:** `picket scan --git-changes <path>` scans the Git index,
  unstaged working-tree files, and untracked non-ignored files. Shared stable
  findings are paired by occurrence and retain explicit combined provenance.
  Strict compatibility commands and hooks keep staged-only behavior.
- **Mode/profile affected:** Picket-native `scan`.
- **Reason:** Developers need one deterministic review of pending work without
  conflating it with the exact staged content enforced by pre-commit hooks.
- **User impact:** A changed file can produce separate index and working-tree
  findings when its snapshots differ. Native reports identify `git-index`,
  `git-worktree`, `git-untracked`, or `git-index+worktree` provenance.
- **Test name:** `NativeGitChangesScanMergesSharedFindingsAndPreservesUniqueSnapshots`,
  `NativeGitChangesScanPreservesRepeatedFindingOccurrences`,
  `CompatibilityStagedScanRemainsStagedOnly`.
- **Migration guidance:** Use `picket git --staged` or installed hooks to guard
  the next commit. Use `picket scan --git-changes .` to review all pending work.

## Git Log Option Guard

- **Upstream behavior:** Gitleaks forwards `--log-opts` tokens to `git log`
  after shell-style splitting.
- **Picket behavior:** Picket accepts plain revision ranges and a small allowlist
  of safe revision-filter options, but rejects output, pager, external-diff, and
  unknown option-shaped tokens before `git` starts.
- **Mode/profile affected:** `picket git`.
- **Reason:** `git log` options such as `--output=<path>` can create or
  overwrite files even though Picket correctly avoids shell execution.
- **User impact:** Common ranges such as `main..HEAD` and safe filters such as
  `--all`, `--branches`, `--tags`, `--since`, `--author`, `--grep`, and
  `--max-count` remain usable. Workflows that relied on arbitrary `git log`
  options need an explicit Picket feature instead.
- **Test name:** `EnumerateRejectsUnsafeLogOptionsWithoutCreatingOutput`.
- **Migration guidance:** Pass revision ranges directly through `--log-opts`.
  Avoid using `--log-opts` as a general `git log` escape hatch.

## Local `extend.path` Resolution

- **Upstream behavior:** The pinned Gitleaks loader passes local
  `[extend] path` values to Viper as local file paths. Absolute paths are
  accepted, and relative paths resolve from the process current working
  directory.
- **Picket behavior:** Strict compatibility keeps the same local-file path
  semantics. Picket adds a 10 MiB per-file read cap, a two-level extend-depth
  cap, and cycle detection.
- **Mode/profile affected:** Gitleaks-compatible config loading.
- **Reason:** Existing Gitleaks configs can rely on this path resolution model.
  Changing it in compatibility mode would make otherwise-valid configs fail or
  load different base rules.
- **User impact:** Target-local configs that contain local `extend.path` values
  are trusted scanner configuration. They are not confined to the scan root.
  Native config loading can add a stricter mode later, but strict compatibility
  must preserve the pinned oracle behavior.
- **Test name:** `LoadFileExtendsPathAndMergesRuleOverrides`,
  `LoadFileRejectsExtendPathCycles`, `LoadFileRejectsOversizedExtendedConfig`.
- **Migration guidance:** Prefer explicit absolute paths or run Picket from the
  expected working directory when using relative `extend.path` values. Treat
  repository-provided configs the same way you treat any executable CI scanner
  configuration.

## Native Binary Path-Only Rules In Git History

- **Upstream behavior:** Gitleaks `dir` evaluates path-only rules such as
  `pkcs12-file` for binary files, but Gitleaks `git` skips non-archive binary
  diffs before any rule runs (`sources/git.go`, "skip non-archive binary
  files"), so a committed `.pfx` or `.p12` file is never reported from history.
- **Picket behavior:** Strict `git`, `dir`, and `stdin` keep the upstream
  behavior. Native `scan`, `dir --profile picket`, and `git --profile picket`
  evaluate rules that have a `path` and no content `regex` against binary
  files, including binary files added in git history, without text-scanning
  their bytes. Content rules still skip binary files.
- **Mode/profile affected:** Picket-native filesystem and git-history scans.
- **Reason:** A committed PKCS#12 bundle is a private-key leak whether or not
  it is still in the current tree. Native git-history scans should not miss a
  finding that native filesystem scans report.
- **User impact:** Native git-history reports can include path-only findings
  for binary files added in earlier commits. Native filesystem scans now
  report the same binary path-only findings as strict `dir`.
- **Test name:** `NativeScanReportsPathOnlyRuleForBinaryFile`,
  `NativeGitScanReportsPathOnlyRuleForCommittedBinaryFile`,
  `DirectoryScanKeepsPathOnlyFindingForBinaryFile`.
- **Migration guidance:** Use strict `picket git` for Gitleaks-identical
  history results. Remove or rotate the certificate and add a baseline entry or
  native ignore when a reported binary file is an intentional test fixture.

## Native Separate Redaction Value

- **Upstream behavior:** Gitleaks declares `--redact` as an optional-value
  integer with a default of `100` (`cmd/root.go`). Only `--redact=<n>` sets a
  percentage; in `--redact 0`, the flag means 100 percent and `0` becomes a
  positional argument. `gitleaks dir` scans its path argument only when exactly
  one is present and otherwise scans the current directory, and `gitleaks
  stdin` ignores positional arguments.
- **Picket behavior:** Strict `git`, `dir`, and `stdin` reproduce that parsing,
  including how `dir` and `stdin` treat positional arguments. Native commands
  and compatibility commands selected with `--profile picket` also accept
  `--redact <n>` when the next argument is an integer that does not name an
  existing file or directory, and they reject unexpected positional arguments.
  An integer that names an existing path, such as a directory named `2024`,
  stays a path and the default full redaction applies.
- **Mode/profile affected:** Picket-native commands and `--profile picket`.
- **Reason:** `--redact 0` is a common way to write the option, and native
  commands should not silently redact everything or misread the value as a
  scan path.
- **User impact:** `picket scan --redact 0 .` shows unredacted secrets. In
  strict mode, `picket dir --redact 0 .` still redacts all secrets, as Gitleaks
  does.
- **Test name:** `NativeScanAcceptsSeparateRedactValue`,
  `NativeScanReadsSeparateRedactValueThatNamesPathAsPath`,
  `DirectoryScanMatchesGitleaksSeparateRedactValueContract`,
  `StdinIgnoresPositionalArgumentsOnlyInCompatibilityMode`.
- **Migration guidance:** Use `--redact=<n>` in scripts that must behave the
  same under Gitleaks and Picket.

## Archive Entry Integrity

- **Upstream behavior:** With `--max-archive-depth`, Gitleaks reads ZIP
  entries through `mholt/archives` and `klauspost/compress/zip`. That reader's
  `checksumReader` fails an entry that decompresses past its declared size
  (`zip: not a valid zip file`), one that ends before its declared size
  (`unexpected EOF`), and one whose CRC-32 does not match (`zip: checksum
  error`). Without a data descriptor, a stored CRC-32 of zero is treated as
  unset and not compared; with one, the descriptor's CRC-32 must equal the
  central directory's and the content must match it. Gitleaks logs the error
  and drops the fragment that hit it (`sources/file.go` `fileFragments`,
  `detect/detect.go` `DetectSource`). An entry that fits in one fragment
  produces no findings, but fragments of a larger entry that were read before
  the error are still scanned.
- **Picket behavior:** Picket skips any ZIP entry that decompresses past or
  short of its declared size, or whose content does not match a nonzero CRC-32
  in the central directory. It writes at most one warning of each kind per
  archive file: `archive size metadata mismatch while reading <archive>: ...`
  or `archive checksum mismatch while reading <archive>: <entry> has CRC-32
  <actual> but declares <declared>`. Like Gitleaks, it scans an entry whose
  stored CRC-32 is zero.
- **Mode/profile affected:** All modes that read archives, including strict
  `dir --max-archive-depth`.
- **Reason:** .NET 10 stops decoding a deflated entry at its declared
  size, and .NET 10.0.16 (CVE-2026-133285) does the same for stored entries, so
  an understated size truncates the entry instead of over-reading it. The
  CRC-32 is what still reveals the hidden bytes. Dropping the whole entry also
  matches .NET 11, which rejects CRC-32 mismatches itself. .NET 10 does not
  expose an entry's data descriptor flag.
- **User impact:** A damaged ZIP entry produces a warning and no findings. Three
  cases still differ, all in damaged or crafted archives:
  - For entries larger than one Gitleaks fragment (about 100 KB), Gitleaks can
    still report findings, and exit with the leaks code, from the part it read
    before the error. Picket reports none.
  - An entry with a stored CRC-32 of zero and an understated size is truncated
    to its declared size by .NET, so Picket scans that declared content, while
    Gitleaks reports the over-read and scans nothing.
  - An entry with a data descriptor whose central directory CRC-32 is zero is
    scanned by Picket, while Gitleaks reports a checksum error.
- **Test name:** `EnumerateRejectsZipEntryWithUnderstatedUncompressedSize`,
  `EnumerateRejectsDeflatedZipEntryWithUnderstatedUncompressedSize`,
  `EnumerateRejectsZipEntryWithOverstatedUncompressedSize`,
  `EnumerateRejectsZipEntryWithChecksumMismatch`,
  `EnumerateScansZipEntryWithZeroChecksum`.
- **Migration guidance:** Repair or re-create the archive, or extract it with a
  tool that reports the damage and scan the extracted files.

## Redacted Template Line

- **Upstream behavior:** With `--redact`, Gitleaks replaces the secret in
  `Line` and `Match` (`report/finding.go` `Redact`). `Line` holds the source
  line, so for a decoded finding it holds the encoded secret, which the
  replacement does not find. A template that prints `{{ .Line }}` then shows
  the encoded secret in a redacted report.
- **Picket behavior:** When a finding was decoded, or its line does not contain
  the secret as written, redaction sets `Line` to the redacted secret.
  Otherwise it replaces the secret in `Line` as Gitleaks does. JSON, CSV,
  JUnit, SARIF, and verbose output do not include `Line` and are unaffected.
- **Mode/profile affected:** Strict `--report-format template` with
  `--redact`.
- **Reason:** Redaction must not leak an encoded copy of the secret.
- **User impact:** A redacted template that prints `.Line` for a decoded
  finding shows the redacted secret instead of the encoded line.
- **Test name:** `RedactMasksEncodedLineForDecodedFindings`,
  `RedactMasksLineWhenSecretSpansMultipleLines`,
  `RedactedDecodedFindingLeavesNoSecretInAnyNativeFormat`.
- **Migration guidance:** Print `.Match` or `.Secret` in templates; they are
  redacted the same way in both tools.

## Report To Standard Output Without A Format

- **Upstream behavior:** `gitleaks dir -r -` without `--report-format` stops
  with `Unknown report format: ` because `-` has no extension to infer a
  format from (`cmd/root.go`).
- **Picket behavior:** Strict commands write the JSON report to standard
  output. With `--report-template`, they stop with the Gitleaks message.
- **Mode/profile affected:** Strict `git`, `dir`, and `stdin`.
- **Reason:** `-r -` is the documented way to read a compatibility report from
  standard output, and JSON is the Gitleaks default report shape.
- **User impact:** A command that Gitleaks rejects succeeds. Commands Gitleaks
  accepts behave the same.
- **Test name:** `DirectoryScanAcceptsGitleaksIntegerLimits`,
  `DirectoryScanStopsOnGitleaksReportOptionErrors`.
- **Migration guidance:** Add `-f json` to commands that must run under both
  tools.

## Report Template Functions

- **Upstream behavior:** Gitleaks parses `--report-template` with Go
  `text/template` before scanning and exposes the Sprig function map without
  `env`, `expandenv`, and `getHostByName` (`report/template.go`). A template
  that does not parse stops the scan with `Invalid report template`.
- **Picket behavior:** Picket's template writer supports `range`, `if`, `with`,
  `else`, variables, finding fields, `len`, `quote`, `sub`, `ne`, `now`, and
  `date`, which cover Gitleaks' published templates. It reads the template
  before scanning, like Gitleaks, but finds syntax errors and other functions
  only when it writes the report. It then prints `invalid report template:
  <reason>`, writes no report, and exits with code 1.
- **Mode/profile affected:** Strict `--report-format template`.
- **Reason:** A byte-exact Go `text/template` and Sprig implementation is a
  separate engine; the subset covers the templates Gitleaks documents.
- **User impact:** A template that uses `printf`, `index`, `eq`, or another
  Sprig function produces no report, and a malformed template is reported after
  the scan with different text. Both tools exit with code 1.
- **Test name:** `TemplateReportMatchesPromotedGitleaksOracle`,
  `DecodedPositionsReportsMatchPromotedGitleaksOracles`.
- **Migration guidance:** Use the supported functions, or another report
  format.

## Command-Line And Config Error Text

- **Upstream behavior:** Gitleaks prints Cobra's `Error: invalid argument ...`
  message and the command usage for a flag value it cannot parse, and a
  `FTL unable to load gitleaks config, err: ...` line with Go TOML parser text
  for a config it cannot read.
- **Picket behavior:** Picket accepts and rejects the same flag values and
  configs and exits with the same code, but prints one line in its own words,
  such as `--timeout requires an integer value`.
- **Mode/profile affected:** Strict `git`, `dir`, and `stdin`.
- **Reason:** The text comes from Go libraries that Picket does not embed.
- **User impact:** Scripts that match the error text see different messages.
  Exit codes are the same.
- **Test name:** `DirectoryScanRejectsInvalidGoIntegerLimits`.
- **Migration guidance:** Check exit codes instead of error text.
