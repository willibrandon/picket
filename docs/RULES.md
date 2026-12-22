# Rule Authoring

Picket's compatibility rule format is Gitleaks TOML. Native rule-pack metadata extends this model, but strict compatibility mode must keep Gitleaks behavior stable.

## Config Loading

Compatibility commands load configuration in this order:

1. `--config`
2. `GITLEAKS_CONFIG`
3. `GITLEAKS_CONFIG_TOML`
4. `{target}/.gitleaks.toml`
5. embedded Gitleaks compatibility rules

Native commands currently use the same rule model with Picket-native environment precedence. `picket rules check` uses native precedence by default and also accepts `--profile picket` explicitly. Gitleaks-compatible `git`, `dir`/`file`/`directory`, and `stdin` scans use this same native precedence only when `--profile picket` is supplied.

1. `--config`
2. `PICKET_CONFIG`
3. `PICKET_CONFIG_TOML`
4. `GITLEAKS_CONFIG`
5. `GITLEAKS_CONFIG_TOML`
6. `{target}/.gitleaks.toml`
7. embedded Picket default config, which extends the embedded Gitleaks compatibility rules and adds `picket-default` coverage

Strict compatibility commands ignore `PICKET_CONFIG` and `PICKET_CONFIG_TOML`. Native commands also understand optional Picket metadata fields on each rule.

File-backed config loads, including `[extend] path`, are capped at 10 MiB per file. Resolved configs are capped at 10,000 rules. Inline `GITLEAKS_CONFIG_TOML` and `PICKET_CONFIG_TOML` values are parsed from the environment value already supplied to the process. Strict compatibility on Linux and macOS parses `GITLEAKS_CONFIG_TOML` as the bytes the process received, as Gitleaks does, so a byte that is not valid UTF-8 fails the config as it fails a config file.

In strict compatibility mode, `[extend] path` follows the pinned Gitleaks/Viper local-file behavior: absolute paths are accepted, and relative paths resolve from the process current working directory. Picket keeps that behavior for compatibility, with the byte cap, extend-depth cap, and cycle detection described above. Treat configs with local `extend.path` values as trusted scanner configuration rather than as scan-root-confined input.

The embedded native default combines `gitleaks` with the high-confidence `picket-default` pack. Current native defaults include Anthropic OAuth and Claude Code session credentials; legacy, project, project service-account, and organization-admin OpenAI API keys; OpenAI Codex OAuth credentials; Cast AI, Groq, and xAI keys; AWS key pairs; Azure Storage connection strings; credentialed database URLs; Google API keys and GCP service-account keys; Sourcegraph tokens; GitHub token families; Docker registry auth; private JWKs; Kubernetes Secrets; MCP server environment credentials; and npm tokens and basic credentials. Provider-specific fields receive offline structural validation where a deterministic validator exists.

The database URL rule requires a known database scheme, a username, and an embedded password; passwordless URLs are skipped. Native GitHub token rules replace inherited Gitleaks GitHub token rules so native scans emit Picket-owned IDs and metadata without duplicate findings. The native Sourcegraph rule replaces the inherited broad Sourcegraph rule so native scans do not report arbitrary 40-hex commit IDs as access tokens.

`--rule-pack picket-strict` adds broader medium-confidence rules for semicolon-delimited connection-string passwords, literal password assignments, string literals passed to decode or decrypt helpers in credential assignments, HTTP Basic authorization values, and Azure SAS signatures. `--rule-pack picket-experimental` adds low-confidence opaque bearer-token and session-cookie detectors under active tuning. Repeat `--rule-pack` to add both. These packs are opt-in and do not change the native default or strict Gitleaks compatibility behavior. Compatibility commands require `--profile picket` before accepting either pack.

Native `.cs` scans evaluate deterministic C# string-literal concatenations before matching, so literal-only `string.Concat(...)` calls and binary `+` literal chains can produce findings with `csharp-string-concat` decode provenance. Picket-native `picket-*` rule packs do not inherit Gitleaks compatibility global allowlists; broad compatibility stopwords must not suppress native hosted-scanner parity findings.

Target-local and environment configs replace the embedded native default. Use `[extend] useDefault = true` in a custom config to add local rules over the Gitleaks compatibility default. Explicit `--rule-pack` selections layer over the resolved native config.

## Rule Shape

Supported rule fields:

- `id`: stable rule identifier.
- `description`: human-readable finding description.
- `regex`: content pattern. Empty is valid only when `path` is present.
- `path`: path pattern.
- `secretGroup`: capture group containing the secret. `0` means automatic first non-empty capture behavior.
- `entropy`: minimum Shannon entropy. `0` disables entropy filtering.
- `randomnessThreshold`: minimum native `p(random)` score from `0.0` through `1.0`. `0` disables score filtering. See [Randomness Scoring](randomness.md).
- `detector`: stable built-in structured detector name. The regex and keywords remain the candidate prefilter; the detector parses the selected input and returns exact evidence spans.
- `prefilter`: optional native source predicate. A result of `true` skips the source for a top-level predicate or skips the owning rule for a rule predicate.
- `filter`: optional native finding predicate. A result of `true` suppresses the candidate.
- `generic`: marks a catch-all rule that defers to more specific rules in native scans. Defaults to `true` when the rule ID contains `generic` and `false` otherwise. An extending rule keeps its base rule's setting unless it sets its own. Strict compatibility scans parse the key but decide generic precedence from the rule ID, as Gitleaks does. See [Duplicate Findings](#duplicate-findings).
- `keywords`: case-insensitive prefilter terms.
- `tags`: classification labels.
- `skipReport`: run supporting detection without reporting normal findings.
- `severity`: native report severity. Defaults to `critical`.
- `confidence`: native report confidence. Defaults to `high`.
- `rulePack`: native rule-pack identifier such as `gitleaks`, `picket-default`, or `picket-strict`.
- `provider`: owning provider or credential family.
- `documentationUrl`: rule documentation or remediation URL.
- `validation`: stable validation template identifiers supported by the rule. Identifiers name existing offline or live validators; they do not trigger network calls by themselves.
- `revocation`: stable revocation template identifiers supported by the rule. Identifiers name report/analyze templates; revocation is never automatic during scan.
- `deprecated`: `true` when the rule remains loadable but should not be used for new rule packs.
- `examples`: positive examples that must produce findings for this rule during rule QA.
- `negativeExamples`: negative examples that must not produce findings for this rule during rule QA.

Example:

```toml
[[rules]]
id = "sample-token"
description = "Sample token"
regex = '''token-[0-9]+'''
keywords = ["token"]
tags = ["example"]
severity = "high"
confidence = "medium"
rulePack = "picket-default"
provider = "example"
documentationUrl = "https://example.invalid/rules/sample-token"
examples = ["token-12345"]
negativeExamples = ["token-value"]
```

Randomness thresholds are native-only. A positive threshold suppresses a finding when its score is lower than the configured value; strict compatibility scans ignore the field. Keep the default of zero until reviewed positive and negative examples establish a safe threshold for that specific rule.

Built-in structured detector identifiers are:

- `codex-credentials`
- `docker-registry-credentials`
- `gcp-service-account-key`
- `jwk-private-key`
- `kubernetes-secret`
- `mcp-server-credentials`
- `npm-credentials`
- `obfuscated-credential`
- `password-assignment`
- `password-literal`

Structured detectors are native-only. JSON, YAML, and npmrc parse products are bounded and shared for one input so multiple rules do not repeatedly parse the same content. Unknown detector names fail config validation.

The `password-assignment` detector recognizes bounded `password` and `passwd`
assignments without restricting the value alphabet. The
`picket-generated-password` rule combines that explicit context with a reviewed
randomness threshold. This keeps generated values containing punctuation or
ordinary stopwords detectable without broadening the compatibility-derived
generic API-key rule. A key written inside a string literal is not read as an
assignment of the code after that literal. In program source, which includes
files with unrecognized extensions, an unquoted value outside a string literal
is an expression. When it starts with an identifier followed by a member
access (`.`, `?.`, `!.`, `->`, or `::` and another identifier), as in
`destPassword = chkSameUID_PWD.Checked ? ...`, it is code and is not reported.
The same dotted text is reported inside a literal, as in
`"Server=db;Password=Xk9.mQ2pLm4zR7;"`, and as an unquoted value in the
configuration files listed for `password-literal` below.

The detector reads an assigned value the way `password-literal` does. A string
prefix such as `@`, `r`, `b`, `rb`, `$`, or `f` before the opening quote is not
part of the value, and an interpolated literal whose text contains `{` is a
template and is not reported. In code, the value of a plain call such as
`SecretStr("...")` is its first literal argument, and the lookup and decode
calls that `password-literal` skips are not reported. In configuration files,
an unquoted value ends where a `password-literal` value ends, so
`DB_PASSWORD=Xk9mQ2pLm4zR7aBq,Wv3` reports `Xk9mQ2pLm4zR7aBq,Wv3` and
`db=0,password=Kq7xW2pLm9vB3nR8,host=redis` reports `Kq7xW2pLm9vB3nR8`.

The native `generic-api-key` rule keeps Gitleaks' value terminators: a value
ends at a quote, a backtick, whitespace, a semicolon, an escaped `\n` or `\r`,
or the end of the input. A value followed by `)` or `]`, as in
`keyData == Keys.NumPad0)` or a base64-decoded .NET type name such as
`ublicKeyToken=b77a5c561934e089]]`, is not reported. This matches Gitleaks.
A decoded C# concatenation is folded the way the compiler folds a constant
expression: `Key = ("..." + "...")` becomes `Key = ("...")`, one quoted literal
with the expression's own quotes and parentheses kept, and `string.Concat(...)`
becomes one quoted literal. A joined value therefore ends at its closing quote,
and the joined value is reported once, with or without parentheses, instead of
its first literal. Code after an unquoted value, such as `Keys.NumPad0)`, still
ends at `)` and is not reported.

The `password-literal` detector backs `picket-strict-generic-password`. It
finds literal values of five to 256 printable ASCII characters assigned to a
password key: keys ending in `password`, `passwd`, or `passphrase`, or in a
`pwd`, `pass`, or `pw` segment such as `SERVICE_PWD` or `smtpPass`. It reads:

- code assignments, typed declarations (`string`, `var`, `const`, Go, Python,
  TypeScript, Kotlin, and Visual Basic `As` forms), property initializers,
  named arguments, and object or dictionary members. A type annotation ends at
  a comma or `)` outside its `<...>` or `[...]` brackets, so
  `password: Dict[str, str] = "..."` is read while the next parameter's
  default in `def connect(password: str, charset = "utf8mb4")` is not;
- in code, a literal passed as the first argument to the assigned call, as in
  `client.Password = Crypto.ShiftStringOut("...")`, unless the call is a decode
  or decrypt helper (reported by `picket-strict-obfuscated-credential`) or a
  lookup whose name starts with `get`, `read`, `load`, `fetch`, `find`,
  `lookup`, `resolve`, `retrieve`, `query`, `prompt`, `input`, `ask`,
  `request`, or `require`, or is `env`, `environ`, `nameof`, or a localization
  call such as `T`, `_`, `tr`, or `gettext`;
- `key`/`value` attribute pairs such as `<add key="SmtpPassword" value="..."/>`,
  argument pairs such as `define('DB_PASSWORD', '...')`, and XML elements such
  as `<password>...</password>`;
- `#define` lines and SQL `PASSWORD '...'` clauses;
- unquoted values only in configuration files (`.env*`, `.ini`, `.conf`,
  `.properties`, `.yaml`, `.toml`, shell scripts, Dockerfiles, Makefiles, and
  similar), where an unquoted value is a literal rather than an identifier. The
  value ends at whitespace, `;`, a quote, `<`, an escaped `\n` or `\r`, or a
  comma followed by another `key=` pair, as in `db=0,password=...,host=...`.
  Inside a YAML or JSON flow collection, as in `{user: app, password: ...}`,
  a `,`, `]`, or `}` also ends it. Any other comma or bracket is part of the
  value.

The value must be a complete literal: comparisons (`==`), concatenation,
interpolation holes, other calls, member access, and variable or environment
references are not reported. A key written inside a string literal, as in
`"Password=" & txtPwd.Text` or `print("Password:", value)`, is not followed by
a value when the next quote closes that literal, and a value that starts or
ends with an operator next to whitespace, such as `" + pwd + "`, is code. In
configuration files, an unquoted value that starts with `,`, as in
`password=,pwd=`, means no value was assigned. Key names that describe a
password rather than hold one (for example `InvalidPassword`,
`ForgotPassword`, `ShowPassword`, or `PasswordLength`) are excluded, as are
values that echo the key name, placeholders and masks (`changeme`,
`<your-password>`, `&lt;your-password&gt;`, `{DbPassword}`, `********`),
sample passwords such as `P@ssw0rd123`, prose, paths, URLs, and AWS ARNs,
qualified names, environment-variable names, and protected or hashed values
such as Jasypt `ENC(...)`, Ansible Vault, bcrypt, and PBKDF2.

Words such as `password`, `secret`, `example`, `sample`, `test`, and `your`
make a value a placeholder only when every letter in it spells placeholder or
filler words, as in `your_password_here`, `MySecretPassword!`,
`plaintextpassword`, or `ExamplePass1`. `TopSecret#2025` is still reported
because `top` is not one of those words. Only plain spellings count: a
leetspeak value such as `s3cr3tP@ssw0rd` or `super$ecret` is a chosen
password and is reported, except for a single sample word followed by digits
or punctuation, such as `P@ssw0rd123`. ODBC quotes values with special characters in braces, so a braced
value such as `{Xk9#mQ2p}` is reported, while `{DbPassword}` and
`{config["pw"]}` are placeholders. Short passwords are often weak human-chosen
values, so this rule does not use a randomness threshold.

The `obfuscated-credential` detector backs
`picket-strict-obfuscated-credential`. It reports a string literal of four to
512 characters passed as the first argument to a decode, decrypt, deobfuscate,
unprotect, unscramble, base64-decode, `atob`, or unhex helper when the result
is assigned to a password, secret, token, credential, connection-string, or key
name, for example `client.Password = Obfuscator.Decode("...")`. The literal
can reach the helper through string and byte conversions such as
`Encoding.UTF8.GetBytes("...")`. Obfuscation or reversible encoding does not
protect a credential whose decoding key ships with the code. Calls whose
argument is a variable, a configuration lookup, or an identifier-like name are
not reported, including a lookup nested in a helper, such as
`Decrypt(LoadSetting("..."))`.

`picket-strict-connection-string-password` requires a connection-string
context on the same line: a `password` or `pwd` key preceded by a
semicolon-terminated key such as `Server`, `Data Source`, `User ID`,
`Database`, `Driver`, or `Provider`. Code statements that happen to assign two
variables, such as `user = string.Empty; password = options.Password;`, are
not connection strings and are not reported. A value in ODBC braces, as in
`Pwd={Xk9#mQ2p}`, is read to its closing brace, braces included. Values that
are templates, placeholders such as `{0}`, `{DbPassword}`, or
`your_password_here`, sample words, member access, or calls are allowlisted,
with the same placeholder-word test as `picket-strict-generic-password`, and a
literal `\n` or `\r` escape ends the value.

## Duplicate Findings

Strict compatibility scans drop duplicates the way Gitleaks does: a finding
from a rule whose ID contains `generic` is dropped when a rule whose ID does not
reports, on the same start line and commit, a secret that contains it.

Native scans report each secret once, from the most specific rule. They compare
where each secret starts and ends in the source, not the line its match starts
on, so a key pair whose match starts on the key ID line and a rule that reports
the secret key on the next line are compared by the secret key's own position.
Escaped `\n` and `\r\n` sequences and CRLF line endings count as newlines, so a JSON private key and a
detector that reports it decoded are the same secret. A finding decoded from
exactly the source text of another finding is the same secret, as when a
Kubernetes Secret detector decodes a base64 value that another rule reports as
written.

Rules rank from most to least specific:

1. rules that are not `generic` and use a structured `detector`, such as
   `picket-gcp-service-account-key` and `picket-aws-access-key-pair`;
2. other rules that are not `generic`, such as `atlassian-api-token`;
3. `generic` rules whose detector parses a document, such as
   `picket-kubernetes-secret`;
4. `generic` rules whose detector parses an assignment, such as
   `picket-strict-generic-password` and `picket-generated-password`;
5. other `generic` rules, such as `generic-api-key`.

A `generic` finding is dropped when a higher-ranked finding's secret contains
it at the same place. A finding from a rule that is not `generic` is dropped only
for the same secret, so a credential that contains a different token keeps both
findings. Of two equally ranked findings for the same secret, the copy as
written wins over a decoded copy; then the one whose match is inside the
other's wins, so `slack-user-token` beats `curl-auth-header` for the token in a
curl command; then the rule listed first. A rule that reports one secret more
than once, as written and through decoders, keeps the copy with the fewest
decode steps.

A connection-string password is therefore reported once, by
`picket-strict-connection-string-password`, and a password that
`generic-api-key` also matches is reported once, by the password rule.

`picket-generated-password` and `picket-strict-generic-password` have the same
rank, so neither drops a different secret from the other. They read an
assigned value the same way, as described for `password-assignment` and
`password-literal` above, so when both report a password they report the same
secret and the tie rules keep one finding. A comma that does not start another
`key=` pair is therefore part of one reported value rather than the end of a
second, shorter one.

Findings that share one location, such as many values decoded from one encoded
blob, are compared through an index of their secrets instead of pair by pair.
The index returns every finding that the pairwise comparison could drop or be
dropped by, so the result is the same.

The built-in packs mark these rules `generic`: `generic-api-key`,
`picket-generated-password`, `picket-kubernetes-secret`,
`picket-mcp-server-credential`, `picket-npm-auth-token`,
`picket-npm-basic-auth`, `picket-strict-generic-password`,
`picket-strict-obfuscated-credential`, `picket-experimental-bearer-token`, and
`picket-experimental-session-cookie`. Rules that recognize a credential's own
format, such as `picket-strict-connection-string-password`,
`picket-database-connection-url`, `picket-docker-registry-auth`, and
`picket-strict-basic-authorization`, are not `generic`.

## Contextual Predicates

`prefilter` and `filter` are Picket-native controls. Strict Gitleaks-compatible
commands parse and preserve these fields but never validate or evaluate them.
Use `picket rules check`, `picket rules test`, or a native scan to validate
predicate syntax.

A top-level `prefilter` runs once for each source before rule regexes run. A
rule `prefilter` runs before its owning rule. A top-level `filter` applies to
every candidate finding, while a rule `filter` applies only to candidates from
that rule. Filters run after finding metadata and optional randomness scoring
are available and before required-rule correlation. When both global and rule
filters exist, either one can suppress the candidate.

The expression grammar is deliberately closed:

- boolean operators: `!`, `&&`, and `||`
- grouping with parentheses
- equality operators: `==` and `!=`
- numeric operators: `<`, `<=`, `>`, and `>=`
- string operators: `contains`, `starts_with`, and `ends_with`
- Scout-backed regex search with `matches`; its right operand must be a string
  literal and is compiled once during rule validation
- finite numeric, boolean, single-quoted string, and double-quoted string
  literals

`!` binds before comparisons, comparisons bind before `&&`, and `&&` binds
before `||`. Boolean evaluation short-circuits. String comparisons and string
operators are ordinal and case-sensitive. For string-list fields, `contains`
tests exact list membership.

Prefilters can read:

| Field | Type | Value |
|---|---|---|
| `source.path` | string | Logical source path stored in findings |
| `source.symlink` | string | Symbolic-link display path, or an empty string |

Filters can read those source fields plus:

| Field | Type |
|---|---|
| `finding.rule_id` | string |
| `finding.description` | string |
| `finding.match` | string |
| `finding.secret` | string |
| `finding.line` | string |
| `finding.start_line` | number |
| `finding.end_line` | number |
| `finding.start_column` | number |
| `finding.end_column` | number |
| `finding.entropy` | number |
| `finding.randomness_score` | number |
| `finding.decode_depth` | number |
| `finding.is_decoded` | boolean |
| `finding.tags` | string list |
| `finding.decode_path` | string list |
| `finding.severity` | string |
| `finding.confidence` | string |
| `finding.rule_pack` | string |
| `finding.provider` | string |

Example:

```toml
prefilter = 'source.path starts_with "vendor/"'

[[rules]]
id = "sample-token"
description = "Sample token"
regex = '''token-[0-9]+'''
keywords = ["token"]
prefilter = 'source.path ends_with ".generated.cs"'
filter = '''
finding.provider == "example" &&
finding.secret matches "^token-0+$"
'''
```

Predicate compilation rejects expressions that exceed any of these limits:

| Resource | Limit |
|---|---:|
| Expression text | 4,096 UTF-8 bytes |
| Tokens | 256 |
| Parenthesis nesting | 16 |
| Compiled instructions | 512 |
| String literal | 1,024 UTF-8 bytes |
| Compiled regexes | 32 |

Evaluation uses a 64-value stack, accepts at most 65,536 characters from one
dynamic string, and examines at most 256 items from a string list. If source
or finding data exceeds an evaluation limit, the expression returns `false`.
This fail-open behavior prevents a resource-limit condition from hiding a
finding. Predicates have no field, operator, or function that can access the
filesystem, environment, network, reflection, or runtime code generation.

Predicate source participates in the compiled rule-set fingerprint.
Predicate-bearing rule sets use path-sensitive native cache addressing so a
result cannot be reused for another logical source path.

Supported validation template identifiers are:

- `offline:anthropic-oauth-token`
- `offline:aws-access-key-id`
- `offline:aws-access-key-pair`
- `offline:azure-storage-connection-string`
- `offline:buildkite-token`
- `offline:cast-ai-api-key`
- `offline:claude-code-session-url`
- `offline:codex-access-token`
- `offline:codex-refresh-token`
- `offline:database-connection-url`
- `offline:docker-hub-access-token`
- `offline:docker-registry-auth`
- `offline:gcp-api-key`
- `offline:gcp-service-account-key-json`
- `offline:github-app-token`
- `offline:github-classic-token`
- `offline:github-fine-grained-pat`
- `offline:groq-api-key`
- `offline:jwk-private-key`
- `offline:jwt`
- `offline:jwt-base64`
- `offline:kubernetes-secret`
- `offline:langsmith-api-key`
- `offline:mcp-server-credential`
- `offline:npm-auth-token`
- `offline:npm-basic-auth`
- `offline:nvidia-api-key`
- `offline:openai-admin-api-key`
- `offline:openai-legacy-api-key`
- `offline:openai-project-api-key`
- `offline:openai-service-account-api-key`
- `offline:openrouter-api-key`
- `offline:private-key-envelope`
- `offline:replicate-api-token`
- `offline:sourcegraph-access-token`
- `offline:tailscale-api-key`
- `offline:vercel-token`
- `offline:xai-api-key`
- `live:github-rest-user-v1`

Supported revocation template identifiers are:

- `revocation:aws-iam-access-key`
- `revocation:azure-storage-account-key`
- `revocation:gcp-api-key`
- `revocation:gcp-service-account-key`
- `revocation:github-credentials-api`

`picket rules check` rejects a template identifier when the current verifier or analyzer cannot honor it for that rule ID.

Cast AI API keys are organization-scoped and inherit their creator's permissions.
If a key is exposed, delete it in the Cast AI console, create a replacement, and
update each dependent workload. Prefer a dedicated service account with only the
permissions required by that workload.

## Allowlists

Global allowlists use `[[allowlists]]` or the deprecated `[allowlist]` form. Rule allowlists use `[[rules.allowlists]]` or the deprecated `[rules.allowlist]` form.

Supported allowlist fields:

- `description`
- `condition`: `or`, `and`, `||`, or `&&`
- `commits`
- `paths`
- `regexTarget`: `secret`, `match`, or `line`
- `regexes`
- `stopwords`
- `targetRules` for global allowlists only

Deprecated singular allowlist tables cannot be mixed with plural allowlist tables in the same scope.

The native default profile uses exact contextual allowlists for public
Supabase and Stripe publishable keys, Cargo checksums and revisions, and
complete Kubernetes external-secret template references. Cargo suppression
requires both the expected file path and checksum or revision syntax. It does
not ignore Cargo files as a class. Supabase secret keys and concrete
Kubernetes Secret values remain reportable.

## Required Rules

Required rules let a primary finding require nearby supporting findings.

```toml
[[rules]]
id = "primary"
description = "Primary"
regex = '''secret-[0-9]+'''

[[rules.required]]
id = "supporting"
withinLines = 3
withinColumns = 80
```

Native scans resolve required evidence after the original input and all enabled decoding passes have been scanned. A primary finding can therefore be satisfied by supporting evidence discovered through base64, hex, percent, Unicode, or other recursive decoding. Line and column proximity use positions remapped to the original source, and `withinColumns` applies only when both findings start on the same line.

Strict Gitleaks-compatible scans follow Gitleaks: a primary finding is satisfied only by evidence from the same decoding pass, required rules run on that pass even when their keywords are absent, and `withinColumns` compares start columns whatever the lines. See `docs/PARITY.md`, "Native Decoding And Composite Rules".

Supporting rules with `skipReport = true` participate in the composite match without producing their own top-level findings.

Every required rule ID must exist, and a rule must not require itself.

## Validation

`picket rules check` validates:

- TOML shape for the supported Gitleaks schema.
- duplicate rule IDs.
- missing regex/path combinations.
- invalid regexes and secret capture groups.
- empty keywords, tags, allowlist entries, and required-rule IDs.
- required-rule references.
- required positive and negative examples for Picket-native rules.
- keyword prefilters for Picket-native content rules.
- known built-in detector names and detector-compatible native rules.
- native predicate syntax, field availability, operand types, regexes, and
  resource limits.
- obvious Picket-native regex performance hazards such as unbounded `.*` or `.+` spans outside character classes.
- positive and negative examples without printing example contents in diagnostics.
- validation and revocation template identifiers supported by the current verifier/analyzer.

`picket rules test <rule-id> <input>` scans sample text with one selected rule using Picket-native config precedence by default. It accepts `--source` for target-local `.gitleaks.toml` discovery, `--path` for path-only rules and report location metadata, `--max-decode-depth`, `--max-target-megabytes`, `--ignore-gitleaks-allow`, `--redact[=n]`, and the native report formats `json`, `jsonl`, `csv`, `junit`, `html`, `gitlab`, `sarif`, and `toon`. Use `--` before `<input>` when the sample starts with `-`. The default output is Picket JSON with schema, rule metadata, stable fingerprints, hashes, decode provenance, and offline validation state. Use `--print-config` to emit the resolved selected rule config.

## Scout Regex

Picket compiles rule and allowlist patterns to Scout `ByteRegex`. Unsupported patterns fail at config load with the rule ID and pattern context. Structured detector rules still use `ByteRegex` and keywords as their candidate prefilter; only the selected native rule then runs its bounded structured detector. Picket must not silently fall back to a different regex engine in Native AOT builds.

Every pattern in the built-in rule packs (`gitleaks`, `picket-default`, `picket-strict`, and `picket-experimental`) is one Go's `regexp` package accepts, so each pack also loads in Gitleaks; a test checks every rule regex, rule path, and allowlist regex and path. Go rejects a counted repeat above 1000, and a counted repeat whose maximum times the maximums of the counted repeats inside it exceeds 1000. Built-in patterns therefore write such repeats out in forms that match exactly the same text: `x{8,1024}` becomes `x{8,1000}x{0,24}`, and a group such as `(?:pair){0,16}` whose pair holds a `{0,256}` value becomes sixteen nested optional pairs, `(?:pair(?:pair...)?)?`, the expansion Go's own simplifier gives a counted repeat.
