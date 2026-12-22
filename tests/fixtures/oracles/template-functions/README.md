# Template Function Oracle

`cases.tsv` holds report templates and the output Gitleaks 8.30.1 produces for
them. Each line has three tab-separated fields, each hex-encoded so templates
and outputs that are not valid UTF-8 survive unchanged:

1. The template text.
2. The bytes the template wrote before it stopped.
3. Empty when the template ran to the end, `P` and the parse error, or `E` and
   the execution error, without Gitleaks' `failed to write report` wrapper.

The data is `findings.json`, turned into `[]report.Finding` the way Gitleaks
builds it, with tags shared between findings of the same rule and the
`decoded:` tags kept per finding.

The cases were captured with a Go 1.24.11 harness linked against Gitleaks
`4c232b5014f7618360bd992b4c489cb055881c6b` (`report.Finding`) and
`github.com/Masterminds/sprig/v3` v3.3.0. The harness parses each template
with `template.New("custom").Funcs(funcMap)`, using `sprig.TxtFuncMap()`
without `env`, `expandenv` and `getHostByName` as `report/template.go` does.

The cases are a sample of about 18,700 generated templates: up to 40 per
leading identifier, picked so their outputs and errors differ. Only cases that
gave the same result in 30 runs were kept. Templates that depend on the
clock or on random values (`now`, `ago`, `rand*`, `uuidv4`, `shuffle`,
`bcrypt`, `htpasswd`, `genPrivateKey`, the certificate generators,
`encryptAES` and `randBytes`) were left out, as were `keys` and `values` of a
dict with more than one entry, which follow Go's random map order. The clock
and random functions are covered by tests that check the structure of their
output instead. Hand-written regression cases follow the sample at the end of
the file, such as calls to `semver`'s `UnmarshalJSON` method and complex
constants written as hex floats.

The cases were captured on Linux with `TZ` unset and `/etc/localtime` linked to
tzdata 2026b's `America/Los_Angeles`, so Go's `time.Local` is that zone, named
`Local`. The test assembly makes Picket's `time.Local` the same zone before any
test runs, so the date cases give the same result on every machine. On
Windows, Go's `filepath` follows Windows rules, so the test skips the `osBase`,
`osClean`, `osDir`, `osExt`, and `osIsAbs` cases there; `GoStringsTests`
covers both rule sets with cases captured from Go.

The findings use synthetic values; none is a real credential.

`harness/main.go` is the harness. To recheck the fixture against Gitleaks,
copy it to `cmd/tplh/main.go` in a Gitleaks clone at the commit above and run
it with Go 1.24 on the first column of `cases.tsv`, on Linux with `TZ` unset
and `/etc/localtime` linked to `America/Los_Angeles`; it writes the same file.
A named `TZ` such as `America/Los_Angeles` names the zone after it instead of
`Local`, which changes the one case that prints `.Location`.

```sh
cut -f1 cases.tsv | go run ./cmd/tplh findings.json > recaptured.tsv
cmp recaptured.tsv cases.tsv
```

The harness reads one hex-encoded template per line, so new cases can be
added the same way.
