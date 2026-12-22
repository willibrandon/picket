# Scripts

Picket repository utilities are .NET file-based apps. They require the .NET 10
SDK selected by the repository `global.json`.

The implementation follows the Microsoft file-based app guidance:

https://learn.microsoft.com/en-us/dotnet/core/sdk/file-based-apps

Run a utility with:

```powershell
dotnet run --file ./scripts/Capture-UpstreamPins.cs -- -AllowMissing
```

For automation or repeated invocations, build first and run without rebuilding:

```powershell
dotnet build ./scripts/Capture-UpstreamPins.cs --nologo --verbosity quiet
dotnet run --file ./scripts/Capture-UpstreamPins.cs --no-build -- -AllowMissing
```

The build-first pattern avoids file-based app cache contention when multiple
processes might run the same utility at the same time.

If the SDK cache gets stale or contested, clear all file-based app cache output:

```powershell
dotnet clean file-based-apps
```

To force a clean build for one utility:

```powershell
dotnet clean ./scripts/Capture-UpstreamPins.cs
dotnet build ./scripts/Capture-UpstreamPins.cs
```

The executable utilities have a Unix shebang:

```text
#!/usr/bin/env -S dotnet --
```

The repository uses LF line endings through `.gitattributes`, which is required
for direct Unix execution. On Unix-like systems, executable files can also be run
directly after checkout when the executable bit is present:

```bash
./scripts/Capture-UpstreamPins.cs -AllowMissing
```

Keep file-based apps under `scripts/`, outside project directories. The local
`scripts/Directory.Build.props` intentionally isolates utility app settings from
package metadata and project settings used by the shipped Picket projects.

Repository tests build every executable utility app with `dotnet build` and run
stable fake-input coverage for the GitHub oracle capture and comparison apps
and the scanner performance harness. When adding a utility, keep its top-level
launcher thin and put behavior in a documented app class so XML documentation
and convention tests cover helpers.

Current utilities:

| App | Purpose |
| --- | --- |
| `Benchmark-BpeRandomness.cs` | Benchmark the existing randomness scorer against the evaluated Cl100k token-density and token-rank candidate. |
| `Build-ZstandardMusl.cs` | Build the pinned decompression-only zstandard runtime used by musl release artifacts. |
| `Calibrate-RandomnessModel.cs` | Reproduce and verify the native randomness model coefficients and holdout metrics. |
| `Evaluate-BpeRandomness.cs` | Reproduce and verify the reviewed BPE randomness evaluation without adding tokenizer packages to shipped projects. |
| `Evaluate-RandomnessShapes.cs` | Measure how the native randomness model scores generated token shapes and structured values, and optionally compare native `generic-api-key` findings with a Gitleaks binary. |
| `Capture-UpstreamPins.cs` | Refresh or print upstream reference clone pins. |
| `Capture-GitleaksOracle.cs` | Capture pinned Gitleaks oracle reports. |
| `Capture-CompatibilityOracle.cs` | Capture side-by-side Gitleaks/Picket oracle bundles. |
| `Capture-GitleaksCliErrorOracle.cs` | Capture pinned Gitleaks stdout, stderr, and exit codes for strict command-line and config error cases. |
| `Promote-CompatibilityOracle.cs` | Normalize reviewed oracle captures into committed fixtures. |
| `Capture-GitHubSecretScanningOracle.cs` | Capture sanitized hosted GitHub secret-scanning alert metadata. |
| `Compare-GitHubSecretScanningOracle.cs` | Compare hosted alert metadata to a Picket JSONL report. |
| `Measure-ScannerPerformance.cs` | Measure direct scanner processes from a reproducible scenario manifest, compare canonical finding sets, and capture bounded diagnostic counters. |
| `Publish-LinuxMusl.cs` | Publish and optionally pack Linux musl Native AOT tools inside the pinned Alpine AOT SDK toolchain. |
| `Generate-PackageManagerManifests.cs` | Generate Homebrew, Scoop, and WinGet manifests from release checksums. |
| `Generate-ReleaseArtifactManifest.cs` | Generate deterministic byte-size and SHA-256 metadata for final release payload assets. |
| `Validate-MarketplaceRelease.cs` | Verify a stable release VSIX, checksum sidecar, package structure, identity, task metadata, and icon dimensions before Marketplace promotion. |

Do not store secrets in utility arguments, logs, or committed fixtures. Oracle
capture output remains under ignored `artifacts/` paths until it has been
reviewed and normalized. Performance reports are deleted after measurement by
default. `Measure-ScannerPerformance.cs -KeepWork` retains those reports for
debugging and must be used only with a trusted, access-controlled artifact path.
