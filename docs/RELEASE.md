# Release Profiles

Picket publishes RID-specific Native AOT release archives and RID-specific Native AOT NuGet tool packages for the scanner CLI and the TUI companion. Always pass an explicit runtime identifier with `-r` so each archive artifact and RID tool package is tied to the target platform.

The top-level NuGet tool packages are pointer packages. The RID-specific packages carry the native executables, and the .NET CLI selects the matching package during `dotnet tool install`.

```powershell
dotnet publish src/Picket.Cli/Picket.Cli.csproj -p:PublishProfile=release-speed -r win-x64
dotnet publish src/Picket.Tui.Cli/Picket.Tui.Cli.csproj -p:PublishProfile=release-speed -r win-x64
dotnet publish src/Picket.Cli/Picket.Cli.csproj -p:PublishProfile=release-minsize -r linux-x64
dotnet publish src/Picket.Tui.Cli/Picket.Tui.Cli.csproj -p:PublishProfile=release-minsize -r linux-x64
dotnet publish src/Picket.Cli/Picket.Cli.csproj -p:PublishProfile=release-diagnostics -r osx-arm64
dotnet publish src/Picket.Tui.Cli/Picket.Tui.Cli.csproj -p:PublishProfile=release-diagnostics -r osx-arm64
```

## Profiles

| Profile | Purpose | Key settings |
| --- | --- | --- |
| `release-speed` | Default public CLI and TUI companion artifacts. | Native AOT, self-contained, single-file publish, speed optimization, no public debug-symbol output, diagnostics reduced. |
| `release-minsize` | Smallest supported artifact for package managers, containers, and constrained runners. | Native AOT, size optimization, no public debug-symbol output, stack traces off, EventSource and metrics off, resource-key exception messages. |
| `release-diagnostics` | Support artifact for bug reports and performance investigations. | Native AOT, speed optimization, symbols kept, debugger support, EventSource, metrics, stack traces, and HTTP activity propagation enabled. |

All profiles keep unsafe BinaryFormatter serialization, UTF-7, metadata update support, XML resolver networking by default, and HTTP/3 disabled. These switches are explicit so size and diagnostics tradeoffs are visible in review.

`release-speed` and `release-minsize` set `DebugSymbols=false`, `DebugType=none`, `NativeDebugSymbols=false`, and `CopyOutputSymbolsToPublishDirectory=false` for every RID. A post-publish target runs after the Native AOT symbol-copy target to remove residual compiler and reference symbol sidecars, and CI rejects the artifact if `.pdb`, `.dbg`, `.dwarf`, or `.dSYM` output remains. Current macOS RIDs also set `StripSymbols=false` until the .NET runtime pack includes the Apple Native AOT Swift module debug-info fix tracked by dotnet/runtime#123687 and dotnet/runtime#124336. That linker workaround avoids transient clang module-cache `.pcm` warnings without publishing debug sidecars. Use `release-diagnostics` when native debug information is needed.

Embeddable library packages publish `.snupkg` source-symbol packages. Framework-dependent tool pointer packages and RID-specific Native AOT tool packages set `IncludeSymbols=false` and do not publish symbol packages.

`framework-dev` refers to the normal framework-dependent `dotnet build` and `dotnet run` developer mode. It is not a `.pubxml` publish profile or a release artifact.

`release-minsize` must not change scanner findings, rule behavior, reports, validation states, or exit-code classification. It may reduce diagnostic richness only.

## NuGet Package Validation

Every CI run packs the public embeddable library packages after build and test:

- `Picket.Rules`
- `Picket.Engine`
- `Picket.Compat`
- `Picket.Report`
- `Picket.Security`

Every CI run also packs the Native AOT dotnet tool packages:

- `Picket`, with `ToolCommandName=picket`
- `Picket.Tui.Cli`, with `ToolCommandName=picket-tui`

Every solution project commits a NuGet `packages.lock.json`. The lock files pin resolved versions and package content hashes, including the `ZstdNet` package that supplies native zstandard libraries. CI, release, container, GitHub Action, and Azure Pipelines builds restore with `--locked-mode`, so dependency drift or a package payload mismatch fails before compilation.

The release workflow packs each tool twice: once as a top-level pointer package, and once per supported RID with `dotnet pack -r <RID>`. RID-specific packages are pushed to NuGet before the pointer packages so installs can resolve immediately.

Every public NuGet package, RID release archive, container image, MSI, and package-manager installation carries `LICENSE`, `README.md` where the format supports it, the package icon where applicable, and `THIRD-PARTY-NOTICES.txt`. The notices cover the embedded Gitleaks rule corpus, managed dependencies compiled into Native AOT binaries, Hex1b-transitive assets, Scout packages, and bundled zstandard runtimes.

The CI pack gate runs on Windows, Linux, and macOS so package metadata, root readme packaging, icon packaging, symbol packages, project-reference dependencies, tool manifests, and cross-platform MSBuild paths are validated before release automation consumes the same projects.

## Native AOT Publish Validation

Every CI run also publishes `picket` and `picket-tui` with `release-speed` for the runner's native RID, and the Linux jobs additionally validate the matching musl RID:

- `linux-x64` on `ubuntu-latest`
- `linux-arm64` on `ubuntu-24.04-arm`
- `linux-musl-x64` on `ubuntu-latest`
- `linux-musl-arm64` on `ubuntu-24.04-arm`
- `win-x64` on `windows-latest`
- `win-arm64` on `windows-11-arm`
- `osx-x64` on `macos-26-intel`
- `osx-arm64` on `macos-26`

This is the analyzer gate for Native AOT, trimming, single-file compatibility, and RID-specific publish behavior. A normal `dotnet build` is not enough evidence that the shipped executables can be produced.

## Native AOT Tail Calls

Linux and macOS x64 Native AOT builds pass `--codegenopt:FastTailCalls=0` to ILC through `Directory.Build.targets`, for both `picket` and `picket-tui`. This works around a .NET 10 Native AOT runtime bug that corrupts a thread's stack. It is tracked as [dotnet/runtime#135912](https://github.com/dotnet/runtime/issues/135912) and present in every 10.0 release through 10.0.16:

- A method that calls itself in tail position can compile to an epilog that ends in a jump to its own entry (`pop ...; jmp <own entry>`).
- When a garbage collection suspends a thread inside such an epilog, `UnixNativeCodeManager::TrailingEpilogueInstructionsCount` does not recognize the jump as the end of an epilog.
- Return-address hijacking then applies the method body's unwind information to a partly dismantled frame. It writes its hijack address into a slot of the caller's frame and later restores the saved value over whatever occupies that slot by then.

The resulting failures are intermittent and appear far from the cause:

- `Process terminated` or access-violation exits
- glibc `stack smashing detected` aborts
- `NullReferenceException` in unrelated code
- floating-point traps from a corrupted MXCSR register

Before the workaround, the linux-x64 `picket` executable had 37 such jumps in 23 methods. They include Scout's regex engines and .NET regex, string, and file I/O code. With fast tail calls disabled the JIT emits a call and a return instead, so the executable has none. JIT builds and Windows and Arm64 Native AOT builds are not affected: the Windows unwinder treats a jump to the method's own entry as an epilog, and Arm64 epilog detection does not depend on branch targets. Those targets keep fast tail calls.

The fix is [dotnet/runtime#135990](https://github.com/dotnet/runtime/pull/135990) on `main` and [dotnet/runtime#139051](https://github.com/dotnet/runtime/pull/139051) in `release/11.0`. No released runtime contains it yet:

- `release/10.0` does not have it. [dotnet/runtime#139710](https://github.com/dotnet/runtime/issues/139710) asks for it to be ported to .NET 10.
- .NET 11.0.1 does not have it either. #139051 merged after 11.0.1, and the 11.0.1 source still has the old check, so moving Picket to 11.0.1 would not let it drop the option.

The option stays until Picket builds on a runtime release that contains the fix. Then remove it, together with its CI check and convention test.

Measured on a 24-vCPU Linux host with 12 busy loops and 6 concurrent `picket scan` runs over the same repository in each round, 120 scans per build over the same 60 rounds:

| Build | Failed scans |
| --- | --- |
| Native AOT without the option | 4 of 120: 3 segmentation faults, 1 `NullReferenceException` in a Scout regex enumerator |
| Native AOT with the option | 0 of 120 |
| JIT | 0 of 120 |

Scanner findings are byte-identical with and without the option. On a quiet machine, scans take 0.5 to 1 percent longer and the executable is 12 KB smaller. Every Native AOT publish checks its ILC response files and fails when a Linux or macOS x64 build lacks the option or any other build has it. The CI and release workflows check their glibc, macOS, and Windows builds, and `scripts/Publish-LinuxMusl.cs` checks the musl builds in both.

ILC is a Native AOT program too, so it can hit the same bug while it compiles Picket, and Picket's option does not change how ILC itself was compiled. The linux-x64 ILC in 10.0.16 has 9 epilogs that end in a jump to the method's own entry. A build that runs ILC on Linux x64 or an Intel Mac can therefore fail now and then. That includes the `linux-x64`, `linux-musl-x64`, and `osx-x64` CI and release jobs, and a `Dockerfile` build on an x64 host. If ILC crashes in such a build, check the log before rerunning it: a `NullReferenceException` or an access violation inside ILC itself points to this bug, not to the change being built. A compile error that ILC reports is a real failure.

## Native AOT Size Validation

CI generates an ILC `.mstat` sidecar for the `release-speed` Picket CLI and runs the Dotsider size-check integration against the published executable. The GitHub workflow checks every native RID in its build matrix through Dotsider's moving `v0` action tag and uploads separate JSON and Markdown reports for each RID. The root Azure Pipelines workflow checks its `win-x64` Native AOT build with the `DotsiderSizeCheck@1` Marketplace task.

Both integrations pin the downloaded Dotsider CLI to `v0.25.1`. GitHub enforces absolute caps of 25 MB for Linux and Windows and 40 MB for macOS; Azure enforces 25 MB for its Windows x64 build. The separate macOS cap accounts for the release profile's intentional `StripSymbols=false` workaround while still making a material increase fail CI.

Dotsider manages a separate verified baseline for each workflow job, logical target, and RID. Successful `main` builds retain the executable and `.mstat` sidecar; pull requests compare with the newest compatible successful `main` build without project-specific artifact queries. Each integration supplies a stable baseline key so temporary runner paths cannot split one RID's history across separate baselines. When no retained baseline exists, Dotsider enforces the absolute cap, names growth limits as deferred, and establishes the baseline after the next successful `main` build. Pull-request artifacts and the current build are never eligible as their own baseline. These baseline sidecars exist only as CI artifacts and are not added to release archives.

The Linux jobs install `musl-tools`, build the decompression-only zstandard 1.5.7 runtime from its SHA-256-pinned upstream archive, and pass it to `scripts/Publish-LinuxMusl.cs`. The pinned archive hash matches Meta's published [`zstd-1.5.7.tar.gz.sha256`](https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz.sha256) release asset. The publish app builds both executables and RID-specific tool packages in a digest-pinned Alpine AOT SDK image and rejects an executable unless its ELF interpreter is musl. `Picket.Cli` also fails when `PICKET_ZSTANDARD_MUSL_LIBRARY` does not identify the verified runtime, preventing NuGet's generic Linux asset fallback from placing a glibc library in Alpine artifacts. CI and release jobs then run the published scanner against a generated zstandard-compressed fixture in a digest-pinned .NET runtime-deps Alpine container, so a mislabeled executable, missing library, unloadable runtime, or nonfunctional decompressor fails before packaging.

For a manual musl publish on Linux:

```bash
dotnet run --file ./scripts/Build-ZstandardMusl.cs -- -OutputDirectory ./artifacts/zstd-musl
dotnet run --file ./scripts/Publish-LinuxMusl.cs -- -RuntimeIdentifier linux-musl-x64 -OutputDirectory ./artifacts/picket-linux-musl-x64 -ZstandardLibrary ./artifacts/zstd-musl/libzstd.so
```

## Container Image

The repository root `Dockerfile` builds a local Linux image from source using the same `release-speed` Native AOT profile as the release archives. Release jobs do not rebuild scanner code inside Docker. They extract the already tested `linux-x64` and `linux-arm64` release archives and build each image from `packaging/container/Dockerfile` on a native runner. The image includes:

- `picket` as the entrypoint,
- `picket-tui` beside it for `picket tui`,
- `git` for Gitleaks-compatible `picket git` history scans,
- CA certificates for source-host, object-store, and live-verification HTTPS calls,
- Git system configuration that trusts `/work` for mounted repository scans,
- a non-root default user from the .NET runtime-deps image.

Build locally for the current machine with:

```powershell
docker build -t picket:dev .
docker run --rm -v ${PWD}:/work picket:dev scan . --report-format jsonl --redact=100
```

On Windows, run the WSL container CLI example from PowerShell:

```powershell
wslc image build -t picket:dev .
wslc run --rm -v ${PWD}:/work picket:dev scan . --report-format jsonl --redact=100
wslc run --rm -v ${PWD}:/work picket:dev git . --report-format json --redact=100
```

For release tags, `.github/workflows/release.yml` validates and publishes `linux/amd64` on an x64 runner and `linux/arm64` on an Arm64 runner, then creates the multi-architecture manifest without emulation. The published tags are:

- `ghcr.io/willibrandon/picket:<release-tag>`, for example `v0.3.0`,
- `ghcr.io/willibrandon/picket:<semver>`, for example `0.3.0`,
- `ghcr.io/willibrandon/picket:latest` for non-prerelease versions only.

Each architecture image carries BuildKit SBOM and provenance attestations. The immutable version manifests are published only after the GitHub Release exists, and `latest` advances only after both the versioned container and NuGet publication succeed. The image is a scanner distribution surface; it does not change command defaults, compatibility behavior, reports, validation policy, or telemetry policy.

## Package Manager Manifests

Release automation generates package-manager submission files from the actual release archive names and SHA-256 checksums:

- `homebrew/picket.rb` for a Homebrew tap.
- `scoop/picket.json` for a Scoop bucket.
- `winget/willibrandon.picket/<version>/` for WinGet package submission.

The generated files are packaged as `picket-<tag>-package-manager-manifests.zip` and uploaded to the GitHub Release with its own `.sha256` sidecar. The final aggregate `checksums.txt` includes the manifest bundle.

Generate the same files locally from a release checksum file with:

```powershell
dotnet run --file ./scripts/Generate-PackageManagerManifests.cs -- -ReleaseTag v0.3.0 -ChecksumsPath dist/checksums.txt -OutputDirectory artifacts/package-managers -Clean
```

The manifests install the Native AOT `picket` and `picket-tui` executables from the RID archives. Homebrew keeps the complete archive payload under `libexec` and writes command wrappers so the bundled zstandard library remains beside both executables. Scoop and WinGet retain the complete portable ZIP payload.

Windows portable archives contain only the supported `picket.exe` and `picket-tui.exe` entry points. CI and release jobs reject unexpected executables and invoke `picket-tui` without arguments under redirected input and output, matching WinGet's post-install executable validation. In an interactive terminal, the same no-argument command opens the scan workspace.

For stable tags, the release workflow validates and commits `Formula/picket.rb` to `willibrandon/homebrew-tap`, commits `bucket/picket.json` to `willibrandon/scoop-bucket`, and updates both repository catalogs. It also validates the WinGet manifest set, pushes it to `willibrandon/winget-pkgs`, and opens or reuses a pull request against `microsoft/winget-pkgs`. Prerelease tags publish the manifest bundle with the GitHub Release but do not update package repositories.

## Windows MSI Installers

Release automation builds MSI installers for stable `win-x64` and `win-arm64` releases from the same Windows release ZIP payloads. The WiX source lives at `packaging/msi/Picket.wxs`; it installs `picket.exe`, `picket-tui.exe`, `libzstd.dll`, `LICENSE`, and `THIRD-PARTY-NOTICES.txt` under `Program Files\Picket` and adds that install folder to the machine PATH.

The MSI artifacts are named:

- `picket-<tag>-win-x64.msi`
- `picket-<tag>-win-arm64.msi`

Each MSI is built, installed, and tested on a matching Windows runner architecture. The test installs into a temporary directory, exercises a zstandard scan through the installed executable, verifies the full payload, and uninstalls it before release assembly. Each artifact then receives a `.sha256` sidecar and a GitHub artifact attestation. Prerelease tags skip MSI artifacts because Windows Installer `ProductVersion` does not support SemVer prerelease labels. MSI packaging does not rebuild scanner code and does not change CLI defaults, report behavior, validation policy, or telemetry policy.

## Azure DevOps VSIX Validation

CI installs the locked Azure DevOps packaging dependencies without lifecycle scripts, fails on any npm advisory, and packages the Marketplace scaffold on Ubuntu with `tfx-cli` and `azure-devops/vss-extension.json`. This validates the extension manifest, `PicketScan@1` task metadata, included files, and VSIX layout before release automation consumes the same wrapper.

Release automation also packages stable-tag VSIX artifacts with the release version applied to the extension manifest:

- `picket-<tag>-azure-devops.vsix`

The VSIX receives a `.sha256` sidecar and a GitHub artifact attestation before the GitHub Release is created or updated. Prerelease tags skip VSIX artifacts because Azure DevOps extension manifest versions do not support SemVer prerelease labels.

For a stable tag, the Release workflow automatically revalidates the VSIX checksum, identity, required package contents, and artifact attestation before publishing it with `AZURE_DEVOPS_MARKETPLACE_PAT`. After Azure DevOps publication succeeds, the workflow advances the GitHub Action `vMAJOR` tag to the immutable release commit and verifies that GitHub Marketplace exposes the exact immutable release tag. GitHub requires the repository owner to publish the Action release through the release page before that verification can pass. Reruns detect an already-published Azure DevOps extension version and continue without attempting to overwrite it. See `docs/MARKETPLACES.md` for release ordering, visibility, and rollback behavior.

## Documentation Validation

The docs workflow builds the static site, verifies generated docs are current, and checks local documentation links and fragments under the GitHub Pages `/picket/` base path. External links are left to source review so the offline docs build stays deterministic.

## CI Picket Scan Validation

CI runs the local composite action against the repository root on Windows, Linux, and macOS with cache, annotations, and SARIF upload disabled. The scan step keeps the Action summary enabled, uses `fail-on: never` for the repository's intentional test fixtures, and asserts that the action reports at least one finding and writes both `picket.sarif` and `picket.jsonl`. The Linux x64 job also builds and exports a real Docker image, scans the archive through the local Action, and verifies reports, in-image provenance, and full redaction.

The self-hosted Windows Azure Pipeline runs for pull requests targeting `main` and pushes to `main`, so successful target-branch builds remain available as current performance baselines. It keeps its Marketplace-installed workspace smoke test and invokes the checked-out Azure task handler separately for pre-release input coverage. It builds and exports a real Docker image, scans the archive with the locally published Picket CLI, and verifies findings, SARIF and JSONL output, in-image provenance, and full redaction. This avoids depending on an unpublished Marketplace task version while testing the exact handler committed in the source tree. The checked-out-handler step assigns task-style `INPUT_*` variables inside PowerShell because Azure Pipelines filters user-defined variables that begin with the reserved `input` prefix; installed tasks receive the same variable names from the Azure task host. See Microsoft's [variable naming restrictions](https://learn.microsoft.com/azure/devops/pipelines/process/variables#variable-naming-restrictions).

## Runtime Identifiers

Use the target RID in the publish command. Common release RIDs are:

| Platform | RID |
| --- | --- |
| Windows x64 | `win-x64` |
| Windows Arm64 | `win-arm64` |
| Linux x64 | `linux-x64` |
| Linux Arm64 | `linux-arm64` |
| Linux musl x64 | `linux-musl-x64` |
| Linux musl Arm64 | `linux-musl-arm64` |
| macOS x64 | `osx-x64` |
| macOS Arm64 | `osx-arm64` |

Release automation publishes, checksums, attests, and archives each RID separately. The `picket` and `picket-tui` binaries are staged into the same RID archive so `picket tui` can discover the companion beside the scanner.

## Release Workflow

Tags that match `v*.*.*` run `.github/workflows/release.yml`. The workflow can also be run manually for an existing tag.

The workflow validates the source tree and runs the local GitHub Action smoke test. It builds `release-speed` Native AOT binary archives for `linux-x64`, `linux-arm64`, `linux-musl-x64`, `linux-musl-arm64`, `win-x64`, `win-arm64`, `osx-x64`, and `osx-arm64`; builds and installs Windows MSI installers; packages the Azure DevOps VSIX; validates native container images; and packages the public NuGet libraries, top-level tool pointer packages, and RID-specific Native AOT tool packages.

The release assembly generates Homebrew, Scoop, and WinGet manifests from release checksums, writes per-asset `.sha256` files, writes an aggregate `checksums.txt`, and creates or updates the GitHub Release for the tag. It also writes `release-artifacts.json`, a deterministic inventory of final payload names, exact byte counts, and SHA-256 digests. Checksum sidecars and `checksums.txt` are excluded from that payload-size inventory; the inventory itself is included in `checksums.txt`, attested separately, and published with the release. Only after that immutable release exists does the workflow publish `.nupkg` and `.snupkg` files to NuGet.org and per-architecture GHCR images. Stable releases then update the Homebrew tap and Scoop bucket, submit the WinGet manifest, publish the Azure DevOps extension, advance the GitHub Action major tag, and verify the Marketplace listing. The versioned container manifest follows its architecture images; the mutable `latest` tag waits for both NuGet and container publication.

GitHub's supported Marketplace publication control is available only on the release page. For each stable Action release, edit `https://github.com/willibrandon/picket/releases/edit/<tag>`, select **Publish this Action to the GitHub Marketplace**, choose **Security** and **Code quality**, and publish the update with two-factor authentication. The release workflow's final verifier fails until `https://github.com/marketplace/actions/picket-secret-scanner` reports that exact tag.

Release provenance uses GitHub artifact attestations through `actions/attest@v4.2.0`. GitHub's current guidance for binary provenance requires `id-token: write`, `contents: read`, `attestations: write`, and a step that attests the built artifact. Consumers can verify a downloaded artifact with:

```powershell
gh attestation verify <artifact-path> -R willibrandon/picket
```

Artifact attestations prove repository and workflow provenance but are not Authenticode signatures or Apple notarization. Windows executables and MSIs are currently unsigned, and macOS executables are currently unnotarized, so operating-system reputation checks can still warn on first use. Code signing and notarization require dedicated signing identities and remain a release-channel enhancement; the workflow does not suppress or bypass platform security checks.

The release tag is the source of truth for package versions. Release jobs strip a leading `v` from tags such as `v0.3.0`, pass the resulting SemVer value to `Version` and `PackageVersion`, and publish package and symbol files with `--skip-duplicate`. NuGet publication uses nuget.org trusted publishing: the `publish-nuget` job runs in the `release` environment with `id-token: write`, and `NuGet/login` exchanges its OIDC token for an API key that expires after an hour. The nuget.org policy names owner `willibrandon`, repository `picket`, workflow `release.yml`, environment `release`, and packages `Picket*`; the `NUGET_USER` secret holds the nuget.org account name. No long-lived NuGet API key is stored.
