using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Picket.Tests;

/// <summary>
/// Tests repository-level source conventions.
/// </summary>
[TestClass]
public sealed partial class RepositoryConventionTests
{
    private const string MacOsStripSymbolsCondition = "'$(RuntimeIdentifier)' == 'osx-arm64' or '$(RuntimeIdentifier)' == 'osx-x64'";
    private const string NonMacOsStripSymbolsCondition = "'$(RuntimeIdentifier)' != 'osx-arm64' and '$(RuntimeIdentifier)' != 'osx-x64'";

    private static readonly string[] s_fileBasedAppDirectories = ["scripts", ".github/actions"];
    private static readonly string[] s_portableTextRoots = ["AGENTS.md", "docs", "docs-site/src/content/docs", "scripts", ".github", "azure-devops", "src", "tests"];
    private static readonly string[] s_projectDocsSidebarItems =
    [
        "{ label: \"Picket Design\", slug: \"generated/design\" }",
        "{ label: \"Rule Authoring\", slug: \"generated/rules\" }",
        "{ label: \"Randomness Scoring\", slug: \"generated/randomness\" }",
        "{ label: \"Reports\", slug: \"generated/reports\" }",
        "{ label: \"Validation and Privacy\", slug: \"generated/validation\" }",
        "{ label: \"Native Scan Cache\", slug: \"generated/cache\" }",
        "{ label: \"Performance\", slug: \"generated/performance\" }",
        "{ label: \"Embedding Picket\", slug: \"generated/embedding\" }",
        "{ label: \"GitHub Action\", slug: \"generated/action\" }",
        "{ label: \"Azure DevOps\", slug: \"generated/azure-devops\" }",
        "{ label: \"GitHub\", slug: \"generated/github\" }",
        "{ label: \"GitLab\", slug: \"generated/gitlab\" }",
        "{ label: \"Hugging Face\", slug: \"generated/hugging-face\" }",
        "{ label: \"Gitea\", slug: \"generated/gitea\" }",
        "{ label: \"Bitbucket\", slug: \"generated/bitbucket\" }",
        "{ label: \"Object Stores\", slug: \"generated/object-stores\" }",
        "{ label: \"Container Images\", slug: \"generated/containers\" }",
        "{ label: \"Coding Agent Guards\", slug: \"generated/coding-agent-guards\" }",
        "{ label: \"Git Hooks\", slug: \"generated/hooks\" }",
        "{ label: \"Terminal UI\", slug: \"generated/tui\" }",
        "{ label: \"Marketplaces\", slug: \"generated/marketplaces\" }",
        "{ label: \"Release Profiles\", slug: \"generated/release\" }",
        "{ label: \"Picket Compatibility Ledger\", slug: \"generated/parity\" }",
        "{ label: \"Upstream Pins\", slug: \"generated/upstream\" }",
    ];
    private static readonly string[] s_apiSidebarItems =
    [
        "{ label: \"Picket.Compat API\", slug: \"api/picket-compat\" }",
        "{ label: \"Picket.Engine API\", slug: \"api/picket-engine\" }",
        "{ label: \"Picket.Report API\", slug: \"api/picket-report\" }",
        "{ label: \"Picket.Rules API\", slug: \"api/picket-rules\" }",
        "{ label: \"Picket.Security API\", slug: \"api/picket-security\" }",
    ];
    private static readonly string[] s_referenceSidebarItems =
    [
        "{ label: \"CLI Reference\", slug: \"reference/cli\" }",
        "{ label: \"Config Schema Reference\", slug: \"reference/config-schema\" }",
        "{ label: \"Rule Catalog\", slug: \"reference/rule-catalog\" }",
        "{ label: \"Report Schema Reference\", slug: \"reference/report-schemas\" }",
        "{ label: \"Validation and Analyze Reference\", slug: \"reference/validation-analyze\" }",
        "{ label: \"GitHub Action Reference\", slug: \"reference/github-action\" }",
        "{ label: \"Azure DevOps Task Reference\", slug: \"reference/azure-devops-task\" }",
        "{ label: \"Release Profile Reference\", slug: \"reference/release-profiles\" }",
    ];
    private static readonly string[] s_remoteSourceClientFiles =
    [
        "src/Picket.Sources/AzureDevOpsPackageSourceClient.cs",
        "src/Picket.Sources/AzureDevOpsSourceClient.cs",
        "src/Picket.Sources/BitbucketDataCenterSourceClient.cs",
        "src/Picket.Sources/BitbucketSourceClient.cs",
        "src/Picket.Sources/GcsSourceClient.cs",
        "src/Picket.Sources/GiteaSourceClient.cs",
        "src/Picket.Sources/GitHubSourceClient.cs",
        "src/Picket.Sources/GitLabSourceClient.cs",
        "src/Picket.Sources/HuggingFaceSourceClient.cs",
    ];
    private static readonly string[] s_remoteXmlSourceClientFiles =
    [
        "src/Picket.Sources/AzureBlobSourceClient.cs",
        "src/Picket.Sources/S3SourceClient.cs",
    ];
    private static readonly string[] s_sourceEndpointGuardWiringFiles =
    [
        "src/Picket.Cli/Program.AzureBlob.cs",
        "src/Picket.Cli/Program.AzureDevOps.cs",
        "src/Picket.Cli/Program.Bitbucket.cs",
        "src/Picket.Cli/Program.BitbucketDataCenter.cs",
        "src/Picket.Cli/Program.ContainerRegistry.cs",
        "src/Picket.Cli/Program.Gcs.cs",
        "src/Picket.Cli/Program.Gitea.cs",
        "src/Picket.Cli/Program.GitHub.cs",
        "src/Picket.Cli/Program.GitLab.cs",
        "src/Picket.Cli/Program.HuggingFace.cs",
        "src/Picket.Cli/Program.S3.cs",
    ];
    private static readonly SemaphoreSlim s_fileBasedAppBuildLock = new(1, 1);
    private static readonly Regex s_typeDeclarationPattern = CreateTypeDeclarationPattern();

    /// <summary>
    /// Gets or sets the MSTest context for the current test.
    /// </summary>
    public TestContext TestContext { get; set; } = null!;

    /// <summary>
    /// Verifies that each source file declares at most one explicit type.
    /// </summary>
    [TestMethod]
    public void SourceFilesDeclareAtMostOneExplicitType()
    {
        string root = FindRepositoryRoot();
        List<string> violations = [];

        foreach (string file in Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories))
        {
            if (!IsRepositorySourceFile(root, file))
            {
                continue;
            }

            int typeCount = s_typeDeclarationPattern.Count(File.ReadAllText(file));
            if (typeCount > 1)
            {
                violations.Add(Path.GetRelativePath(root, file));
            }
        }

        Assert.IsEmpty(violations);
    }

    /// <summary>
    /// Verifies that source files sort using directives as a single alphabetic block.
    /// </summary>
    [TestMethod]
    public void SourceFilesSortUsingsAlphabetically()
    {
        string root = FindRepositoryRoot();
        List<string> violations = [];

        foreach (string file in Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories))
        {
            if (!IsRepositoryCSharpFile(root, file))
            {
                continue;
            }

            string relative = Path.GetRelativePath(root, file);
            string[] lines = File.ReadAllLines(file);
            List<int> usingLineIndexes = [];
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("using ", StringComparison.Ordinal))
                {
                    usingLineIndexes.Add(i);
                }
            }

            if (usingLineIndexes.Count == 0)
            {
                continue;
            }

            int firstUsingLineIndex = usingLineIndexes[0];
            int lastUsingLineIndex = usingLineIndexes[^1];
            for (int i = firstUsingLineIndex; i <= lastUsingLineIndex; i++)
            {
                if (lines[i].Length == 0)
                {
                    violations.Add($"{relative}:{i + 1}: using directives must not be separated by blank lines");
                    continue;
                }

                if (!lines[i].StartsWith("using ", StringComparison.Ordinal))
                {
                    violations.Add($"{relative}:{i + 1}: using directives must be contiguous");
                }
            }

            string[] actual = [.. usingLineIndexes.Select(index => lines[index])];
            string[] expected = [.. actual.OrderBy(GetUsingSortKey, StringComparer.Ordinal)];
            if (!actual.SequenceEqual(expected))
            {
                violations.Add($"{relative}:{firstUsingLineIndex + 1}: using directives must be sorted alphabetically");
            }
        }

        Assert.IsEmpty(violations);
    }

    /// <summary>
    /// Verifies that public source does not retain user-facing placeholder implementation messages.
    /// </summary>
    [TestMethod]
    public void SourceFilesDoNotExposePlaceholderImplementationMessages()
    {
        string root = FindRepositoryRoot();
        List<string> violations = [];

        foreach (string file in Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories))
        {
            if (!IsRepositoryCSharpFile(root, file))
            {
                continue;
            }

            string text = File.ReadAllText(file);
            if (text.Contains("not implemented yet", StringComparison.OrdinalIgnoreCase))
            {
                violations.Add(Path.GetRelativePath(root, file));
            }

            if (text.Contains("not supported yet", StringComparison.OrdinalIgnoreCase))
            {
                violations.Add(Path.GetRelativePath(root, file));
            }
        }

        Assert.IsEmpty(violations);
    }

    /// <summary>
    /// Verifies that the GitHub Action metadata exposes the security scanner contract.
    /// </summary>
    [TestMethod]
    public void GitHubActionMetadataDocumentsSecurityContract()
    {
        string action = ReadRepositoryFile("action.yml");

        Assert.Contains("author: willibrandon", action);
        Assert.Contains("branding:", action);
        Assert.Contains("icon: shield", action);
        Assert.Contains("color: green", action);
        Assert.Contains("upload-sarif", action);
        Assert.Contains("fail-on", action);
        Assert.Contains("summary", action);
        Assert.Contains("results", action);
        Assert.Contains("only-verified", action);
        Assert.Contains("live-max-requests", action);
        Assert.Contains("live-max-requests-per-provider", action);
        Assert.Contains("annotations", action);
        Assert.Contains("annotation-limit", action);
        Assert.Contains("cache-mode", action);
        Assert.Contains("cache-path", action);
        Assert.Contains("rule-packs", action);
        Assert.Contains("redact", action);
        Assert.Contains("timeout", action);
        Assert.Contains("max-archive-depth", action);
        Assert.Contains("max-archive-entries", action);
        Assert.Contains("max-archive-megabytes", action);
        Assert.Contains("max-archive-ratio", action);
        Assert.Contains("actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0", action);
        Assert.Contains("actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0", action);
        Assert.Contains("github/codeql-action/upload-sarif@e4fba868fa4b1b91e1fdab776edc8cfbe6e9fb81 # v4.37.3", action);
        Assert.Contains("actions/setup-dotnet@a98b56852c35b8e3190ac28c8c2271da59106c68 # v6.0.0", action);
        Assert.Contains("run-picket.cs", action);
        Assert.Contains("dotnet build", action);
        Assert.Contains("dotnet run --file", action);
        Assert.Contains("--no-build", action);
    }

    /// <summary>
    /// Verifies that the GitHub Action helper emits stable outputs without requiring raw secret logs.
    /// </summary>
    [TestMethod]
    public void GitHubActionHelperDefinesStableOutputs()
    {
        string helper = ReadRepositoryFile(".github/actions/run-picket.cs");
        string failurePolicy = ReadRepositoryFile(".github/actions/PicketActionFailurePolicy.cs");
        string readme = ReadRepositoryFile(".github/actions/README.md");

        Assert.Contains("GITHUB_OUTPUT", helper);
        Assert.Contains("GITHUB_STEP_SUMMARY", helper);
        Assert.Contains("picket.sarif", helper);
        Assert.Contains("picket.jsonl", helper);
        Assert.Contains("--redact={redact}", helper);
        Assert.Contains("--cache-dir", helper);
        Assert.Contains("--cache-mode", helper);
        Assert.Contains("PICKET_CACHE_MODE", helper);
        Assert.Contains("PICKET_RULE_PACKS", helper);
        Assert.Contains("--rule-pack", helper);
        Assert.Contains("PICKET_SUMMARY", helper);
        Assert.Contains("summary must be true or false", helper);
        Assert.Contains("PICKET_RESULTS", helper);
        Assert.Contains("PICKET_ONLY_VERIFIED", helper);
        Assert.Contains("PICKET_LIVE_MAX_REQUESTS", helper);
        Assert.Contains("PICKET_LIVE_MAX_REQUESTS_PER_PROVIDER", helper);
        Assert.Contains("--results", helper);
        Assert.Contains("--only-verified", helper);
        Assert.Contains("--live-max-requests", helper);
        Assert.Contains("--live-max-requests-per-provider", helper);
        Assert.Contains("--max-target-megabytes", helper);
        Assert.Contains("--timeout", helper);
        Assert.Contains("--max-archive-depth", helper);
        Assert.Contains("--max-archive-entries", helper);
        Assert.Contains("--max-archive-megabytes", helper);
        Assert.Contains("--max-archive-ratio", helper);
        Assert.Contains("JsonNode.Parse", helper);
        Assert.Contains("::warning", helper);
        Assert.Contains("PICKET_ANNOTATIONS", helper);
        Assert.Contains("PICKET_ANNOTATION_LIMIT", helper);
        Assert.Contains("GetFindingBreakdownSummaryLines", helper);
        Assert.Contains("Findings by rule", helper);
        Assert.Contains("Findings by file", helper);
        Assert.Contains("ConvertToMarkdownCell", helper);
        Assert.DoesNotContain("finding.secret", helper);
        Assert.DoesNotContain("finding.match", helper);
        Assert.DoesNotContain("finding.line", helper);
        Assert.Contains("should-fail", helper);
        Assert.Contains("failure-code", helper);
        Assert.Contains("annotations", helper);
        Assert.Contains("#:include PicketActionFailurePolicy.cs", helper);
        Assert.Contains("scannerExitCode == 2", failurePolicy);
        Assert.Contains("findingCount == 0", failurePolicy);
        Assert.Contains("dotnet build", readme);
        Assert.Contains("dotnet run --file", readme);
        Assert.Contains("--no-build", readme);
        Assert.Contains("Directory.Build.props", readme);
        Assert.Contains("GITHUB_OUTPUT", readme);
        Assert.Contains("GITHUB_STEP_SUMMARY", readme);
        Assert.Contains("PicketActionFailurePolicy.cs", readme);
        Assert.Contains("must not print raw", readme);
    }

    /// <summary>
    /// Verifies that the GitHub Action documentation covers permissions, redaction, caching, outputs, and fail modes.
    /// </summary>
    [TestMethod]
    public void GitHubActionDocumentationCoversOperationalContract()
    {
        string documentation = ReadRepositoryFile("docs/ACTION.md");

        Assert.Contains("contents: read", documentation);
        Assert.Contains("security-events: write", documentation);
        Assert.Contains("fail-on: findings", documentation);
        Assert.Contains("fail-on: errors", documentation);
        Assert.Contains("fail-on: never", documentation);
        Assert.Contains("summary", documentation);
        Assert.Contains("only-verified", documentation);
        Assert.Contains("live-max-requests", documentation);
        Assert.Contains("live-max-requests-per-provider", documentation);
        Assert.Contains("results", documentation);
        Assert.Contains("annotation-limit", documentation);
        Assert.Contains("cache-mode", documentation);
        Assert.Contains("secret-hash-only", documentation);
        Assert.Contains("Annotations", documentation);
        Assert.Contains("redact: 0", documentation);
        Assert.Contains("upload-sarif", documentation);
        Assert.Contains("cache-path", documentation);
        Assert.Contains("timeout", documentation);
        Assert.Contains("max-archive-depth", documentation);
        Assert.Contains("max-archive-entries", documentation);
        Assert.Contains("max-archive-megabytes", documentation);
        Assert.Contains("max-archive-ratio", documentation);
        Assert.Contains("actions/cache/restore", documentation);
        Assert.Contains("actions/cache/save", documentation);
        Assert.Contains("picket.sarif", documentation);
        Assert.Contains("picket.jsonl", documentation);
        Assert.Contains("breakdowns by rule and by file", documentation);
        Assert.Contains("CI Matrix Scan", documentation);
        Assert.Contains("repository root on every CI runner", documentation);
    }

    /// <summary>
    /// Verifies that the GitHub Action exposes and forwards a native ignore-file path.
    /// </summary>
    [TestMethod]
    public void GitHubActionForwardsNativeIgnorePath()
    {
        string action = ReadRepositoryFile("action.yml");
        string helper = ReadRepositoryFile(".github/actions/run-picket.cs");
        string documentation = ReadRepositoryFile("docs/ACTION.md");

        Assert.Contains("  ignore-path:", action);
        Assert.Contains("PICKET_IGNORE_PATH: ${{ inputs.ignore-path }}", action);
        Assert.Contains("GetActionInput(\"PICKET_IGNORE_PATH\")", helper);
        Assert.Contains("AddOptionalPathOption(arguments, \"--ignore-path\", ignorePath);", helper);
        Assert.Contains("| `ignore-path` |", documentation);
    }

    /// <summary>
    /// Verifies that the GitHub Action exposes one validated container or filesystem source and forwards registry controls.
    /// </summary>
    [TestMethod]
    public void GitHubActionContainerSourcesArePublicAndForwarded()
    {
        string action = ReadRepositoryFile("action.yml");
        string helper = ReadRepositoryFile(".github/actions/run-picket.cs");
        string sourceSelector = ReadRepositoryFile(".github/actions/PicketActionScanSource.cs");
        string documentation = ReadRepositoryFile("docs/ACTION.md");
        string workflow = ReadRepositoryFile(".github/workflows/ci.yml");

        Assert.Contains("default: \"\"", ReadActionInputBlock(action, "path"));
        foreach (string input in new[]
        {
            "docker-archive",
            "oci-archive",
            "registry-image",
            "registry-endpoint",
            "registry-auth-endpoint",
            "registry-token-env",
            "registry-username-env",
            "registry-password-env",
            "registry-platform",
            "registry-max-image-megabytes",
            "allow-non-public-source-endpoints",
            "allow-insecure-source-endpoints",
        })
        {
            Assert.Contains($"  {input}:", action);
            Assert.Contains($"| `{input}` |", documentation);
        }

        Assert.Contains("PICKET_DOCKER_ARCHIVE: ${{ inputs.docker-archive }}", action);
        Assert.Contains("PICKET_OCI_ARCHIVE: ${{ inputs.oci-archive }}", action);
        Assert.Contains("PICKET_REGISTRY_IMAGE: ${{ inputs.registry-image }}", action);
        Assert.Contains("PICKET_REGISTRY_TOKEN_ENV: ${{ inputs.registry-token-env }}", action);
        Assert.Contains("PICKET_REGISTRY_USERNAME_ENV: ${{ inputs.registry-username-env }}", action);
        Assert.Contains("PICKET_REGISTRY_PASSWORD_ENV: ${{ inputs.registry-password-env }}", action);
        Assert.Contains("PICKET_ALLOW_NON_PUBLIC_SOURCE_ENDPOINTS: ${{ inputs.allow-non-public-source-endpoints }}", action);
        Assert.Contains("PICKET_ALLOW_INSECURE_SOURCE_ENDPOINTS: ${{ inputs.allow-insecure-source-endpoints }}", action);
        Assert.Contains("#:include PicketActionScanSource.cs", helper);
        Assert.Contains("PicketActionScanSource.TryCreate", helper);
        Assert.Contains("scanSource.AppendArguments(arguments, ResolveWorkspacePath);", helper);
        Assert.Contains("path, docker-archive, oci-archive, and registry-image are mutually exclusive", sourceSelector);
        Assert.Contains("registry source options require registry-image", sourceSelector);
        Assert.Contains("--docker-archive", sourceSelector);
        Assert.Contains("--oci-archive", sourceSelector);
        Assert.Contains("--registry-image", sourceSelector);
        Assert.Contains("--registry-max-image-megabytes", sourceSelector);
        Assert.Contains("## Container Image Sources", documentation);
        Assert.Contains("docker save", documentation);
        Assert.Contains("registry-token-env: PICKET_REGISTRY_TOKEN", documentation);
        Assert.Contains("the credential value remains in the step environment", documentation);
        Assert.Contains("docker build --tag picket-action-fixture:ci $buildContext", workflow);
        Assert.Contains("docker-archive: ${{ runner.temp }}/picket-action-image.tar", workflow);
        Assert.Contains("Picket Docker archive report did not retain in-image provenance.", workflow);
        Assert.Contains("Picket Docker archive report contains an unredacted fixture secret.", workflow);
    }

    /// <summary>
    /// Verifies that Action documentation explains how custom configuration affects native defaults.
    /// </summary>
    [TestMethod]
    public void GitHubActionDocumentationExplainsCustomConfigReplacement()
    {
        string documentation = ReadRepositoryFile("docs/ACTION.md");
        string normalizedDocumentation = documentation.ToLowerInvariant();

        Assert.Contains("config-path", documentation);
        Assert.Contains("custom config", normalizedDocumentation);
        Assert.Contains("replaces", normalizedDocumentation);
        Assert.Contains("embedded native default", normalizedDocumentation);
        Assert.Contains("[extend]", documentation);
        Assert.Contains("useDefault = true", documentation);
        Assert.Contains("Gitleaks default rules", documentation);
    }

    /// <summary>
    /// Verifies that default Action artifacts live under the runner temporary directory instead of the scanned workspace.
    /// </summary>
    [TestMethod]
    public void GitHubActionDefaultsKeepArtifactsOutsideWorkspace()
    {
        string action = ReadRepositoryFile("action.yml");
        string helper = ReadRepositoryFile(".github/actions/run-picket.cs");
        string documentation = ReadRepositoryFile("docs/ACTION.md");

        string cachePathInput = ReadActionInputBlock(action, "cache-path");
        string reportDirectoryInput = ReadActionInputBlock(action, "report-directory");

        Assert.Contains("default: \"\"", cachePathInput);
        Assert.Contains("runner temporary directory", cachePathInput);
        Assert.Contains("default: \"\"", reportDirectoryInput);
        Assert.Contains("runner temporary directory", reportDirectoryInput);
        Assert.Contains("format('{0}/picket-cache', runner.temp)", action);
        Assert.Contains("ResolveGeneratedPath(GetActionInput(\"PICKET_CACHE_PATH\"), \"picket-cache\")", helper);
        Assert.Contains("ResolveGeneratedPath(GetActionInput(\"PICKET_REPORT_DIRECTORY\"), \"picket-results\")", helper);
        Assert.Contains("GetActionInput(\"RUNNER_TEMP\", Path.GetTempPath())", helper);
        Assert.DoesNotContain("default: .picket/cache", action);
        Assert.DoesNotContain("default: picket-results", action);
        Assert.Contains("reports are written beneath `runner.temp` rather than the checked-out workspace", documentation);
        Assert.Contains("default cache path is beneath `runner.temp`", documentation);
        Assert.DoesNotContain("| `cache-path` | `.picket/cache` |", documentation);
        Assert.DoesNotContain("| `report-directory` | `picket-results` |", documentation);
    }

    /// <summary>
    /// Verifies public readmes link directly to the GitHub and Azure DevOps Marketplace integrations.
    /// </summary>
    [TestMethod]
    public void PublicReadmesLinkCiMarketplaceIntegrations()
    {
        const string AzureMarketplaceUrl = "https://marketplace.visualstudio.com/items?itemName=willibrandon.picket";
        const string GitHubMarketplaceUrl = "https://github.com/marketplace/actions/picket-secret-scanner";

        string rootReadme = ReadRepositoryFile("README.md");
        string actionReadme = ReadRepositoryFile(".github/actions/README.md");
        string azureReadme = ReadRepositoryFile("azure-devops/README.md");
        string azureDocumentation = ReadRepositoryFile("docs/AZURE_DEVOPS.md");

        Assert.Contains(GitHubMarketplaceUrl, rootReadme);
        Assert.Contains(AzureMarketplaceUrl, rootReadme);
        Assert.Contains(GitHubMarketplaceUrl, actionReadme);
        Assert.Contains(AzureMarketplaceUrl, actionReadme);
        Assert.Contains(AzureMarketplaceUrl, azureReadme);
        Assert.Contains(AzureMarketplaceUrl, azureDocumentation);
    }

    /// <summary>
    /// Verifies that named Native AOT publish profiles match the release design contract.
    /// </summary>
    [TestMethod]
    public void CliPublishProfilesMatchReleaseContract()
    {
        XElement cliProject = ReadProjectFile("src/Picket.Cli/Picket.Cli.csproj");
        XElement tuiProject = ReadProjectFile("src/Picket.Tui/Picket.Tui.csproj");
        XElement tuiCliProject = ReadProjectFile("src/Picket.Tui.Cli/Picket.Tui.Cli.csproj");
        XElement speed = ReadPublishProfile("release-speed");
        XElement minSize = ReadPublishProfile("release-minsize");
        XElement diagnostics = ReadPublishProfile("release-diagnostics");
        XElement tuiSpeed = ReadPublishProfile("src/Picket.Tui.Cli", "release-speed");
        XElement tuiMinSize = ReadPublishProfile("src/Picket.Tui.Cli", "release-minsize");
        XElement tuiDiagnostics = ReadPublishProfile("src/Picket.Tui.Cli", "release-diagnostics");

        AssertProjectProperty(cliProject, "VerifyReferenceTrimCompatibility", "true");
        AssertProjectProperty(cliProject, "VerifyReferenceAotCompatibility", "true");
        AssertProjectProperty(cliProject, "TrimmerSingleWarn", "false");
        AssertProjectProperty(tuiProject, "IsAotCompatible", "true");
        AssertProjectProperty(tuiProject, "VerifyReferenceTrimCompatibility", "true");
        AssertProjectProperty(tuiProject, "VerifyReferenceAotCompatibility", "true");
        AssertProjectProperty(tuiCliProject, "PublishAot", "true");
        AssertProjectProperty(tuiCliProject, "IsAotCompatible", "true");
        AssertProjectProperty(tuiCliProject, "VerifyReferenceTrimCompatibility", "true");
        AssertProjectProperty(tuiCliProject, "VerifyReferenceAotCompatibility", "true");
        AssertCommonNativeAotProfile(speed);
        AssertCommonNativeAotProfile(minSize);
        AssertCommonNativeAotProfile(diagnostics);
        AssertCommonNativeAotProfile(tuiSpeed);
        AssertCommonNativeAotProfile(tuiMinSize);
        AssertCommonNativeAotProfile(tuiDiagnostics);
        AssertProfileProperty(speed, "OptimizationPreference", "Speed");
        AssertProfileStripSymbolsExceptMacOs(speed);
        AssertProfileDisablesPublicDebugSymbols(speed);
        AssertProfileProperty(speed, "DebuggerSupport", "false");
        AssertProfileProperty(minSize, "OptimizationPreference", "Size");
        AssertProfileStripSymbolsExceptMacOs(minSize);
        AssertProfileDisablesPublicDebugSymbols(minSize);
        AssertProfileProperty(minSize, "DebuggerSupport", "false");
        AssertProfileProperty(minSize, "EventSourceSupport", "false");
        AssertProfileProperty(minSize, "MetricsSupport", "false");
        AssertProfileProperty(minSize, "StackTraceSupport", "false");
        AssertProfileProperty(minSize, "UseSystemResourceKeys", "true");
        AssertProfileProperty(diagnostics, "OptimizationPreference", "Speed");
        AssertProfileProperty(diagnostics, "StripSymbols", "false");
        AssertProfileProperty(diagnostics, "DebuggerSupport", "true");
        AssertProfileProperty(diagnostics, "EventSourceSupport", "true");
        AssertProfileProperty(diagnostics, "MetricsSupport", "true");
        AssertProfileProperty(diagnostics, "StackTraceSupport", "true");
        AssertProfileProperty(tuiSpeed, "OptimizationPreference", "Speed");
        AssertProfileStripSymbolsExceptMacOs(tuiSpeed);
        AssertProfileDisablesPublicDebugSymbols(tuiSpeed);
        AssertProfileProperty(tuiSpeed, "DebuggerSupport", "false");
        AssertProfileProperty(tuiMinSize, "OptimizationPreference", "Size");
        AssertProfileStripSymbolsExceptMacOs(tuiMinSize);
        AssertProfileDisablesPublicDebugSymbols(tuiMinSize);
        AssertProfileProperty(tuiMinSize, "DebuggerSupport", "false");
        AssertProfileProperty(tuiMinSize, "EventSourceSupport", "false");
        AssertProfileProperty(tuiMinSize, "MetricsSupport", "false");
        AssertProfileProperty(tuiMinSize, "StackTraceSupport", "false");
        AssertProfileProperty(tuiMinSize, "UseSystemResourceKeys", "true");
        AssertProfileProperty(tuiDiagnostics, "OptimizationPreference", "Speed");
        AssertProfileProperty(tuiDiagnostics, "StripSymbols", "false");
        AssertProfileProperty(tuiDiagnostics, "DebuggerSupport", "true");
        AssertProfileProperty(tuiDiagnostics, "EventSourceSupport", "true");
        AssertProfileProperty(tuiDiagnostics, "MetricsSupport", "true");
        AssertProfileProperty(tuiDiagnostics, "StackTraceSupport", "true");
    }

    /// <summary>
    /// Verifies that narrow AOT metadata suppressions are documented, tracked, and covered by real publish gates.
    /// </summary>
    [TestMethod]
    public void AotMetadataSuppressionsAreTrackedAndPublishTested()
    {
        string cliProject = ReadRepositoryFile("src/Picket.Cli/Picket.Cli.csproj");
        string tuiProject = ReadRepositoryFile("src/Picket.Tui/Picket.Tui.csproj");
        string tuiCliProject = ReadRepositoryFile("src/Picket.Tui.Cli/Picket.Tui.Cli.csproj");
        string workflow = ReadRepositoryFile(".github/workflows/ci.yml");

        AssertAotMetadataSuppression(cliProject);
        AssertAotMetadataSuppression(tuiProject);
        AssertAotMetadataSuppression(tuiCliProject);

        Assert.Contains("dotnet publish src/Picket.Cli/Picket.Cli.csproj", workflow);
        Assert.Contains("dotnet publish src/Picket.Tui.Cli/Picket.Tui.Cli.csproj", workflow);
        Assert.Contains("PublishProfile=release-speed", workflow);
    }

    /// <summary>
    /// Verifies that Linux and macOS x64 Native AOT executables are compiled without fast tail calls, so no method ends
    /// in an epilog that jumps to its own entry; .NET 10 Native AOT GC suspension on those targets misreads such an
    /// epilog and hijacks the wrong stack slot. Windows and Arm64 targets keep fast tail calls.
    /// </summary>
    [TestMethod]
    public async Task NativeAotX64UnixPublishesDisableFastTailCalls()
    {
        const string Option = "--codegenopt:FastTailCalls=0";
        string[] projects = ["src/Picket.Cli/Picket.Cli.csproj", "src/Picket.Tui.Cli/Picket.Tui.Cli.csproj"];
        (string RuntimeIdentifier, bool Expected)[] targets =
        [
            ("linux-x64", true),
            ("linux-musl-x64", true),
            ("osx-x64", true),
            ("linux-arm64", false),
            ("win-x64", false),
        ];

        foreach (string project in projects)
        {
            foreach ((string runtimeIdentifier, bool expected) in targets)
            {
                using Process process = CreateDotNetProcess();
                process.StartInfo.ArgumentList.Add("msbuild");
                process.StartInfo.ArgumentList.Add(ResolveRepositoryPath(project));
                process.StartInfo.ArgumentList.Add("-nologo");
                process.StartInfo.ArgumentList.Add("-getProperty:PublishAot");
                process.StartInfo.ArgumentList.Add("-getItem:IlcArg");
                process.StartInfo.ArgumentList.Add(string.Concat("-p:RuntimeIdentifier=", runtimeIdentifier));
                Assert.IsTrue(process.Start(), "Could not start MSBuild evaluation.");
                (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(process, TestContext.CancellationToken).ConfigureAwait(false);
                Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));

                using JsonDocument evaluation = JsonDocument.Parse(stdout);
                string location = string.Concat(project, " (", runtimeIdentifier, ")");
                Assert.AreEqual("true", evaluation.RootElement.GetProperty("Properties").GetProperty("PublishAot").GetString(), location);
                string?[] ilcArguments = [.. evaluation.RootElement.GetProperty("Items").GetProperty("IlcArg").EnumerateArray()
                    .Select(static item => item.GetProperty("Identity").GetString())];
                Assert.AreEqual(expected, ilcArguments.Contains(Option), location);
            }
        }

        foreach (string workflowPath in new[] { ".github/workflows/ci.yml", ".github/workflows/release.yml" })
        {
            string workflow = ReadRepositoryFile(workflowPath);
            Assert.Contains("native/picket.ilc.rsp", workflow, workflowPath);
            Assert.Contains("native/picket-tui.ilc.rsp", workflow, workflowPath);
            Assert.Contains("'^(linux|osx)-x64$'", workflow, workflowPath);
            Assert.Contains(string.Concat("Contains('", Option, "')"), workflow, workflowPath);
        }

        string muslPublish = ReadRepositoryFile("scripts/Publish-LinuxMusl.cs");
        Assert.Contains(string.Concat("const string Option = \"", Option, "\";"), muslPublish);
        Assert.Contains("ValidateFastTailCalls(dockerPath, repositoryRoot, containerName, runtimeIdentifier, \"Picket.Cli\", \"picket\");", muslPublish);
        Assert.Contains("ValidateFastTailCalls(dockerPath, repositoryRoot, containerName, runtimeIdentifier, \"Picket.Tui.Cli\", \"picket-tui\");", muslPublish);

        string documentation = ReadRepositoryFile("docs/RELEASE.md");
        Assert.Contains("## Native AOT Tail Calls", documentation);
        Assert.Contains(Option, documentation);
        Assert.Contains("TrailingEpilogueInstructionsCount", documentation);
        Assert.Contains("https://github.com/dotnet/runtime/issues/139710", documentation);
    }

    /// <summary>
    /// Verifies that release documentation covers the named Native AOT publish profiles.
    /// </summary>
    [TestMethod]
    public void ReleaseDocumentationCoversPublishProfiles()
    {
        string documentation = ReadRepositoryFile("docs/RELEASE.md");

        Assert.Contains("release-speed", documentation);
        Assert.Contains("release-minsize", documentation);
        Assert.Contains("release-diagnostics", documentation);
        Assert.Contains("Picket.Tui.Cli", documentation);
        Assert.Contains("-r win-x64", documentation);
        Assert.Contains("Native AOT", documentation);
        Assert.Contains("must not change scanner findings", documentation);
        Assert.Contains("Release Workflow", documentation);
        Assert.Contains("actions/attest@v4.2.0", documentation);
        Assert.Contains("gh attestation verify", documentation);
        Assert.Contains("trusted publishing", documentation);
        Assert.DoesNotContain("NUGET_API_KEY", documentation);
    }

    /// <summary>
    /// Verifies that GitHub and Azure Pipelines enforce platform-appropriate Native AOT size budgets.
    /// </summary>
    [TestMethod]
    public void CiPipelinesEnforceNativeAotSizeBudget()
    {
        string githubWorkflow = ReadRepositoryFile(".github/workflows/ci.yml");
        string azurePipeline = ReadRepositoryFile("azure-pipelines.yml");
        string documentation = ReadRepositoryFile("docs/RELEASE.md");

        Assert.Contains("-p:IlcGenerateMstatFile=true", githubWorkflow);
        Assert.Contains("uses: willibrandon/dotsider@v0", githubWorkflow);
        Assert.Contains("target: ${{ steps.native_aot.outputs.target }}", githubWorkflow);
        Assert.Contains("dotsider-version: v0.25.1", githubWorkflow);
        Assert.Contains("size_budget: max=25mb", githubWorkflow);
        Assert.Contains("size_budget: max=40mb", githubWorkflow);
        Assert.Contains("budgets: ${{ matrix.size_budget }}", githubWorkflow);
        Assert.Contains("artifact-name: dotsider-size-check-${{ matrix.rid }}", githubWorkflow);
        Assert.Contains("baseline-key: picket-${{ matrix.rid }}", githubWorkflow);
        Assert.DoesNotContain("Find latest Native AOT size baseline", githubWorkflow);
        Assert.DoesNotContain("actions/download-artifact", githubWorkflow);
        Assert.DoesNotContain("baseline: ${{ steps.size_baseline.outputs.path }}", githubWorkflow);
        Assert.DoesNotContain("dotsider-size-baseline-${{ matrix.rid }}", githubWorkflow);
        Assert.Contains("DotsiderSizeCheck@1", azurePipeline);
        Assert.Contains("-p:IlcGenerateMstatFile=true", azurePipeline);
        Assert.Contains("dotsiderVersion: v0.25.1", azurePipeline);
        Assert.Contains("budgets: max=25mb", azurePipeline);
        Assert.Contains("artifactName: dotsider-size-check-win-x64", azurePipeline);
        Assert.Contains("baselineKey: picket-win-x64", azurePipeline);
        Assert.DoesNotContain("DownloadPipelineArtifact@2", azurePipeline);
        Assert.DoesNotContain("dotsider-size-baseline-win-x64", azurePipeline);
        Assert.Contains("Native AOT Size Validation", documentation);
        Assert.Contains("Dotsider CLI to `v0.25.1`", documentation);
        Assert.Contains("25 MB for Linux and Windows and 40 MB for macOS", documentation);
        Assert.Contains("enforces the absolute cap", documentation);
        Assert.Contains("separate JSON and Markdown reports for each RID", documentation);
        Assert.Contains("newest compatible successful `main` build", documentation);
        Assert.Contains("without project-specific artifact queries", documentation);
        Assert.Contains("Pull-request artifacts and the current build are never eligible as their own baseline", documentation);
        Assert.Contains("not added to release archives", documentation);
    }

    /// <summary>
    /// Verifies that container image packaging follows the release distribution contract.
    /// </summary>
    [TestMethod]
    public void ContainerImagePackagingMatchesReleaseContract()
    {
        string dockerfile = ReadRepositoryFile("Dockerfile");
        string payloadDockerfile = ReadRepositoryFile("packaging/container/Dockerfile");
        string dockerIgnore = ReadRepositoryFile(".dockerignore");
        string releaseWorkflow = ReadRepositoryFile(".github/workflows/release.yml");
        string releaseDocumentation = ReadRepositoryFile("docs/RELEASE.md");

        Assert.Contains("mcr.microsoft.com/dotnet/sdk@sha256:", dockerfile);
        Assert.Contains("mcr.microsoft.com/dotnet/runtime-deps@sha256:", dockerfile);
        Assert.Contains("PublishProfile=release-speed", dockerfile);
        Assert.Contains("dotnet publish src/Picket.Cli/Picket.Cli.csproj", dockerfile);
        Assert.Contains("dotnet publish src/Picket.Tui.Cli/Picket.Tui.Cli.csproj", dockerfile);
        Assert.Contains("ca-certificates git", dockerfile);
        Assert.Contains("git config --system --add safe.directory /work", dockerfile);
        Assert.Contains("USER $APP_UID", dockerfile);
        Assert.Contains("ENTRYPOINT [\"/usr/local/bin/picket\"]", dockerfile);
        Assert.Contains("picket-tui", dockerfile);
        Assert.Contains("mcr.microsoft.com/dotnet/runtime-deps@sha256:", payloadDockerfile);
        Assert.Contains("COPY libzstd.so /usr/local/bin/libzstd.so", payloadDockerfile);
        Assert.Contains("COPY THIRD-PARTY-NOTICES.txt /licenses/Picket/THIRD-PARTY-NOTICES.txt", payloadDockerfile);
        Assert.Contains("docs-site/dist", dockerIgnore);
        Assert.Contains("picket-results", dockerIgnore);
        Assert.Contains("publish-container:", releaseWorkflow);
        Assert.Contains("packages: write", releaseWorkflow);
        Assert.Contains("docker login ghcr.io", releaseWorkflow);
        Assert.Contains("platform: linux/amd64", releaseWorkflow);
        Assert.Contains("platform: linux/arm64", releaseWorkflow);
        Assert.Contains("ubuntu-24.04-arm", releaseWorkflow);
        Assert.Contains("packaging/container/Dockerfile", releaseWorkflow);
        Assert.Contains("docker buildx imagetools create", releaseWorkflow);
        Assert.DoesNotContain("setup-qemu", releaseWorkflow);
        Assert.Contains("--sbom=true", releaseWorkflow);
        Assert.Contains("--provenance=true", releaseWorkflow);
        Assert.Contains("publish-container", releaseWorkflow);
        Assert.Contains("ghcr.io/willibrandon/picket", releaseDocumentation);
        Assert.Contains("BuildKit SBOM and provenance attestations", releaseDocumentation);
        Assert.Contains("Build locally for the current machine with", releaseDocumentation);
        Assert.Contains("wslc image build", releaseDocumentation);
        Assert.Contains("run the WSL container CLI example from PowerShell", releaseDocumentation);
        Assert.Contains("wslc run --rm -v ${PWD}:/work picket:dev scan . --report-format jsonl --redact=100", releaseDocumentation);
        Assert.Contains("wslc run --rm -v ${PWD}:/work picket:dev git . --report-format json --redact=100", releaseDocumentation);
        Assert.DoesNotContain("picket:dev git . --report-format json --redact=100 --exit-code 0", releaseDocumentation);
        Assert.Contains("trusts `/work` for mounted repository scans", releaseDocumentation);
        Assert.Contains("non-root default user", releaseDocumentation);
        Assert.Contains("without emulation", releaseDocumentation);
    }

    /// <summary>
    /// Verifies that zstandard runtime assets remain Native AOT-safe, musl-correct, and license-complete.
    /// </summary>
    [TestMethod]
    public void ZstandardRuntimePackagingMatchesReleaseContract()
    {
        string ciWorkflow = ReadRepositoryFile(".github/workflows/ci.yml");
        string cliProject = ReadRepositoryFile("src/Picket.Cli/Picket.Cli.csproj");
        string directoryBuildTargets = ReadRepositoryFile("Directory.Build.targets");
        string dockerfile = ReadRepositoryFile("Dockerfile");
        string notices = ReadRepositoryFile("THIRD-PARTY-NOTICES.txt");
        string releaseWorkflow = ReadRepositoryFile(".github/workflows/release.yml");
        string sourcesProject = ReadRepositoryFile("src/Picket.Sources/Picket.Sources.csproj");

        Assert.Contains("ZstdNet\" IncludeAssets=\"native\"", sourcesProject);
        Assert.Contains("CopyMuslZstandardRuntime", cliProject);
        Assert.Contains("PICKET_ZSTANDARD_MUSL_LIBRARY", cliProject);
        Assert.Contains("THIRD-PARTY-NOTICES.txt", directoryBuildTargets);
        Assert.Contains("Build-ZstandardMusl.cs", ciWorkflow);
        Assert.Contains("Build-ZstandardMusl.cs", releaseWorkflow);
        Assert.Contains("Publish-LinuxMusl.cs", ciWorkflow);
        Assert.Contains("Publish-LinuxMusl.cs", releaseWorkflow);
        Assert.Contains("mcr.microsoft.com/dotnet/sdk@sha256:e4be83b20d621e67254c8f1f196565b9e1a00d4a5c40f5134261c9026d7f2901", ReadRepositoryFile("scripts/Publish-LinuxMusl.cs"));
        Assert.Contains("Smoke test Linux musl zstandard scan", ciWorkflow);
        Assert.Contains("Smoke test Linux musl zstandard scan", releaseWorkflow);
        Assert.Contains("musl-tools zstd", ciWorkflow);
        Assert.Contains("musl-tools zstd", releaseWorkflow);
        Assert.Contains("mcr.microsoft.com/dotnet/runtime-deps@sha256:", ciWorkflow);
        Assert.Contains("mcr.microsoft.com/dotnet/runtime-deps@sha256:", releaseWorkflow);
        Assert.Contains("readelf", ReadRepositoryFile("scripts/Publish-LinuxMusl.cs"));
        Assert.Contains("ld-musl-", ReadRepositoryFile("scripts/Publish-LinuxMusl.cs"));
        Assert.Contains("ToolPackageOutputDirectory", ReadRepositoryFile("scripts/Publish-LinuxMusl.cs"));
        Assert.Contains("--read-only --network none --user 65534:65534", ciWorkflow);
        Assert.Contains("--read-only --network none --user 65534:65534", releaseWorkflow);
        Assert.Contains("aws-access-token", ciWorkflow);
        Assert.Contains("aws-access-token", releaseWorkflow);
        Assert.Contains("$global:LASTEXITCODE = 0", ciWorkflow);
        Assert.Contains("$global:LASTEXITCODE = 0", releaseWorkflow);
        Assert.Contains("Acquire::Retries=5", ciWorkflow);
        Assert.Contains("Acquire::Retries=5", releaseWorkflow);
        Assert.Contains("Acquire::ForceIPv4=true", ciWorkflow);
        Assert.Contains("Acquire::ForceIPv4=true", releaseWorkflow);
        Assert.Contains("/out/libzstd.so /usr/local/bin/libzstd.so", dockerfile);
        Assert.Contains("MIT AND BSD-3-Clause", dockerfile);
        Assert.Contains("ZstdNet", notices);
        Assert.Contains("Zstandard", notices);
        Assert.Contains("Meta Platforms", notices);
        Assert.Contains("Gitleaks default configuration", notices);
        Assert.Contains("Hex1b", notices);
        Assert.Contains("SharpYaml", notices);
        Assert.Contains("System.CommandLine", notices);
        Assert.Contains("System.IO.FileSystem.AccessControl", notices);
        Assert.Contains("Scout.Text.Regex", notices);
    }

    /// <summary>
    /// Verifies that CI packs the public NuGet libraries on every supported runner.
    /// </summary>
    [TestMethod]
    public void CiWorkflowPacksPublicPackages()
    {
        string workflow = ReadRepositoryFile(".github/workflows/ci.yml");
        string documentation = ReadRepositoryFile("docs/RELEASE.md");
        string azureDevOpsPackage = ReadRepositoryFile("azure-devops/package.json");
        string azureDevOpsLock = ReadRepositoryFile("azure-devops/package-lock.json");

        Assert.Contains("Pack public packages", workflow);
        Assert.Contains("Publish Native AOT binaries", workflow);
        Assert.Contains("dotnet publish src/Picket.Cli/Picket.Cli.csproj", workflow);
        Assert.Contains("dotnet publish src/Picket.Tui.Cli/Picket.Tui.Cli.csproj", workflow);
        Assert.Contains("release-speed publish produced public debug symbols", workflow);
        Assert.Contains("PublishProfile=release-speed", workflow);
        Assert.Contains("${{ matrix.rid }}", workflow);
        Assert.Contains("rid: linux-x64", workflow);
        Assert.Contains("rid: linux-arm64", workflow);
        Assert.Contains("rid: win-x64", workflow);
        Assert.Contains("rid: win-arm64", workflow);
        Assert.Contains("rid: osx-x64", workflow);
        Assert.Contains("rid: osx-arm64", workflow);
        Assert.Contains("ubuntu-24.04-arm", workflow);
        Assert.Contains("windows-11-arm", workflow);
        Assert.Contains("macos-26-intel", workflow);
        Assert.Contains("Picket scan", workflow);
        Assert.Contains("uses: ./", workflow);
        Assert.Contains("path: .", workflow);
        Assert.Contains("setup-dotnet: \"false\"", workflow);
        Assert.Contains("summary: \"true\"", workflow);
        Assert.Contains("annotations: \"false\"", workflow);
        Assert.Contains("Verify Picket scan outputs", workflow);
        Assert.Contains("steps.picket-scan.outputs.findings", workflow);
        Assert.Contains("Picket scan reported no findings.", workflow);
        Assert.Contains("report-directory: ${{ runner.temp }}/picket-scan", workflow);
        Assert.DoesNotContain("if: ${{ matrix.os == 'ubuntu-latest' }}", workflow);
        Assert.DoesNotContain("path: tests/fixtures/github-secret-scanning", workflow);
        Assert.DoesNotContain("Write GitHub Action smoke summary", workflow);
        Assert.Contains("dotnet pack src/Picket.Compat/Picket.Compat.csproj", workflow);
        Assert.Contains("dotnet pack src/Picket.Rules/Picket.Rules.csproj", workflow);
        Assert.Contains("dotnet pack src/Picket.Engine/Picket.Engine.csproj", workflow);
        Assert.Contains("dotnet pack src/Picket.Report/Picket.Report.csproj", workflow);
        Assert.Contains("dotnet pack src/Picket.Security/Picket.Security.csproj", workflow);
        Assert.Contains("dotnet pack src/Picket.Cli/Picket.Cli.csproj", workflow);
        Assert.Contains("dotnet pack src/Picket.Tui.Cli/Picket.Tui.Cli.csproj", workflow);
        Assert.Contains("-p:IncludeSymbols=false", workflow);
        Assert.Contains("dotnet pack src/Picket.Cli/Picket.Cli.csproj --configuration Release -p:PublishProfile=release-speed -r ${{ matrix.rid }}", workflow);
        Assert.Contains("dotnet pack src/Picket.Tui.Cli/Picket.Tui.Cli.csproj --configuration Release -p:PublishProfile=release-speed -r ${{ matrix.rid }}", workflow);
        Assert.Contains("Validate Azure DevOps VSIX package", workflow);
        Assert.Contains("npm ci --ignore-scripts --no-fund", workflow);
        Assert.Contains("npm audit --audit-level=low", workflow);
        Assert.DoesNotContain("--no-audit", workflow);
        Assert.Contains("npm exec -- tfx extension create", workflow);
        Assert.DoesNotContain("npx --yes", workflow);
        Assert.Contains("\"brace-expansion\": \"5.0.12\"", azureDevOpsPackage);
        Assert.Contains("\"cross-spawn\": \"7.1.2\"", azureDevOpsPackage);
        Assert.Contains("\"glob\": \"14.0.9\"", azureDevOpsPackage);
        Assert.Contains("\"minimatch\": \"11.0.12\"", azureDevOpsPackage);
        Assert.Contains("\"tfx-cli\": \"0.23.4\"", azureDevOpsPackage);
        Assert.Contains("\"node_modules/tfx-cli\"", azureDevOpsLock);
        Assert.Contains("--manifest-globs vss-extension.json", workflow);
        Assert.Contains("working-directory: azure-devops", workflow);
        Assert.Contains("--no-build", workflow);
        Assert.Contains("shell: pwsh", workflow);
        Assert.Contains("ubuntu-latest", workflow);
        Assert.Contains("windows-latest", workflow);
        Assert.Contains("macos-26", workflow);
        Assert.Contains("NuGet Package Validation", documentation);
        Assert.Contains("Every CI run packs the public embeddable library packages", documentation);
        Assert.Contains("Every CI run also packs the Native AOT dotnet tool packages", documentation);
        Assert.Contains("cross-platform MSBuild paths", documentation);
        Assert.Contains("Native AOT Publish Validation", documentation);
        Assert.Contains("Every CI run also publishes `picket` and `picket-tui` with `release-speed`", documentation);
        Assert.Contains("normal `dotnet build` is not enough evidence", documentation);
        Assert.Contains("Azure DevOps VSIX Validation", documentation);
        Assert.Contains("CI installs the locked Azure DevOps packaging dependencies without lifecycle scripts", documentation);
        Assert.Contains("fails on any npm advisory", documentation);
        Assert.Contains("packages the Marketplace scaffold", documentation);
        Assert.Contains("CI Picket Scan Validation", documentation);
        Assert.Contains("both `picket.sarif` and `picket.jsonl`", documentation);
    }

    /// <summary>
    /// Verifies that mutable third-party workflow dependencies are pinned or resolved through repository lockfiles.
    /// </summary>
    [TestMethod]
    public void WorkflowsPinThirdPartySetupAndPackagingDependencies()
    {
        const string DockerSetupBuildxPinnedRef = "docker/setup-buildx-action@bb05f3f5519dd87d3ba754cc423b652a5edd6d2c # v4.2.0";
        const string PnpmActionSetupPinnedRef = "pnpm/action-setup@0ebf47130e4866e96fce0953f49152a61190b271 # v6.0.9";
        string ci = ReadRepositoryFile(".github/workflows/ci.yml");
        string docs = ReadRepositoryFile(".github/workflows/docs.yml");
        string release = ReadRepositoryFile(".github/workflows/release.yml");
        string azureDevOpsLock = ReadRepositoryFile("azure-devops/package-lock.json");

        Assert.Contains(DockerSetupBuildxPinnedRef, release);
        Assert.Contains(PnpmActionSetupPinnedRef, docs);
        Assert.Contains(PnpmActionSetupPinnedRef, release);
        Assert.DoesNotContain("docker/setup-buildx-action@v", release);
        Assert.DoesNotContain("pnpm/action-setup@v", docs);
        Assert.DoesNotContain("pnpm/action-setup@v", release);
        Assert.DoesNotContain("npx --yes", ci);
        Assert.Contains("npm ci --ignore-scripts --no-fund", ci);
        Assert.Contains("npm audit --audit-level=low", ci);
        Assert.DoesNotContain("--no-audit", ci);
        Assert.Contains("npm exec -- tfx extension create", ci);
        Assert.DoesNotContain("npx --yes", release);
        Assert.Contains("npm ci --ignore-scripts --no-fund", release);
        Assert.Contains("npm audit --audit-level=low", release);
        Assert.DoesNotContain("--no-audit", release);
        Assert.Contains("npm exec -- tfx extension create", release);
        Assert.Contains("cache-dependency-path: azure-devops/package-lock.json", release);
        Assert.Contains("\"lockfileVersion\": 3", azureDevOpsLock);
        Assert.Contains("\"node_modules/tfx-cli\"", azureDevOpsLock);
    }

    /// <summary>
    /// Verifies that GitHub workflows use the current Node 24 action releases.
    /// </summary>
    [TestMethod]
    public void GitHubWorkflowsUseCurrentNode24ActionReleases()
    {
        string workflowDirectory = ResolveRepositoryPath(".github/workflows");
        string workflows = string.Join(
            '\n',
            Directory.EnumerateFiles(workflowDirectory, "*.yml", SearchOption.TopDirectoryOnly)
                .Select(File.ReadAllText));

        AssertActionReference(workflows, "actions/attest", "actions/attest@v4.2.0");
        AssertActionReference(workflows, "actions/checkout", "actions/checkout@v7.0.1");
        AssertActionReference(workflows, "actions/configure-pages", "actions/configure-pages@v6.0.0");
        AssertActionReference(workflows, "actions/deploy-pages", "actions/deploy-pages@v5.0.0");
        AssertActionReference(workflows, "actions/setup-dotnet", "actions/setup-dotnet@v6.0.0");
        AssertActionReference(workflows, "actions/setup-node", "actions/setup-node@v7.0.0");
        AssertActionReference(workflows, "actions/upload-artifact", "actions/upload-artifact@v7.0.1");
        AssertActionReference(workflows, "actions/upload-pages-artifact", "actions/upload-pages-artifact@v5.0.0");
        Assert.HasCount(6, workflows.Split("node-version: 24", StringSplitOptions.None));
        Assert.DoesNotContain("node-version: 20", workflows);
    }

    /// <summary>
    /// Verifies that NuGet restores pin package payloads and fail when lock files drift.
    /// </summary>
    [TestMethod]
    public void NuGetRestoresUseCommittedLockFiles()
    {
        const string ZstdNetContentHash = "BpQLIV4HtklLEkCkCjepKTxxy/dcBNSrEfh5LPcIjpPaN2Cmuwg1TUVCWhn5zGn4z3Aur6V9taWdvn+BJzmEhw==";
        string root = FindRepositoryRoot();
        string buildProperties = ReadRepositoryFile("Directory.Build.props");
        XDocument solution = XDocument.Load(Path.Combine(root, "Picket.slnx"));

        Assert.Contains("<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>", buildProperties);
        Assert.Contains("<RestoreLockedMode Condition=\"'$(CI)' == 'true'\">true</RestoreLockedMode>", buildProperties);

        foreach (XElement project in solution.Descendants("Project"))
        {
            XAttribute? pathAttribute = project.Attribute("Path");
            Assert.IsNotNull(pathAttribute);
            string projectPath = pathAttribute.Value;
            string lockPath = Path.Combine(root, Path.GetDirectoryName(projectPath)!, "packages.lock.json");

            Assert.IsTrue(File.Exists(lockPath), $"Missing NuGet lock file for {projectPath}.");
        }

        JsonNode? sourcesLock = JsonNode.Parse(ReadRepositoryFile("src/Picket.Sources/packages.lock.json"));
        Assert.IsNotNull(sourcesLock);
        Assert.IsInstanceOfType<JsonObject>(sourcesLock["dependencies"]);
        JsonObject dependencies = (JsonObject)sourcesLock["dependencies"]!;
        foreach ((string framework, JsonNode? frameworkNode) in dependencies)
        {
            Assert.IsInstanceOfType<JsonObject>(frameworkNode);
            JsonObject frameworkDependencies = (JsonObject)frameworkNode!;
            Assert.IsInstanceOfType<JsonObject>(frameworkDependencies["ZstdNet"]);
            JsonObject zstdNet = (JsonObject)frameworkDependencies["ZstdNet"]!;

            Assert.AreEqual("1.5.7", zstdNet["resolved"]?.GetValue<string>(), framework);
            Assert.AreEqual(ZstdNetContentHash, zstdNet["contentHash"]?.GetValue<string>(), framework);
        }

        Assert.Contains("dotnet restore Picket.slnx --locked-mode", ReadRepositoryFile(".github/workflows/ci.yml"));
        Assert.Contains("dotnet restore Picket.slnx --locked-mode", ReadRepositoryFile(".github/workflows/release.yml"));
        Assert.Contains("dotnet restore \"$env:GITHUB_ACTION_PATH/Picket.slnx\" --locked-mode", ReadRepositoryFile("action.yml"));
        Assert.Contains("dotnet restore Picket.slnx --locked-mode", ReadRepositoryFile("azure-pipelines.yml"));
        Assert.Contains("dotnet restore Picket.slnx --locked-mode", ReadRepositoryFile("Dockerfile"));
    }

    /// <summary>
    /// Verifies all authenticated state stores use the shared serialized key loader.
    /// </summary>
    [TestMethod]
    public void AuthenticatedStateStoresUseSharedProtectionKeyLoader()
    {
        string scanCache = ReadRepositoryFile("src/Picket.Store/PicketScanCache.cs");
        string checkpoint = ReadRepositoryFile("src/Picket.Store/RemoteScanCheckpoint.cs");
        string validationCache = ReadRepositoryFile("src/Picket.Verify/SecretValidationCache.cs");

        Assert.Contains("PicketStateProtectionKey.LoadOrCreate", scanCache);
        Assert.Contains("PicketStateProtectionKey.LoadOrCreate", checkpoint);
        Assert.Contains("PicketStateProtectionKey.LoadOrCreate", validationCache);
        Assert.DoesNotContain("LoadOrCreateAuthenticationKey", validationCache);
    }

    /// <summary>
    /// Verifies that live Azure DevOps source scans stay opt-in and use the dedicated test secret.
    /// </summary>
    [TestMethod]
    public void LiveAzureDevOpsWorkflowIsManualOnly()
    {
        string workflow = ReadRepositoryFile(".github/workflows/live-azure-devops.yml");
        string azureDevOps = ReadRepositoryFile("docs/AZURE_DEVOPS.md");
        string marketplaces = ReadRepositoryFile("docs/MARKETPLACES.md");

        Assert.Contains("workflow_dispatch:", workflow);
        Assert.DoesNotContain("pull_request:", workflow);
        Assert.DoesNotContain("push:", workflow);
        Assert.Contains("AZURE_DEVOPS_TEST_PAT", workflow);
        Assert.Contains("default: picket", workflow);
        Assert.Contains("--azure-devops-endpoint", workflow);
        Assert.Contains("--azure-devops-token-env", workflow);
        Assert.Contains("--redact=100", workflow);
        Assert.Contains("actions/upload-artifact@v7", workflow);
        Assert.DoesNotContain("outputs.report-path", workflow);
        Assert.Contains("Live Azure DevOps", azureDevOps);
        Assert.Contains("https://dev.azure.com/willibrandon/picket", azureDevOps);
        Assert.Contains("AZURE_DEVOPS_TEST_PAT", marketplaces);
        Assert.Contains("manual `Live Azure DevOps` workflow", marketplaces);
    }

    /// <summary>
    /// Verifies that the Azure DevOps task metadata exposes the scanner contract without owning scanner behavior.
    /// </summary>
    [TestMethod]
    public void AzureDevOpsTaskMetadataDocumentsScannerContract()
    {
        using JsonDocument extension = JsonDocument.Parse(ReadRepositoryFile("azure-devops/vss-extension.json"));
        string taskMetadata = ReadRepositoryFile("azure-devops/tasks/PicketScanV1/task.json");
        using JsonDocument task = JsonDocument.Parse(taskMetadata);
        string handler = ReadRepositoryFile("azure-devops/tasks/PicketScanV1/index.js");
        string handlerTests = ReadRepositoryFile("azure-devops/tasks/PicketScanV1/index.test.js");
        string readme = ReadRepositoryFile("azure-devops/README.md");
        string changelog = ReadRepositoryFile("azure-devops/CHANGELOG.md");
        string compatibility = ReadRepositoryFile("azure-devops/COMPATIBILITY.md");
        string privacy = ReadRepositoryFile("azure-devops/PRIVACY.md");
        string azureDevOps = ReadRepositoryFile("docs/AZURE_DEVOPS.md");
        string workflow = ReadRepositoryFile(".github/workflows/ci.yml");
        string marketplaces = ReadRepositoryFile("docs/MARKETPLACES.md");

        JsonElement extensionRoot = extension.RootElement;
        Assert.AreEqual("picket", extensionRoot.GetProperty("id").GetString());
        Assert.AreEqual("willibrandon", extensionRoot.GetProperty("publisher").GetString());
        Assert.AreEqual("0.3.0", extensionRoot.GetProperty("version").GetString());
        HashSet<string> galleryFlags = [.. extensionRoot
            .GetProperty("galleryFlags")
            .EnumerateArray()
            .Select(value => value.GetString() ?? string.Empty)];
        Assert.Contains("Public", galleryFlags);
        Assert.AreEqual("images/extension-icon.png", extensionRoot.GetProperty("icons").GetProperty("default").GetString());
        Assert.AreEqual("https://github.com/willibrandon/picket", extensionRoot.GetProperty("repository").GetProperty("uri").GetString());
        Assert.AreEqual("https://github.com/willibrandon/picket/blob/main/azure-devops/PRIVACY.md", extensionRoot.GetProperty("links").GetProperty("privacypolicy").GetProperty("uri").GetString());
        Assert.AreEqual("tasks/PicketScanV1", extensionRoot.GetProperty("contributions")[0].GetProperty("properties").GetProperty("name").GetString());
        HashSet<string> extensionFiles = ReadJsonPropertySet(extensionRoot.GetProperty("files"), "path");
        Assert.Contains("README.md", extensionFiles);
        Assert.Contains("LICENSE", extensionFiles);
        Assert.Contains("CHANGELOG.md", extensionFiles);
        Assert.Contains("COMPATIBILITY.md", extensionFiles);
        Assert.Contains("PRIVACY.md", extensionFiles);
        Assert.Contains("images/extension-icon.png", extensionFiles);
        Assert.Contains("tasks/PicketScanV1", extensionFiles);

        JsonElement taskRoot = task.RootElement;
        Assert.AreEqual("PicketScan", taskRoot.GetProperty("name").GetString());
        Assert.AreEqual("Picket scan", taskRoot.GetProperty("friendlyName").GetString());
        Assert.AreEqual(1, taskRoot.GetProperty("version").GetProperty("Major").GetInt32());
        Assert.AreEqual(6, taskRoot.GetProperty("version").GetProperty("Patch").GetInt32());
        Assert.AreEqual("index.js", taskRoot.GetProperty("execution").GetProperty("Node20_1").GetProperty("target").GetString());

        HashSet<string> inputNames = ReadJsonNameSet(taskRoot.GetProperty("inputs"));
        Assert.Contains("target", inputNames);
        Assert.Contains("dockerArchive", inputNames);
        Assert.Contains("ociArchive", inputNames);
        Assert.Contains("registryImage", inputNames);
        Assert.Contains("registryEndpoint", inputNames);
        Assert.Contains("registryAuthEndpoint", inputNames);
        Assert.Contains("registryTokenEnv", inputNames);
        Assert.Contains("registryUsernameEnv", inputNames);
        Assert.Contains("registryPasswordEnv", inputNames);
        Assert.Contains("registryPlatform", inputNames);
        Assert.Contains("registryMaxImageMegabytes", inputNames);
        Assert.Contains("picketPath", inputNames);
        Assert.Contains("profile", inputNames);
        Assert.Contains("rulePacks", inputNames);
        Assert.Contains("reportFormats", inputNames);
        Assert.Contains("reportDirectory", inputNames);
        Assert.Contains("failOn", inputNames);
        Assert.Contains("baselinePath", inputNames);
        Assert.Contains("ignorePath", inputNames);
        Assert.Contains("redact", inputNames);
        Assert.Contains("verify", inputNames);
        Assert.Contains("liveMaxRequests", inputNames);
        Assert.Contains("liveMaxRequestsPerProvider", inputNames);
        Assert.Contains("cacheMode", inputNames);
        Assert.Contains("azureDevOpsOrganization", inputNames);
        Assert.Contains("azureDevOpsTokenEnv", inputNames);
        Assert.Contains("azureDevOpsIncludeArtifacts", inputNames);
        Assert.Contains("azureDevOpsIncludeReleaseArtifacts", inputNames);
        Assert.Contains("allowInsecureSourceEndpoints", inputNames);

        HashSet<string> outputNames = ReadJsonNameSet(taskRoot.GetProperty("outputVariables"));
        Assert.Contains("exitCode", outputNames);
        Assert.Contains("findings", outputNames);
        Assert.Contains("sarifPath", outputNames);
        Assert.Contains("jsonlPath", outputNames);
        Assert.Contains("htmlPath", outputNames);
        Assert.Contains("annotations", outputNames);
        HashSet<string> settableVariables = [.. taskRoot
            .GetProperty("restrictions")
            .GetProperty("settableVariables")
            .GetProperty("allowed")
            .EnumerateArray()
            .Select(value => value.GetString() ?? string.Empty)];
        Assert.IsTrue(outputNames.SetEquals(settableVariables));

        (int extensionIconWidth, int extensionIconHeight) = ReadPngDimensions("azure-devops/images/extension-icon.png");
        Assert.AreEqual(128, extensionIconWidth);
        Assert.AreEqual(128, extensionIconHeight);
        (int taskIconWidth, int taskIconHeight) = ReadPngDimensions("azure-devops/tasks/PicketScanV1/icon.png");
        Assert.AreEqual(32, taskIconWidth);
        Assert.AreEqual(32, taskIconHeight);

        Assert.Contains("spawnSync(inputs.picketPath", handler);
        Assert.Contains("\"scan\"", handler);
        Assert.Contains("formats.includes(\"jsonl\")", handler);
        Assert.Contains("getOptionalFileInput(\"target\", sourceDirectory)", handler);
        Assert.Contains("getOptionalFileInput(\"config\", sourceDirectory)", handler);
        Assert.Contains("getOptionalFileInput(\"baselinePath\", sourceDirectory)", handler);
        Assert.Contains("getOptionalFileInput(\"ignorePath\", sourceDirectory)", handler);
        Assert.Contains("addValue(args, \"--ignore-path\", inputs.ignorePath)", handler);
        Assert.Contains("isDefaultInputDirectory(value, defaultDirectory)", handler);
        Assert.Contains("process.env.BUILD_SOURCESDIRECTORY", handler);
        Assert.Contains("isScannerError(exitCode, findings)", handler);
        Assert.Contains("Picket scan failed before producing findings.", handler);
        Assert.Contains("--azure-devops-token-env", handler);
        Assert.Contains("--rule-pack", handler);
        Assert.Contains("--live-max-requests", handler);
        Assert.Contains("--live-max-requests-per-provider", handler);
        Assert.Contains("##vso[task.setvariable", handler);
        Assert.Contains("##vso[task.logissue", handler);
        Assert.Contains("##vso[artifact.upload", handler);
        Assert.Contains("require.main === module", handler);
        Assert.Contains("module.exports", handler);
        Assert.Contains("emitAnnotations", handlerTests);
        Assert.Contains("escapeProperty", handlerTests);
        Assert.Contains("scanner errors fail even when a partial report contains findings", handlerTests);
        Assert.Contains("finding exits remain subject to the configured failure policy", handlerTests);
        Assert.Contains("node --test azure-devops/tasks/PicketScanV1/index.test.js", workflow);
        Assert.DoesNotContain("finding.secret", handler);
        Assert.DoesNotContain("finding.match", handler);
        Assert.DoesNotContain("finding.line", handler);
        Assert.Contains("Scanner execution errors always fail the task", taskMetadata);
        Assert.Contains("custom config replaces Picket's embedded native default rules", taskMetadata);

        Assert.Contains("Picket for Azure Pipelines", readme);
        Assert.Contains("PicketScan@1", readme);
        Assert.Contains("task: PicketScan@1", readme);
        Assert.Contains("picketPath", readme);
        Assert.Contains("ignorePath", readme);
        Assert.Contains("liveMaxRequests", readme);
        Assert.Contains("liveMaxRequestsPerProvider", readme);
        Assert.Contains("Supplying `config` replaces Picket's embedded native default rule set.", readme);
        Assert.Contains("failOn: never", readme);
        Assert.Contains("Scanner execution errors still fail the task.", readme);
        Assert.DoesNotContain("This folder", readme);
        Assert.DoesNotContain("Before publishing", readme);
        Assert.Contains("does not collect telemetry", privacy);
        Assert.Contains("secret-hash-only", privacy);
        Assert.Contains("agent `3.220.0` or newer", compatibility);
        Assert.Contains("`linux-musl-arm64`", compatibility);
        Assert.Contains("## 0.3.0", changelog);
        Assert.Contains("PicketScan@1", azureDevOps);
        Assert.Contains("azure-devops/tasks/PicketScanV1/task.json", azureDevOps);
        Assert.Contains("Scanner exit code `2` identifies an incomplete or failed native scan and always fails the task", azureDevOps);
        Assert.Contains("Optional `config`, `baselinePath`, and `ignorePath` inputs are forwarded only when they name files", azureDevOps);
        Assert.Contains("`ignorePath` accepts the same native entries as `.picketignore`", azureDevOps);
        Assert.Contains("This default is outside `$(Build.SourcesDirectory)`", azureDevOps);
        Assert.Contains("azure-devops/vss-extension.json", marketplaces);
    }

    /// <summary>
    /// Verifies that the Azure DevOps task forwards container sources without injecting a workspace target.
    /// </summary>
    [TestMethod]
    public void AzureDevOpsTaskContainerSourcesArePublicAndForwarded()
    {
        using JsonDocument task = JsonDocument.Parse(ReadRepositoryFile("azure-devops/tasks/PicketScanV1/task.json"));
        string handler = ReadRepositoryFile("azure-devops/tasks/PicketScanV1/index.js");
        string handlerTests = ReadRepositoryFile("azure-devops/tasks/PicketScanV1/index.test.js");
        string documentation = ReadRepositoryFile("docs/AZURE_DEVOPS.md");
        string pipeline = ReadRepositoryFile("azure-pipelines.yml");

        JsonElement target = task.RootElement
            .GetProperty("inputs")
            .EnumerateArray()
            .Single(input => input.GetProperty("name").GetString() == "target");
        Assert.AreEqual(string.Empty, target.GetProperty("defaultValue").GetString());
        Assert.IsFalse(target.GetProperty("required").GetBoolean());
        Assert.AreEqual("Picket scan", task.RootElement.GetProperty("instanceNameFormat").GetString());

        Assert.Contains("target, dockerArchive, ociArchive, registryImage, and Azure DevOps source inputs are mutually exclusive", handler);
        Assert.Contains("Registry source options require registryImage", handler);
        Assert.Contains("--docker-archive", handler);
        Assert.Contains("--oci-archive", handler);
        Assert.Contains("--registry-image", handler);
        Assert.Contains("--registry-auth-endpoint", handler);
        Assert.Contains("--registry-max-image-megabytes", handler);
        Assert.Contains("else if (!inputs.azureDevOpsSourceSelected && !hasAzureDevOpsSource(inputs))", handler);
        Assert.Contains("createPicketArguments forwards a Docker archive as the sole primary source", handlerTests);
        Assert.Contains("createPicketArguments forwards registry controls without treating the image as a path", handlerTests);
        Assert.Contains("readInputs rejects conflicting primary sources", handlerTests);
        Assert.Contains("readInputs rejects mixed or incomplete registry authentication", handlerTests);
        Assert.Contains("task entry point flushes actionable validation failures before exiting", handlerTests);
        Assert.Contains("process.exitCode = 1", handler);
        Assert.Contains("## Container Image Sources", documentation);
        Assert.Contains("dockerArchive: \"$(Agent.TempDirectory)/example-app.tar\"", documentation);
        Assert.Contains("registryTokenEnv: \"PICKET_REGISTRY_TOKEN\"", documentation);
        Assert.Contains("The secret value remains in the task environment", documentation);
        Assert.Contains("docker save --output \"$(containerArchivePath)\"", pipeline);
        Assert.Contains("node azure-devops/tasks/PicketScanV1/index.js", pipeline);
        Assert.Contains("$env:INPUT_DOCKER_ARCHIVE = \"$(containerArchivePath)\"", pipeline);
        Assert.Contains("reserved INPUT_ prefix", pipeline);
        Assert.DoesNotContain("INPUT_DOCKER_ARCHIVE: $(containerArchivePath)", pipeline);
        Assert.Contains("task input was not assigned", pipeline);
        Assert.Contains("Checked-out task preflight passed", pipeline);
        Assert.Contains("Checked-out Picket task handler failed with exit code", pipeline);
        Assert.Contains("Picket Docker archive task report did not retain in-image provenance.", pipeline);
        Assert.Contains("Picket Docker archive task report contains an unredacted fixture secret.", pipeline);
    }

    /// <summary>
    /// Verifies stable releases automate supported Marketplace steps, verify the public listing, and avoid validation bypasses.
    /// </summary>
    [TestMethod]
    public void ReleaseWorkflowAutomatesSupportedMarketplaceStepsAndFailsClosed()
    {
        string action = ReadRepositoryFile("action.yml");
        string workflow = ReadRepositoryFile(".github/workflows/release.yml");
        string design = ReadRepositoryFile("docs/DESIGN.md");
        string marketplaces = ReadRepositoryFile("docs/MARKETPLACES.md");
        string release = ReadRepositoryFile("docs/RELEASE.md");
        string scriptsReadme = ReadRepositoryFile("scripts/README.md");
        string validator = ReadRepositoryFile("scripts/Validate-MarketplaceRelease.cs");

        Assert.DoesNotContain("pull_request:", workflow);
        Assert.Contains("push:", workflow);
        Assert.Contains("tags:", workflow);
        Assert.Contains("publish-azure-devops-marketplace:", workflow);
        Assert.Contains("publish-github-action:", workflow);
        Assert.Contains("verify-github-marketplace:", workflow);
        Assert.Contains("needs: publish-azure-devops-marketplace", workflow);
        Assert.Contains("needs: publish-github-action", workflow);
        Assert.Contains("Publish Azure DevOps Marketplace extension", workflow);
        Assert.Contains("Advance GitHub Action release channel", workflow);
        Assert.Contains("Verify GitHub Marketplace listing", workflow);
        Assert.StartsWith("name: Picket Secret Scanner", action);
        Assert.Contains("https://github.com/marketplace/actions/picket-secret-scanner", workflow);
        Assert.Contains("releases/edit/$env:RELEASE_TAG", workflow);
        Assert.Contains("Publish this Action to the GitHub Marketplace", workflow);
        Assert.DoesNotContain("publish-github-marketplace:", workflow);
        Assert.DoesNotContain("Publish GitHub Marketplace release", workflow);
        Assert.Contains("gh attestation verify", workflow);
        Assert.Contains("scripts/Validate-MarketplaceRelease.cs", workflow);
        Assert.Contains("tfx extension publish", workflow);
        Assert.Contains("tfx extension show", workflow);
        Assert.DoesNotContain("--share-with", workflow);
        Assert.Contains("AZURE_DEVOPS_MARKETPLACE_PAT", workflow);
        Assert.Contains("--no-prompt --no-color", workflow);
        Assert.DoesNotContain("--bypass-scope-check", workflow);
        Assert.DoesNotContain("--bypass-validation", workflow);
        Assert.DoesNotContain("--skip-cert-validation", workflow);
        Assert.DoesNotContain("--no-wait-validation", workflow);
        Assert.Contains("git/refs/tags/$majorTag", workflow);
        Assert.Contains("force=true", workflow);
        Assert.IsFalse(File.Exists(ResolveRepositoryPath(".github/workflows/marketplace-release.yml")));
        Assert.Contains("Stable tags publish the Azure DevOps extension and advance the GitHub Action release channel", design);
        Assert.Contains("GitHub requires the repository owner to publish each Action release", design);
        Assert.Contains("Stable `vMAJOR.MINOR.PATCH` tags publish the Azure DevOps extension and advance the GitHub Action release channel", marketplaces);
        Assert.Contains("GitHub CLI and the public Releases REST API do not expose the Marketplace publication control", marketplaces);
        Assert.DoesNotContain("manual-only", marketplaces);
        Assert.DoesNotContain("dry_run", marketplaces);
        Assert.Contains("cannot be overwritten or downgraded", marketplaces);
        Assert.Contains("automatically revalidates the VSIX", release);
        Assert.Contains("Validate-MarketplaceRelease.cs", scriptsReadme);
        Assert.Contains("MaxUncompressedBytes", validator);
        Assert.Contains("ValidateChecksum", validator);
        Assert.Contains("ValidateExtensionManifest", validator);
        Assert.Contains("ValidateTaskMetadata", validator);
    }

    /// <summary>
    /// Verifies that the Azure Pipelines smoke test targets the self-hosted Windows extension environment.
    /// </summary>
    [TestMethod]
    public void AzurePipelinesSmokeTestUsesSelfHostedWindowsAgent()
    {
        string pipeline = ReadRepositoryFile("azure-pipelines.yml");
        string normalizedPipeline = pipeline.ReplaceLineEndings("\n");

        Assert.Contains("name: Windows-SelfHosted", pipeline);
        Assert.Contains("Agent.OS -equals Windows_NT", pipeline);
        Assert.Contains("PicketScan@1", pipeline);
        Assert.Contains("picket.exe", pipeline);
        Assert.Contains("trigger:\n  branches:\n    include:\n    - main", normalizedPipeline);
        Assert.Contains("pr:\n- main", normalizedPipeline);
        Assert.DoesNotContain("trigger: none", normalizedPipeline);
        Assert.DoesNotContain("pr: none", normalizedPipeline);
        Assert.Contains("pwsh:", pipeline);
        Assert.DoesNotContain("vmImage:", pipeline);
        Assert.DoesNotContain("chmod +x", pipeline);
        Assert.DoesNotContain("/picket", pipeline);
    }

    /// <summary>
    /// Verifies that hosted GitHub secret-scanning oracle capture stays opt-in and uses the dedicated secret.
    /// </summary>
    [TestMethod]
    public void LiveGitHubSecretScanningOracleWorkflowIsManualOnly()
    {
        string workflow = ReadRepositoryFile(".github/workflows/live-github-secret-scanning.yml");
        string gitHub = ReadRepositoryFile("docs/GITHUB.md");
        string marketplaces = ReadRepositoryFile("docs/MARKETPLACES.md");
        string upstream = ReadRepositoryFile("docs/UPSTREAM.md");

        Assert.Contains("workflow_dispatch:", workflow);
        Assert.DoesNotContain("pull_request:", workflow);
        Assert.DoesNotContain("push:", workflow);
        Assert.Contains("PICKET_GITHUB_SECRET_SCANNING_PAT", workflow);
        Assert.Contains("GH_TOKEN", workflow);
        Assert.Contains("Capture-GitHubSecretScanningOracle.cs", workflow);
        Assert.Contains("Compare-GitHubSecretScanningOracle.cs", workflow);
        Assert.Contains("dotnet build ./scripts/Capture-GitHubSecretScanningOracle.cs", workflow);
        Assert.Contains("dotnet run --file ./scripts/Capture-GitHubSecretScanningOracle.cs --no-build --", workflow);
        Assert.Contains("dotnet build ./scripts/Compare-GitHubSecretScanningOracle.cs", workflow);
        Assert.Contains("dotnet run --file ./scripts/Compare-GitHubSecretScanningOracle.cs --no-build --", workflow);
        Assert.Contains("--redact=100", workflow);
        Assert.Contains("actions/upload-artifact@v7", workflow);
        Assert.Contains("Secret scanning alerts", gitHub);
        Assert.Contains("Repository contents REST API", upstream);
        Assert.Contains("manual `Live GitHub Secret Scanning Oracle` workflow", marketplaces);
    }

    /// <summary>
    /// Verifies that release automation creates checksummed and attested artifacts.
    /// </summary>
    [TestMethod]
    public void ReleaseWorkflowCreatesChecksummedAttestedArtifacts()
    {
        string workflow = ReadRepositoryFile(".github/workflows/release.yml");
        string documentation = ReadRepositoryFile("docs/RELEASE.md");

        Assert.Contains("tags:", workflow);
        Assert.Contains("\"v*.*.*\"", workflow);
        Assert.Contains("workflow_dispatch", workflow);
        Assert.Contains("release-speed", workflow);
        Assert.Contains("rid: linux-x64", workflow);
        Assert.Contains("rid: linux-arm64", workflow);
        Assert.Contains("rid: win-x64", workflow);
        Assert.Contains("rid: win-arm64", workflow);
        Assert.Contains("rid: osx-x64", workflow);
        Assert.Contains("rid: osx-arm64", workflow);
        Assert.Contains("ubuntu-24.04-arm", workflow);
        Assert.Contains("windows-11-arm", workflow);
        Assert.Contains("macos-26-intel", workflow);
        Assert.Contains("actions/attest@v4.2.0", workflow);
        Assert.Contains("id-token: write", workflow);
        Assert.Contains("attestations: write", workflow);
        Assert.Contains("actions/upload-artifact@v7.0.1", workflow);
        Assert.Contains("gh run download $env:GITHUB_RUN_ID", workflow);
        Assert.DoesNotContain("actions/download-artifact@", workflow);
        Assert.Contains("build-binaries", workflow);
        Assert.Contains("release-binaries-${{ matrix.rid }}", workflow);
        Assert.Contains("release-nuget-${{ matrix.rid }}", workflow);
        Assert.Contains("dotnet publish src/Picket.Tui.Cli/Picket.Tui.Cli.csproj", workflow);
        Assert.Contains("release-speed publish produced public debug symbols", workflow);
        Assert.Contains("dotnet pack src/Picket.Cli/Picket.Cli.csproj --configuration Release -p:PublishProfile=release-speed -p:Version=$version -p:PackageVersion=$version -r $rid", workflow);
        Assert.Contains("dotnet pack src/Picket.Tui.Cli/Picket.Tui.Cli.csproj --configuration Release -p:PublishProfile=release-speed -p:Version=$version -p:PackageVersion=$version -r $rid", workflow);
        Assert.Contains("Smoke test GitHub Action", workflow);
        Assert.Contains("Verify GitHub Action smoke outputs", workflow);
        Assert.Contains("summary: \"false\"", workflow);
        Assert.DoesNotContain("Write GitHub Action smoke summary", workflow);
        Assert.Contains("checksums.txt", workflow);
        Assert.Contains(".sha256", workflow);
        Assert.Contains("gh release create", workflow);
        Assert.Contains("gh release upload", workflow);
        Assert.Contains("Picket.Compat/Picket.Compat.csproj", workflow);
        Assert.Contains("Picket.Rules/Picket.Rules.csproj", workflow);
        Assert.Contains("Picket.Engine/Picket.Engine.csproj", workflow);
        Assert.Contains("Picket.Report/Picket.Report.csproj", workflow);
        Assert.Contains("Picket.Security/Picket.Security.csproj", workflow);
        Assert.Contains("Picket.Cli/Picket.Cli.csproj", workflow);
        Assert.Contains("Picket.Tui.Cli/Picket.Tui.Cli.csproj", workflow);
        AssertContainsInOrder(workflow,
        [
            "'Picket.Rules.'",
            "'Picket.Engine.'",
            "'Picket.Compat.'",
            "'Picket.Report.'",
            "'Picket.Security.'",
        ]);
        AssertContainsInOrder(workflow,
        [
            "foreach ($package in $libraryPackages)",
            "foreach ($package in $runtimePackages)",
            "foreach ($package in $pointerPackages)",
        ]);
        Assert.Contains("-p:IncludeSymbols=false", workflow);
        Assert.Contains("publish-nuget", workflow);
        Assert.Contains("build-azure-devops-extension:", workflow);
        Assert.Contains("Build Azure DevOps VSIX", workflow);
        Assert.Contains("cache-dependency-path: azure-devops/package-lock.json", workflow);
        Assert.Contains("npm ci --ignore-scripts --no-fund", workflow);
        Assert.Contains("npm audit --audit-level=low", workflow);
        Assert.DoesNotContain("--no-audit", workflow);
        Assert.Contains("node --test azure-devops/tasks/PicketScanV1/index.test.js", workflow);
        Assert.Contains("npm exec -- tfx extension create", workflow);
        Assert.Contains("--override $override", workflow);
        Assert.Contains("picket-$env:RELEASE_TAG-azure-devops.vsix", workflow);
        Assert.Contains("extension manifest versions do not support prerelease labels", workflow);
        Assert.Contains("release-azure-devops-vsix", workflow);
        Assert.Contains("build-msi:", workflow);
        Assert.Contains("Build Windows MSI installer (${{ matrix.rid }})", workflow);
        Assert.Contains("runs-on: ${{ matrix.os }}", workflow);
        Assert.Contains("os: windows-latest", workflow);
        Assert.Contains("os: windows-11-arm", workflow);
        Assert.Contains("architecture: x64", workflow);
        Assert.Contains("architecture: arm64", workflow);
        Assert.Contains("name: release-binaries-${{ matrix.rid }}", workflow);
        Assert.Contains("name: release-msi-${{ matrix.rid }}", workflow);
        Assert.DoesNotContain("foreach ($rid in @('win-x64', 'win-arm64'))", workflow);
        Assert.Contains("dotnet tool install --tool-path (Join-Path $env:RUNNER_TEMP 'wix') wix --version 6.0.2", workflow);
        Assert.Contains("packaging/msi/Picket.wxs", workflow);
        Assert.Contains("picket-$env:RELEASE_TAG-$rid.msi", workflow);
        Assert.Contains("Windows Installer ProductVersion does not support prerelease labels", workflow);
        Assert.Contains("if: steps.msi.outputs.created == 'true'", workflow);
        Assert.Contains("release-msi", workflow);
        Assert.Contains("picket-release-assets/*.msi", workflow);
        Assert.Contains("- build-azure-devops-extension", workflow);
        Assert.Contains("- build-msi", workflow);
        Assert.Contains("environment: release", workflow);
        Assert.Contains("id-token: write", workflow);
        Assert.Contains("uses: NuGet/login@v1.2.0", workflow);
        Assert.Contains("user: ${{ secrets.NUGET_USER }}", workflow);
        Assert.Contains("NUGET_API_KEY: ${{ steps.nuget-login.outputs.NUGET_API_KEY }}", workflow);
        Assert.DoesNotContain("secrets.NUGET_API_KEY", workflow);
        Assert.Contains("dotnet nuget push", workflow);
        Assert.Contains("--skip-duplicate", workflow);
        Assert.Contains("*.snupkg", workflow);
        Assert.Contains("Generate-PackageManagerManifests.cs", workflow);
        Assert.Contains("Generate-ReleaseArtifactManifest.cs", workflow);
        Assert.Contains("dist/release-artifacts.json", workflow);
        Assert.Contains("package-size metadata", workflow);
        Assert.Contains("package-manager-manifests.zip", workflow);
        Assert.Contains("update-homebrew:", workflow);
        Assert.Contains("Update Homebrew tap", workflow);
        Assert.Contains("repository: willibrandon/homebrew-tap", workflow);
        Assert.Contains("secrets.HOMEBREW_TAP_TOKEN", workflow);
        Assert.Contains("Formula/picket.rb", workflow);
        Assert.Contains("brew tap --custom-remote $tapName (Resolve-Path homebrew-tap)", workflow);
        Assert.Contains("$tapRepository = (brew --repository $tapName).Trim()", workflow);
        Assert.Contains("Copy-Item -LiteralPath homebrew-tap/Formula/picket.rb", workflow);
        Assert.Contains("brew install \"$tapName/picket\"", workflow);
        Assert.Contains("brew test \"$tapName/picket\"", workflow);
        Assert.Contains("brew untap --force $tapName", workflow);
        Assert.Contains("update-scoop:", workflow);
        Assert.Contains("Update Scoop bucket", workflow);
        Assert.Contains("repository: willibrandon/scoop-bucket", workflow);
        Assert.Contains("secrets.SCOOP_BUCKET_TOKEN", workflow);
        Assert.Contains("bucket/picket.json", workflow);
        Assert.Contains("submit-winget:", workflow);
        Assert.Contains("Submit WinGet manifest", workflow);
        Assert.Contains("repository: willibrandon/winget-pkgs", workflow);
        Assert.Contains("secrets.WINGET_PKGS_TOKEN", workflow);
        Assert.Contains("-RequiredVersion '1.29.280'", workflow);
        Assert.Contains("Repair-WinGetPackageManager -Version 'v1.29.280' -Force", workflow);
        Assert.DoesNotContain("Repair-WinGetPackageManager -Version 'v1.29.280' -AllUsers", workflow);
        Assert.Contains("winget validate --manifest $manifestDirectory --disable-interactivity", workflow);
        Assert.DoesNotContain("--ignore-warnings", workflow);
        Assert.DoesNotContain("--nowarn", workflow);
        Assert.Contains("manifests/w/willibrandon/picket/$version", workflow);
        Assert.Contains("gh pr create --repo microsoft/winget-pkgs", workflow);
        Assert.Contains("README.md", workflow);
        Assert.Contains("-p:Version=$version", workflow);
        Assert.Contains("-p:PackageVersion=$version", workflow);
        Assert.Contains("--pattern 'release-nuget*'", workflow);
        Assert.Contains("$pointerPackages", workflow);
        Assert.Contains("Verify local dotnet tool install", workflow);
        Assert.Contains("dotnet tool install Picket --tool-path $toolPath", workflow);
        Assert.Contains("dotnet tool install Picket.Tui.Cli --tool-path $toolPath", workflow);
        Assert.Contains("$startInfo = [Diagnostics.ProcessStartInfo]::new()", workflow);
        Assert.Contains("[void]$startInfo.ArgumentList.Add('tui')", workflow);
        Assert.Contains("$companionExitCode = $companionProcess.ExitCode", workflow);
        Assert.DoesNotContain("& $picket tui $missingReport", workflow);
        Assert.Contains("publish-container-architectures:", workflow);
        Assert.Contains("publish-container-latest:", workflow);
        Assert.Contains("driver: docker-container", workflow);
        Assert.Contains("--sbom=true --provenance=true --push", workflow);
        Assert.Contains("docker buildx imagetools create", workflow);
        Assert.Contains("- publish-release", workflow);
        Assert.Contains("- publish-container", workflow);
        Assert.Contains("- publish-nuget", workflow);
        Assert.DoesNotContain("setup-qemu", workflow);
        Assert.Contains("SHA-256 checksums", documentation);
        Assert.Contains("GitHub artifact attestations", documentation);
        Assert.Contains("Homebrew, Scoop, and WinGet manifests", documentation);
        Assert.Contains("`release-artifacts.json`", documentation);
        Assert.Contains("exact byte counts", documentation);
        Assert.Contains("attested separately", documentation);
        Assert.Contains("picket-<tag>-azure-devops.vsix", documentation);
        Assert.Contains("Release workflow automatically revalidates the VSIX", documentation);
        Assert.Contains("Windows MSI Installers", documentation);
        Assert.Contains("picket-<tag>-win-x64.msi", documentation);
        Assert.Contains("picket-<tag>-win-arm64.msi", documentation);
        Assert.Contains("Prerelease tags skip MSI artifacts", documentation);
        Assert.Contains("publish `.nupkg` and `.snupkg` files to NuGet.org", documentation);
        Assert.Contains("release tag is the source of truth for package versions", documentation);
        Assert.Contains("RID-specific Native AOT NuGet tool packages", documentation);
        Assert.Contains("Only after that immutable release exists", documentation);
        Assert.Contains("currently unsigned", documentation);
        Assert.Contains("currently unnotarized", documentation);
        Assert.Contains("post-publish target runs after the Native AOT symbol-copy target to remove residual compiler and reference symbol sidecars", documentation);
    }

    /// <summary>
    /// Verifies that package-manager release metadata is generated from checksummed release archives.
    /// </summary>
    [TestMethod]
    public void PackageManagerManifestGenerationMatchesReleaseContract()
    {
        string script = ReadRepositoryFile("scripts/Generate-PackageManagerManifests.cs");
        string packaging = ReadRepositoryFile("packaging/README.md");
        string release = ReadRepositoryFile("docs/RELEASE.md");

        Assert.Contains("picket-<tag>-package-manager-manifests.zip", packaging);
        Assert.Contains("homebrew/picket.rb", packaging);
        Assert.Contains("scoop/picket.json", packaging);
        Assert.Contains("winget/willibrandon.picket/<version>", packaging);
        Assert.Contains("packaging/msi/Picket.wxs", packaging);
        Assert.Contains("Program Files\\Picket", packaging);
        Assert.Contains("ProductVersion", packaging);
        Assert.Contains("InstallerType: zip", script);
        Assert.Contains("NestedInstallerType: portable", script);
        Assert.Contains("ManifestVersion: {{WingetManifestVersion}}", script);
        Assert.Contains("winget-manifest.version.{{WingetManifestVersion}}.schema.json", script);
        Assert.Contains("winget-manifest.defaultLocale.{{WingetManifestVersion}}.schema.json", script);
        Assert.Contains("winget-manifest.installer.{{WingetManifestVersion}}.schema.json", script);
        Assert.Contains("\"willibrandon.picket\"", script);
        Assert.Contains("libexec.install Dir[\\\"*\\\"]", script);
        Assert.Contains("bin.write_exec_script libexec/\\\"picket\\\"", script);
        Assert.Contains("bin.write_exec_script libexec/\\\"picket-tui\\\"", script);
        Assert.Contains("win-x64", script);
        Assert.Contains("win-arm64", script);
        Assert.Contains("osx-x64", script);
        Assert.Contains("osx-arm64", script);
        Assert.Contains("linux-x64", script);
        Assert.Contains("linux-arm64", script);
        Assert.Contains("Release automation generates package-manager submission files", release);
        Assert.Contains("willibrandon/homebrew-tap", release);
        Assert.Contains("willibrandon/scoop-bucket", release);
        Assert.Contains("willibrandon/winget-pkgs", release);
        Assert.Contains("microsoft/winget-pkgs", release);
    }

    /// <summary>
    /// Verifies that the Windows MSI installer owns only the release payload and shell registration.
    /// </summary>
    [TestMethod]
    public void WindowsMsiInstallerMatchesReleaseContract()
    {
        string installer = ReadRepositoryFile("packaging/msi/Picket.wxs");
        string workflow = ReadRepositoryFile(".github/workflows/release.yml");
        string release = ReadRepositoryFile("docs/RELEASE.md");

        Assert.Contains("UpgradeCode=\"4127A20F-5C49-4555-8415-DADC936FD1C9\"", installer);
        Assert.Contains("Scope=\"perMachine\"", installer);
        Assert.Contains("MajorUpgrade", installer);
        Assert.Contains("ProgramFiles64Folder", installer);
        Assert.Contains("Name=\"Picket\"", installer);
        Assert.Contains("Source=\"$(var.PayloadDir)\\picket.exe\"", installer);
        Assert.Contains("Source=\"$(var.PayloadDir)\\picket-tui.exe\"", installer);
        Assert.Contains("Source=\"$(var.PayloadDir)\\libzstd.dll\"", installer);
        Assert.Contains("Source=\"$(var.PayloadDir)\\LICENSE\"", installer);
        Assert.Contains("Source=\"$(var.PayloadDir)\\THIRD-PARTY-NOTICES.txt\"", installer);
        Assert.Contains("Name=\"PATH\"", installer);
        Assert.Contains("Value=\"[INSTALLFOLDER]\"", installer);
        Assert.Contains("System=\"yes\"", installer);
        Assert.Contains("Root=\"HKLM\"", installer);
        Assert.Contains("Build Windows MSI installer (${{ matrix.rid }})", workflow);
        Assert.Contains("-arch $architecture", workflow);
        Assert.Contains("-d \"Version=$version\"", workflow);
        Assert.Contains("-d \"PayloadDir=$payload\"", workflow);
        Assert.Contains("created=false", workflow);
        Assert.Contains("created=true", workflow);
        Assert.Contains("picket-$env:RELEASE_TAG-$rid.msi", workflow);
        Assert.Contains("picket-msi-zstd-$rid.zst", workflow);
        Assert.Contains("Start-Process -FilePath 'msiexec.exe' -ArgumentList $installArguments -Wait -PassThru -WindowStyle Hidden", workflow);
        Assert.Contains("Start-Process -FilePath 'msiexec.exe' -ArgumentList $uninstallArguments -Wait -PassThru -WindowStyle Hidden", workflow);
        Assert.DoesNotContain("& msiexec.exe", workflow);
        Assert.Contains("picket-<tag>-win-x64.msi", release);
        Assert.Contains("picket-<tag>-win-arm64.msi", release);
        Assert.Contains("does not rebuild scanner code", release);
        Assert.Contains("exercises a zstandard scan", release);
    }

    /// <summary>
    /// Verifies that shared NuGet package metadata is defined for embeddable packages.
    /// </summary>
    [TestMethod]
    public void DirectoryBuildPropsDefinesPackageMetadata()
    {
        XElement props = ReadProjectFile("Directory.Build.props");
        string targets = ReadRepositoryFile("Directory.Build.targets");

        AssertProjectProperty(props, "VersionPrefix", "0.3.0");
        AssertProjectProperty(props, "Authors", "willibrandon");
        AssertProjectProperty(props, "PackageLicenseExpression", "MIT");
        AssertProjectProperty(props, "PackageProjectUrl", "https://github.com/willibrandon/picket");
        AssertProjectProperty(props, "RepositoryType", "git");
        AssertProjectProperty(props, "RepositoryUrl", "https://github.com/willibrandon/picket");
        AssertProjectProperty(props, "PackageReadmeFile", "README.md");
        AssertProjectProperty(props, "PackageIcon", "icon.png");
        AssertProjectProperty(props, "Copyright", "Copyright (c) 2026 Brandon Williams");
        AssertProjectProperty(props, "PackageRequireLicenseAcceptance", "false");
        AssertProjectProperty(props, "IncludeSymbols", "true");
        AssertProjectProperty(props, "SymbolPackageFormat", "snupkg");
        AssertProjectPropertyContains(props, "PackageTags", "native-aot");
        AssertProjectPropertyContains(props, "PackageTags", "secrets");
        Assert.Contains("LICENSE", targets);
        Assert.Contains("README.md", targets);
        Assert.Contains("THIRD-PARTY-NOTICES.txt", targets);
        Assert.Contains("assets\\icon.png", targets);
        Assert.Contains("RemoveDisabledPublishSymbols", targets);
        Assert.Contains("AfterTargets=\"Publish;_CopyAotSymbols\"", targets);
        Assert.Contains("$(PublishDir)**/*.pdb", targets);
        Assert.Contains("$(PublishDir)**/*.dbg", targets);
        Assert.Contains("$(PublishDir)**/*.dwarf", targets);
        Assert.Contains("$(PublishDir)**/*.dSYM", targets);
    }

    /// <summary>
    /// Verifies that the repository carries the expected MIT license grant.
    /// </summary>
    [TestMethod]
    public void RepositoryLicenseIsMit()
    {
        string license = ReadRepositoryFile("LICENSE");

        Assert.StartsWith("MIT License", license, StringComparison.Ordinal);
        Assert.Contains("Copyright (c) 2026 Brandon Williams", license);
        Assert.Contains("Permission is hereby granted, free of charge", license);
        Assert.Contains("THE SOFTWARE IS PROVIDED \"AS IS\"", license);
    }

    /// <summary>
    /// Verifies that the public embeddable libraries have explicit NuGet package contracts.
    /// </summary>
    [TestMethod]
    public void EmbeddableProjectsDefinePackageContract()
    {
        AssertEmbeddablePackage("src/Picket.Compat/Picket.Compat.csproj", "Picket.Compat");
        AssertEmbeddablePackage("src/Picket.Rules/Picket.Rules.csproj", "Picket.Rules");
        AssertEmbeddablePackage("src/Picket.Engine/Picket.Engine.csproj", "Picket.Engine");
        AssertEmbeddablePackage("src/Picket.Report/Picket.Report.csproj", "Picket.Report");
        AssertEmbeddablePackage("src/Picket.Security/Picket.Security.csproj", "Picket.Security");
    }

    /// <summary>
    /// Verifies that CLI projects define the expected dotnet tool package contracts.
    /// </summary>
    [TestMethod]
    public void ToolProjectsDefinePackageContract()
    {
        AssertToolPackage("src/Picket.Cli/Picket.Cli.csproj", "Picket", "picket");
        AssertToolPackage("src/Picket.Tui.Cli/Picket.Tui.Cli.csproj", "Picket.Tui.Cli", "picket-tui");
    }

    /// <summary>
    /// Verifies that published Windows archives contain only supported executable entry points.
    /// </summary>
    [TestMethod]
    public void WindowsReleaseArtifactsExcludeUnusedPtyHost()
    {
        string project = ReadRepositoryFile("src/Picket.Tui.Cli/Picket.Tui.Cli.csproj");
        string ciWorkflow = ReadRepositoryFile(".github/workflows/ci.yml");
        string releaseWorkflow = ReadRepositoryFile(".github/workflows/release.yml");

        Assert.Contains("RemoveUnusedWindowsPtyHostFromPublish", project);
        Assert.Contains("<Delete Files=\"$(PublishDir)hex1bpty.exe\" />", project);
        Assert.Contains("picket-tui no-argument smoke test failed", ciWorkflow);
        Assert.Contains("Windows publish output contains the unused hex1bpty.exe helper.", ciWorkflow);
        Assert.Contains("picket-tui no-argument smoke test failed", releaseWorkflow);
        Assert.Contains("Windows release payload contains unexpected executables", releaseWorkflow);
    }

    /// <summary>
    /// Verifies that the CLI version command reports stamped assembly metadata.
    /// </summary>
    [TestMethod]
    public void CliVersionCommandUsesStampedAssemblyVersion()
    {
        string source = ReadRepositoryFile("src/Picket.Cli/Program.CommandTree.cs");

        Assert.Contains("AssemblyInformationalVersionAttribute", source);
        Assert.Contains("GetInformationalVersion()", source);
        Assert.DoesNotContain("picket dev", source);
    }

    /// <summary>
    /// Verifies that both executable entry points scrub unexpected exception details.
    /// </summary>
    [TestMethod]
    public void CliEntryPointsUseScrubbedCrashDiagnostics()
    {
        string scanner = ReadRepositoryFile("src/Picket.Cli/Program.cs");
        string tui = ReadRepositoryFile("src/Picket.Tui.Cli/Program.cs");

        Assert.Contains("CrashDiagnosticWriter.Write(Console.Error, exception);", scanner);
        Assert.Contains("CrashDiagnosticWriter.Write(Console.Error, exception);", tui);
    }

    /// <summary>
    /// Verifies that internal workflow assemblies are not accidentally packed as public APIs.
    /// </summary>
    [TestMethod]
    public void InternalProjectsAreNotAccidentallyPackable()
    {
        AssertProjectIsNotPackable("src/Picket.Analyze/Picket.Analyze.csproj");
        AssertProjectIsNotPackable("src/Picket.Sources/Picket.Sources.csproj");
        AssertProjectIsNotPackable("src/Picket.Store/Picket.Store.csproj");
        AssertProjectIsNotPackable("src/Picket.Verify/Picket.Verify.csproj");
    }

    /// <summary>
    /// Verifies that embedding documentation covers the public package surface.
    /// </summary>
    [TestMethod]
    public void EmbeddingDocumentationCoversPublicPackageSurface()
    {
        string documentation = ReadRepositoryFile("docs/EMBEDDING.md");

        Assert.Contains("Picket.Compat", documentation);
        Assert.Contains("Picket.Rules", documentation);
        Assert.Contains("Picket.Engine", documentation);
        Assert.Contains("Picket.Report", documentation);
        Assert.Contains("Picket.Security", documentation);
        Assert.Contains("net9.0", documentation);
        Assert.Contains("net10.0", documentation);
        Assert.Contains("Native AOT", documentation);
        Assert.Contains("SecretScanner.Scan", documentation);
        Assert.Contains("CompiledRuleSet.Compile", documentation);
        Assert.Contains("PicketJsonlReportWriter", documentation);
        Assert.Contains("EndpointGuard.Evaluate", documentation);
        Assert.Contains("PicketConfigLoader.LoadDefaultRuleSet", documentation);
        Assert.Contains("not public library packages yet", documentation);
    }

    /// <summary>
    /// Verifies that custom live-verifier handlers document the endpoint-guard responsibility transfer.
    /// </summary>
    [TestMethod]
    public void CustomLiveVerifierHandlersDocumentEndpointGuardBoundary()
    {
        string source = ReadRepositoryFile("src/Picket.Verify/GitHubSecretLiveValidatorOptions.cs");
        int methodIndex = source.IndexOf("public void SetMessageHandlerFactory", StringComparison.Ordinal);
        Assert.IsGreaterThanOrEqualTo(0, methodIndex);
        int documentationStart = source.LastIndexOf("/// <summary>", methodIndex, StringComparison.Ordinal);
        Assert.IsGreaterThanOrEqualTo(0, documentationStart);
        string methodDocumentation = source[documentationStart..methodIndex];

        Assert.Contains("replaces the default guarded transport", methodDocumentation);
        Assert.Contains("EndpointGuardHttpHandlerFactory", methodDocumentation);
        Assert.Contains("socket connect time", methodDocumentation);
        Assert.Contains("disable automatic redirects", methodDocumentation);
        Assert.Contains("responsible for enforcing an equivalent endpoint guard boundary", methodDocumentation);
    }

    /// <summary>
    /// Verifies that live verification endpoint guard options cross-reference the two guard layers.
    /// </summary>
    [TestMethod]
    public void LiveVerifierEndpointGuardOptionsDocumentGuardLayers()
    {
        string verifierOptions = ReadRepositoryFile("src/Picket.Verify/SecretLiveVerifierOptions.cs");
        string githubOptions = ReadRepositoryFile("src/Picket.Verify/GitHubSecretLiveValidatorOptions.cs");

        Assert.Contains("GitHubSecretLiveValidatorOptions.EndpointGuardOptions", verifierOptions);
        Assert.Contains("preflight guard complements provider-specific connect-time guards", verifierOptions);
        Assert.Contains("configure both surfaces with equivalent policy", verifierOptions);
        Assert.Contains("SecretLiveVerifierOptions.EndpointGuardOptions", githubOptions);
        Assert.Contains("socket connect time", githubOptions);
        Assert.Contains("provider preflight guard", githubOptions);
    }

    /// <summary>
    /// Verifies that irreversible provider clients can only be constructed by the explicit revoke command.
    /// </summary>
    [TestMethod]
    public void CredentialRevokersRemainConfinedToExplicitRevokeCommand()
    {
        string repositoryRoot = FindRepositoryRoot();
        string sourceRoot = Path.Combine(repositoryRoot, "src");
        string[] sourceFiles = Directory.GetFiles(sourceRoot, "*.cs", SearchOption.AllDirectories);
        foreach (string sourceFile in sourceFiles)
        {
            string source = File.ReadAllText(sourceFile);
            if (source.Contains("new GitHubCredentialRevoker(", StringComparison.Ordinal)
                || source.Contains("new GitLabPersonalAccessTokenRevoker(", StringComparison.Ordinal))
            {
                string relativePath = Path.GetRelativePath(repositoryRoot, sourceFile).Replace('\\', '/');
                Assert.AreEqual("src/Picket.Cli/Program.Revoke.cs", relativePath);
            }
        }

        string revokeSource = ReadRepositoryFile("src/Picket.Cli/Program.Revoke.cs");
        Assert.Contains("new GitHubCredentialRevoker(", revokeSource);
        Assert.Contains("new GitLabPersonalAccessTokenRevoker(", revokeSource);
    }

    /// <summary>
    /// Verifies that remote source clients use the bounded metadata JSON reader.
    /// </summary>
    [TestMethod]
    public void RemoteSourceClientsUseBoundedMetadataJsonReader()
    {
        foreach (string file in s_remoteSourceClientFiles)
        {
            string source = ReadRepositoryFile(file);
            Assert.DoesNotContain("JsonDocument.ParseAsync", source);
            Assert.Contains("RemoteJsonDocumentReader.ReadAsync", source);
        }

        string reader = ReadRepositoryFile("src/Picket.Sources/RemoteJsonDocumentReader.cs");
        Assert.Contains("DefaultMaxMetadataBytes = 10_000_000", reader);
        Assert.Contains("CappedReadStream", reader);
    }

    /// <summary>
    /// Verifies that XML-backed remote source clients keep bounded, XXE-safe metadata readers.
    /// </summary>
    [TestMethod]
    public void RemoteXmlSourceClientsUseBoundedSafeXmlReader()
    {
        foreach (string file in s_remoteXmlSourceClientFiles)
        {
            string source = ReadRepositoryFile(file);
            Assert.Contains("CappedReadStream", source);
            Assert.Contains("DtdProcessing = DtdProcessing.Prohibit", source);
            Assert.Contains("MaxCharactersInDocument = RemoteJsonDocumentReader.DefaultMaxMetadataBytes", source);
            Assert.Contains("XmlResolver = null", source);
        }
    }

    /// <summary>
    /// Verifies that remote container registry scans bound raw content and authenticate through environment variables.
    /// </summary>
    [TestMethod]
    public void ContainerRegistrySourceKeepsRemoteContentAndCredentialBoundaries()
    {
        string client = ReadRepositoryFile("src/Picket.Sources/ContainerRegistrySourceClient.cs");
        string wiring = ReadRepositoryFile("src/Picket.Cli/Program.ContainerRegistry.cs");

        Assert.Contains("ReadBoundedContentAsync", client);
        Assert.Contains("ContainerRegistrySourceOptions.MaxManifestBytes", client);
        Assert.Contains("Content.Headers.ContentLength", client);
        Assert.Contains("CryptographicOperations.FixedTimeEquals", client);
        Assert.Contains("Environment.GetEnvironmentVariable", wiring);
        Assert.DoesNotContain("--registry-password ", wiring);
        Assert.DoesNotContain("--registry-token ", wiring);
    }

    /// <summary>
    /// Verifies that CLI source-provider wiring uses the connect-time endpoint guard.
    /// </summary>
    [TestMethod]
    public void SourceProviderWiringUsesEndpointGuardHttpHandlerFactory()
    {
        foreach (string file in s_sourceEndpointGuardWiringFiles)
        {
            string source = ReadRepositoryFile(file);
            Assert.Contains("EndpointGuardHttpHandlerFactory.Create", source);
        }
    }

    /// <summary>
    /// Verifies that required v1 documentation deliverables exist and cover their contracts.
    /// </summary>
    [TestMethod]
    public void RequiredDocumentationDeliverablesCoverCurrentContracts()
    {
        string rules = ReadRepositoryFile("docs/RULES.md");
        string parity = ReadRepositoryFile("docs/PARITY.md");
        string upstream = ReadRepositoryFile("docs/UPSTREAM.md");
        string validation = ReadRepositoryFile("docs/VALIDATION.md");
        string reports = ReadRepositoryFile("docs/REPORTS.md");
        string tui = ReadRepositoryFile("docs/TUI.md");
        string action = ReadRepositoryFile("docs/ACTION.md");
        string github = ReadRepositoryFile("docs/GITHUB.md");
        string gitlab = ReadRepositoryFile("docs/GITLAB.md");
        string cache = ReadRepositoryFile("docs/CACHE.md");
        string performance = ReadRepositoryFile("docs/PERFORMANCE.md");
        string azureDevOps = ReadRepositoryFile("docs/AZURE_DEVOPS.md");
        string objectStores = ReadRepositoryFile("docs/OBJECT_STORES.md");
        string marketplaces = ReadRepositoryFile("docs/MARKETPLACES.md");
        string hooks = ReadRepositoryFile("docs/HOOKS.md");
        string codingAgentGuards = ReadRepositoryFile("docs/CODING_AGENT_GUARDS.md");
        string release = ReadRepositoryFile("docs/RELEASE.md");
        string embedding = ReadRepositoryFile("docs/EMBEDDING.md");
        string docsSiteConfig = ReadRepositoryFile("docs-site/astro.config.mjs");
        string docsSitePackage = ReadRepositoryFile("docs-site/package.json");
        string docsGeneratorProject = ReadRepositoryFile("tools/Picket.Docs/Picket.Docs.csproj");
        string docsWorkflow = ReadRepositoryFile(".github/workflows/docs.yml");
        string benchmarks = ReadRepositoryFile("benchmarks/Picket.Benchmarks/SecretScanBenchmarks.cs");
        string reportWriterBenchmarks = ReadRepositoryFile("benchmarks/Picket.Benchmarks/ReportWriterBenchmarks.cs");
        string githubSecretScanningFixture = ReadRepositoryFile("tests/fixtures/github-secret-scanning/alerts.json");

        Assert.Contains("picket rules check", rules);
        Assert.Contains("picket rules test", rules);
        Assert.Contains("PICKET_CONFIG", rules);
        Assert.Contains("Strict compatibility commands ignore", rules);
        Assert.Contains("secretGroup", rules);
        Assert.Contains("targetRules", rules);
        Assert.Contains("validation", rules);
        Assert.Contains("revocation", rules);
        Assert.Contains("deprecated", rules);
        Assert.Contains("Scout `ByteRegex`", rules);
        Assert.Contains("[extend] path", rules);
        Assert.Contains("process current working directory", rules);
        Assert.Contains("trusted scanner configuration", rules);
        Assert.Contains("Local `extend.path` Resolution", parity);
        Assert.Contains("10 MiB per-file read cap", parity);
        Assert.Contains("not confined to the scan root", parity);
        Assert.Contains("Reference Clone Discovery", upstream);
        Assert.Contains("Capture-UpstreamPins.cs", upstream);
        Assert.Contains("Microsoft Learn", upstream);
        Assert.Contains("System.CommandLine", upstream);
        Assert.Contains("GitHub Source References", upstream);
        Assert.Contains("GitLab Source References", upstream);
        Assert.Contains("Azure DevOps Source References", upstream);
        Assert.Contains("reviewed on", upstream);
        Assert.Contains("Offline validation", validation);
        Assert.Contains("Live network verification is disabled by default", validation);
        Assert.Contains("picket verify --live", validation);
        Assert.Contains("picket analyze --live", validation);
        Assert.Contains("GitHub token validation", validation);
        Assert.Contains("--github-api-endpoint", validation);
        Assert.Contains("--allow-non-public-endpoints", validation);
        Assert.Contains("SSRF", validation);
        Assert.Contains("structurally-valid", validation);
        Assert.Contains("test-credential", validation);
        Assert.Contains("Picket-native validation fields", validation);
        Assert.Contains("Sourcegraph `sgp_` access token shape checks", validation);
        Assert.Contains("Gitleaks-Compatible Reports", reports);
        Assert.Contains("Picket-Native Reports", reports);
        Assert.Contains("picket.finding.v1", reports);
        Assert.Contains("picket.report.v1", reports);
        Assert.Contains("validation templates", reports);
        Assert.Contains("revocation templates", reports);
        Assert.Contains("database connection URLs", reports);
        Assert.Contains("GitLab token families", reports);
        Assert.Contains("Sourcegraph access tokens", reports);
        Assert.Contains("picket analyze", reports);
        Assert.Contains("reachable resources", reports);
        Assert.Contains("picket view", reports);
        Assert.Contains("TruffleHog JSON/JSONL", reports);
        Assert.Contains("Report readers must not print raw secrets", reports);
        Assert.Contains("picket tui --scan", tui);
        Assert.Contains("picket-tui --scan", tui);
        Assert.Contains("--flow", tui);
        Assert.Contains("PICKET_EDITOR", tui);
        Assert.Contains("Hex1b tests", tui);
        Assert.Contains("WCAG 2.2 AA", tui);
        Assert.Contains("picket.sarif", action);
        Assert.Contains("picket.jsonl", action);
        Assert.Contains("fail-on", action);
        Assert.Contains("annotations", action);
        Assert.Contains("redact", action);
        Assert.Contains("actions/cache/restore", action);
        Assert.Contains("Actions artifacts", github);
        Assert.Contains("Link` pagination header", github);
        Assert.Contains("without forwarding the bearer token", github);
        Assert.Contains("Hosted Alert Oracle", github);
        Assert.Contains("PICKET_GITHUB_SECRET_SCANNING_PAT", github);
        Assert.Contains("Contents Read", github);
        Assert.Contains("--gitlab-include-job-artifacts", gitlab);
        Assert.Contains("--gitlab-include-job-logs", gitlab);
        Assert.Contains("--gitlab-include-packages", gitlab);
        Assert.Contains("PRIVATE-TOKEN", gitlab);
        Assert.Contains("generic package", gitlab);
        Assert.Contains("1,000 pages", gitlab);
        Assert.Contains("strict Gitleaks-compatible commands reject `--cache-dir`", cache);
        Assert.Contains("scanner configuration fingerprint", cache);
        Assert.Contains("--cache-mode", cache);
        Assert.Contains("--ignore-gitleaks-allow", cache);
        Assert.Contains("picket.scan-cache.v5", cache);
        Assert.Contains("protected secret and match hashes", cache);
        Assert.Contains("earlier schema versions", cache);
        Assert.Contains("PicketScanCache.GetStats()", cache);
        Assert.Contains("PicketScanCache.PruneOtherKeys()", cache);
        Assert.Contains("PicketScanCache.PruneOlderThan", cache);
        Assert.Contains("PicketScanCache.Export", cache);
        Assert.Contains("PicketScanCache.Import", cache);
        Assert.Contains("picket cache stats", cache);
        Assert.Contains("picket cache prune", cache);
        Assert.Contains("picket cache export", cache);
        Assert.Contains("picket cache import", cache);
        Assert.Contains("cacheHits", cache);
        Assert.Contains("cacheMisses", cache);
        Assert.Contains("PicketScan@1", azureDevOps);
        Assert.Contains("Azure DevOps Services", azureDevOps);
        Assert.Contains("Azure DevOps Server", azureDevOps);
        Assert.Contains("Azure Repos", azureDevOps);
        Assert.Contains("--azure-devops-include-wikis", azureDevOps);
        Assert.Contains("pipeline logs", azureDevOps);
        Assert.Contains("build artifacts", azureDevOps);
        Assert.Contains("release artifacts", azureDevOps);
        Assert.Contains("job token", azureDevOps);
        Assert.Contains("PAT", azureDevOps);
        Assert.Contains("Code: Read", azureDevOps);
        Assert.Contains("Build: Read", azureDevOps);
        Assert.Contains("Release: Read", azureDevOps);
        Assert.Contains("Wiki: Read", azureDevOps);
        Assert.Contains("Packaging: Read", azureDevOps);
        Assert.Contains("no telemetry", azureDevOps);
        Assert.Contains("S3 buckets", objectStores);
        Assert.Contains("Google Cloud Storage buckets", objectStores);
        Assert.Contains("Azure Blob Storage containers", objectStores);
        Assert.Contains("SigV4", objectStores);
        Assert.Contains("Shared access signatures", objectStores);
        Assert.Contains("100 decimal MB", objectStores);
        Assert.Contains("--allow-insecure-source-endpoints", objectStores);
        Assert.Contains("GitHub Marketplace", marketplaces);
        Assert.Contains("Azure DevOps Marketplace", marketplaces);
        Assert.Contains("action.yml", marketplaces);
        Assert.Contains("VSIX", marketplaces);
        Assert.Contains("PicketScan@1", marketplaces);
        Assert.Contains("checksums", marketplaces);
        Assert.Contains("attestations", marketplaces);
        Assert.Contains("Release automation packages the VSIX", marketplaces);
        Assert.Contains("Publish the Azure DevOps extension from the attested VSIX", marketplaces);
        Assert.Contains("Rollback", marketplaces);
        Assert.Contains("AZURE_DEVOPS_MARKETPLACE_PAT", marketplaces);
        Assert.Contains("PICKET_GITHUB_SECRET_SCANNING_PAT", marketplaces);
        Assert.DoesNotContain("`GITHUB_SECRET_SCANNING_PAT`", marketplaces);
        Assert.Contains("picket hooks install", hooks);
        Assert.Contains("pre-commit", hooks);
        Assert.Contains("pre-push", hooks);
        Assert.Contains("pre-receive", hooks);
        Assert.Contains("--redact[=n]", hooks);
        Assert.Contains("Picket blocked the commit", hooks);
        Assert.Contains("Picket could not complete the scan", hooks);
        Assert.Contains("core.hooksPath", hooks);
        Assert.Contains("--no-verify", hooks);
        Assert.Contains("picket agent guard", codingAgentGuards);
        Assert.Contains("PreToolUse", codingAgentGuards);
        Assert.Contains("UserPromptSubmit", codingAgentGuards);
        Assert.Contains("1,000,000 bytes", codingAgentGuards);
        Assert.Contains("4,096", codingAgentGuards);
        Assert.Contains("exit `2`", codingAgentGuards);
        Assert.Contains(".codex/hooks.json", codingAgentGuards);
        Assert.Contains(".claude/settings.json", codingAgentGuards);
        Assert.Contains("\"shell\": \"powershell\"", codingAgentGuards);
        Assert.Contains("exit $LASTEXITCODE", codingAgentGuards);
        Assert.Contains("picket.cmd", codingAgentGuards);
        Assert.Contains("secret values are never printed", codingAgentGuards);
        Assert.Contains("BenchmarkDotNet", performance);
        Assert.Contains("benchmarks/Picket.Benchmarks", performance);
        Assert.Contains("tests/fixtures/github-secret-scanning", performance);
        Assert.Contains("cacheWrites", performance);
        Assert.Contains("Capture-GitHubSecretScanningOracle.cs", performance);
        Assert.Contains("release-speed", release);
        Assert.Contains("release-minsize", release);
        Assert.Contains("release-diagnostics", release);
        Assert.Contains("Native AOT", release);
        Assert.Contains("NuGet/login", release);
        Assert.Contains("wslc run", release);
        Assert.Contains("Picket.Compat", embedding);
        Assert.Contains("Picket.Engine", embedding);
        Assert.Contains("Picket.Rules", embedding);
        Assert.Contains("Picket.Report", embedding);
        Assert.Contains("Picket.Security", embedding);
        Assert.Contains("AOT-safe", embedding);
        Assert.Contains("Native AOT Hosts", embedding);
        Assert.Contains("base: \"/picket\"", docsSiteConfig);
        Assert.Contains("generated/tui", docsSiteConfig);
        Assert.Contains("generated/coding-agent-guards", docsSiteConfig);
        Assert.Contains("generated/upstream", docsSiteConfig);
        Assert.Contains("docs:generate", docsSitePackage);
        Assert.Contains("docs:check", docsSitePackage);
        Assert.Contains("Picket.Docs", docsGeneratorProject);
        Assert.Contains("CliOptionMetadata.cs", docsGeneratorProject);
        Assert.Contains("Check generated docs", docsWorkflow);
        Assert.Contains("actions/upload-pages-artifact", docsWorkflow);
        Assert.Contains("actions/deploy-pages", docsWorkflow);
        Assert.Contains("pages: write", docsWorkflow);
        Assert.Contains("public class SecretScanBenchmarks", benchmarks);
        Assert.DoesNotContain("public sealed class SecretScanBenchmarks", benchmarks);
        Assert.Contains("ScanGitHubSecretScanningOracleFixtureWithMappedNativeRules", benchmarks);
        Assert.Contains("CompileNativeDefaultRules", benchmarks);
        Assert.Contains("CompileGitleaksCompatibilityRules", benchmarks);
        Assert.Contains("CompileGitHubSecretScanningMappedNativeRules", benchmarks);
        Assert.Contains("picket-google-api-key", benchmarks);
        Assert.Contains("public class ReportWriterBenchmarks", reportWriterBenchmarks);
        Assert.Contains("WritePicketJsonLines", reportWriterBenchmarks);
        Assert.Contains("WritePicketSarif", reportWriterBenchmarks);
        Assert.Contains("WritePicketHtml", reportWriterBenchmarks);
        Assert.Contains("WritePicketToon", reportWriterBenchmarks);
        Assert.Contains("ReportWriterBenchmarks", performance);
        Assert.Contains("report writer throughput", performance);
        Assert.Contains("picket.github-secret-scanning-oracle.v1", githubSecretScanningFixture);
        Assert.DoesNotContain("\"secret\"", githubSecretScanningFixture);
    }

    /// <summary>
    /// Verifies that the generated documentation site includes API reference pages for public packages.
    /// </summary>
    [TestMethod]
    public void GeneratedDocumentationIncludesPublicApiReference()
    {
        string siteConfig = ReadRepositoryFile("docs-site/astro.config.mjs");
        string packageJson = ReadRepositoryFile("docs-site/package.json");
        string actionReference = ReadRepositoryFile("docs-site/src/content/docs/reference/github-action.md");
        string azureDevOpsTaskReference = ReadRepositoryFile("docs-site/src/content/docs/reference/azure-devops-task.md");
        string cliReference = ReadRepositoryFile("docs-site/src/content/docs/reference/cli.md");
        string configSchema = ReadRepositoryFile("docs-site/src/content/docs/reference/config-schema.md");
        string releaseProfiles = ReadRepositoryFile("docs-site/src/content/docs/reference/release-profiles.md");
        string reportSchemas = ReadRepositoryFile("docs-site/src/content/docs/reference/report-schemas.md");
        string ruleCatalog = ReadRepositoryFile("docs-site/src/content/docs/reference/rule-catalog.md");
        string validationAnalyze = ReadRepositoryFile("docs-site/src/content/docs/reference/validation-analyze.md");
        string compatApi = ReadRepositoryFile("docs-site/src/content/docs/api/picket-compat.md");
        string rulesApi = ReadRepositoryFile("docs-site/src/content/docs/api/picket-rules.md");
        string engineApi = ReadRepositoryFile("docs-site/src/content/docs/api/picket-engine.md");
        string reportApi = ReadRepositoryFile("docs-site/src/content/docs/api/picket-report.md");
        string securityApi = ReadRepositoryFile("docs-site/src/content/docs/api/picket-security.md");

        Assert.Contains("items: projectDocsSidebar", siteConfig);
        Assert.Contains("items: apiSidebar", siteConfig);
        Assert.Contains("items: referenceSidebar", siteConfig);
        Assert.DoesNotContain("autogenerate", siteConfig);
        AssertContainsInOrder(siteConfig, s_projectDocsSidebarItems);
        AssertContainsInOrder(siteConfig, s_apiSidebarItems);
        AssertContainsInOrder(siteConfig, s_referenceSidebarItems);
        Assert.Contains("docs:api-build", packageJson);
        Assert.Contains("Picket.Compat.csproj", packageJson);
        Assert.Contains("Picket.Rules.csproj", packageJson);
        Assert.Contains("Picket.Engine.csproj", packageJson);
        Assert.Contains("Picket.Report.csproj", packageJson);
        Assert.Contains("Picket.Security.csproj", packageJson);
        Assert.Contains("GitHub Action Reference", actionReference);
        Assert.Contains("class=\"reference-card-list\"", actionReference);
        Assert.Contains("class=\"reference-card-description\"", actionReference);
        Assert.Contains("Azure DevOps Task Reference", azureDevOpsTaskReference);
        Assert.Contains("class=\"reference-card-list\"", azureDevOpsTaskReference);
        Assert.Contains("class=\"reference-card-description\"", azureDevOpsTaskReference);
        Assert.Contains("## Commands", cliReference);
        Assert.Contains("## Command Reference", cliReference);
        Assert.Contains("class=\"cli-command-groups\"", cliReference);
        Assert.Contains("class=\"cli-command-detail\"", cliReference);
        Assert.Contains("class=\"cli-command-detail-header\"", cliReference);
        Assert.Contains("class=\"cli-reference-table\"", cliReference);
        Assert.Contains("<code class=\"cli-command-name\">picket analyze</code>", cliReference);
        Assert.Contains("<code class=\"cli-command-name\">picket agent guard</code>", cliReference);
        Assert.Contains("<code class=\"cli-command-name\">picket revoke github</code>", cliReference);
        Assert.Contains("<dd>Offline or live</dd>", cliReference);
        Assert.DoesNotContain("<dd>Offline</dd>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--offline</code></td>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--live</code></td>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--verify</code></td>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--max-target-megabytes</code></td>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--timeout</code></td>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--diagnostics</code></td>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--diagnostics-dir</code></td>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--credential-env</code></td>", cliReference);
        Assert.Contains("<td data-label=\"Required\">Required, repeatable</td>", cliReference);
        Assert.Contains("<td data-label=\"Option\"><code>--max-archive-depth</code></td>", cliReference);
        Assert.Contains("href=\"#picket-scan\"", cliReference);
        Assert.Contains("### picket git", cliReference);
        Assert.DoesNotContain("### picket cache\n", cliReference);
        Assert.DoesNotContain("### picket rules\n", cliReference);
        Assert.Contains("Config Schema Reference", configSchema);
        Assert.Contains("## Config Selection", configSchema);
        Assert.Contains("GITLEAKS_CONFIG", configSchema);
        Assert.Contains("PICKET_CONFIG", configSchema);
        Assert.Contains("[extend]", configSchema);
        Assert.Contains("[[rules]]", configSchema);
        Assert.Contains("secretGroup", configSchema);
        Assert.Contains("examples", configSchema);
        Assert.Contains("negativeExamples", configSchema);
        Assert.Contains("validation", configSchema);
        Assert.Contains("revocation", configSchema);
        Assert.Contains("deprecated", configSchema);
        Assert.Contains("[[allowlists]]", configSchema);
        Assert.Contains("targetRules", configSchema);
        Assert.Contains("regexTarget", configSchema);
        Assert.Contains("[[rules.required]]", configSchema);
        Assert.Contains("Release Profile Reference", releaseProfiles);
        Assert.Contains("release-speed", releaseProfiles);
        Assert.Contains("release-minsize", releaseProfiles);
        Assert.Contains("release-diagnostics", releaseProfiles);
        Assert.Contains("Picket.Cli", releaseProfiles);
        Assert.Contains("Picket.Tui.Cli", releaseProfiles);
        Assert.Contains("PublishAot", releaseProfiles);
        Assert.Contains("OptimizationPreference", releaseProfiles);
        Assert.Contains("PackageLicenseExpression", releaseProfiles);
        Assert.Contains("Picket.Compat", releaseProfiles);
        Assert.Contains("Picket.Rules", releaseProfiles);
        Assert.Contains("Picket.Engine", releaseProfiles);
        Assert.Contains("Picket.Report", releaseProfiles);
        Assert.Contains("Picket.Security", releaseProfiles);
        Assert.Contains("Scout.Text.Regex", releaseProfiles);
        Assert.Contains("System.CommandLine", releaseProfiles);
        Assert.Contains("linux-x64", releaseProfiles);
        Assert.Contains("linux-arm64", releaseProfiles);
        Assert.Contains("win-x64", releaseProfiles);
        Assert.Contains("win-arm64", releaseProfiles);
        Assert.Contains("osx-x64", releaseProfiles);
        Assert.Contains("osx-arm64", releaseProfiles);
        Assert.Contains("Report Schema Reference", reportSchemas);
        Assert.Contains("Native JSON report object", reportSchemas);
        Assert.Contains("Native JSONL finding object", reportSchemas);
        Assert.Contains("Native CSV columns", reportSchemas);
        Assert.Contains("Native TOON sections", reportSchemas);
        Assert.Contains("Native SARIF result object", reportSchemas);
        Assert.Contains("GitLab Code Quality object", reportSchemas);
        Assert.Contains("Gitleaks-compatible JSON finding object", reportSchemas);
        Assert.Contains("Gitleaks-compatible CSV columns", reportSchemas);
        Assert.Contains("Gitleaks-compatible SARIF result object", reportSchemas);
        Assert.Contains("secretSha256", reportSchemas);
        Assert.Contains("RuleID", reportSchemas);
        Assert.Contains("| `rules` | `array<object>` |", reportSchemas);
        Assert.DoesNotContain("| array<object> |", reportSchemas);
        Assert.Contains("Rule Catalog", ruleCatalog);
        Assert.Contains("Gitleaks-compatible default", ruleCatalog);
        Assert.Contains("Picket-native additions", ruleCatalog);
        Assert.Contains("`picket-default` | 45", ruleCatalog);
        Assert.Contains("`picket-strict` | 5", ruleCatalog);
        Assert.Contains("`picket-experimental` | 2", ruleCatalog);
        Assert.Contains("picket-aws-access-key-pair", ruleCatalog);
        Assert.Contains("picket-cast-ai-api-key", ruleCatalog);
        Assert.Contains("picket-strict-basic-authorization", ruleCatalog);
        Assert.Contains("picket-strict-generic-password", ruleCatalog);
        Assert.Contains("picket-strict-obfuscated-credential", ruleCatalog);
        Assert.Contains("picket-experimental-bearer-token", ruleCatalog);
        Assert.Contains("picket-github-fine-grained-personal-access-token", ruleCatalog);
        Assert.Contains("offline:aws-access-key-pair", ruleCatalog);
        Assert.Contains("offline:cast-ai-api-key", ruleCatalog);
        Assert.Contains("live:github-rest-user-v1", ruleCatalog);
        Assert.Contains("revocation:github-credentials-api", ruleCatalog);
        Assert.Contains("Gitleaks-Compatible Rules", ruleCatalog);
        Assert.Contains("aws-access-token", ruleCatalog);
        Assert.DoesNotContain("EXAMPLEEXAMPLE", ruleCatalog);
        Assert.Contains("Validation and Analyze Reference", validationAnalyze);
        Assert.Contains("## Validation States", validationAnalyze);
        Assert.Contains("`StructurallyValid`", validationAnalyze);
        Assert.Contains("`test-credential`", validationAnalyze);
        Assert.Contains("offline:aws-access-key-pair", validationAnalyze);
        Assert.Contains("live:github-rest-user-v1", validationAnalyze);
        Assert.Contains("revocation:github-credentials-api", validationAnalyze);
        Assert.Contains("class=\"reference-summary-list\"", validationAnalyze);
        Assert.Contains("class=\"reference-summary-detail\"", validationAnalyze);
        Assert.Contains("## Analyze Risk Mapping", validationAnalyze);
        Assert.Contains("| `active` | `critical` | `unknown-live`", validationAnalyze);
        Assert.Contains("| `invalid` | `low` | `unknown-offline`", validationAnalyze);
        Assert.Contains("## Provider Analysis Metadata", validationAnalyze);
        Assert.Contains("GitHub personal access token", validationAnalyze);
        Assert.Contains("GitLab personal access token", validationAnalyze);
        Assert.Contains("picket.analysis.report.v1", validationAnalyze);
        Assert.Contains("Analysis JSON `analyses[]` object", validationAnalyze);
        Assert.Contains("| `analyses` | `array<object>` |", validationAnalyze);
        Assert.DoesNotContain("| array<object> |", validationAnalyze);
        Assert.DoesNotContain("EXAMPLEEXAMPLE", validationAnalyze);
        Assert.DoesNotContain("ghp_", validationAnalyze);
        Assert.DoesNotContain("AKIA", validationAnalyze);
        Assert.Contains("Picket.Compat API", compatApi);
        Assert.Contains("GitleaksConfigLoader", compatApi);
        Assert.Contains("PicketConfigLoader", compatApi);
        Assert.Contains("LoadBuiltInRulePack", compatApi);
        Assert.Contains("Picket.Rules API", rulesApi);
        Assert.Contains("PicketRulePackNames", rulesApi);
        Assert.Contains("SecretRule", rulesApi);
        Assert.Contains("Picket.Engine API", engineApi);
        Assert.Contains("SecretScanner", engineApi);
        Assert.Contains("CompiledRuleSet", engineApi);
        Assert.Contains("Picket.Report API", reportApi);
        Assert.Contains("PicketJsonlReportWriter", reportApi);
        Assert.Contains("Picket.Security API", securityApi);
        Assert.Contains("EndpointGuard", securityApi);
    }

    /// <summary>
    /// Verifies that CLI reference generation discovers visible commands from the runtime help tree.
    /// </summary>
    [TestMethod]
    public void CliReferenceGeneratorDiscoversCommandsFromRuntimeHelp()
    {
        string docsGenerator = ReadRepositoryFile("tools/Picket.Docs/DocumentationGenerator.cs");

        Assert.DoesNotContain("s_cliReferenceCommands", docsGenerator);
        Assert.Contains("ReadCliHelpOutput([])", docsGenerator);
        Assert.Contains("ReadCliHelpCommandNames(helpOutput)", docsGenerator);
        Assert.Contains("AddCliReferenceHelpBlocks(helpBlocks, childCommand, ReadCliHelpOutput(childCommand));", docsGenerator);
    }

    /// <summary>
    /// Verifies that native scan command cancellation reaches the scan loop.
    /// </summary>
    [TestMethod]
    public void NativeScanCommandForwardsCancellationToken()
    {
        string commandTree = ReadRepositoryFile("src/Picket.Cli/Program.CommandTree.cs");
        string scan = ReadRepositoryFile("src/Picket.Cli/Program.Scan.cs");
        string directory = ReadRepositoryFile("src/Picket.Cli/Program.Directory.cs");

        Assert.Contains("Func<string[], CancellationToken, Task<int>> handler", commandTree);
        Assert.Contains("static (forwardedArgs, cancellationToken) => Task.FromResult(RunScan(forwardedArgs, cancellationToken))", commandTree);
        Assert.Contains("command.SetAction((_, cancellationToken) => RunForwardedCommandAsync(handler, GetForwardedArgs(originalArgs, commandTokenCount), cancellationToken));", commandTree);
        Assert.Contains("return await handler(forwardedArgs, cancellationToken).ConfigureAwait(false);", commandTree);
        Assert.Contains("static int RunScan(string[] args, CancellationToken cancellationToken)", scan);
        Assert.Contains("cancellationToken: cancellationToken", scan);
        Assert.Contains("CancellationToken cancellationToken = default", directory);
        Assert.Contains("IsScanStopped(timeoutTimestamp, cancellationToken)", directory);
        Assert.Contains("cancellationToken: cancellationToken", directory);
    }

    /// <summary>
    /// Verifies that pull-request documentation builds do not receive Pages deployment permissions.
    /// </summary>
    [TestMethod]
    public void DocsWorkflowLimitsPagesPermissionToDeployJob()
    {
        string workflow = ReadRepositoryFile(".github/workflows/docs.yml");
        string normalizedWorkflow = workflow.ReplaceLineEndings("\n");

        Assert.AreEqual(1, PagesWritePattern().Count(normalizedWorkflow));
        Assert.Contains("deploy:\n    name: Deploy docs", normalizedWorkflow);
        Assert.Contains("permissions:\n      pages: write\n      id-token: write", normalizedWorkflow);
        Assert.DoesNotContain("build:\n    name: Build docs\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      pages: write", normalizedWorkflow);
    }

    /// <summary>
    /// Verifies that committed docs and automation do not contain machine-specific reference clone paths.
    /// </summary>
    [TestMethod]
    public void RepositoryTextDoesNotContainMachineSpecificClonePaths()
    {
        string root = FindRepositoryRoot();
        string windowsCloneRoot = string.Concat("D:", "\\", "SRC", "\\");
        string normalizedCloneRoot = string.Concat("D:", "/", "SRC", "/");
        List<string> violations = [];

        foreach (string file in EnumeratePortableTextFiles(root))
        {
            string content = File.ReadAllText(file);
            if (content.Contains(windowsCloneRoot, StringComparison.OrdinalIgnoreCase)
                || content.Contains(normalizedCloneRoot, StringComparison.OrdinalIgnoreCase))
            {
                violations.Add(Path.GetRelativePath(root, file));
            }
        }

        Assert.IsEmpty(violations);
    }

    /// <summary>
    /// Verifies that upstream oracle pins are documented through portable local clone discovery.
    /// </summary>
    [TestMethod]
    public void UpstreamDocumentationCoversPortableOracleCapture()
    {
        string documentation = ReadRepositoryFile("docs/UPSTREAM.md");
        string scriptsReadme = ReadRepositoryFile("scripts/README.md");
        string script = ReadRepositoryFile("scripts/Capture-UpstreamPins.cs");
        string oracleScript = ReadRepositoryFile("scripts/Capture-GitleaksOracle.cs");
        string compatibilityScript = ReadRepositoryFile("scripts/Capture-CompatibilityOracle.cs");
        string githubOracleScript = ReadRepositoryFile("scripts/Capture-GitHubSecretScanningOracle.cs");
        string githubComparisonScript = ReadRepositoryFile("scripts/Compare-GitHubSecretScanningOracle.cs");
        string promotionScript = ReadRepositoryFile("scripts/Promote-CompatibilityOracle.cs");
        string fixtureReadme = ReadRepositoryFile("tests/fixtures/oracles/README.md");

        Assert.Contains("PICKET_GITLEAKS_REPO", documentation);
        Assert.Contains("PICKET_SCOUT_REPO", documentation);
        Assert.Contains("PICKET_DOTNET_RUNTIME_REPO", documentation);
        Assert.Contains("scripts/Capture-UpstreamPins.cs -- -Update", documentation);
        Assert.Contains("scripts/Capture-GitleaksOracle.cs", documentation);
        Assert.Contains("scripts/Capture-CompatibilityOracle.cs", documentation);
        Assert.Contains("scripts/Capture-GitHubSecretScanningOracle.cs", documentation);
        Assert.Contains("scripts/Compare-GitHubSecretScanningOracle.cs", documentation);
        Assert.Contains("scripts/Promote-CompatibilityOracle.cs", documentation);
        Assert.Contains("dotnet build", scriptsReadme);
        Assert.Contains("dotnet run --file", scriptsReadme);
        Assert.Contains("--no-build", scriptsReadme);
        Assert.Contains("dotnet clean file-based-apps", scriptsReadme);
        Assert.Contains("#!/usr/bin/env -S dotnet --", scriptsReadme);
        Assert.Contains("Directory.Build.props", scriptsReadme);
        Assert.Contains("PICKET_GITLEAKS_BIN", documentation);
        Assert.Contains("PICKET_BIN", documentation);
        Assert.Contains("artifacts/oracles/gitleaks", documentation);
        Assert.Contains("artifacts/oracles/compatibility", documentation);
        Assert.Contains("artifacts/oracles/github-secret-scanning", documentation);
        Assert.Contains("tests/fixtures/oracles", documentation);
        Assert.Contains("RedactionMapPath", documentation);
        Assert.Contains("AllowUnredacted", documentation);
        Assert.Contains("gitleaks git <repo>", documentation);
        Assert.Contains("picket git . --profile picket", documentation);
        Assert.DoesNotContain("gitleaks git --source", documentation);
        Assert.Contains("<!-- upstream-pins:start -->", documentation);
        Assert.Contains("<!-- upstream-pins:end -->", documentation);
        Assert.Contains("PICKET_GITLEAKS_REPO", script);
        Assert.Contains("describe", script);
        Assert.Contains("rev-parse", script);
        Assert.Contains("remote", script);
        Assert.Contains("PICKET_GITLEAKS_REPO", oracleScript);
        Assert.Contains("PICKET_GITLEAKS_BIN", oracleScript);
        Assert.Contains("--report-format", oracleScript);
        Assert.Contains("--report-path", oracleScript);
        Assert.Contains("metadata.json", oracleScript);
        Assert.Contains("Capture-GitleaksOracle.cs", compatibilityScript);
        Assert.Contains("PICKET_BIN", compatibilityScript);
        Assert.Contains("comparison.json", compatibilityScript);
        Assert.Contains("FailOnDifference", compatibilityScript);
        Assert.Contains("$\"picket-{mode}.{extension}\"", compatibilityScript);
        Assert.Contains("secret-scanning/alerts", githubOracleScript);
        Assert.Contains("picket.github-secret-scanning-oracle.v1", githubOracleScript);
        Assert.Contains("ConvertToSafeAlert", githubOracleScript);
        Assert.Contains("SecretType", githubOracleScript);
        Assert.DoesNotContain("RawSecret", githubOracleScript);
        Assert.Contains("picket.github-secret-scanning-comparison.v1", githubComparisonScript);
        Assert.Contains("FailOnDifference", githubComparisonScript);
        Assert.Contains("MissingLocations", githubComparisonScript);
        Assert.Contains("CommitSha", githubComparisonScript);
        Assert.DoesNotContain("RawSecret", githubComparisonScript);
        Assert.Contains("Refusing to promote oracle captures", promotionScript);
        Assert.Contains("\"tests\", \"fixtures\", \"oracles\"", promotionScript);
        Assert.Contains("manifest.json", promotionScript);
        Assert.Contains("picket.oracle.v1", promotionScript);
        Assert.Contains("RedactionMapPath", promotionScript);
        Assert.Contains("AllowUnredacted", promotionScript);
        Assert.Contains("drive-root paths", documentation);
        Assert.Contains("scripts/Promote-CompatibilityOracle.cs", fixtureReadme);
        Assert.Contains("unredacted realistic credentials", fixtureReadme);
    }

    /// <summary>
    /// Verifies that file-based utility apps build under the same SDK path used by CI.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task FileBasedScriptAppsBuildSuccessfully()
    {
        string root = FindRepositoryRoot();
        string[] scripts = [.. EnumerateFileBasedAppFiles(root).Order(StringComparer.Ordinal)];
        Assert.HasCount(18, scripts);

        foreach (string scriptPath in scripts)
        {
            await BuildFileBasedAppAsync(Path.GetRelativePath(root, scriptPath)).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Verifies that end-to-end performance documentation preserves the reproducibility and secret-handling contract.
    /// </summary>
    [TestMethod]
    public void PerformanceDocumentationCoversReproducibleScannerHarness()
    {
        string design = ReadRepositoryFile("docs/DESIGN.md");
        string performance = ReadRepositoryFile("docs/PERFORMANCE.md");
        string scriptsReadme = ReadRepositoryFile("scripts/README.md");
        string scenarioReadme = ReadRepositoryFile("benchmarks/scenarios/README.md");
        string scenario = ReadRepositoryFile("benchmarks/scenarios/gitleaks-compatible-tracked.json");
        string competitorScenario = ReadRepositoryFile("benchmarks/scenarios/native-filesystem-competitors.json");
        string nativeCacheScenario = ReadRepositoryFile("benchmarks/scenarios/native-cache-tracked.json");
        string reportWritingScenario = ReadRepositoryFile("benchmarks/scenarios/native-report-writing-tracked.json");

        Assert.Contains("scripts/Measure-ScannerPerformance.cs", design);
        Assert.Contains("benchmarks/scenarios/", design);
        Assert.Contains("gitleaks-compatible-tracked.json", performance);
        Assert.Contains("ProcessStartInfo.ArgumentList", performance);
        Assert.Contains("-FailOnParityDifference", performance);
        Assert.Contains("fresh process", performance);
        Assert.Contains("cold OS-cache", performance);
        Assert.Contains("-KeepWork", scriptsReadme);
        Assert.Contains("can retain secret material", scenarioReadme);
        Assert.Contains("picket.performance-scenario.v1", scenario);
        Assert.Contains("\"ParityGroup\": \"strict-gitleaks\"", scenario);
        Assert.Contains("\"RedactionPercent\": 100", scenario);
        Assert.Contains("\"{session}/cache/native-default\"", nativeCacheScenario);
        Assert.Contains("\"DiagnosticsFormat\": \"picket-cpu-json\"", nativeCacheScenario);
        Assert.Contains("\"ParityExcludedProperties\"", nativeCacheScenario);
        Assert.Contains("\"ReportSource\": \"stdout\"", competitorScenario);
        Assert.Contains("\"ExecutableEnvironmentVariable\": \"PICKET_TRUFFLEHOG_BIN\"", competitorScenario);
        Assert.Contains("\"ExecutableEnvironmentVariable\": \"PICKET_KINGFISHER_BIN\"", competitorScenario);
        Assert.DoesNotContain("\"ParityGroup\"", competitorScenario);
        Assert.Contains("\"ReportFileExtension\": \".jsonl\"", reportWritingScenario);
        Assert.Contains("\"ParityGroup\": \"native-report-writing\"", reportWritingScenario);
        Assert.Contains("\"{report}.sarif\"", reportWritingScenario);
        Assert.Contains("\"{report}.html\"", reportWritingScenario);
        Assert.Contains("\"{report}.toon\"", reportWritingScenario);
        Assert.Contains("exact blobs from an immutable Git commit", design);
        Assert.Contains("executable byte count", design);
        Assert.Contains("does not identify the staged repository commit", design);
        Assert.Contains("stable manifest hash", design);
        Assert.Contains("release-artifacts.json", design);
    }

    /// <summary>
    /// Verifies that the scanner performance harness records metrics and compares canonical finding sets without retaining secrets.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task ScannerPerformanceHarnessWritesSecretSafeParityResult()
    {
        const string ScriptPath = "scripts/Measure-ScannerPerformance.cs";
        string root = FindRepositoryRoot();
        string configuration = new DirectoryInfo(AppContext.BaseDirectory).Parent?.Name ?? "Debug";
        string picketPath = CliExecutablePath.Resolve(root, configuration);
        using TempDirectory temp = TempDirectory.Create();
        string corpusRepository = Path.Combine(temp.Path, "corpus-repository");
        Directory.CreateDirectory(corpusRepository);
        File.Copy(
            Path.Combine(root, "tests", "fixtures", "oracle-inputs", "basic-dir-json", ".gitleaks.toml"),
            Path.Combine(corpusRepository, ".gitleaks.toml"));
        File.Copy(
            Path.Combine(root, "tests", "fixtures", "oracle-inputs", "basic-dir-json", "README.md"),
            Path.Combine(corpusRepository, "README.md"));
        string corpusSourcePath = Path.Combine(corpusRepository, "source.txt");
        File.WriteAllText(corpusSourcePath, "const value = \"oracle-secret-12345\"\n");
        RunGitCommand(corpusRepository, "init");
        RunGitCommand(corpusRepository, "config", "core.autocrlf", "false");
        RunGitCommand(corpusRepository, "config", "user.name", "Picket Test");
        RunGitCommand(corpusRepository, "config", "user.email", "picket@example.com");
        RunGitCommand(corpusRepository, "add", ".");
        RunGitCommand(corpusRepository, "commit", "-m", "seed immutable corpus");
        File.WriteAllText(corpusSourcePath, "const value = \"working-tree-content\"\n");

        string scenarioPath = Path.Combine(temp.Path, "scenario.json");
        string outputPath = Path.Combine(temp.Path, "result.json");
        JsonObject firstTool = CreatePerformanceHarnessTestTool("Picket without cache", useCache: false, reportFromStandardOutput: false);
        JsonObject secondTool = CreatePerformanceHarnessTestTool("Picket with cache", useCache: true, reportFromStandardOutput: true);
        var scenario = new JsonObject
        {
            ["Schema"] = "picket.performance-scenario.v1",
            ["Name"] = "repository-convention-test",
            ["ColdIterations"] = 1,
            ["WarmupIterations"] = 0,
            ["WarmIterations"] = 1,
            ["Corpus"] = new JsonObject
            {
                ["Kind"] = "git-tracked-copy",
                ["Repository"] = corpusRepository,
                ["PathPrefixes"] = new JsonArray(),
            },
            ["Tools"] = new JsonArray(firstTool, secondTool),
        };
        File.WriteAllText(scenarioPath, scenario.ToJsonString());

        await BuildFileBasedAppAsync(ScriptPath).ConfigureAwait(false);
        using Process process = CreateFileBasedAppProcess(ScriptPath, noBuild: true);
        process.StartInfo.Environment["PICKET_PERFORMANCE_TEST_BIN"] = picketPath;
        process.StartInfo.ArgumentList.Add("-ScenarioPath");
        process.StartInfo.ArgumentList.Add(scenarioPath);
        process.StartInfo.ArgumentList.Add("-OutputPath");
        process.StartInfo.ArgumentList.Add(outputPath);
        process.StartInfo.ArgumentList.Add("-FailOnParityDifference");

        Assert.IsTrue(process.Start(), "Could not start scanner performance harness.");
        (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(process, TestContext.CancellationToken).ConfigureAwait(false);

        Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
        Assert.Contains("parity: passed", stdout);
        string resultText = File.ReadAllText(outputPath);
        Assert.DoesNotContain("oracle-secret-12345", resultText);
        using JsonDocument document = JsonDocument.Parse(resultText);
        JsonElement result = document.RootElement;
        Assert.AreEqual("picket.performance-result.v1", result.GetProperty("Schema").GetString());
        Assert.IsTrue(result.GetProperty("ParityPassed").GetBoolean());
        Assert.AreEqual(3, result.GetProperty("Corpus").GetProperty("FileCount").GetInt32());
        JsonElement[] tools = [.. result.GetProperty("Tools").EnumerateArray()];
        Assert.HasCount(2, tools);
        Assert.IsGreaterThan(0, tools[0].GetProperty("ExecutableBytes").GetInt64());
        JsonElement[] runs = [.. tools[0].GetProperty("Runs").EnumerateArray()];
        Assert.HasCount(2, runs);
        Assert.AreEqual(1, tools[0].GetProperty("Summary").GetProperty("Warm").GetProperty("FindingCount").GetInt32());
        Assert.AreEqual(0, tools[0].GetProperty("Summary").GetProperty("Warm").GetProperty("AdditionalReportCountMedian").GetInt64());
        JsonElement cachedWarm = tools[1].GetProperty("Summary").GetProperty("Warm");
        Assert.IsGreaterThan(0, cachedWarm.GetProperty("CacheHitsMedian").GetInt64());
        Assert.AreEqual(0, cachedWarm.GetProperty("CacheMissesMedian").GetInt64());
        Assert.AreEqual(0, cachedWarm.GetProperty("CacheWritesMedian").GetInt64());
        Assert.IsFalse(result.TryGetProperty("WorkDirectory", out _));
        Assert.AreEqual(JsonValueKind.Null, result.GetProperty("Corpus").GetProperty("GeneratedPath").ValueKind);

        firstTool["VersionArguments"] = new JsonArray("--help");
        File.WriteAllText(scenarioPath, scenario.ToJsonString());
        using Process staleBinaryProcess = CreateFileBasedAppProcess(ScriptPath, noBuild: true);
        staleBinaryProcess.StartInfo.Environment["PICKET_PERFORMANCE_TEST_BIN"] = picketPath;
        staleBinaryProcess.StartInfo.ArgumentList.Add("-ScenarioPath");
        staleBinaryProcess.StartInfo.ArgumentList.Add(scenarioPath);
        staleBinaryProcess.StartInfo.ArgumentList.Add("-OutputPath");
        staleBinaryProcess.StartInfo.ArgumentList.Add(outputPath);

        Assert.IsTrue(staleBinaryProcess.Start(), "Could not restart scanner performance harness.");
        (string staleStdout, string staleStderr) = await WaitForExitAndReadOutputAsync(
            staleBinaryProcess,
            TestContext.CancellationToken).ConfigureAwait(false);

        Assert.AreEqual(1, staleBinaryProcess.ExitCode, staleStdout);
        Assert.Contains("version does not identify repository commit", staleStderr);
    }

    /// <summary>
    /// Verifies the Marketplace release validator accepts a complete package and rejects checksum tampering.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task MarketplaceReleaseValidatorRejectsTamperedChecksum()
    {
        const string ScriptPath = "scripts/Validate-MarketplaceRelease.cs";
        using TempDirectory temp = TempDirectory.Create();
        string vsixPath = Path.Combine(temp.Path, "picket-v0.1.3-azure-devops.vsix");
        string checksumPath = string.Concat(vsixPath, ".sha256");
        CreateMarketplaceTestVsix(vsixPath);
        string hash = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(vsixPath)));
        File.WriteAllText(checksumPath, $"{hash}  {Path.GetFileName(vsixPath)}\n");

        await BuildFileBasedAppAsync(ScriptPath).ConfigureAwait(false);
        using (Process validProcess = CreateFileBasedAppProcess(ScriptPath, noBuild: true))
        {
            AddMarketplaceValidatorArguments(validProcess, vsixPath, checksumPath);
            Assert.IsTrue(validProcess.Start(), "Could not start Marketplace release validator.");
            (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(validProcess, TestContext.CancellationToken).ConfigureAwait(false);
            Assert.AreEqual(0, validProcess.ExitCode, string.Concat(stdout, stderr));
            Assert.Contains("extension: willibrandon.picket 0.1.3", stdout);
            Assert.Contains("task: PicketScan@1.0.6", stdout);
        }

        File.WriteAllText(checksumPath, $"{new string('0', 64)}  {Path.GetFileName(vsixPath)}\n");
        using Process tamperedProcess = CreateFileBasedAppProcess(ScriptPath, noBuild: true);
        AddMarketplaceValidatorArguments(tamperedProcess, vsixPath, checksumPath);
        Assert.IsTrue(tamperedProcess.Start(), "Could not restart Marketplace release validator.");
        (string tamperedStdout, string tamperedStderr) = await WaitForExitAndReadOutputAsync(tamperedProcess, TestContext.CancellationToken).ConfigureAwait(false);
        Assert.AreEqual(1, tamperedProcess.ExitCode, tamperedStdout);
        Assert.Contains("Checksum verification failed", tamperedStderr);
    }

    /// <summary>
    /// Verifies the release artifact manifest records deterministic payload sizes and excludes mutable checksum files.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task ReleaseArtifactManifestRecordsDeterministicPayloadSizes()
    {
        const string ScriptPath = "scripts/Generate-ReleaseArtifactManifest.cs";
        using TempDirectory temp = TempDirectory.Create();
        string firstAssetPath = Path.Combine(temp.Path, "Picket.1.2.3.nupkg");
        string secondAssetPath = Path.Combine(temp.Path, "picket-v1.2.3-win-x64.zip");
        string outputPath = Path.Combine(temp.Path, "release-artifacts.json");
        File.WriteAllBytes(firstAssetPath, [1, 2]);
        File.WriteAllBytes(secondAssetPath, [3, 4, 5, 6, 7]);
        File.WriteAllText(string.Concat(secondAssetPath, ".sha256"), "excluded");
        File.WriteAllText(Path.Combine(temp.Path, "checksums.txt"), "excluded");

        await BuildFileBasedAppAsync(ScriptPath).ConfigureAwait(false);
        using (Process process = CreateFileBasedAppProcess(ScriptPath, noBuild: true))
        {
            process.StartInfo.ArgumentList.Add("-Directory");
            process.StartInfo.ArgumentList.Add(temp.Path);
            process.StartInfo.ArgumentList.Add("-ReleaseTag");
            process.StartInfo.ArgumentList.Add("v1.2.3");
            process.StartInfo.ArgumentList.Add("-OutputPath");
            process.StartInfo.ArgumentList.Add(outputPath);

            Assert.IsTrue(process.Start(), "Could not start release artifact manifest generator.");
            (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(process, TestContext.CancellationToken).ConfigureAwait(false);
            Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
            Assert.Contains("assets: 2", stdout);
            Assert.Contains("bytes: 7", stdout);
        }

        string firstManifest = File.ReadAllText(outputPath);
        using (JsonDocument document = JsonDocument.Parse(firstManifest))
        {
            JsonElement root = document.RootElement;
            Assert.AreEqual("picket.release-artifacts.v1", root.GetProperty("Schema").GetString());
            Assert.AreEqual("v1.2.3", root.GetProperty("ReleaseTag").GetString());
            Assert.AreEqual(2, root.GetProperty("AssetCount").GetInt32());
            Assert.AreEqual(7, root.GetProperty("TotalBytes").GetInt64());
            JsonElement[] assets = [.. root.GetProperty("Assets").EnumerateArray()];
            Assert.HasCount(2, assets);
            Assert.AreEqual("Picket.1.2.3.nupkg", assets[0].GetProperty("Name").GetString());
            Assert.AreEqual(2, assets[0].GetProperty("Bytes").GetInt64());
            Assert.AreEqual("picket-v1.2.3-win-x64.zip", assets[1].GetProperty("Name").GetString());
            Assert.AreEqual(5, assets[1].GetProperty("Bytes").GetInt64());
        }

        using Process repeatedProcess = CreateFileBasedAppProcess(ScriptPath, noBuild: true);
        repeatedProcess.StartInfo.ArgumentList.Add("-Directory");
        repeatedProcess.StartInfo.ArgumentList.Add(temp.Path);
        repeatedProcess.StartInfo.ArgumentList.Add("-ReleaseTag");
        repeatedProcess.StartInfo.ArgumentList.Add("v1.2.3");
        repeatedProcess.StartInfo.ArgumentList.Add("-OutputPath");
        repeatedProcess.StartInfo.ArgumentList.Add(outputPath);

        Assert.IsTrue(repeatedProcess.Start(), "Could not restart release artifact manifest generator.");
        (string repeatedStdout, string repeatedStderr) = await WaitForExitAndReadOutputAsync(
            repeatedProcess,
            TestContext.CancellationToken).ConfigureAwait(false);
        Assert.AreEqual(0, repeatedProcess.ExitCode, string.Concat(repeatedStdout, repeatedStderr));
        Assert.AreEqual(firstManifest, File.ReadAllText(outputPath));
        Assert.DoesNotContain("checksums.txt", firstManifest);
        Assert.DoesNotContain(".sha256", firstManifest);
    }

    /// <summary>
    /// Verifies the reproducible randomness calibration matches the checked-in model and published holdout metrics.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task RandomnessCalibrationMatchesCheckedInModel()
    {
        const string ScriptPath = "scripts/Calibrate-RandomnessModel.cs";
        await BuildFileBasedAppAsync(ScriptPath).ConfigureAwait(false);
        await s_fileBasedAppBuildLock.WaitAsync(TestContext.CancellationToken).ConfigureAwait(false);
        try
        {
            using Process process = CreateFileBasedAppProcess(ScriptPath, noBuild: true);
            process.StartInfo.ArgumentList.Add("--verify");

            Assert.IsTrue(process.Start(), "Could not start randomness calibration.");
            (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(process, TestContext.CancellationToken).ConfigureAwait(false);

            Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
            Assert.Contains("accuracy: 0.998047", stdout);
            Assert.Contains("brier score: 0.022121", stdout);
            Assert.Contains("likely-random precision: 1.000000", stdout);
            Assert.Contains("maximum checked-in score delta: 0.000000", stdout);
        }
        finally
        {
            s_fileBasedAppBuildLock.Release();
        }
    }

    /// <summary>
    /// Verifies the reproducible BPE evaluation matches the reviewed rejection decision.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task BpeRandomnessEvaluationMatchesReviewedDecision()
    {
        const string ScriptPath = "scripts/Evaluate-BpeRandomness.cs";
        await BuildFileBasedAppAsync(ScriptPath).ConfigureAwait(false);
        await s_fileBasedAppBuildLock.WaitAsync(TestContext.CancellationToken).ConfigureAwait(false);
        try
        {
            using Process process = CreateFileBasedAppProcess(ScriptPath, noBuild: true);
            process.StartInfo.ArgumentList.Add("--verify");

            Assert.IsTrue(process.Start(), "Could not start BPE randomness evaluation.");
            (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(
                process,
                TestContext.CancellationToken).ConfigureAwait(false);

            Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
            Assert.Contains("baseline", stdout);
            Assert.Contains("  likely-structured recall: 0.746094", stdout);
            Assert.Contains("candidate", stdout);
            Assert.Contains("  likely-structured recall: 0.810547", stdout);
            Assert.Contains("quality gate: fail", stdout);
            Assert.Contains("shipped-threshold gate: fail", stdout);
            Assert.Contains("decision: reject", stdout);

            using Process invalidProcess = CreateFileBasedAppProcess(ScriptPath, noBuild: true);
            invalidProcess.StartInfo.ArgumentList.Add("--unknown");
            Assert.IsTrue(invalidProcess.Start(), "Could not start BPE randomness evaluation with invalid arguments.");
            (string invalidStdout, string invalidStderr) = await WaitForExitAndReadOutputAsync(
                invalidProcess,
                TestContext.CancellationToken).ConfigureAwait(false);

            Assert.AreEqual(2, invalidProcess.ExitCode, invalidStdout);
            Assert.Contains("usage:", invalidStderr);
        }
        finally
        {
            s_fileBasedAppBuildLock.Release();
        }
    }

    /// <summary>
    /// Verifies that the <c>picket-random-v2</c> columns of the token-shape and structured-value tables in
    /// RANDOMNESS.md match what <c>scripts/Evaluate-RandomnessShapes.cs</c> measures.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task RandomnessShapeTablesMatchDocumentation()
    {
        const string ScriptPath = "scripts/Evaluate-RandomnessShapes.cs";
        await BuildFileBasedAppAsync(ScriptPath).ConfigureAwait(false);
        await s_fileBasedAppBuildLock.WaitAsync(TestContext.CancellationToken).ConfigureAwait(false);
        try
        {
            using Process process = CreateFileBasedAppProcess(ScriptPath, noBuild: true);

            Assert.IsTrue(process.Start(), "Could not start randomness shape evaluation.");
            (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(
                process,
                TestContext.CancellationToken).ConfigureAwait(false);

            Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
            string[] documentedRows = ReadRepositoryFile("docs/RANDOMNESS.md").ReplaceLineEndings("\n").Split('\n');
            int measuredRows = 0;
            foreach (string line in stdout.ReplaceLineEndings("\n").Split('\n'))
            {
                // A measured row is "| label | count below 0.5 | count below 0.6 |" or "| label | count |". The
                // documentation lists the first count as the last column of a "| label | v1 | v2 |" row.
                string[] cells = line.Split('|', StringSplitOptions.TrimEntries);
                if (cells.Length < 4 || cells[0].Length != 0 || cells[^1].Length != 0 || cells[2].Length == 0 || !char.IsAsciiDigit(cells[2][0]))
                {
                    continue;
                }

                string rowStart = string.Concat("| ", cells[1], " | ");
                string rowEnd = string.Concat(" | ", cells[2], " |");
                Assert.Contains(
                    row => row.StartsWith(rowStart, StringComparison.Ordinal)
                        && row.EndsWith(rowEnd, StringComparison.Ordinal)
                        && row.Count(static character => character == '|') == 4,
                    documentedRows,
                    $"RANDOMNESS.md has no row for measured line: {line}");
                measuredRows++;
            }

            Assert.AreEqual(12, measuredRows, stdout);
        }
        finally
        {
            s_fileBasedAppBuildLock.Release();
        }
    }

    /// <summary>
    /// Verifies that BPE evaluation dependencies do not enter the shipping dependency graph.
    /// </summary>
    [TestMethod]
    public void BpeEvaluationDependenciesRemainScriptOnly()
    {
        string root = FindRepositoryRoot();
        string centralPackages = ReadRepositoryFile("Directory.Packages.props");
        string evaluation = ReadRepositoryFile("scripts/Evaluate-BpeRandomness.cs");

        Assert.DoesNotContain("Microsoft.ML.Tokenizers", centralPackages);
        Assert.Contains("#:package Microsoft.ML.Tokenizers.Data.Cl100kBase@2.0.0", evaluation);
        foreach (string projectPath in Directory.EnumerateFiles(
            Path.Combine(root, "src"),
            "*.csproj",
            SearchOption.AllDirectories))
        {
            Assert.DoesNotContain(
                "Microsoft.ML.Tokenizers",
                File.ReadAllText(projectPath),
                Path.GetRelativePath(root, projectPath));
        }
    }

    /// <summary>
    /// Verifies that script app helpers have XML documentation comments on declared members.
    /// </summary>
    [TestMethod]
    public void FileBasedScriptMembersHaveXmlDocumentation()
    {
        string root = FindRepositoryRoot();
        List<string> violations = [];

        foreach (string file in EnumerateFileBasedCSharpFiles(root).Order(StringComparer.Ordinal))
        {
            string relative = Path.GetRelativePath(root, file);
            string[] lines = File.ReadAllLines(file);
            for (int i = 0; i < lines.Length; i++)
            {
                if (IsDocumentableScriptMemberDeclaration(lines[i]) && !HasXmlDocumentation(lines, i))
                {
                    violations.Add($"{relative}:{i + 1}: script type and member declarations require XML documentation");
                }
            }
        }

        Assert.IsEmpty(violations);
    }

    /// <summary>
    /// Verifies that the GitHub hosted-alert comparison script writes sanitized coverage gaps.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task GitHubSecretScanningComparisonScriptWritesSanitizedOutput()
    {
        using TempDirectory temp = TempDirectory.Create();
        string oraclePath = Path.Combine(temp.Path, "alerts.json");
        string reportPath = Path.Combine(temp.Path, "picket.jsonl");
        string outputPath = Path.Combine(temp.Path, "comparison.json");

        File.WriteAllText(
            oraclePath,
            """
            {
              "Schema": "picket.github-secret-scanning-oracle.v1",
              "Repository": "owner/repo",
              "State": "open",
              "IncludeLocations": true,
              "CapturedUtc": "2026-07-06T00:00:00.0000000Z",
              "AlertCount": 3,
              "Summary": [
                { "SecretType": "google_api_key", "Count": 2 },
                { "SecretType": "unknown_hosted_type", "Count": 1 }
              ],
              "Alerts": [
                {
                  "Number": 1,
                  "State": "open",
                  "SecretType": "google_api_key",
                  "SecretTypeDisplayName": "Google API Key",
                  "Locations": [
                    { "Type": "commit", "Path": "src/a.cs", "StartLine": 10, "EndLine": 10, "StartColumn": 5, "EndColumn": 44, "CommitSha": "abc123" }
                  ]
                },
                {
                  "Number": 2,
                  "State": "open",
                  "SecretType": "google_api_key",
                  "SecretTypeDisplayName": "Google API Key",
                  "Locations": [
                    { "Type": "commit", "Path": "src/missing.cs", "StartLine": 20, "EndLine": 20, "StartColumn": 1, "EndColumn": 40, "CommitSha": "def456" }
                  ]
                },
                {
                  "Number": 3,
                  "State": "open",
                  "SecretType": "unknown_hosted_type",
                  "SecretTypeDisplayName": "Unknown Hosted Type",
                  "Locations": [
                    { "Type": "commit", "Path": "src/unknown.cs", "StartLine": 30, "EndLine": 30, "StartColumn": 1, "EndColumn": 40 }
                  ]
                }
              ]
            }
            """);
        File.WriteAllText(
            reportPath,
            """
            {"schema":"picket.finding.v1","ruleId":"picket-google-api-key","file":"src/a.cs","startLine":10,"startColumn":5,"commit":"abc123","fingerprint":"fp1","secret":"SHOULD_NOT_APPEAR","match":"SHOULD_NOT_APPEAR","line":"SHOULD_NOT_APPEAR"}
            {"schema":"picket.finding.v1","ruleId":"picket-google-api-key","file":"src/extra.cs","startLine":40,"startColumn":3,"commit":"abc123","fingerprint":"fp2","secret":"SHOULD_NOT_APPEAR","match":"SHOULD_NOT_APPEAR","line":"SHOULD_NOT_APPEAR"}
            """);

        await BuildFileBasedAppAsync("scripts/Compare-GitHubSecretScanningOracle.cs").ConfigureAwait(false);

        using Process process = CreateFileBasedAppProcess("scripts/Compare-GitHubSecretScanningOracle.cs", noBuild: true);
        process.StartInfo.ArgumentList.Add("-OraclePath");
        process.StartInfo.ArgumentList.Add(oraclePath);
        process.StartInfo.ArgumentList.Add("-PicketReportPath");
        process.StartInfo.ArgumentList.Add(reportPath);
        process.StartInfo.ArgumentList.Add("-OutputPath");
        process.StartInfo.ArgumentList.Add(outputPath);

        Assert.IsTrue(process.Start(), "Could not start pwsh.");
        (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(process, TestContext.CancellationToken).ConfigureAwait(false);

        Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
        string comparison = File.ReadAllText(outputPath);
        Assert.DoesNotContain("SHOULD_NOT_APPEAR", comparison);

        using JsonDocument document = JsonDocument.Parse(comparison);
        JsonElement root = document.RootElement;
        Assert.AreEqual("picket.github-secret-scanning-comparison.v1", root.GetProperty("Schema").GetString());
        Assert.AreEqual(1, root.GetProperty("MissingLocationCount").GetInt32());
        Assert.AreEqual(1, root.GetProperty("UnexpectedLocationCount").GetInt32());
        Assert.AreEqual(1, root.GetProperty("UnmappedAlertTypeCount").GetInt32());
        Assert.AreEqual("def456", root.GetProperty("MissingLocations")[0].GetProperty("CommitSha").GetString());
        Assert.AreEqual("abc123", root.GetProperty("UnexpectedLocations")[0].GetProperty("Commit").GetString());
    }

    /// <summary>
    /// Verifies that the GitHub hosted-alert capture script can write alerts without location data.
    /// </summary>
    [TestMethod]
    [DoNotParallelize]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task GitHubSecretScanningCaptureScriptAllowsAlertsWithoutLocations()
    {
        using TempDirectory temp = TempDirectory.Create();
        string toolsPath = Path.Combine(temp.Path, "tools");
        Directory.CreateDirectory(toolsPath);
        WriteFakeGitHubCli(toolsPath);
        string outputPath = Path.Combine(temp.Path, "alerts.json");

        await BuildFileBasedAppAsync("scripts/Capture-GitHubSecretScanningOracle.cs").ConfigureAwait(false);

        using Process process = CreateFileBasedAppProcess("scripts/Capture-GitHubSecretScanningOracle.cs", noBuild: true);
        process.StartInfo.Environment["PATH"] = string.Concat(
            toolsPath,
            Path.PathSeparator,
            Environment.GetEnvironmentVariable("PATH"));
        process.StartInfo.ArgumentList.Add("-Repository");
        process.StartInfo.ArgumentList.Add("owner/repo");
        process.StartInfo.ArgumentList.Add("-State");
        process.StartInfo.ArgumentList.Add("all");
        process.StartInfo.ArgumentList.Add("-OutputPath");
        process.StartInfo.ArgumentList.Add(outputPath);

        Assert.IsTrue(process.Start(), "Could not start pwsh.");
        (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(process, TestContext.CancellationToken).ConfigureAwait(false);

        Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
        string capture = File.ReadAllText(outputPath);
        Assert.DoesNotContain("SHOULD_NOT_APPEAR", capture);

        using JsonDocument document = JsonDocument.Parse(capture);
        JsonElement root = document.RootElement;
        Assert.AreEqual("picket.github-secret-scanning-oracle.v1", root.GetProperty("Schema").GetString());
        Assert.IsFalse(root.GetProperty("IncludeLocations").GetBoolean());
        Assert.AreEqual(1, root.GetProperty("AlertCount").GetInt32());
        Assert.AreEqual("google_api_key", root.GetProperty("Summary")[0].GetProperty("SecretType").GetString());
        Assert.AreEqual(0, root.GetProperty("Alerts")[0].GetProperty("Locations").GetArrayLength());
    }

    /// <summary>
    /// Verifies that checked-in PowerShell scripts parse successfully.
    /// </summary>
    [TestMethod]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task PowerShellScriptsParseSuccessfully()
    {
        string root = FindRepositoryRoot();
        string[] scripts = [.. Directory.EnumerateFiles(root, "*.ps1", SearchOption.AllDirectories)
            .Where(file => IsPortableTextFile(root, file))
            .Order(StringComparer.Ordinal)];
        if (scripts.Length == 0)
        {
            return;
        }

        using Process process = new()
        {
            StartInfo = new ProcessStartInfo("pwsh")
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
            },
        };

        process.StartInfo.ArgumentList.Add("-NoLogo");
        process.StartInfo.ArgumentList.Add("-NoProfile");
        process.StartInfo.ArgumentList.Add("-NonInteractive");
        process.StartInfo.ArgumentList.Add("-Command");
        process.StartInfo.ArgumentList.Add("""
            $failed = $false
            foreach ($path in $args)
            {
                $tokens = $null
                $errors = $null
                [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) > $null
                foreach ($errorRecord in $errors)
                {
                    [Console]::Error.WriteLine("${path}: $($errorRecord.Message)")
                    $failed = $true
                }
            }

            if ($failed)
            {
                exit 1
            }
            """);

        foreach (string script in scripts)
        {
            process.StartInfo.ArgumentList.Add(script);
        }

        Assert.IsTrue(process.Start(), "Could not start pwsh.");
        (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(process, TestContext.CancellationToken).ConfigureAwait(false);

        Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
    }

    private static async Task<(string StandardOutput, string StandardError)> WaitForExitAndReadOutputAsync(Process process, CancellationToken cancellationToken)
    {
        using CancellationTokenRegistration cancellationRegistration = cancellationToken.Register(static state =>
        {
            var startedProcess = (Process)state!;
            try
            {
                if (!startedProcess.HasExited)
                {
                    startedProcess.Kill(entireProcessTree: true);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
            }
        }, process);
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        string stdout = await stdoutTask.ConfigureAwait(false);
        string stderr = await stderrTask.ConfigureAwait(false);

        return (stdout, stderr);
    }

    private static void AssertContainsInOrder(string content, string[] values)
    {
        int previousIndex = -1;
        foreach (string value in values)
        {
            Assert.Contains(value, content);
            int currentIndex = content.IndexOf(value, StringComparison.Ordinal);
            Assert.IsLessThan(currentIndex, previousIndex, $"Expected `{value}` to appear after the previous sidebar item.");
            previousIndex = currentIndex;
        }
    }

    private static JsonObject CreatePerformanceHarnessTestTool(string name, bool useCache, bool reportFromStandardOutput)
    {
        var arguments = new JsonArray(
            "scan",
            ".",
            "--config",
            ".gitleaks.toml",
            "--profile",
            "picket");
        if (useCache)
        {
            arguments.Add("--cache-dir");
            arguments.Add("{session}/cache/test");
            arguments.Add("--cache-mode");
            arguments.Add("secret-hash-only");
        }

        arguments.Add("--report-format");
        arguments.Add("jsonl");
        if (!reportFromStandardOutput)
        {
            arguments.Add("--report-path");
            arguments.Add("{report}");
        }

        arguments.Add("--redact=100");
        arguments.Add("--diagnostics=cpu");
        arguments.Add("--diagnostics-dir");
        arguments.Add("{report}.diagnostics");
        return new JsonObject
        {
            ["Name"] = name,
            ["ExecutableEnvironmentVariable"] = "PICKET_PERFORMANCE_TEST_BIN",
            ["Repository"] = "{repositoryRoot}",
            ["RequireRepositoryCommitInVersion"] = true,
            ["WorkingDirectory"] = "{corpus}",
            ["VersionArguments"] = new JsonArray("version"),
            ["Arguments"] = arguments,
            ["AllowedExitCodes"] = new JsonArray(0, 1),
            ["ReportFormat"] = "jsonl",
            ["ReportSource"] = reportFromStandardOutput ? "stdout" : "file",
            ["DiagnosticsFile"] = "{report}.diagnostics/cpu.json",
            ["DiagnosticsFormat"] = "picket-cpu-json",
            ["ParityExcludedProperties"] = new JsonArray("line", "match", "matchSha256", "secret"),
            ["ParityGroup"] = "test-parity",
        };
    }

    private async Task BuildFileBasedAppAsync(string relativePath)
    {
        await s_fileBasedAppBuildLock.WaitAsync(TestContext.CancellationToken).ConfigureAwait(false);
        try
        {
            using Process process = CreateDotNetProcess();
            process.StartInfo.ArgumentList.Add("build");
            process.StartInfo.ArgumentList.Add(ResolveRepositoryPath(relativePath));
            process.StartInfo.ArgumentList.Add("--nologo");
            process.StartInfo.ArgumentList.Add("--verbosity");
            process.StartInfo.ArgumentList.Add("quiet");

            Assert.IsTrue(process.Start(), "Could not start dotnet.");
            (string stdout, string stderr) = await WaitForExitAndReadOutputAsync(process, TestContext.CancellationToken).ConfigureAwait(false);

            Assert.AreEqual(0, process.ExitCode, string.Concat(relativePath, Environment.NewLine, stdout, stderr));
        }
        finally
        {
            s_fileBasedAppBuildLock.Release();
        }
    }

    private static Process CreateFileBasedAppProcess(string relativePath, bool noBuild)
    {
        Process process = CreateDotNetProcess();
        process.StartInfo.ArgumentList.Add("run");
        process.StartInfo.ArgumentList.Add("--file");
        process.StartInfo.ArgumentList.Add(ResolveRepositoryPath(relativePath));
        if (noBuild)
        {
            process.StartInfo.ArgumentList.Add("--no-build");
        }

        process.StartInfo.ArgumentList.Add("--");
        return process;
    }

    private static Process CreateDotNetProcess()
    {
        return new Process
        {
            StartInfo = new ProcessStartInfo("dotnet")
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
            },
        };
    }

    private static void RunGitCommand(
        string workingDirectory,
        string firstArgument,
        string? secondArgument = null,
        string? thirdArgument = null,
        string? fourthArgument = null)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo("git")
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
                WorkingDirectory = workingDirectory,
            },
        };
        process.StartInfo.ArgumentList.Add(firstArgument);
        if (secondArgument is not null)
        {
            process.StartInfo.ArgumentList.Add(secondArgument);
        }

        if (thirdArgument is not null)
        {
            process.StartInfo.ArgumentList.Add(thirdArgument);
        }

        if (fourthArgument is not null)
        {
            process.StartInfo.ArgumentList.Add(fourthArgument);
        }

        Assert.IsTrue(process.Start(), "Could not start git.");
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        string stdout = stdoutTask.GetAwaiter().GetResult();
        string stderr = stderrTask.GetAwaiter().GetResult();
        Assert.AreEqual(0, process.ExitCode, string.Concat(stdout, stderr));
    }

    private static void WriteFakeGitHubCli(string toolsPath)
    {
        const string AlertsJson = """
            [[{"number":1,"state":"open","secret_type":"google_api_key","secret_type_display_name":"Google API Key","created_at":"2026-07-06T00:00:00Z","updated_at":"2026-07-06T00:00:00Z","resolved_at":null,"resolution":null,"html_url":"https://example.invalid/alerts/1","locations_url":"https://example.invalid/locations","secret":"SHOULD_NOT_APPEAR"}]]
            """;
        if (OperatingSystem.IsWindows())
        {
            string scriptPath = Path.Combine(toolsPath, "gh.cmd");
            File.WriteAllText(
                scriptPath,
                string.Concat(
                    "@echo off\n",
                    "echo ",
                    AlertsJson.Trim(),
                    "\n",
                    "exit /b 0\n"));
            return;
        }

        string executablePath = Path.Combine(toolsPath, "gh");
        File.WriteAllText(
            executablePath,
            string.Concat(
                "#!/bin/sh\n",
                "cat <<'JSON'\n",
                AlertsJson.Trim(),
                "\nJSON\n"));
        File.SetUnixFileMode(
            executablePath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private static bool IsFileBasedApp(string path)
    {
        string? firstLine = File.ReadLines(path).FirstOrDefault();
        return string.Equals(firstLine, "#!/usr/bin/env -S dotnet --", StringComparison.Ordinal);
    }

    private static IEnumerable<string> EnumerateFileBasedAppFiles(string root)
    {
        foreach (string file in EnumerateFileBasedCSharpFiles(root))
        {
            if (IsFileBasedApp(file))
            {
                yield return file;
            }
        }
    }

    private static IEnumerable<string> EnumerateFileBasedCSharpFiles(string root)
    {
        foreach (string directory in s_fileBasedAppDirectories)
        {
            string path = Path.Combine(root, directory);
            if (!Directory.Exists(path))
            {
                continue;
            }

            foreach (string file in Directory.EnumerateFiles(path, "*.cs", SearchOption.TopDirectoryOnly))
            {
                yield return file;
            }
        }
    }

    private static bool IsDocumentableScriptMemberDeclaration(string line)
    {
        string trimmed = line.TrimStart();
        if (!trimmed.StartsWith("internal ", StringComparison.Ordinal)
            && !trimmed.StartsWith("private ", StringComparison.Ordinal)
            && !trimmed.StartsWith("public ", StringComparison.Ordinal)
            && !trimmed.StartsWith("protected ", StringComparison.Ordinal))
        {
            return false;
        }

        return trimmed.Contains(" class ", StringComparison.Ordinal)
            || trimmed.Contains(" struct ", StringComparison.Ordinal)
            || trimmed.Contains(" interface ", StringComparison.Ordinal)
            || trimmed.Contains(" enum ", StringComparison.Ordinal)
            || trimmed.Contains(" delegate ", StringComparison.Ordinal)
            || trimmed.Contains(" static ", StringComparison.Ordinal)
            || trimmed.StartsWith("private const ", StringComparison.Ordinal)
            || trimmed.StartsWith("internal const ", StringComparison.Ordinal)
            || trimmed.StartsWith("public const ", StringComparison.Ordinal);
    }

    private static bool HasXmlDocumentation(string[] lines, int declarationLineIndex)
    {
        for (int i = declarationLineIndex - 1; i >= 0; i--)
        {
            string trimmed = lines[i].TrimStart();
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (trimmed.StartsWith('['))
            {
                continue;
            }

            return trimmed.StartsWith("///", StringComparison.Ordinal);
        }

        return false;
    }

    [GeneratedRegex(
        @"^\s*(?:(?:public|internal|private|protected|file)\s+)*(?:(?:abstract|sealed|static|partial|readonly|ref|unsafe)\s+)*(?:record\s+)?(?:class|struct|interface|enum|delegate)\s+",
        RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex CreateTypeDeclarationPattern();

    [GeneratedRegex("pages: write", RegexOptions.CultureInvariant)]
    private static partial Regex PagesWritePattern();

    private static void AddMarketplaceValidatorArguments(Process process, string vsixPath, string checksumPath)
    {
        process.StartInfo.ArgumentList.Add("-ReleaseTag");
        process.StartInfo.ArgumentList.Add("v0.1.3");
        process.StartInfo.ArgumentList.Add("-VsixPath");
        process.StartInfo.ArgumentList.Add(vsixPath);
        process.StartInfo.ArgumentList.Add("-ChecksumPath");
        process.StartInfo.ArgumentList.Add(checksumPath);
    }

    private static void CreateMarketplaceTestVsix(string path)
    {
        using FileStream file = new(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        using var archive = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: false);
        AddRepositoryFileToArchive(archive, "CHANGELOG.md", "azure-devops/CHANGELOG.md");
        AddRepositoryFileToArchive(archive, "COMPATIBILITY.md", "azure-devops/COMPATIBILITY.md");
        AddRepositoryFileToArchive(archive, "LICENSE", "azure-devops/LICENSE");
        AddRepositoryFileToArchive(archive, "PRIVACY.md", "azure-devops/PRIVACY.md");
        AddRepositoryFileToArchive(archive, "README.md", "azure-devops/README.md");
        AddTextToArchive(
            archive,
            "extension.vsixmanifest",
            """
            <?xml version="1.0" encoding="utf-8"?>
            <PackageManifest xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
              <Metadata>
                <Identity Id="picket" Version="0.1.3" Publisher="willibrandon" />
              </Metadata>
            </PackageManifest>
            """);
        AddRepositoryFileToArchive(archive, "images/extension-icon.png", "azure-devops/images/extension-icon.png");
        AddRepositoryFileToArchive(archive, "tasks/PicketScanV1/icon.png", "azure-devops/tasks/PicketScanV1/icon.png");
        AddRepositoryFileToArchive(archive, "tasks/PicketScanV1/index.js", "azure-devops/tasks/PicketScanV1/index.js");
        AddRepositoryFileToArchive(archive, "tasks/PicketScanV1/task.json", "azure-devops/tasks/PicketScanV1/task.json");
    }

    private static void AddRepositoryFileToArchive(ZipArchive archive, string entryName, string relativePath)
    {
        ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.NoCompression);
        using Stream output = entry.Open();
        using FileStream input = File.OpenRead(ResolveRepositoryPath(relativePath));
        input.CopyTo(output);
    }

    private static void AddTextToArchive(ZipArchive archive, string entryName, string content)
    {
        ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.NoCompression);
        using Stream output = entry.Open();
        output.Write(Encoding.UTF8.GetBytes(content));
    }

    private static string FindRepositoryRoot()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Picket.slnx")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        throw new DirectoryNotFoundException("Could not find repository root.");
    }

    private static void AssertActionReference(string workflows, string action, string expectedReference)
    {
        string marker = $"uses: {action}@";
        int references = 0;

        foreach (string line in workflows.Split('\n'))
        {
            if (!line.Contains(marker, StringComparison.Ordinal))
            {
                continue;
            }

            references++;
            Assert.Contains($"uses: {expectedReference}", line);
        }

        Assert.IsGreaterThan(0, references, $"No {action} references were found.");
    }

    private static bool IsRepositorySourceFile(string root, string file)
    {
        string relative = Path.GetRelativePath(root, file);
        string normalized = relative.Replace(Path.DirectorySeparatorChar, '/');
        return !normalized.Equals("src/Picket.Cli/Program.cs", StringComparison.Ordinal)
            && !relative.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
            && !relative.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal);
    }

    private static bool IsRepositoryCSharpFile(string root, string file)
    {
        string relative = Path.GetRelativePath(root, file);
        string normalized = relative.Replace(Path.DirectorySeparatorChar, '/');
        return (normalized.StartsWith("src/", StringComparison.Ordinal)
                || normalized.StartsWith("tests/", StringComparison.Ordinal)
                || normalized.StartsWith("tools/", StringComparison.Ordinal)
                || normalized.StartsWith("scripts/", StringComparison.Ordinal)
                || normalized.StartsWith(".github/actions/", StringComparison.Ordinal)
                || normalized.StartsWith("benchmarks/", StringComparison.Ordinal))
            && !relative.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
            && !relative.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal);
    }

    private static string GetUsingSortKey(string usingDirective)
    {
        string key = usingDirective["using ".Length..].Trim();
        return key.EndsWith(';') ? key[..^1] : key;
    }

    private static IEnumerable<string> EnumeratePortableTextFiles(string root)
    {
        foreach (string relativePath in s_portableTextRoots)
        {
            string path = ResolveRepositoryPath(relativePath);
            if (File.Exists(path))
            {
                yield return path;
                continue;
            }

            if (!Directory.Exists(path))
            {
                continue;
            }

            foreach (string file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
            {
                if (IsPortableTextFile(root, file))
                {
                    yield return file;
                }
            }
        }
    }

    private static bool IsPortableTextFile(string root, string file)
    {
        string relative = Path.GetRelativePath(root, file);
        string normalized = relative.Replace(Path.DirectorySeparatorChar, '/');
        if (normalized.Contains("/bin/", StringComparison.Ordinal)
            || normalized.Contains("/obj/", StringComparison.Ordinal)
            || normalized.Contains("/node_modules/", StringComparison.Ordinal)
            || normalized.StartsWith("TestResults/", StringComparison.Ordinal)
            || normalized.StartsWith("artifacts/", StringComparison.Ordinal))
        {
            return false;
        }

        return Path.GetExtension(file) switch
        {
            ".cs" or ".js" or ".json" or ".md" or ".ps1" or ".txt" or ".yaml" or ".yml" => true,
            _ => false,
        };
    }

    private static string ReadRepositoryFile(string relativePath)
    {
        return File.ReadAllText(ResolveRepositoryPath(relativePath));
    }

    private static string ReadActionInputBlock(string action, string inputName)
    {
        string marker = $"  {inputName}:";
        int start = action.IndexOf(marker, StringComparison.Ordinal);
        Assert.IsGreaterThanOrEqualTo(0, start, $"Missing GitHub Action input: {inputName}");

        int end = action.Length;
        int lineStart = action.IndexOf('\n', start);
        while (lineStart >= 0 && lineStart + 1 < action.Length)
        {
            int candidateStart = lineStart + 1;
            if (action.AsSpan(candidateStart).StartsWith("  ", StringComparison.Ordinal)
                && !action.AsSpan(candidateStart).StartsWith("    ", StringComparison.Ordinal))
            {
                end = candidateStart;
                break;
            }

            lineStart = action.IndexOf('\n', candidateStart);
        }

        return action[start..end];
    }

    private static XElement ReadProjectFile(string relativePath)
    {
        return XElement.Load(ResolveRepositoryPath(relativePath));
    }

    private static HashSet<string> ReadJsonNameSet(JsonElement array)
    {
        return ReadJsonPropertySet(array, "name");
    }

    private static HashSet<string> ReadJsonPropertySet(JsonElement array, string propertyName)
    {
        var values = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.TryGetProperty(propertyName, out JsonElement value))
            {
                values.Add(value.GetString() ?? string.Empty);
            }
        }

        return values;
    }

    private static (int Width, int Height) ReadPngDimensions(string relativePath)
    {
        byte[] bytes = File.ReadAllBytes(ResolveRepositoryPath(relativePath));
        ReadOnlySpan<byte> pngSignature = [137, 80, 78, 71, 13, 10, 26, 10];
        if (bytes.Length < 24
            || !bytes.AsSpan(0, pngSignature.Length).SequenceEqual(pngSignature)
            || !bytes.AsSpan(12, 4).SequenceEqual("IHDR"u8))
        {
            throw new InvalidDataException($"Repository asset '{relativePath}' is not a valid PNG with an IHDR chunk.");
        }

        return (
            BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(16, sizeof(int))),
            BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(20, sizeof(int))));
    }

    private static XElement ReadPublishProfile(string name)
    {
        string path = Path.Combine(
            FindRepositoryRoot(),
            "src",
            "Picket.Cli",
            "Properties",
            "PublishProfiles",
            string.Concat(name, ".pubxml"));
        Assert.IsTrue(File.Exists(path), $"Missing publish profile: {name}");
        return XElement.Load(path);
    }

    private static XElement ReadPublishProfile(string projectRelativePath, string name)
    {
        string path = Path.Combine(
            FindRepositoryRoot(),
            projectRelativePath.Replace('/', Path.DirectorySeparatorChar),
            "Properties",
            "PublishProfiles",
            string.Concat(name, ".pubxml"));
        Assert.IsTrue(File.Exists(path), $"Missing publish profile: {projectRelativePath}/{name}");
        return XElement.Load(path);
    }

    private static void AssertCommonNativeAotProfile(XElement profile)
    {
        AssertProfileProperty(profile, "Configuration", "Release");
        AssertProfileProperty(profile, "PublishAot", "true");
        AssertProfileProperty(profile, "SelfContained", "true");
        AssertProfileProperty(profile, "PublishSingleFile", "true");
        AssertProfileProperty(profile, "InvariantGlobalization", "true");
        AssertProfileProperty(profile, "EnableUnsafeBinaryFormatterSerialization", "false");
        AssertProfileProperty(profile, "EnableUnsafeUTF7Encoding", "false");
        AssertProfileProperty(profile, "MetadataUpdaterSupport", "false");
        AssertProfileProperty(profile, "XmlResolverIsNetworkingEnabledByDefault", "false");
        AssertProfileProperty(profile, "UseSizeOptimizedLinq", "true");
        AssertProfileProperty(profile, "Http3Support", "false");
    }

    private static void AssertProfileProperty(XElement profile, string name, string expected)
    {
        AssertProjectProperty(profile, name, expected);
    }

    private static void AssertProfileProperty(XElement profile, string name, string condition, string expected)
    {
        XElement[] properties = profile.Element("PropertyGroup")?
            .Elements(name)
            .Where(element => string.Equals((string?)element.Attribute("Condition"), condition, StringComparison.Ordinal))
            .ToArray() ?? [];
        Assert.HasCount(1, properties, $"Unexpected project property {name} with condition {condition}.");
        Assert.AreEqual(expected, properties[0].Value, $"Unexpected project property {name} with condition {condition}.");
    }

    private static void AssertAotMetadataSuppression(string project)
    {
        Assert.Contains("<NoWarn>$(NoWarn);IL3058</NoWarn>", project);
        Assert.Contains("https://github.com/willibrandon/picket/issues/1", project);
    }

    private static void AssertProfileStripSymbolsExceptMacOs(XElement profile)
    {
        AssertProfileProperty(profile, "StripSymbols", MacOsStripSymbolsCondition, "false");
        AssertProfileProperty(profile, "StripSymbols", NonMacOsStripSymbolsCondition, "true");
    }

    private static void AssertProfileDisablesPublicDebugSymbols(XElement profile)
    {
        AssertProfileProperty(profile, "DebugSymbols", "false");
        AssertProfileProperty(profile, "DebugType", "none");
        AssertProfileProperty(profile, "NativeDebugSymbols", "false");
        AssertProfileProperty(profile, "CopyOutputSymbolsToPublishDirectory", "false");
    }

    private static void AssertEmbeddablePackage(string relativePath, string packageId)
    {
        XElement project = ReadProjectFile(relativePath);

        AssertProjectProperty(project, "TargetFrameworks", "net9.0;net10.0");
        AssertProjectProperty(project, "IsPackable", "true");
        AssertProjectProperty(project, "PackageId", packageId);
        AssertProjectPropertyIsNotEmpty(project, "Description");
        AssertProjectPropertyContains(project, "PackageTags", "$(PackageTags)");
        AssertProjectProperty(project, "IsAotCompatible", "true");
        AssertProjectProperty(project, "EnableTrimAnalyzer", "true");
        AssertProjectProperty(project, "EnableAotAnalyzer", "true");
        AssertProjectProperty(project, "EnableSingleFileAnalyzer", "true");
    }

    private static void AssertToolPackage(string relativePath, string packageId, string commandName)
    {
        XElement project = ReadProjectFile(relativePath);

        AssertProjectProperty(project, "TargetFramework", "net10.0");
        AssertProjectProperty(project, "IsPackable", "true");
        AssertProjectProperty(project, "PackAsTool", "true");
        AssertProjectProperty(project, "ToolCommandName", commandName);
        AssertProjectProperty(project, "PackageId", packageId);
        AssertProjectProperty(project, "PublishAot", "true");
        AssertProjectProperty(project, "IncludeSymbols", "false");
        AssertProjectProperty(project, "ToolPackageRuntimeIdentifiers", "win-x64;win-arm64;linux-x64;linux-arm64;linux-musl-x64;linux-musl-arm64;osx-x64;osx-arm64");
        AssertProjectProperty(project, "RuntimeIdentifiers", "$(ToolPackageRuntimeIdentifiers)");
        AssertProjectPropertyIsNotEmpty(project, "Description");
        AssertProjectPropertyContains(project, "PackageTags", "$(PackageTags)");
        AssertProjectProperty(project, "IsAotCompatible", "true");
        AssertProjectProperty(project, "EnableTrimAnalyzer", "true");
        AssertProjectProperty(project, "EnableAotAnalyzer", "true");
        AssertProjectProperty(project, "EnableSingleFileAnalyzer", "true");
    }

    private static void AssertProjectIsNotPackable(string relativePath)
    {
        AssertProjectProperty(ReadProjectFile(relativePath), "IsPackable", "false");
    }

    private static void AssertProjectProperty(XElement project, string name, string expected)
    {
        string? actual = ReadProjectProperty(project, name);
        Assert.AreEqual(expected, actual, $"Unexpected project property {name}.");
    }

    private static void AssertProjectPropertyContains(XElement project, string name, string expected)
    {
        string actual = ReadRequiredProjectProperty(project, name);
        Assert.Contains(expected, actual);
    }

    private static void AssertProjectPropertyIsNotEmpty(XElement project, string name)
    {
        string actual = ReadRequiredProjectProperty(project, name);
        Assert.AreNotEqual(string.Empty, actual, $"Project property {name} must not be empty.");
    }

    private static string? ReadProjectProperty(XElement project, string name)
    {
        return project.Element("PropertyGroup")?.Element(name)?.Value;
    }

    private static void AssertProjectItem(
        XElement project,
        string itemName,
        string include,
        string metadataName,
        string metadataValue)
    {
        foreach (XElement item in project.Elements("ItemGroup").Elements(itemName))
        {
            if (item.Attribute("Include")?.Value == include
                && item.Attribute(metadataName)?.Value == metadataValue)
            {
                return;
            }
        }

        Assert.Fail($"Missing project item {itemName} Include={include} {metadataName}={metadataValue}.");
    }

    private static string ReadRequiredProjectProperty(XElement project, string name)
    {
        string? actual = ReadProjectProperty(project, name);
        if (actual is null)
        {
            Assert.Fail($"Missing project property {name}.");
        }

        return actual;
    }

    private static string ResolveRepositoryPath(string relativePath)
    {
        return Path.Combine(FindRepositoryRoot(), relativePath.Replace('/', Path.DirectorySeparatorChar));
    }
}
