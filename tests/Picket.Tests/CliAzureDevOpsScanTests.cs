using System.Diagnostics;

namespace Picket.Tests;

/// <summary>
/// Tests native Azure DevOps source scanning through the built executable.
/// </summary>
[TestClass]
public sealed class CliAzureDevOpsScanTests
{
    /// <summary>
    /// Gets or sets the MSTest context for the current test.
    /// </summary>
    public TestContext TestContext { get; set; } = null!;

    /// <summary>
    /// Verifies that native scan can enumerate Azure Repos files and scan them through the normal report path.
    /// </summary>
    [TestMethod]
    public async Task ScanReadsAzureDevOpsRepositoryFiles()
    {
        using TempDirectory root = TempDirectory.Create();
        using var server = new AzureDevOpsFixtureServer("token-12345");
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            server.Endpoint.AbsoluteUri,
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-repository",
            "picket",
            "--allow-non-public-source-endpoints",
            "--allow-insecure-source-endpoints",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"token\"", result.Stdout);
        Assert.Contains("\"file\":\"azure-devops/test/picket/src/appsettings.txt\"", result.Stdout);
        Assert.Contains("Basic ", server.LastAuthorization);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that Azure DevOps remote source scans reject unbounded download caps.
    /// </summary>
    [TestMethod]
    public async Task ScanRejectsUnboundedAzureDevOpsRemoteDownloads()
    {
        using TempDirectory root = TempDirectory.Create();
        using var server = new AzureDevOpsFixtureServer("token-12345");
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            server.Endpoint.AbsoluteUri,
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-repository",
            "picket",
            "--allow-non-public-source-endpoints",
            "--allow-insecure-source-endpoints",
            "--max-target-megabytes=0",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(NativeOperationalExitCode, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("Remote download byte caps must be greater than zero.", result.Stderr);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scan can enumerate an Azure DevOps pull request source commit.
    /// </summary>
    [TestMethod]
    public async Task ScanReadsAzureDevOpsPullRequestSourceFiles()
    {
        using TempDirectory root = TempDirectory.Create();
        using var server = new AzureDevOpsFixtureServer("token-12345");
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            server.Endpoint.AbsoluteUri,
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-repository",
            "picket",
            "--azure-devops-pull-request",
            "42",
            "--allow-non-public-source-endpoints",
            "--allow-insecure-source-endpoints",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"token\"", result.Stdout);
        Assert.Contains("\"file\":\"azure-devops/test/picket/src/appsettings.txt\"", result.Stdout);
        Assert.Contains("/pullRequests/42?", server.RequestTargets);
        Assert.Contains("versionDescriptor.version=abcdef1234567890", server.RequestTargets);
        Assert.Contains("versionDescriptor.versionType=commit", server.RequestTargets);
        Assert.Contains("Basic ", server.LastAuthorization);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scan can include Azure DevOps wiki backing repositories.
    /// </summary>
    [TestMethod]
    public async Task ScanReadsAzureDevOpsWikiFilesWhenEnabled()
    {
        using TempDirectory root = TempDirectory.Create();
        using var server = new AzureDevOpsFixtureServer("token-12345");
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            server.Endpoint.AbsoluteUri,
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-include-wikis",
            "--allow-non-public-source-endpoints",
            "--allow-insecure-source-endpoints",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"azure-devops/test/picket/src/appsettings.txt\"", result.Stdout);
        Assert.Contains("\"file\":\"azure-devops-wiki/test/Team%20Wiki/Home.md\"", result.Stdout);
        Assert.Contains("Basic ", server.LastAuthorization);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scan can include Azure DevOps build artifacts and logs.
    /// </summary>
    [TestMethod]
    public async Task ScanReadsAzureDevOpsBuildArtifactsAndLogsWhenEnabled()
    {
        using TempDirectory root = TempDirectory.Create();
        using var server = new AzureDevOpsFixtureServer("token-12345");
        string configPath = WriteTokenConfig(root.Path);
        string diagnosticsPath = Path.Combine(root.Path, "diagnostics");
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            server.Endpoint.AbsoluteUri,
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-build-id",
            "77",
            "--azure-devops-include-artifacts",
            "--azure-devops-include-logs",
            "--allow-non-public-source-endpoints",
            "--allow-insecure-source-endpoints",
            "-c",
            configPath,
            "-f",
            "jsonl",
            "--redact=100",
            "--diagnostics",
            "trace",
            "--diagnostics-dir",
            diagnosticsPath).ConfigureAwait(false);
        string diagnostics = File.ReadAllText(Path.Combine(diagnosticsPath, "trace.jsonl"));

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"azure-devops/test/picket/src/appsettings.txt\"", result.Stdout);
        Assert.Contains("\"file\":\"azure-devops-build/test/77/artifacts/drop.zip!nested/artifact.txt\"", result.Stdout);
        Assert.Contains("\"file\":\"azure-devops-build/test/77/logs/4.log\"", result.Stdout);
        Assert.Contains("/_apis/build/builds/77/artifacts?", server.RequestTargets);
        Assert.Contains("/_apis/build/builds/77/logs?", server.RequestTargets);
        Assert.Contains("Basic ", server.LastAuthorization);
        Assert.Contains("\"event\":\"scan.stop\"", diagnostics);
        Assert.DoesNotContain("artifact-token-2468", result.Stdout);
        Assert.DoesNotContain("artifact-token-2468", result.Stderr);
        Assert.DoesNotContain("artifact-token-2468", diagnostics);
        Assert.DoesNotContain("log-token-1357", result.Stdout);
        Assert.DoesNotContain("log-token-1357", result.Stderr);
        Assert.DoesNotContain("log-token-1357", diagnostics);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
        Assert.DoesNotContain("test-pat-secret", diagnostics);
    }

    /// <summary>
    /// Verifies that native scan can include classic Azure DevOps release artifacts.
    /// </summary>
    [TestMethod]
    public async Task ScanReadsAzureDevOpsReleaseArtifactsWhenEnabled()
    {
        using TempDirectory root = TempDirectory.Create();
        using var server = new AzureDevOpsFixtureServer("token-12345");
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            server.Endpoint.AbsoluteUri,
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-release-id",
            "88",
            "--azure-devops-include-release-artifacts",
            "--allow-non-public-source-endpoints",
            "--allow-insecure-source-endpoints",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"azure-devops/test/picket/src/appsettings.txt\"", result.Stdout);
        Assert.Contains("\"file\":\"azure-devops-release/test/88/artifacts/release-drop/release-drop.zip!release/artifact.txt\"", result.Stdout);
        Assert.Contains("/_apis/release/releases/88?", server.RequestTargets);
        Assert.Contains("/_apis/build/builds/99/artifacts?", server.RequestTargets);
        Assert.Contains("Basic ", server.LastAuthorization);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scans can include the latest NuGet packages from Azure Artifacts feeds.
    /// </summary>
    [TestMethod]
    public async Task ScanReadsAzureArtifactsNuGetPackagesWhenEnabled()
    {
        using TempDirectory root = TempDirectory.Create();
        using var server = new AzureDevOpsFixtureServer("token-12345");
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            server.Endpoint.AbsoluteUri,
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-repository",
            "picket",
            "--azure-devops-include-packages",
            "--azure-devops-feed",
            "feed-id",
            "--azure-devops-package",
            "Picket.Sample",
            "--allow-non-public-source-endpoints",
            "--allow-insecure-source-endpoints",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"azure-devops/test/artifacts/feed-id/Picket.Sample/1.2.3/Picket.Sample.nupkg!content/package.txt\"", result.Stdout);
        Assert.Contains("/_apis/packaging/Feeds/feed-id/packages?", server.RequestTargets);
        Assert.Contains("/_apis/packaging/feeds/feed-id/nuget/packages/Picket.Sample/versions/1.2.3/content?", server.RequestTargets);
        Assert.Contains("Basic ", server.LastAuthorization);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that Azure Artifacts package downloads inherit the native target byte cap when no package cap is supplied.
    /// </summary>
    [TestMethod]
    public async Task ScanAppliesTargetByteCapToAzureArtifactsPackages()
    {
        using TempDirectory root = TempDirectory.Create();
        using var server = new AzureDevOpsFixtureServer("clean", new byte[1_000_001]);
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            server.Endpoint.AbsoluteUri,
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-repository",
            "picket",
            "--azure-devops-include-packages",
            "--azure-devops-feed",
            "feed-id",
            "--azure-devops-package",
            "Picket.Sample",
            "--max-target-megabytes",
            "1",
            "--allow-non-public-source-endpoints",
            "--allow-insecure-source-endpoints",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("Azure Artifacts package skipped because the byte limit was exceeded", result.Stderr);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that package-only settings cannot silently do nothing when Azure Artifacts scanning is disabled.
    /// </summary>
    [TestMethod]
    public async Task ScanRejectsAzureArtifactsPackageLimitWithoutPackageScanning()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-organization",
            "willibrandon",
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-max-package-megabytes",
            "50",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(NativeOperationalExitCode, result.ExitCode);
        Assert.Contains("Azure Artifacts package limits require package scanning to be enabled", result.Stderr);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that branch and pull request source scopes are mutually exclusive.
    /// </summary>
    [TestMethod]
    public async Task ScanRejectsAzureDevOpsBranchAndPullRequest()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            "https://dev.azure.com/willibrandon/",
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-branch",
            "main",
            "--azure-devops-pull-request",
            "42",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(NativeOperationalExitCode, result.ExitCode);
        Assert.Contains("either --azure-devops-branch or --azure-devops-pull-request", result.Stderr);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that an explicitly disabled wiki option does not trigger Azure DevOps enumeration.
    /// </summary>
    [TestMethod]
    public async Task ScanDoesNotRequireAzureDevOpsEndpointWhenWikiEnumerationIsDisabled()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            new Dictionary<string, string?>(),
            "scan",
            "--azure-devops-include-wikis=false",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.DoesNotContain("Azure DevOps source scan requires", result.Stderr);
    }

    /// <summary>
    /// Verifies that an explicitly disabled artifact option does not trigger Azure DevOps enumeration.
    /// </summary>
    [TestMethod]
    public async Task ScanDoesNotRequireAzureDevOpsEndpointWhenArtifactEnumerationIsDisabled()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            new Dictionary<string, string?>(),
            "scan",
            "--azure-devops-include-artifacts=false",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.DoesNotContain("Azure DevOps source scan requires", result.Stderr);
    }

    /// <summary>
    /// Verifies that build artifact scans require an explicit build ID.
    /// </summary>
    [TestMethod]
    public async Task ScanRejectsAzureDevOpsArtifactsWithoutBuildId()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            "https://dev.azure.com/willibrandon/",
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "--azure-devops-project",
            "test",
            "--azure-devops-include-artifacts",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(NativeOperationalExitCode, result.ExitCode);
        Assert.Contains("--azure-devops-build-id", result.Stderr);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    /// <summary>
    /// Verifies that native Azure DevOps scan endpoints are guarded before any provider request is made.
    /// </summary>
    [TestMethod]
    public async Task ScanBlocksNonPublicAzureDevOpsEndpointByDefault()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_AZURE_DEVOPS_TEST_TOKEN"] = "test-pat-secret",
        };

        CliResult result = await RunCliWithEnvironmentAsync(
            root.Path,
            environment,
            "scan",
            "--azure-devops-endpoint",
            "https://127.0.0.1/willibrandon/",
            "--azure-devops-token-env",
            "PICKET_AZURE_DEVOPS_TEST_TOKEN",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(NativeOperationalExitCode, result.ExitCode);
        Assert.Contains("blocked Azure DevOps endpoint", result.Stderr);
        Assert.DoesNotContain("test-pat-secret", result.Stdout);
        Assert.DoesNotContain("test-pat-secret", result.Stderr);
    }

    private const int NativeOperationalExitCode = 2;

    private async Task<CliResult> RunCliWithEnvironmentAsync(
        string workingDirectory,
        IReadOnlyDictionary<string, string?> environment,
        params string[] arguments)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo(GetCliExecutablePath())
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            WorkingDirectory = workingDirectory,
        };
        foreach (string argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }

        process.StartInfo.Environment.Remove("GITLEAKS_CONFIG");
        process.StartInfo.Environment.Remove("GITLEAKS_CONFIG_TOML");
        process.StartInfo.Environment.Remove("PICKET_CONFIG");
        process.StartInfo.Environment.Remove("PICKET_CONFIG_TOML");
        foreach (KeyValuePair<string, string?> variable in environment)
        {
            if (variable.Value is null)
            {
                process.StartInfo.Environment.Remove(variable.Key);
            }
            else
            {
                process.StartInfo.Environment[variable.Key] = variable.Value;
            }
        }

        process.Start();
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync(TestContext.CancellationToken);
        Task<string> stderrTask = process.StandardError.ReadToEndAsync(TestContext.CancellationToken);
        string stdout = await stdoutTask.ConfigureAwait(false);
        string stderr = await stderrTask.ConfigureAwait(false);
        await process.WaitForExitAsync(TestContext.CancellationToken).ConfigureAwait(false);
        return new CliResult(process.ExitCode, stdout, stderr);
    }

    private static string WriteTokenConfig(string root)
    {
        string configPath = Path.Combine(root, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            """);
        return configPath;
    }

    private static string GetCliExecutablePath()
    {
        return CliExecutablePath.Resolve(GetRepositoryRoot(), GetBuildConfiguration());
    }

    private static string GetBuildConfiguration()
    {
        string? directory = AppContext.BaseDirectory;
        while (directory is not null)
        {
            var info = new DirectoryInfo(directory);
            if (info.Parent?.Name.Equals("bin", StringComparison.Ordinal) == true)
            {
                return info.Name;
            }

            directory = info.Parent?.FullName;
        }

        return "Debug";
    }

    private static string GetRepositoryRoot()
    {
        string? directory = AppContext.BaseDirectory;
        while (directory is not null && !File.Exists(Path.Combine(directory, "Picket.slnx")))
        {
            directory = Directory.GetParent(directory)?.FullName;
        }

        return directory ?? throw new DirectoryNotFoundException("Could not locate repository root.");
    }
}
