using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using Picket.Rules;
using Picket.Verify;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Picket.Tests;

/// <summary>
/// Tests Gitleaks-compatible CLI behavior through the built executable.
/// </summary>
[TestClass]
public sealed class CliCompatibilityTests
{
    private static readonly Uri s_validationCacheEndpoint = new("https://127.0.0.1:1/user");

    // Gitleaks colors config and target failures even under --no-color, so tests that read their text set NO_COLOR.
    private static readonly Dictionary<string, string?> s_noColorEnvironment = new(StringComparer.Ordinal) { ["NO_COLOR"] = "1" };

    /// <summary>
    /// Gets or sets the MSTest context for the current test.
    /// </summary>
    public TestContext TestContext { get; set; } = null!;

    /// <summary>
    /// Verifies that --exit-code controls the leak exit code.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanUsesConfiguredExitCode()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--exit-code", "7", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(7, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that -r writes JSON reports to a file instead of standard output.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesReportPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.json");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("\"Secret\": \"token-12345\"", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that strict commands stop for -r - without a format, as Gitleaks does because "-" has no extension to
    /// infer a format from (cmd/root.go Detector).
    /// </summary>
    /// <param name="command">The strict command.</param>
    [TestMethod]
    [DataRow("dir")]
    [DataRow("git")]
    [DataRow("stdin")]
    public async Task StrictScanStopsForStdoutReportWithoutFormat(string command)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = command == "stdin"
            ? await RunCliWithInputAsync("token-12345", "stdin", "-c", configPath, "-r", "-", "--no-banner").ConfigureAwait(false)
            : await RunCliAsync(command, root.Path, "-c", configPath, "-r", "-", "--no-banner").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("FTL", result.Stderr);
        Assert.Contains("Unknown report format: ", result.Stderr);
        Assert.DoesNotContain("token-12345", result.Stderr);
    }

    /// <summary>
    /// Verifies the scanned-size summary rounds like Gitleaks' <c>fmt.Sprintf("%.2f", float32)</c> (cmd/root.go
    /// bytesConvert), which rounds the float32's exact binary value rather than its shortest decimal form.
    /// </summary>
    /// <param name="size">The scanned byte count.</param>
    /// <param name="expected">The size text Gitleaks 8.30.1 prints, computed with Go 1.24.11.</param>
    [TestMethod]
    [DataRow(1005, "1 KB")]
    [DataRow(1015, "1.01 KB")]
    [DataRow(36925, "36.92 KB")]
    [DataRow(2005, "2.01 KB")]
    [DataRow(999999, "1000 KB")]
    public async Task StrictSummaryFormatsScannedSizeAsGitleaks(int size, string expected)
    {
        using TempDirectory root = TempDirectory.Create();
        string dataPath = Path.Combine(root.Path, "data.txt");
        byte[] data = new byte[size];
        Array.Fill(data, (byte)'a');
        File.WriteAllBytes(dataPath, data);
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("dir", dataPath, "-c", configPath, "--no-banner", "--no-color").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.Contains($"scanned ~{size} bytes ({expected}) in ", result.Stderr);
    }

    /// <summary>
    /// Verifies an unknown root command prints Cobra's error, suggestions, and usage hint followed by Gitleaks' fatal
    /// log line, with the Picket program name and commands (cobra args.go legacyArgs, command.go findSuggestions).
    /// </summary>
    [TestMethod]
    public async Task UnknownRootCommandWritesCobraErrorWithSuggestions()
    {
        CliResult typo = await RunCliAsync("dri", ".").ConfigureAwait(false);
        CliResult unknown = await RunCliAsync("frobnicate").ConfigureAwait(false);

        Assert.AreEqual(1, typo.ExitCode);
        Assert.IsEmpty(typo.Stdout);
        Assert.StartsWith(
            "Error: unknown command \"dri\" for \"picket\"\n\nDid you mean this?\n\tdir\n\ttui\n\nRun 'picket --help' for usage.\n",
            typo.Stderr.ReplaceLineEndings("\n"));
        Assert.Contains("FTL", typo.Stderr);
        Assert.AreEqual(1, unknown.ExitCode);
        Assert.StartsWith(
            "Error: unknown command \"frobnicate\" for \"picket\"\nRun 'picket --help' for usage.\n",
            unknown.Stderr.ReplaceLineEndings("\n"));
        Assert.Contains("unknown command \"frobnicate\" for \"picket\"", unknown.Stderr[unknown.Stderr.IndexOf("FTL", StringComparison.Ordinal)..]);
    }

    /// <summary>
    /// Verifies that -r - -f json writes the JSON report to standard output.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesStdoutReportPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that compatibility directory scans keep the Gitleaks JSON shape.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesGitleaksJsonReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"token\"", result.Stdout);
        Assert.DoesNotContain("\"schema\":\"picket.report.v1\"", result.Stdout);
        Assert.DoesNotContain("blobSha256", result.Stdout);
    }

    /// <summary>
    /// Verifies that parallel directory scans preserve deterministic file order and diagnostics counts.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanPreservesFileOrderWhenScanningInParallel()
    {
        const int FileCount = 32;
        using TempDirectory root = TempDirectory.Create();
        using TempDirectory controls = TempDirectory.Create();
        string configPath = WriteTokenConfig(controls.Path);
        string diagnosticsPath = Path.Combine(controls.Path, "diagnostics");
        var expectedFiles = new string[FileCount];
        for (int fileIndex = 0; fileIndex < FileCount; fileIndex++)
        {
            string fileName = $"{fileIndex:D2}.txt";
            expectedFiles[fileIndex] = fileName;
            File.WriteAllText(Path.Combine(root.Path, fileName), $"token-{fileIndex:D5}");
        }

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--exit-code",
            "0",
            "-f",
            "json",
            "-r",
            "-",
            "--diagnostics",
            "cpu",
            "--diagnostics-dir",
            diagnosticsPath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        using JsonDocument report = JsonDocument.Parse(result.Stdout);
        string[] actualFiles = [.. report.RootElement
            .EnumerateArray()
            .Select(finding => finding.GetProperty("File").GetString()!)];
        Assert.HasCount(FileCount, actualFiles);
        for (int fileIndex = 0; fileIndex < FileCount; fileIndex++)
        {
            Assert.AreEqual(expectedFiles[fileIndex], actualFiles[fileIndex]);
        }

        using JsonDocument diagnostics = JsonDocument.Parse(File.ReadAllText(Path.Combine(diagnosticsPath, "cpu.json")));
        JsonElement diagnosticsRoot = diagnostics.RootElement;
        Assert.AreEqual(FileCount, diagnosticsRoot.GetProperty("scanInputs").GetInt32());
        Assert.AreEqual(FileCount, diagnosticsRoot.GetProperty("findings").GetInt32());
        int effectiveProcessorCount = diagnosticsRoot.GetProperty("effectiveProcessorCount").GetInt32();
        int scanWorkerCount = diagnosticsRoot.GetProperty("scanWorkers").GetInt32();
        long scanMemoryLoadBytes = diagnosticsRoot.GetProperty("scanMemoryLoadBytes").GetInt64();
        long scanHighMemoryLoadThresholdBytes = diagnosticsRoot.GetProperty("scanHighMemoryLoadThresholdBytes").GetInt64();
        long scanMemoryHeadroomBytes = diagnosticsRoot.GetProperty("scanMemoryHeadroomBytes").GetInt64();
        Assert.IsGreaterThanOrEqualTo(1, effectiveProcessorCount);
        Assert.IsGreaterThanOrEqualTo(1, scanWorkerCount);
        Assert.IsLessThanOrEqualTo(Math.Min(FileCount, effectiveProcessorCount), scanWorkerCount);
        Assert.IsGreaterThanOrEqualTo(0, scanMemoryLoadBytes);
        Assert.IsGreaterThanOrEqualTo(0, scanHighMemoryLoadThresholdBytes);
        Assert.AreEqual(Math.Max(0, scanHighMemoryLoadThresholdBytes - scanMemoryLoadBytes), scanMemoryHeadroomBytes);
    }

    /// <summary>
    /// Verifies that -f csv writes a Gitleaks-compatible CSV report.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesCsvReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "-f",
            "csv",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("RuleID,Commit,File,SymlinkFile,Secret,Match,StartLine,EndLine,StartColumn,EndColumn,Author,Message,Date,Email,Fingerprint,Tags\n", result.Stdout);
        Assert.Contains("token,,secret.txt,,token-12345,token-12345,1,1,1,11,,,,,secret.txt:token:1,\n", result.Stdout);
    }

    /// <summary>
    /// Verifies that report paths ending in .csv infer CSV when -f is omitted.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanInfersCsvReportFormatFromPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.csv");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "-r",
            reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("token,,secret.txt,,token-12345,token-12345,1,1,1,11,,,,,secret.txt:token:1,\n", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that -f junit writes a Gitleaks-compatible JUnit report.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesJunitReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "-f",
            "junit",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n", result.Stdout);
        Assert.Contains("<testsuite failures=\"1\" name=\"gitleaks\" tests=\"1\" time=\"\">", result.Stdout);
        Assert.Contains("<failure message=\"token has detected a secret in file secret.txt, line 1.\" type=\"\">", result.Stdout);
        Assert.Contains("{&#xA;&#x9;&#34;RuleID&#34;: &#34;token&#34;,", result.Stdout);
    }

    /// <summary>
    /// Verifies that -f sarif writes a Gitleaks-compatible SARIF report.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesSarifReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "-f",
            "sarif",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\"", result.Stdout);
        Assert.Contains("\"name\": \"gitleaks\"", result.Stdout);
        Assert.Contains("\"ruleId\": \"token\"", result.Stdout);
        Assert.Contains("\"uri\": \"secret.txt\"", result.Stdout);
        Assert.Contains("\"text\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that compatibility directory scans reject native JSONL reports.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsNativeJsonlReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "jsonl", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("FTL", result.Stderr);
        Assert.Contains("unknown report format jsonl", result.Stderr);
        Assert.DoesNotContain("scanned ~", result.Stderr);
    }

    /// <summary>
    /// Verifies that compatibility directory scans reject native GitLab Code Quality reports.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsNativeGitLabReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "gitlab", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("FTL", result.Stderr);
        Assert.Contains("unknown report format gitlab", result.Stderr);
        Assert.DoesNotContain("scanned ~", result.Stderr);
    }

    /// <summary>
    /// Verifies that compatibility directory scans reject native HTML reports.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsNativeHtmlReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "html", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("FTL", result.Stderr);
        Assert.Contains("unknown report format html", result.Stderr);
        Assert.DoesNotContain("scanned ~", result.Stderr);
    }

    /// <summary>
    /// Verifies that compatibility directory scans reject native TOON reports.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsNativeToonReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "toon", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("FTL", result.Stderr);
        Assert.Contains("unknown report format toon", result.Stderr);
        Assert.DoesNotContain("scanned ~", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scans can write Picket JSONL reports.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesJsonlReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"token\"", result.Stdout);
        Assert.Contains("\"file\":\"secret.txt\"", result.Stdout);
        Assert.Contains("\"blobSha256\":\"7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans use the embedded Picket default rule pack when no config is supplied.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesEmbeddedPicketDefaultRulePack()
    {
        using TempDirectory root = TempDirectory.Create();
        string accountKey = CreateAzureStorageAccountKeyFixture();
        File.WriteAllText(
            Path.Combine(root.Path, "settings.txt"),
            $"DefaultEndpointsProtocol=https;AccountName=picketstorage;AccountKey={accountKey};EndpointSuffix=core.windows.net");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"picket-azure-storage-connection-string\"", result.Stdout);
        Assert.Contains($"\"secret\":\"{accountKey}\"", result.Stdout);
        Assert.Contains("\"rulePack\":\"picket-default\"", result.Stdout);
        Assert.Contains("\"provider\":\"Azure\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.Contains("\"documentationUrl\":\"https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans use the embedded database connection URL rule.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesEmbeddedDatabaseConnectionUrlRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string connectionUrl = CreateDatabaseConnectionUrlFixture();
        File.WriteAllText(Path.Combine(root.Path, "settings.env"), $"DATABASE_URL=\"{connectionUrl}\"");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"picket-database-connection-url\"", result.Stdout);
        Assert.Contains($"\"secret\":\"{connectionUrl}\"", result.Stdout);
        Assert.Contains("\"rulePack\":\"picket-default\"", result.Stdout);
        Assert.Contains("\"provider\":\"Database\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.Contains("\"documentationUrl\":\"https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans use the embedded Sourcegraph access token rule.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesEmbeddedSourcegraphAccessTokenRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string token = CreateSourcegraphAccessTokenFixture();
        File.WriteAllText(Path.Combine(root.Path, "settings.env"), $"SOURCEGRAPH_TOKEN=\"{token}\"");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"picket-sourcegraph-access-token\"", result.Stdout);
        Assert.Contains($"\"secret\":\"{token}\"", result.Stdout);
        Assert.Contains("\"rulePack\":\"picket-default\"", result.Stdout);
        Assert.Contains("\"provider\":\"Sourcegraph\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.Contains("\"documentationUrl\":\"https://sourcegraph.com/docs/api\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans use the embedded GCP service account key rule.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesEmbeddedGcpServiceAccountRule()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "service-account.json"), CreateGcpServiceAccountKeyJsonFixture());

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"picket-gcp-service-account-key\"", result.Stdout);
        Assert.Contains("\"rulePack\":\"picket-default\"", result.Stdout);
        Assert.Contains("\"provider\":\"GCP\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.Contains("\"documentationUrl\":\"https://cloud.google.com/iam/docs/keys-create-delete\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans use the embedded Google API key rule.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesEmbeddedGoogleApiKeyRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string apiKey = CreateGoogleApiKeyFixture();
        File.WriteAllText(Path.Combine(root.Path, "settings.txt"), $"api_key = \"{apiKey}\"");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"picket-google-api-key\"", result.Stdout);
        Assert.Contains($"\"secret\":\"{apiKey}\"", result.Stdout);
        Assert.Contains("\"rulePack\":\"picket-default\"", result.Stdout);
        Assert.Contains("\"provider\":\"GCP\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.Contains("\"documentationUrl\":\"https://cloud.google.com/docs/authentication/api-keys\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans use the embedded GitHub personal access token rule.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesEmbeddedGitHubPersonalAccessTokenRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string token = CreateGitHubPatFixture();
        File.WriteAllText(Path.Combine(root.Path, "settings.txt"), token);

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"picket-github-personal-access-token\"", result.Stdout);
        Assert.Contains($"\"secret\":\"{token}\"", result.Stdout);
        Assert.Contains("\"rulePack\":\"picket-default\"", result.Stdout);
        Assert.Contains("\"provider\":\"GitHub\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.Contains("\"documentationUrl\":\"https://docs.github.com/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens\"", result.Stdout);
        Assert.DoesNotContain("\"ruleId\":\"github-pat\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans use the embedded AWS access key pair rule.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesEmbeddedAwsAccessKeyPairRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string accessKeyId = CreateAwsAccessKeyIdFixture();
        string secretAccessKey = CreateAwsSecretAccessKeyFixture();
        File.WriteAllText(
            Path.Combine(root.Path, "credentials.ini"),
            $"aws_access_key_id = {accessKeyId}{Environment.NewLine}aws_secret_access_key = {secretAccessKey}");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"picket-aws-access-key-pair\"", result.Stdout);
        Assert.Contains($"\"secret\":\"{secretAccessKey}\"", result.Stdout);
        Assert.Contains("\"rulePack\":\"picket-default\"", result.Stdout);
        Assert.Contains("\"provider\":\"AWS\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.Contains("\"documentationUrl\":\"https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that target-local config still takes precedence over the embedded Picket default rule pack.
    /// </summary>
    [TestMethod]
    public async Task NativeScanPrefersTargetLocalConfigOverEmbeddedPicketDefaultRulePack()
    {
        using TempDirectory root = TempDirectory.Create();
        string accountKey = CreateAzureStorageAccountKeyFixture();
        File.WriteAllText(Path.Combine(root.Path, ".gitleaks.toml"), CreateRuleConfig("local-rule", "local-only-secret"));
        File.WriteAllText(
            Path.Combine(root.Path, "settings.txt"),
            $"DefaultEndpointsProtocol=https;AccountName=picketstorage;AccountKey={accountKey};EndpointSuffix=core.windows.net");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.DoesNotContain("picket-azure-storage-connection-string", result.Stdout);
        Assert.DoesNotContain("picket-default", result.Stdout);
    }

    /// <summary>
    /// Verifies that --profile picket opts a compatibility directory command into native config and report behavior.
    /// </summary>
    [TestMethod]
    public async Task DirectoryProfilePicketUsesNativeConfigAndReports()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG"] = configPath,
        };

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            environment,
            "dir",
            root.Path,
            "--profile",
            "picket",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"token\"", result.Stdout);
        Assert.Contains("\"blobSha256\":\"7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad\"", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that compatibility commands require the native profile before adding native rule packs.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsRulePackWithoutNativeProfile()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync("dir", root.Path, "--rule-pack", PicketRulePackNames.Strict).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("--rule-pack requires a native command or --profile picket", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scans add strict rules only when the pack is explicitly selected.
    /// </summary>
    [TestMethod]
    public async Task NativeScanAddsStrictRulePackExplicitly()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "settings.txt"), "Server=db;User Id=app;Password=correct-horse-battery;");

        CliResult defaultResult = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "jsonl").ConfigureAwait(false);
        CliResult strictResult = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "scan",
            "-f",
            "jsonl",
            "--rule-pack",
            PicketRulePackNames.Strict).ConfigureAwait(false);

        Assert.DoesNotContain("\"ruleId\":\"picket-strict-connection-string-password\"", defaultResult.Stdout);
        Assert.AreEqual(1, strictResult.ExitCode);
        Assert.Contains("\"ruleId\":\"picket-strict-connection-string-password\"", strictResult.Stdout);
        Assert.Contains("\"rulePack\":\"picket-strict\"", strictResult.Stdout);
    }

    /// <summary>
    /// Verifies that unsupported scan profiles are rejected before scanning.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsUnsupportedProfile()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "--profile", "strict").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("unsupported profile: strict", result.Stderr);
        Assert.Contains("supported profiles: picket", result.Stderr);
    }

    /// <summary>
    /// Verifies that compatibility help names the only supported profile value.
    /// </summary>
    [TestMethod]
    public async Task CompatibilityHelpListsSupportedProfileValue()
    {
        CliResult result = await RunCliAsync("dir", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("--profile <picket>", result.Stdout);
        Assert.Contains("Values: picket.", result.Stdout);
        Assert.DoesNotContain("--profile <profile>", result.Stdout);
    }

    /// <summary>
    /// Verifies that strict directory scans keep the Gitleaks --redact and positional-argument contract.
    /// </summary>
    /// <remarks>
    /// Gitleaks declares --redact with NoOptDefVal "100", so "--redact 0" leaves "0" as a positional argument, and its
    /// dir command scans the current directory unless exactly one path argument is present.
    /// </remarks>
    [TestMethod]
    public async Task DirectoryScanMatchesGitleaksSeparateRedactValueContract()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult separateValue = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            "--redact",
            "0",
            ".",
            "--no-banner",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);
        CliResult extraArgument = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            "missing-one",
            "missing-two",
            "--no-banner",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);
        CliResult singleArgument = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            "--redact",
            "0",
            "--no-banner").ConfigureAwait(false);

        Assert.AreEqual(1, separateValue.ExitCode, separateValue.Stderr);
        Assert.Contains("\"Secret\": \"REDACTED\"", separateValue.Stdout);
        Assert.AreEqual(1, extraArgument.ExitCode, extraArgument.Stderr);
        Assert.Contains("\"Secret\": \"token-12345\"", extraArgument.Stdout);
        Assert.AreEqual(1, singleArgument.ExitCode);
        Assert.IsEmpty(singleArgument.Stdout);
        Assert.Contains(
            OperatingSystem.IsWindows() ? "CreateFile 0: The system cannot find the file specified." : "stat 0: no such file or directory",
            singleArgument.Stderr);
        Assert.DoesNotContain("leaks found", singleArgument.Stderr);
    }

    /// <summary>
    /// Verifies that strict stdin scans ignore positional arguments like Gitleaks and native stdin rejects them.
    /// </summary>
    [TestMethod]
    public async Task StdinIgnoresPositionalArgumentsOnlyInCompatibilityMode()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult compatibility = await RunCliWithInputAsync(
            "token-12345",
            "stdin",
            "extra",
            "-c",
            configPath,
            "--no-banner",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);
        CliResult native = await RunCliWithInputAsync(
            "token-12345",
            "stdin",
            "extra",
            "--profile",
            "picket",
            "-c",
            configPath,
            "--no-banner").ConfigureAwait(false);

        Assert.AreEqual(1, compatibility.ExitCode, compatibility.Stderr);
        Assert.Contains("\"Secret\": \"token-12345\"", compatibility.Stdout);
        Assert.AreEqual(2, native.ExitCode);
        Assert.Contains("unexpected argument: extra", native.Stderr);
    }

    /// <summary>
    /// Verifies that native scans accept the advertised separate --redact value form.
    /// </summary>
    [TestMethod]
    public async Task NativeScanAcceptsSeparateRedactValue()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string sourcePath = Path.Combine(root.Path, "source");
        Directory.CreateDirectory(sourcePath);
        File.WriteAllText(Path.Combine(sourcePath, "secret.txt"), "token-12345");

        CliResult visible = await RunCliAsync("scan", "--redact", "0", sourcePath, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);
        CliResult partial = await RunCliAsync("scan", sourcePath, "--redact", "50", "-c", configPath, "-f", "jsonl").ConfigureAwait(false);
        CliResult defaultPercent = await RunCliAsync("scan", "--redact", sourcePath, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);
        CliResult outOfRange = await RunCliAsync("scan", "--redact", "101", sourcePath, "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, visible.ExitCode, visible.Stderr);
        Assert.Contains("\"secret\":\"token-12345\"", visible.Stdout);
        Assert.AreEqual(1, partial.ExitCode, partial.Stderr);
        Assert.Contains("\"secret\":\"token-...\"", partial.Stdout);
        Assert.AreEqual(1, defaultPercent.ExitCode, defaultPercent.Stderr);
        Assert.Contains("\"secret\":\"REDACTED\"", defaultPercent.Stdout);
        Assert.AreEqual(2, outOfRange.ExitCode);
        Assert.Contains("--redact requires an integer value from 0 through 100", outOfRange.Stderr);
    }

    /// <summary>
    /// Verifies that native directory scans evaluate path-only rules for binary files.
    /// </summary>
    [TestMethod]
    public async Task NativeScanReportsPathOnlyRuleForBinaryFile()
    {
        using TempDirectory root = TempDirectory.Create();
        string sourcePath = Path.Combine(root.Path, "source");
        Directory.CreateDirectory(sourcePath);
        File.WriteAllBytes(Path.Combine(sourcePath, "CodeSigning.pfx"), [0x30, 0x82, 0, 0, 2, 1, 3, 0x30]);

        CliResult result = await RunCliAsync("scan", sourcePath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains("\"ruleId\":\"pkcs12-file\"", result.Stdout);
        Assert.Contains("CodeSigning.pfx", result.Stdout);
    }

    /// <summary>
    /// Verifies that native git scans report committed binary files matched by path-only rules while strict git
    /// scans keep the Gitleaks binary-diff behavior.
    /// </summary>
    [TestMethod]
    public async Task NativeGitScanReportsPathOnlyRuleForCommittedBinaryFile()
    {
        using TempDirectory root = TempDirectory.Create();
        string repositoryPath = Path.Combine(root.Path, "repository");
        Directory.CreateDirectory(repositoryPath);
        string configPath = WritePkcs12PathOnlyConfig(root.Path);
        await InitializeGitRepositoryAsync(repositoryPath).ConfigureAwait(false);
        File.WriteAllBytes(Path.Combine(repositoryPath, "CodeSigning.pfx"), [0x30, 0x82, 0, 0, 2, 1, 3, 0x30]);
        await RunGitCommandAsync(repositoryPath, "add", "CodeSigning.pfx").ConfigureAwait(false);
        await RunGitCommandAsync(repositoryPath, "commit", "-m", "add certificate").ConfigureAwait(false);
        string commit = (await RunGitCommandAsync(repositoryPath, "rev-parse", "HEAD").ConfigureAwait(false)).Trim();

        CliResult compatibility = await RunCliAsync("git", repositoryPath, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);
        CliResult native = await RunCliAsync(
            "git",
            repositoryPath,
            "--profile",
            "picket",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        CliResult nativeWithTargetLimit = await RunCliAsync(
            "git",
            repositoryPath,
            "--profile",
            "picket",
            "-c",
            configPath,
            "--max-target-megabytes",
            "1",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, compatibility.ExitCode, compatibility.Stderr);
        Assert.AreEqual("[]\n", compatibility.Stdout);
        Assert.AreEqual(1, native.ExitCode, native.Stderr);
        Assert.Contains("\"ruleId\":\"pkcs12-file\"", native.Stdout);
        Assert.Contains("\"file\":\"CodeSigning.pfx\"", native.Stdout);
        Assert.Contains($"\"commit\":\"{commit}\"", native.Stdout);
        Assert.AreEqual(1, nativeWithTargetLimit.ExitCode, nativeWithTargetLimit.Stderr);
        Assert.Contains("\"ruleId\":\"pkcs12-file\"", nativeWithTargetLimit.Stdout);
    }

    /// <summary>
    /// Verifies the strict-pack regression cases reported in https://github.com/willibrandon/picket/issues/69.
    /// </summary>
    [TestMethod]
    public async Task NativeScanReportsStrictIssueExamplesWithoutCodeExpressions()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllLines(
            Path.Combine(root.Path, "ShortPasswords.cs"),
            [
                "var password = \"63av7EX\";",
                "string ftpPassword = \"GiWJLp0b\";",
                "private const string RolePassword = \"dgld2\";",
                "private const string SERVICE_PWD = \"ubmc*JWRB#rYaN#yRH\";",
                "private static readonly string ClientSecret = Obfuscator.Decode(\"#mq#SccDvMs?tEE$p27xE&K#2dU=aoRBL4ud9Plk\");",
                "client.Password = Obfuscator.Decode(\"GyHQrN+5P2\");",
            ]);
        File.WriteAllText(
            Path.Combine(root.Path, "app.config"),
            """
            <configuration>
              <appSettings>
                <add key="ConnectionString" value="Provider=SQLOLEDB;Data Source=db01;Initial Catalog=App;User ID=appuser;Password=nt4wNm;" />
              </appSettings>
            </configuration>
            """);
        File.WriteAllLines(
            Path.Combine(root.Path, "CodeNotSecrets.cs"),
            [
                "private static string password = string.Empty;",
                "conn.Password = Secrets.Decrypt(settings[\"DbPassword\"]);",
                "builder.Password = m_password;",
                "password = txtPassword.Text.Trim();",
                "appConn.Password = credentials.ApplicationPassword;",
                "var connection = new Connection { Password = options.Password, };",
                "if (password == null) { throw new ArgumentNullException(\"password cannot be null.\"); }",
            ]);

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--rule-pack",
            PicketRulePackNames.Strict,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        var findings = new List<(string RuleId, string Secret, string File)>();
        foreach (string line in result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using JsonDocument document = JsonDocument.Parse(line);
            if (document.RootElement.TryGetProperty("ruleId", out JsonElement ruleId)
                && ruleId.GetString() is string id
                && id.StartsWith("picket-strict-", StringComparison.Ordinal))
            {
                findings.Add((
                    id,
                    document.RootElement.GetProperty("secret").GetString() ?? string.Empty,
                    Path.GetFileName(document.RootElement.GetProperty("file").GetString() ?? string.Empty)));
            }
        }

        string summary = string.Join('\n', findings);
        Assert.Contains(("picket-strict-generic-password", "63av7EX", "ShortPasswords.cs"), findings, summary);
        Assert.Contains(("picket-strict-generic-password", "GiWJLp0b", "ShortPasswords.cs"), findings, summary);
        Assert.Contains(("picket-strict-generic-password", "dgld2", "ShortPasswords.cs"), findings, summary);
        Assert.Contains(("picket-strict-generic-password", "ubmc*JWRB#rYaN#yRH", "ShortPasswords.cs"), findings, summary);
        Assert.Contains(
            ("picket-strict-obfuscated-credential", "#mq#SccDvMs?tEE$p27xE&K#2dU=aoRBL4ud9Plk", "ShortPasswords.cs"),
            findings,
            summary);
        Assert.Contains(("picket-strict-obfuscated-credential", "GyHQrN+5P2", "ShortPasswords.cs"), findings, summary);
        Assert.Contains(("picket-strict-connection-string-password", "nt4wNm", "app.config"), findings, summary);
        Assert.HasCount(7, findings, summary);
    }

    /// <summary>
    /// Verifies the strict-pack review cases for https://github.com/willibrandon/picket/pull/70: literals passed
    /// through other calls, ODBC braced and word-containing connection-string passwords, keys written inside string
    /// literals, nested configuration lookups, and one finding per password.
    /// </summary>
    [TestMethod]
    public async Task NativeScanReportsStrictReviewExamplesOncePerSecret()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllLines(
            Path.Combine(root.Path, "Crypto.cs"),
            [
                "client.ClientCredentials.Windows.ClientCredential.Password = Crypto.ShiftStringOut(\"Kq7#xW2p\");",
                "var builder = new FbConnectionStringBuilder { UserID = \"sysdba\", Password = Crypto.ShiftStringOut(\"Rm4$tZ9e\"), };",
            ]);
        File.WriteAllLines(
            Path.Combine(root.Path, "Odbc.cs"),
            [
                "var cs = \"Driver={ODBC Driver 18 for SQL Server};Server=db;Uid=app;Pwd={Xk9#mQ2p};\";",
                "var cs2 = \"Server=db;User Id=app;Password=TopSecret#2025;\";",
            ]);
        File.WriteAllLines(
            Path.Combine(root.Path, "Code.cs"),
            [
                "var cs = \"Server=db;User Id=sa;Password='\" + pwd + \"';\";",
                "token = Decrypt(LoadSetting(\"tok1\"));",
                "private const string SMTP_PWD = \"Xk92mZq4LpRt7\";",
            ]);
        File.WriteAllText(
            Path.Combine(root.Path, "Code.vb"),
            "cn.ConnectionString = \"Server=db;User ID=sa;Password=\" & txtPwd.Text & \";\"\n");
        File.WriteAllText(Path.Combine(root.Path, "code.py"), "print(\"Password:\", user[\"pw\"])\n");
        File.WriteAllText(
            Path.Combine(root.Path, "Docs.xml"),
            "<member name=\"P:Resources.Pw\"><summary>Looks up a localized string similar to password=,pwd=.</summary></member>\n");

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--rule-pack",
            PicketRulePackNames.Strict,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        var findings = new List<(string RuleId, string Secret, string File, int Line)>();
        foreach (string line in result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using JsonDocument document = JsonDocument.Parse(line);
            if (document.RootElement.TryGetProperty("ruleId", out JsonElement ruleId))
            {
                findings.Add((
                    ruleId.GetString() ?? string.Empty,
                    document.RootElement.GetProperty("secret").GetString() ?? string.Empty,
                    Path.GetFileName(document.RootElement.GetProperty("file").GetString() ?? string.Empty),
                    document.RootElement.GetProperty("startLine").GetInt32()));
            }
        }

        (string RuleId, string Secret, string File, int Line)[] expected =
        [
            ("picket-strict-generic-password", "Kq7#xW2p", "Crypto.cs", 1),
            ("picket-strict-generic-password", "Rm4$tZ9e", "Crypto.cs", 2),
            ("picket-strict-connection-string-password", "{Xk9#mQ2p}", "Odbc.cs", 1),
            ("picket-strict-connection-string-password", "TopSecret#2025", "Odbc.cs", 2),
            ("picket-strict-generic-password", "Xk92mZq4LpRt7", "Code.cs", 3),
        ];
        string summary = string.Join('\n', findings);
        CollectionAssert.AreEquivalent(expected, findings, summary);
    }

    /// <summary>
    /// Verifies the second set of strict-pack review examples from https://github.com/willibrandon/picket/pull/70: a
    /// generic value followed by a closing parenthesis or bracket, including one in a base64-decoded .resx line, a
    /// control's property read as a password, and one Google API key reported under two rules.
    /// </summary>
    [TestMethod]
    public async Task NativeScanReportsSecondStrictReviewExamplesOncePerSecret()
    {
        using TempDirectory root = TempDirectory.Create();
        string apiKey = string.Concat("AIza", "PtYgjmUhBel31iEl2hpChYgCfrL1spNxnyV");
        File.WriteAllLines(
            Path.Combine(root.Path, "Form1.cs"),
            [
                "if (keyData == Keys.NumPad0)",
                "string destPassword = chkSameUID_PWD.Checked ? txtSourcePwd.Text.Trim() : txtDestPwd.Text.Trim();",
            ]);
        File.WriteAllText(Path.Combine(root.Path, "Form1.resx"), CreateSerializedGenericTypeResx());
        File.WriteAllLines(Path.Combine(root.Path, "Maps.cs"), ["class Maps", "{", $"    const string MapsKey = \"{apiKey}\";", "}"]);

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--rule-pack",
            PicketRulePackNames.Strict,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        var findings = new List<(string RuleId, string Secret, string File, int Line)>();
        foreach (string line in result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using JsonDocument document = JsonDocument.Parse(line);
            if (document.RootElement.TryGetProperty("ruleId", out JsonElement ruleId))
            {
                findings.Add((
                    ruleId.GetString() ?? string.Empty,
                    document.RootElement.GetProperty("secret").GetString() ?? string.Empty,
                    Path.GetFileName(document.RootElement.GetProperty("file").GetString() ?? string.Empty),
                    document.RootElement.GetProperty("startLine").GetInt32()));
            }
        }

        (string RuleId, string Secret, string File, int Line)[] expected =
        [
            ("picket-google-api-key", apiKey, "Maps.cs", 3),
        ];
        string summary = string.Join('\n', findings);
        CollectionAssert.AreEquivalent(expected, findings, summary);
    }

    /// <summary>
    /// Verifies the third strict-pack review examples: each secret gives one finding from the most specific rule, and a
    /// parenthesized C# concatenation is reported joined without reporting code before a closing parenthesis.
    /// </summary>
    [TestMethod]
    public async Task NativeScanReportsThirdStrictReviewExamplesOncePerSecret()
    {
        using TempDirectory root = TempDirectory.Create();
        string jiraToken = string.Concat("VDOheDe1sSCe", "GkuTARhkFDE2");
        string accessKeyId = CreateAwsAccessKeyIdFixture();
        string secretAccessKey = CreateAwsSecretAccessKeyFixture();
        string privateKey = string.Concat(
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7Yz0123456789abcd\n",
            "Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgHA7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgHxyzw\n",
            "-----END PRIVATE KEY-----\n");
        const string KubernetesPassword = "Xk9mQ2pLm4zR7vB3";
        File.WriteAllText(
            Path.Combine(root.Path, "Jira.java"),
            $"public static final String JIRA_PASSWORD = \"{jiraToken}\";\n");
        File.WriteAllText(
            Path.Combine(root.Path, "aws-secret.yaml"),
            $"apiVersion: v1\nkind: Secret\nmetadata:\n  name: aws\ntype: Opaque\ndata:\n  aws_key_id: {accessKeyId}\n");
        File.WriteAllText(
            Path.Combine(root.Path, "service-account.json"),
            string.Concat(
                "{\n",
                "  \"type\": \"service_account\",\n",
                "  \"project_id\": \"picket-prod-123\",\n",
                "  \"private_key_id\": \"0123456789abcdef0123456789abcdef01234567\",\n",
                $"  \"private_key\": \"{privateKey.Replace("\n", "\\n", StringComparison.Ordinal)}\",\n",
                "  \"client_email\": \"scanner-sa@picket-prod-123.iam.gserviceaccount.com\",\n",
                "  \"client_id\": \"123456789012345678901\"\n",
                "}\n"));
        File.WriteAllText(
            Path.Combine(root.Path, "credentials"),
            $"[default]\naws_access_key_id = {accessKeyId}\naws_secret_access_key = {secretAccessKey}\n");
        File.WriteAllText(
            Path.Combine(root.Path, "db-secret.yaml"),
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ntype: Opaque\ndata:\n"
                + $"  password: {Convert.ToBase64String(Encoding.UTF8.GetBytes(KubernetesPassword))}\n");
        File.WriteAllLines(
            Path.Combine(root.Path, "Keys.cs"),
            [
                "class Keys",
                "{",
                "    const string Key = (\"B8g0R3w9Mn5Ly7\" + \"Oq4Su6Zx8Cd0Ef2GhJ\");",
                "    string api_key = \"A7f9Q2v8Lm4Kx6\" + \"Np3Rt5Yw7Bc9De1FgH\";",
                "    void M(Keys keyData) { if (keyData == Keys.NumPad0) { } }",
                "}",
            ]);
        File.WriteAllText(Path.Combine(root.Path, "Form1.resx"), CreateSerializedGenericTypeResx());

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--rule-pack",
            PicketRulePackNames.Strict,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        var findings = new List<(string RuleId, string Secret, string File, int Line)>();
        foreach (string line in result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using JsonDocument document = JsonDocument.Parse(line);
            if (document.RootElement.TryGetProperty("ruleId", out JsonElement ruleId))
            {
                findings.Add((
                    ruleId.GetString() ?? string.Empty,
                    document.RootElement.GetProperty("secret").GetString() ?? string.Empty,
                    Path.GetFileName(document.RootElement.GetProperty("file").GetString() ?? string.Empty),
                    document.RootElement.GetProperty("startLine").GetInt32()));
            }
        }

        (string RuleId, string Secret, string File, int Line)[] expected =
        [
            ("atlassian-api-token", jiraToken, "Jira.java", 1),
            ("aws-access-token", accessKeyId, "aws-secret.yaml", 7),
            ("picket-gcp-service-account-key", privateKey, "service-account.json", 5),
            ("aws-access-token", accessKeyId, "credentials", 2),
            ("picket-aws-access-key-pair", secretAccessKey, "credentials", 2),
            ("picket-kubernetes-secret", KubernetesPassword, "db-secret.yaml", 7),
            ("generic-api-key", "B8g0R3w9Mn5Ly7Oq4Su6Zx8Cd0Ef2GhJ", "Keys.cs", 3),
            ("generic-api-key", "A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH", "Keys.cs", 4),
        ];
        string summary = string.Join('\n', findings);
        CollectionAssert.AreEquivalent(expected, findings, summary);
    }

    /// <summary>
    /// Verifies the fourth strict-pack review examples: a type annotation does not run into the next parameter's
    /// default value, and a password with a comma that the generated-password and strict password rules both read is
    /// reported once, whole, while a comma that starts another <c>key=</c> pair still ends a Redis password.
    /// </summary>
    [TestMethod]
    public async Task NativeScanReportsFourthStrictReviewExamplesOncePerSecret()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(
            Path.Combine(root.Path, "db.py"),
            "def connect(host: str, password: str, charset = \"utf8mb4\"):\n    pass\n");
        File.WriteAllText(
            Path.Combine(root.Path, "db.ts"),
            "function connect(password: string, cipher = \"aes256gcm\") {}\n");
        File.WriteAllText(Path.Combine(root.Path, "prod.env"), "DB_PASSWORD=Xk9mQ2pLm4zR7aBq,Wv3\n");
        File.WriteAllText(
            Path.Combine(root.Path, "redis.yml"),
            "connection: db=0,password=Kq7xW2pLm9vB3nR8,host=redis-server.local,port=6380\n");

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--rule-pack",
            PicketRulePackNames.Strict,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        var findings = new List<(string Secret, string File, int Line)>();
        var redisRules = new List<string>();
        foreach (string line in result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using JsonDocument document = JsonDocument.Parse(line);
            if (document.RootElement.TryGetProperty("ruleId", out JsonElement ruleId))
            {
                string file = Path.GetFileName(document.RootElement.GetProperty("file").GetString() ?? string.Empty);
                findings.Add((
                    document.RootElement.GetProperty("secret").GetString() ?? string.Empty,
                    file,
                    document.RootElement.GetProperty("startLine").GetInt32()));
                if (file == "redis.yml")
                {
                    redisRules.Add(ruleId.GetString() ?? string.Empty);
                }
            }
        }

        (string Secret, string File, int Line)[] expected =
        [
            ("Xk9mQ2pLm4zR7aBq,Wv3", "prod.env", 1),
            ("Kq7xW2pLm9vB3nR8", "redis.yml", 1),
        ];
        string summary = string.Join('\n', findings);
        string[] expectedRedisRules = ["picket-generated-password"];
        CollectionAssert.AreEquivalent(expected, findings, summary);
        CollectionAssert.AreEqual(expectedRedisRules, redisRules);
    }

    /// <summary>
    /// Verifies that a separate --redact value that names an existing path is read as the path.
    /// </summary>
    /// <remarks>
    /// A directory named like a percentage, such as <c>7</c> or <c>2024</c>, must still be scannable with
    /// <c>--redact &lt;path&gt;</c>, and the default full redaction then applies.
    /// </remarks>
    [TestMethod]
    public async Task NativeScanReadsSeparateRedactValueThatNamesPathAsPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        Directory.CreateDirectory(Path.Combine(root.Path, "7"));
        Directory.CreateDirectory(Path.Combine(root.Path, "2024"));
        File.WriteAllText(Path.Combine(root.Path, "7", "seven.txt"), "token-12345");
        File.WriteAllText(Path.Combine(root.Path, "2024", "year.txt"), "token-67890");

        CliResult percentDirectory = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "scan",
            "--redact",
            "7",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);
        CliResult yearDirectory = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "scan",
            "--redact",
            "2024",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);
        CliResult explicitPercent = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "scan",
            "--redact=0",
            "7",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, percentDirectory.ExitCode, percentDirectory.Stderr);
        Assert.AreEqual(("seven.txt", "REDACTED"), ReadSingleFindingFileAndSecret(percentDirectory.Stdout));
        Assert.AreEqual(1, yearDirectory.ExitCode, yearDirectory.Stderr);
        Assert.AreEqual(("year.txt", "REDACTED"), ReadSingleFindingFileAndSecret(yearDirectory.Stdout));
        Assert.AreEqual(1, explicitPercent.ExitCode, explicitPercent.Stderr);
        Assert.AreEqual(("seven.txt", "token-12345"), ReadSingleFindingFileAndSecret(explicitPercent.Stdout));
    }

    /// <summary>
    /// Verifies that native scans report decode provenance for decoded findings.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesDecodePathForDecodedFinding()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "encoded=dG9rZW4tMTIzNDU=");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "json").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"secret\":\"token-12345\"", result.Stdout);
        Assert.Contains("\"decodePath\":[\"base64\"]", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can write Picket CSV reports.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesCsvReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "csv").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("Schema,RuleID,Description,File,SymlinkFile,StartLine,EndLine,StartColumn,EndColumn,PositionKind,Secret,SecretSha256,Match,MatchSha256,BlobSha256,DecodePath,Line,Commit,Entropy,RandomnessModel,RandomnessScore,RandomnessClassification,RandomnessSampleOffset,RandomnessSampleLength,RandomnessAlphabet,RandomnessLengthScore,RandomnessNormalizedEntropy,RandomnessExpectedDistinctRatio,RandomnessTransitionDiversity,RandomnessLongestRunRatio,RandomnessSequentialPairRatio,RandomnessRepeatedPatternRatio,RandomnessCommonBigramRatio,RandomnessCharacterClassBalance,RandomnessEncodedTextSignal,RandomnessPlaceholderSignal,RandomnessSignals,Author,Email,Date,Message,Fingerprint,ValidationState,Severity,Confidence,RulePack,Provider,DocumentationUrl,ProvenanceType,BaselineStatus,IgnoreReason,Tags,Link\n", result.Stdout);
        Assert.Contains("picket.finding.v1,token,,secret.txt,,1,1,1,12,unicodeCodePointsExclusive,token-12345,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,token-12345,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,,token-12345,,", result.Stdout);
        Assert.Contains(",unknown,critical,high,,,,filesystem,new,,", result.Stdout);
        Assert.DoesNotContain("RuleID,Commit,File,SymlinkFile", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can write Picket JUnit reports.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesJunitReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "junit").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("<testsuite failures=\"1\" name=\"picket\" tests=\"1\" time=\"\">", result.Stdout);
        Assert.DoesNotContain("name=\"gitleaks\"", result.Stdout);
        Assert.Contains("<property name=\"schema\" value=\"picket.junit.v1\"></property>", result.Stdout);
        Assert.Contains("<failure message=\"token detected a secret in secret.txt on line 1.\" type=\"picket.finding.v1\">", result.Stdout);
        Assert.Contains("{&#34;schema&#34;:&#34;picket.finding.v1&#34;,&#34;ruleId&#34;:&#34;token&#34;", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can write GitLab Code Quality reports.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesGitLabCodeQualityReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "gitlab").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"check_name\":\"token\"", result.Stdout);
        Assert.Contains("\"severity\":\"critical\"", result.Stdout);
        Assert.Contains("\"location\":{\"path\":\"secret.txt\",\"lines\":{\"begin\":1}}", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can write Picket HTML reports.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesHtmlReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "html").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("<!doctype html>", result.Stdout);
        Assert.Contains("<h1>Picket Secret Scan Report</h1>", result.Stdout);
        Assert.Contains("<span>Findings</span><strong>1</strong>", result.Stdout);
        Assert.Contains("secret.txt:1:1", result.Stdout);
        Assert.Contains("picket:v1:", result.Stdout);
        Assert.Contains("Secret SHA-256", result.Stdout);
        Assert.Contains("Blob SHA-256", result.Stdout);
        Assert.DoesNotContain("<script", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans accept dotted report-format aliases and announce saved report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanAcceptsDottedReportFormatAndAnnouncesSavedReportPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.html");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "--report-format", ".html", "--report-path", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains($"report written: {reportPath}", result.Stderr);
        Assert.Contains("<h1>Picket Secret Scan Report</h1>", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that native scans create missing parent directories for report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanCreatesMissingReportPathDirectory()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "reports", "nested", "report.html");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "--report-format", "html", "--report-path", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains($"report written: {reportPath}", result.Stderr);
        Assert.Contains("<h1>Picket Secret Scan Report</h1>", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that native scans use the Picket rich JSON report shape.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesPicketJsonReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "json").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.report.v1\"", result.Stdout);
        Assert.Contains("\"rules\":[{\"id\":\"token\"", result.Stdout);
        Assert.Contains("\"findings\":[{\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"blobSha256\":\"7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad\"", result.Stdout);
        Assert.Contains("\"validationState\":\"unknown\"", result.Stdout);
        Assert.Contains("\"severity\":\"critical\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans attach offline validation metadata to known provider tokens.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesOfflineValidationState()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteGitHubPatConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), CreateGitHubPatFixture());

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "json").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can filter findings by offline validation result.
    /// </summary>
    [TestMethod]
    public async Task NativeScanFiltersOfflineValidationResults()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteVerificationFilterConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), string.Concat("ghp", "_invalid", Environment.NewLine, "custom-12345"));

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl", "--results", "invalid").ConfigureAwait(false);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        Assert.AreEqual(1, result.ExitCode);
        Assert.HasCount(1, lines);
        Assert.Contains("\"ruleId\":\"github-pat\"", lines[0]);
        Assert.Contains("\"validationState\":\"invalid\"", lines[0]);
        Assert.DoesNotContain("custom-token", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can filter to live verified active results.
    /// </summary>
    [TestMethod]
    public async Task NativeScanOnlyVerifiedKeepsActiveLiveResults()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteVerificationFilterConfig(root.Path);
        string token = CreateGitHubPatFixture();
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(
            Path.Combine(root.Path, "secret.txt"),
            string.Concat(token, Environment.NewLine, "custom-12345"));
        WriteActiveGitHubValidationCache(cachePath, configPath, token, s_validationCacheEndpoint);

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--cache-dir",
            cachePath,
            "--verify",
            "--github-api-endpoint",
            s_validationCacheEndpoint.AbsoluteUri,
            "--allow-non-public-endpoints",
            "-f",
            "jsonl",
            "--only-verified").ConfigureAwait(false);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.HasCount(1, lines);
        Assert.Contains("\"ruleId\":\"github-pat\"", lines[0]);
        Assert.Contains("\"validationState\":\"active\"", lines[0]);
        Assert.DoesNotContain("custom-token", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can explicitly opt into guarded live provider verification.
    /// </summary>
    [TestMethod]
    public async Task NativeScanVerifyBlocksUnsafeProviderEndpoint()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteGitHubPatConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), CreateGitHubPatFixture());

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--verify",
            "--github-api-endpoint",
            "https://metadata.google.internal/user",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"validationState\":\"error\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native live verification blocks unsafe provider proxies before a proxy can see requests.
    /// </summary>
    [TestMethod]
    public async Task NativeScanVerifyBlocksUnsafeProviderProxy()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--verify",
            "--github-api-proxy",
            "http://127.0.0.1:8080",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("blocked GitHub API proxy endpoint", result.Stderr);
        Assert.Contains("endpoint URI must use HTTPS", result.Stderr);
    }

    /// <summary>
    /// Verifies that scan provider endpoint options require explicit live verification.
    /// </summary>
    [TestMethod]
    public async Task NativeScanProviderEndpointRequiresVerify()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync("scan", root.Path, "--github-api-endpoint", "https://api.github.com/user").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("live provider options require --verify", result.Stderr);
    }

    /// <summary>
    /// Verifies that scan provider proxy options require explicit live verification.
    /// </summary>
    [TestMethod]
    public async Task NativeScanProviderProxyRequiresVerify()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync("scan", root.Path, "--github-api-proxy", "http://127.0.0.1:8080").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("live provider options require --verify", result.Stderr);
    }

    /// <summary>
    /// Verifies that scan provider rate-limit options require explicit live verification.
    /// </summary>
    [TestMethod]
    public async Task NativeScanProviderRateLimitRequiresVerify()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync("scan", root.Path, "--live-provider-rate-limit-ms", "100").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("live provider options require --verify", result.Stderr);
    }

    /// <summary>
    /// Verifies that scan request-budget options require explicit live verification.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRequestBudgetRequiresVerify()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--live-max-requests",
            "10").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("live provider options require --verify", result.Stderr);
    }

    /// <summary>
    /// Verifies that live request budgets must contain at least one request.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRejectsZeroLiveRequestBudget()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "--verify",
            "--live-max-requests-per-provider",
            "0").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("--live-max-requests-per-provider requires a positive integer value", result.Stderr);
    }

    /// <summary>
    /// Verifies that scan provider TLS options require explicit live verification.
    /// </summary>
    [TestMethod]
    public async Task NativeScanProviderTlsModeRequiresVerify()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync("scan", root.Path, "--live-tls-mode", "tls12-plus").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("live provider options require --verify", result.Stderr);
    }

    /// <summary>
    /// Verifies that live TLS mode values are validated before scanning begins.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRejectsUnsupportedLiveTlsMode()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliAsync("scan", root.Path, "--verify", "--live-tls-mode", "legacy").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("unsupported live TLS mode: legacy", result.Stderr);
    }

    /// <summary>
    /// Verifies that native verification runs safe offline validators and writes native findings.
    /// </summary>
    [TestMethod]
    public async Task VerifyWritesOfflineValidationState()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteGitHubPatConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), CreateGitHubPatFixture());

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "verify", "--offline", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native verification can validate findings from a Gitleaks JSON report.
    /// </summary>
    [TestMethod]
    public async Task VerifyReadsGitleaksJsonReportInput()
    {
        using TempDirectory root = TempDirectory.Create();
        string reportPath = Path.Combine(root.Path, "gitleaks.json");
        File.WriteAllText(reportPath, GitleaksJsonReportWriter.Write([CreateGitHubPatFinding(CreateGitHubPatFixture())]));

        CliResult result = await RunCliAsync("verify", reportPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"file\":\"secret.txt\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.DoesNotContain("gitleaks.json", result.Stdout);
    }

    /// <summary>
    /// Verifies that native verification can validate findings from a Picket JSON report.
    /// </summary>
    [TestMethod]
    public async Task VerifyReadsPicketJsonReportInput()
    {
        using TempDirectory root = TempDirectory.Create();
        string token = CreateGitHubPatFixture();
        string reportPath = Path.Combine(root.Path, "picket.json");
        File.WriteAllText(reportPath, PicketJsonReportWriter.Write([CreateGitHubPatFinding(token)], []));

        CliResult result = await RunCliAsync("verify", reportPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"file\":\"secret.txt\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.DoesNotContain("picket.json", result.Stdout);
    }

    /// <summary>
    /// Verifies that native verification rejects summary-only report inputs instead of scanning them as source.
    /// </summary>
    [TestMethod]
    public async Task VerifyRejectsSummaryOnlyReportInput()
    {
        using TempDirectory root = TempDirectory.Create();
        string reportPath = Path.Combine(root.Path, "report.sarif");
        File.WriteAllText(reportPath, CreateSarifSummaryReport());

        CliResult result = await RunCliAsync("verify", reportPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("report input format 'sarif' does not preserve raw secret material; use picket view for summary-only reports", result.Stderr);
    }

    /// <summary>
    /// Verifies that native verification can filter findings by offline validation result.
    /// </summary>
    [TestMethod]
    public async Task VerifyFiltersOfflineValidationResults()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteVerificationFilterConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), string.Concat("ghp", "_invalid", Environment.NewLine, "custom-12345"));

        CliResult result = await RunCliAsync("verify", root.Path, "-c", configPath, "-f", "jsonl", "--results", "invalid").ConfigureAwait(false);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        Assert.AreEqual(1, result.ExitCode);
        Assert.HasCount(1, lines);
        Assert.Contains("\"ruleId\":\"github-pat\"", lines[0]);
        Assert.Contains("\"validationState\":\"invalid\"", lines[0]);
        Assert.DoesNotContain("custom-token", result.Stdout);
    }

    /// <summary>
    /// Verifies that --only-verified keeps structurally valid offline results.
    /// </summary>
    [TestMethod]
    public async Task VerifyOnlyVerifiedKeepsStructurallyValidResults()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteVerificationFilterConfig(root.Path);
        File.WriteAllText(
            Path.Combine(root.Path, "secret.txt"),
            string.Concat(CreateGitHubPatFixture(), Environment.NewLine, "custom-12345"));

        CliResult result = await RunCliAsync("verify", root.Path, "-c", configPath, "-f", "jsonl", "--only-verified").ConfigureAwait(false);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        Assert.AreEqual(1, result.ExitCode);
        Assert.HasCount(1, lines);
        Assert.Contains("\"ruleId\":\"github-pat\"", lines[0]);
        Assert.Contains("\"validationState\":\"structurally-valid\"", lines[0]);
        Assert.DoesNotContain("custom-token", result.Stdout);
    }

    /// <summary>
    /// Verifies that --only-verified keeps live verified active results.
    /// </summary>
    [TestMethod]
    public async Task VerifyOnlyVerifiedKeepsActiveLiveResults()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteVerificationFilterConfig(root.Path);
        string token = CreateGitHubPatFixture();
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(
            Path.Combine(root.Path, "secret.txt"),
            string.Concat(token, Environment.NewLine, "custom-12345"));
        WriteActiveGitHubValidationCache(cachePath, configPath, token, s_validationCacheEndpoint);

        CliResult result = await RunCliAsync(
            "verify",
            root.Path,
            "-c",
            configPath,
            "--cache-dir",
            cachePath,
            "--live",
            "--github-api-endpoint",
            s_validationCacheEndpoint.AbsoluteUri,
            "--allow-non-public-endpoints",
            "-f",
            "jsonl",
            "--only-verified").ConfigureAwait(false);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.HasCount(1, lines);
        Assert.Contains("\"ruleId\":\"github-pat\"", lines[0]);
        Assert.Contains("\"validationState\":\"active\"", lines[0]);
        Assert.DoesNotContain("custom-token", result.Stdout);
    }

    /// <summary>
    /// Verifies that live verification blocks unsafe provider endpoints before network verification can run.
    /// </summary>
    [TestMethod]
    public async Task VerifyLiveBlocksUnsafeProviderEndpoint()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteGitHubPatConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), CreateGitHubPatFixture());

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "verify",
            "--live",
            "--github-api-endpoint",
            "https://metadata.google.internal/user",
            "--results",
            "error",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"validationState\":\"error\"", result.Stdout);
        Assert.DoesNotContain("live verification is not implemented yet", result.Stderr);
    }

    /// <summary>
    /// Verifies that live verification does not contact providers for offline-invalid findings.
    /// </summary>
    [TestMethod]
    public async Task VerifyLiveKeepsOfflineInvalidFindingsLocal()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteVerificationFilterConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), string.Concat("ghp", "_invalid"));

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "verify",
            "-c",
            configPath,
            "--live",
            "--github-api-endpoint",
            "https://metadata.google.internal/user",
            "--results",
            "invalid",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"validationState\":\"invalid\"", result.Stdout);
        Assert.DoesNotContain("\"validationState\":\"error\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that verify help advertises the native offline workflow.
    /// </summary>
    [TestMethod]
    public async Task VerifyHelpAdvertisesOfflineValidation()
    {
        CliResult result = await RunCliAsync("verify", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket verify", result.Stdout);
        Assert.Contains("--offline", result.Stdout);
        Assert.Contains("--live", result.Stdout);
        Assert.Contains("--github-api-endpoint", result.Stdout);
        Assert.Contains("--github-api-proxy", result.Stdout);
        Assert.Contains("--live-tls-mode", result.Stdout);
        Assert.Contains("--live-rate-limit-ms", result.Stdout);
        Assert.Contains("--live-provider-rate-limit-ms", result.Stdout);
        Assert.Contains("--live-max-requests", result.Stdout);
        Assert.Contains("--live-max-requests-per-provider", result.Stdout);
        Assert.Contains("The default is 100.", result.Stdout);
        Assert.Contains("The default is 25.", result.Stdout);
        Assert.Contains("--results", result.Stdout);
        Assert.Contains("--only-verified", result.Stdout);
        Assert.Contains("--max-target-megabytes", result.Stdout);
        Assert.Contains("--max-archive-depth", result.Stdout);
        Assert.Contains("--timeout", result.Stdout);
        Assert.Contains("--diagnostics", result.Stdout);
        Assert.Contains("--diagnostics-dir", result.Stdout);
        Assert.Contains("--cache-mode", result.Stdout);
        Assert.DoesNotContain("Additional Arguments", result.Stdout);
    }

    /// <summary>
    /// Verifies that Gitleaks-compatible commands expose command-local help.
    /// </summary>
    [TestMethod]
    public async Task CompatibilityCommandsExposeCommandLocalHelp()
    {
        CliResult git = await RunCliAsync("git", "--help").ConfigureAwait(false);
        CliResult directory = await RunCliAsync("dir", "--help").ConfigureAwait(false);
        CliResult stdin = await RunCliAsync("stdin", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, git.ExitCode);
        Assert.Contains("picket git", git.Stdout);
        Assert.Contains("-f, --report-format", git.Stdout);
        Assert.Contains("--log-opts", git.Stdout);
        Assert.Contains("--timeout", git.Stdout);
        Assert.DoesNotContain("Additional Arguments", git.Stdout);
        Assert.AreEqual(0, directory.ExitCode);
        Assert.Contains("picket dir", directory.Stdout);
        Assert.Contains("--follow-symlinks", directory.Stdout);
        Assert.Contains("--max-archive-depth", directory.Stdout);
        Assert.DoesNotContain("Additional Arguments", directory.Stdout);
        Assert.AreEqual(0, stdin.ExitCode);
        Assert.Contains("picket stdin", stdin.Stdout);
        Assert.Contains("--max-decode-depth", stdin.Stdout);
        Assert.Contains("--timeout", stdin.Stdout);
        Assert.DoesNotContain("Additional Arguments", stdin.Stdout);
    }

    /// <summary>
    /// Verifies that System.CommandLine response files are not expanded during scanner invocation.
    /// </summary>
    [TestMethod]
    public async Task CommandLineDoesNotExpandResponseFiles()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");
        File.WriteAllText(
            Path.Combine(root.Path, "@args.txt"),
            string.Join(
                Environment.NewLine,
                "secret.txt",
                "-c",
                configPath,
                "-f",
                "json"));

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "dir", "@args.txt", "-c", configPath, "-f", "json").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.DoesNotContain("token-12345", result.Stdout);
        Assert.DoesNotContain("\"RuleID\": \"token\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that strict commands read shorthand groups and attached shorthand values as pflag does, while native
    /// commands keep rejecting them.
    /// </summary>
    [TestMethod]
    public async Task StrictCommandsReadShorthandGroupsAsPflagDoes()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult strict = await RunCliAsync("dir", root.Path, "-c", configPath, "-fcsv", "-r-", "--no-banner").ConfigureAwait(false);
        CliResult grouped = await RunCliAsync("dir", root.Path, "-c" + configPath, "-vf", "json", "-r", "-", "--no-banner").ConfigureAwait(false);
        CliResult native = await RunCliAsync("scan", root.Path, "-c", configPath, "-fcsv").ConfigureAwait(false);

        Assert.AreEqual(1, strict.ExitCode, strict.Stderr);
        Assert.StartsWith("RuleID,Commit,File,", strict.Stdout);
        Assert.Contains("secret.txt,,token-12345,token-12345,1,1,1,11", strict.Stdout);
        Assert.AreEqual(1, grouped.ExitCode, grouped.Stderr);
        Assert.Contains("Finding:", grouped.Stdout);
        Assert.Contains("\"RuleID\": \"token\"", grouped.Stdout);
        Assert.AreEqual(126, native.ExitCode);
        Assert.Contains("unknown flag: -fcsv", native.Stderr);
    }

    /// <summary>
    /// Verifies that native analysis writes offline incident-response JSON without leaking the raw secret.
    /// </summary>
    [TestMethod]
    public async Task AnalyzeWritesOfflineIncidentResponseJson()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteGitHubPatConfig(root.Path, ".gitleaks.toml");
        string token = CreateGitHubPatFixture();
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), token);

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "analyze", "--offline", "-f", "json").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.analysis.report.v1\"", result.Stdout);
        Assert.Contains("\"schema\":\"picket.analysis.v1\"", result.Stdout);
        Assert.Contains("\"provider\":\"GitHub\"", result.Stdout);
        Assert.Contains("\"credentialType\":\"GitHub token\"", result.Stdout);
        Assert.Contains("\"risk\":\"critical\"", result.Stdout);
        Assert.Contains("\"identity\":\"unknown-offline\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.Contains("\"recommendedActions\"", result.Stdout);
        Assert.Contains("\"revocationAvailable\":true", result.Stdout);
        Assert.Contains("picket revoke github --credential-env PICKET_GITHUB_CREDENTIAL --confirm-revocation", result.Stdout);
        Assert.Contains("\"revocationGuidance\"", result.Stdout);
        Assert.DoesNotContain(token, result.Stdout);
    }

    /// <summary>
    /// Verifies that native analysis can analyze findings from a Picket JSON Lines report.
    /// </summary>
    [TestMethod]
    public async Task AnalyzeReadsPicketJsonLinesReportInput()
    {
        using TempDirectory root = TempDirectory.Create();
        string token = CreateGitHubPatFixture();
        string reportPath = Path.Combine(root.Path, "report.jsonl");
        File.WriteAllText(reportPath, PicketJsonlReportWriter.Write([CreateGitHubPatFinding(token)]));

        CliResult result = await RunCliAsync("analyze", reportPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.analysis.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"provider\":\"GitHub\"", result.Stdout);
        Assert.Contains("\"file\":\"secret.txt\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.DoesNotContain(token, result.Stdout);
        Assert.DoesNotContain("report.jsonl", result.Stdout);
    }

    /// <summary>
    /// Verifies that native analysis can analyze findings from a Gitleaks JSON report.
    /// </summary>
    [TestMethod]
    public async Task AnalyzeReadsGitleaksJsonReportInput()
    {
        using TempDirectory root = TempDirectory.Create();
        string token = CreateGitHubPatFixture();
        string reportPath = Path.Combine(root.Path, "gitleaks.json");
        File.WriteAllText(reportPath, GitleaksJsonReportWriter.Write([CreateGitHubPatFinding(token)]));

        CliResult result = await RunCliAsync("analyze", reportPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.analysis.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"provider\":\"GitHub\"", result.Stdout);
        Assert.Contains("\"file\":\"secret.txt\"", result.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", result.Stdout);
        Assert.DoesNotContain(token, result.Stdout);
        Assert.DoesNotContain("gitleaks.json", result.Stdout);
    }

    /// <summary>
    /// Verifies that native analysis rejects summary-only report inputs instead of scanning them as source.
    /// </summary>
    [TestMethod]
    public async Task AnalyzeRejectsSummaryOnlyReportInput()
    {
        using TempDirectory root = TempDirectory.Create();
        string reportPath = Path.Combine(root.Path, "report.sarif");
        File.WriteAllText(reportPath, CreateSarifSummaryReport());

        CliResult result = await RunCliAsync("analyze", reportPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("report input format 'sarif' does not preserve raw secret material; use picket view for summary-only reports", result.Stderr);
    }

    /// <summary>
    /// Verifies that native analysis can filter by offline validation result and write JSON Lines.
    /// </summary>
    [TestMethod]
    public async Task AnalyzeFiltersOfflineValidationResults()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteVerificationFilterConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), string.Concat("ghp", "_invalid", Environment.NewLine, "custom-12345"));

        CliResult result = await RunCliAsync("analyze", root.Path, "-c", configPath, "-f", "jsonl", "--results", "invalid").ConfigureAwait(false);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        Assert.AreEqual(1, result.ExitCode);
        Assert.HasCount(1, lines);
        Assert.Contains("\"ruleId\":\"github-pat\"", lines[0]);
        Assert.Contains("\"validationState\":\"invalid\"", lines[0]);
        Assert.DoesNotContain("custom-token", result.Stdout);
    }

    /// <summary>
    /// Verifies that live analysis uses guarded provider validation before writing analysis.
    /// </summary>
    [TestMethod]
    public async Task AnalyzeLiveBlocksUnsafeProviderEndpoint()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteGitHubPatConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), CreateGitHubPatFixture());

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "analyze",
            "--live",
            "--github-api-endpoint",
            "https://metadata.google.internal/user",
            "--results",
            "error",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"github-pat\"", result.Stdout);
        Assert.Contains("\"validationState\":\"error\"", result.Stdout);
        Assert.Contains("\"identity\":\"unknown-live\"", result.Stdout);
        Assert.Contains("liveValidationReason=endpoint blocked", result.Stdout);
        Assert.DoesNotContain("not implemented", result.Stderr);
    }

    /// <summary>
    /// Verifies that analyze help advertises offline analysis output.
    /// </summary>
    [TestMethod]
    public async Task AnalyzeHelpAdvertisesOfflineAnalysis()
    {
        CliResult result = await RunCliAsync("analyze", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket analyze", result.Stdout);
        Assert.Contains("--offline", result.Stdout);
        Assert.Contains("--live", result.Stdout);
        Assert.Contains("--github-api-endpoint", result.Stdout);
        Assert.Contains("--github-api-proxy", result.Stdout);
        Assert.Contains("--live-tls-mode", result.Stdout);
        Assert.Contains("--live-rate-limit-ms", result.Stdout);
        Assert.Contains("--live-provider-rate-limit-ms", result.Stdout);
        Assert.Contains("--live-max-requests", result.Stdout);
        Assert.Contains("--live-max-requests-per-provider", result.Stdout);
        Assert.Contains("--results", result.Stdout);
        Assert.Contains("--only-verified", result.Stdout);
        Assert.Contains("json|jsonl|text", result.Stdout);
        Assert.Contains("--max-target-megabytes", result.Stdout);
        Assert.Contains("--max-archive-depth", result.Stdout);
        Assert.Contains("--timeout", result.Stdout);
        Assert.Contains("--diagnostics", result.Stdout);
        Assert.Contains("--diagnostics-dir", result.Stdout);
        Assert.DoesNotContain("Additional Arguments", result.Stdout);
    }

    /// <summary>
    /// Verifies that GitHub revocation help explains irreversible, environment-only credential input.
    /// </summary>
    [TestMethod]
    public async Task GitHubRevocationHelpExplainsSafetyBoundary()
    {
        CliResult result = await RunCliAsync("revoke", "github", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket revoke github", result.Stdout);
        Assert.Contains("irreversible", result.Stdout);
        Assert.Contains("--credential-env", result.Stdout);
        Assert.Contains("values never appear in command arguments", result.Stdout);
        Assert.Contains("--confirm-revocation", result.Stdout);
        Assert.Contains("--github-api-endpoint", result.Stdout);
        Assert.Contains("--github-api-proxy", result.Stdout);
        Assert.Contains("--timeout", result.Stdout);
    }

    /// <summary>
    /// Verifies that GitHub revocation cannot run without explicit confirmation.
    /// </summary>
    [TestMethod]
    public async Task GitHubRevocationRequiresExplicitConfirmation()
    {
        string credential = CreateGitHubPatFixture();
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { ["PICKET_TEST_REVOCATION_CREDENTIAL"] = credential },
            "revoke",
            "github",
            "--credential-env",
            "PICKET_TEST_REVOCATION_CREDENTIAL").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("--confirm-revocation", string.Concat(result.Stdout, result.Stderr));
        Assert.DoesNotContain(credential, result.Stdout);
        Assert.DoesNotContain(credential, result.Stderr);
    }

    /// <summary>
    /// Verifies that missing revocation credential variables are named without exposing values.
    /// </summary>
    [TestMethod]
    public async Task GitHubRevocationReportsMissingCredentialEnvironmentVariable()
    {
        const string Variable = "PICKET_TEST_MISSING_REVOCATION_CREDENTIAL";
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { [Variable] = null },
            "revoke",
            "github",
            "--credential-env",
            Variable,
            "--confirm-revocation").ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.Contains(Variable, result.Stderr);
        Assert.Contains("not set or empty", result.Stderr);
    }

    /// <summary>
    /// Verifies that unsupported credential values are rejected locally and never echoed.
    /// </summary>
    [TestMethod]
    public async Task GitHubRevocationRejectsUnsupportedCredentialWithoutEchoingIt()
    {
        const string Credential = "not-a-github-credential";
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { ["PICKET_TEST_REVOCATION_CREDENTIAL"] = Credential },
            "revoke",
            "github",
            "--credential-env",
            "PICKET_TEST_REVOCATION_CREDENTIAL",
            "--confirm-revocation").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("not a supported GitHub token type", result.Stderr);
        Assert.DoesNotContain(Credential, result.Stdout);
        Assert.DoesNotContain(Credential, result.Stderr);
    }

    /// <summary>
    /// Verifies that revocation rejects a non-public proxy before contacting GitHub.
    /// </summary>
    [TestMethod]
    public async Task GitHubRevocationBlocksNonPublicProxyBeforeRequest()
    {
        string credential = CreateGitHubPatFixture();
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { ["PICKET_TEST_REVOCATION_CREDENTIAL"] = credential },
            "revoke",
            "github",
            "--credential-env",
            "PICKET_TEST_REVOCATION_CREDENTIAL",
            "--confirm-revocation",
            "--github-api-proxy",
            "https://10.0.0.5/").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("blocked GitHub revocation proxy endpoint", result.Stderr);
        Assert.DoesNotContain(credential, result.Stdout);
        Assert.DoesNotContain(credential, result.Stderr);
    }

    /// <summary>
    /// Verifies that GitLab revocation help explains self-revocation and environment-only token input.
    /// </summary>
    [TestMethod]
    public async Task GitLabRevocationHelpExplainsSafetyBoundary()
    {
        CliResult result = await RunCliAsync("revoke", "gitlab", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket revoke gitlab", result.Stdout);
        Assert.Contains("Self-revoke", result.Stdout);
        Assert.Contains("--credential-env", result.Stdout);
        Assert.Contains("value never appears in command arguments", result.Stdout);
        Assert.Contains("--confirm-revocation", result.Stdout);
        Assert.Contains("--gitlab-api-endpoint", result.Stdout);
        Assert.Contains("--gitlab-api-proxy", result.Stdout);
        Assert.Contains("--timeout", result.Stdout);
    }

    /// <summary>
    /// Verifies that GitLab revocation cannot run without explicit confirmation.
    /// </summary>
    [TestMethod]
    public async Task GitLabRevocationRequiresExplicitConfirmation()
    {
        string credential = CreateGitLabPatFixture();
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { ["PICKET_TEST_GITLAB_REVOCATION_CREDENTIAL"] = credential },
            "revoke",
            "gitlab",
            "--credential-env",
            "PICKET_TEST_GITLAB_REVOCATION_CREDENTIAL").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("--confirm-revocation", string.Concat(result.Stdout, result.Stderr));
        Assert.DoesNotContain(credential, result.Stdout);
        Assert.DoesNotContain(credential, result.Stderr);
    }

    /// <summary>
    /// Verifies that a missing GitLab token variable is named without exposing any token value.
    /// </summary>
    [TestMethod]
    public async Task GitLabRevocationReportsMissingCredentialEnvironmentVariable()
    {
        const string Variable = "PICKET_TEST_MISSING_GITLAB_REVOCATION_CREDENTIAL";
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { [Variable] = null },
            "revoke",
            "gitlab",
            "--credential-env",
            Variable,
            "--confirm-revocation").ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.Contains(Variable, result.Stderr);
        Assert.Contains("not set or empty", result.Stderr);
    }

    /// <summary>
    /// Verifies that invalid GitLab token values are rejected locally and never echoed.
    /// </summary>
    [TestMethod]
    public async Task GitLabRevocationRejectsMalformedCredentialWithoutEchoingIt()
    {
        const string Credential = "not a valid header value";
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { ["PICKET_TEST_GITLAB_REVOCATION_CREDENTIAL"] = Credential },
            "revoke",
            "gitlab",
            "--credential-env",
            "PICKET_TEST_GITLAB_REVOCATION_CREDENTIAL",
            "--confirm-revocation",
            "--gitlab-api-endpoint",
            "https://8.8.8.8/api/v4/personal_access_tokens/self").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("not a valid GitLab personal access token value", result.Stderr);
        Assert.DoesNotContain(Credential, result.Stdout);
        Assert.DoesNotContain(Credential, result.Stderr);
    }

    /// <summary>
    /// Verifies that GitLab endpoint overrides cannot redirect the token to an unrelated API path.
    /// </summary>
    [TestMethod]
    public async Task GitLabRevocationRejectsUnrelatedEndpointPath()
    {
        string credential = CreateGitLabPatFixture();
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { ["PICKET_TEST_GITLAB_REVOCATION_CREDENTIAL"] = credential },
            "revoke",
            "gitlab",
            "--credential-env",
            "PICKET_TEST_GITLAB_REVOCATION_CREDENTIAL",
            "--confirm-revocation",
            "--gitlab-api-endpoint",
            "https://gitlab.example.test/api/v4/projects/1").ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.Contains("personal_access_tokens/self", result.Stderr);
        Assert.DoesNotContain(credential, result.Stdout);
        Assert.DoesNotContain(credential, result.Stderr);
    }

    /// <summary>
    /// Verifies that revocation rejects a non-public proxy before contacting GitLab.
    /// </summary>
    [TestMethod]
    public async Task GitLabRevocationBlocksNonPublicProxyBeforeRequest()
    {
        string credential = CreateGitLabPatFixture();
        CliResult result = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?> { ["PICKET_TEST_GITLAB_REVOCATION_CREDENTIAL"] = credential },
            "revoke",
            "gitlab",
            "--credential-env",
            "PICKET_TEST_GITLAB_REVOCATION_CREDENTIAL",
            "--confirm-revocation",
            "--gitlab-api-proxy",
            "https://10.0.0.5/").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("blocked GitLab revocation proxy endpoint", result.Stderr);
        Assert.DoesNotContain(credential, result.Stdout);
        Assert.DoesNotContain(credential, result.Stderr);
    }

    /// <summary>
    /// Verifies that root help advertises the command index instead of every command option.
    /// </summary>
    [TestMethod]
    public async Task RootHelpAdvertisesCommandIndex()
    {
        CliResult result = await RunCliAsync("--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("Scan code, repositories, artifacts, and cloud sources for secrets.", result.Stdout);
        Assert.DoesNotContain("Bootstrap secrets scanner", result.Stdout);
        Assert.Contains("picket [command] [options]", result.Stdout);
        Assert.Contains("Commands:", result.Stdout);
        Assert.Contains("scan <path>", result.Stdout);
        Assert.Contains("verify <path>", result.Stdout);
        Assert.Contains("analyze <path>", result.Stdout);
        Assert.Contains("revoke", result.Stdout);
        Assert.Contains("git <repo>", result.Stdout);
        Assert.Contains("dir, directory, file <path>", result.Stdout);
        Assert.Contains("stdin", result.Stdout);
        Assert.Contains("rules", result.Stdout);
        Assert.Contains("hooks", result.Stdout);
        Assert.Contains("tui <report>", result.Stdout);
        Assert.Contains("--version", result.Stdout);
        Assert.DoesNotContain("--github-api-endpoint", result.Stdout);
        Assert.DoesNotContain("--max-decode-depth", result.Stdout);
        Assert.DoesNotContain("--diagnostics-dir", result.Stdout);
        Assert.DoesNotContain("  detect", result.Stdout);
        Assert.DoesNotContain("  protect", result.Stdout);
        Assert.DoesNotContain("Additional Arguments", result.Stdout);
    }

    /// <summary>
    /// Verifies that package-manager validation can invoke the executable without arguments.
    /// </summary>
    [TestMethod]
    public async Task RootInvocationWithoutArgumentsShowsHelp()
    {
        CliResult result = await RunCliAsync().ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket [command] [options]", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that hidden compatibility shims still expose direct command help.
    /// </summary>
    [TestMethod]
    public async Task HiddenCompatibilityShimsExposeDirectHelp()
    {
        CliResult detect = await RunCliAsync("detect", "--help").ConfigureAwait(false);
        CliResult protect = await RunCliAsync("protect", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, detect.ExitCode);
        Assert.Contains("picket detect [options]", detect.Stdout);
        Assert.Contains("--source", detect.Stdout);
        Assert.Contains("--no-git", detect.Stdout);
        Assert.Contains("--pipe", detect.Stdout);
        Assert.Contains("--report-format", detect.Stdout);
        Assert.Contains("--redact", detect.Stdout);
        Assert.DoesNotContain("unknown command", detect.Stderr);

        Assert.AreEqual(0, protect.ExitCode);
        Assert.Contains("picket protect [options]", protect.Stdout);
        Assert.Contains("--source", protect.Stdout);
        Assert.Contains("--staged", protect.Stdout);
        Assert.Contains("--report-format", protect.Stdout);
        Assert.Contains("--redact", protect.Stdout);
        Assert.DoesNotContain("unknown command", protect.Stderr);
    }

    /// <summary>
    /// Verifies that the help command form displays command-local help.
    /// </summary>
    [TestMethod]
    public async Task HelpCommandDisplaysCommandLocalHelp()
    {
        CliResult result = await RunCliAsync("help", "scan").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket scan [<path>] [options]", result.Stdout);
        Assert.Contains("--github-api-endpoint", result.Stdout);
        Assert.Contains("--live-max-requests", result.Stdout);
        Assert.Contains("--live-max-requests-per-provider", result.Stdout);
        Assert.Contains("--max-target-megabytes", result.Stdout);
        Assert.Contains("--redact", result.Stdout);
        Assert.DoesNotContain("Additional Arguments", result.Stdout);
    }

    /// <summary>
    /// Verifies that the TUI command help exposes both report triage and scan workspace entry points.
    /// </summary>
    [TestMethod]
    public async Task TuiHelpAdvertisesScanWorkspace()
    {
        CliResult result = await RunCliAsync("tui", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket tui [<report>] [options]", result.Stdout);
        Assert.Contains("--flow", result.Stdout);
        Assert.Contains("--scan", result.Stdout);
        Assert.Contains("-t, --tab <1-6>", result.Stdout);
    }

    /// <summary>
    /// Verifies that the parent CLI rejects invalid TUI startup tab numbers before launching the companion.
    /// </summary>
    [TestMethod]
    public async Task TuiRejectsStartupTabOutsideVisibleRange()
    {
        CliResult result = await RunCliAsync("tui", "-t=0").ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.Contains("--tab requires a value from 1 through 6.", result.Stderr);
    }

    /// <summary>
    /// Verifies that the parent CLI launches the Windows command shim emitted for an installed companion tool.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Include, OperatingSystems.Windows)]
    public async Task TuiLaunchesWindowsGlobalToolCommandShim()
    {
        using TempDirectory root = TempDirectory.Create();
        string shimPath = Path.Combine(root.Path, "picket-tui.cmd");
        File.WriteAllText(
            shimPath,
            "@echo off\r\necho current-console-tui\r\necho scanner=%PICKET_SCANNER%\r\necho current-console-error 1>&2\r\nexit /b 23\r\n",
            Encoding.ASCII);
        string existingPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        var environment = new Dictionary<string, string?>
        {
            ["PATH"] = string.Concat(root.Path, Path.PathSeparator, existingPath),
            ["PICKET_SCANNER"] = null,
        };

        CliResult result = await RunCliWithEnvironmentAsync(environment, "tui", "--scan").ConfigureAwait(false);

        Assert.AreEqual(23, result.ExitCode);
        Assert.Contains("current-console-tui", result.Stdout);
        Assert.Contains($"scanner={GetCliExecutablePath()}", result.Stdout);
        Assert.Contains("current-console-error", result.Stderr);
        Assert.DoesNotContain("requires the picket-tui companion executable", result.Stderr);
    }

    /// <summary>
    /// Verifies that System.CommandLine shell suggestions expose public commands.
    /// </summary>
    [TestMethod]
    public async Task RootSuggestionsAdvertisePublicCommands()
    {
        CliResult result = await RunCliAsync("[suggest:8]", "sc").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("scan", result.Stdout);
        Assert.DoesNotContain("detect", result.Stdout);
        Assert.DoesNotContain("protect", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scan cache files are not scanned as source files on later runs.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesCacheDirectoryWithoutScanningCacheFiles()
    {
        const int FileCount = 16;
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteFindingWordConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        string diagnosticsDir = Path.Combine(root.Path, "diagnostics");
        for (int fileIndex = 0; fileIndex < FileCount; fileIndex++)
        {
            File.WriteAllText(Path.Combine(root.Path, $"secret-{fileIndex:D2}.txt"), "finding");
        }

        CliResult first = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        CliResult second = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--cache-dir",
            cachePath,
            "-f",
            "jsonl",
            "--diagnostics",
            "cpu",
            "--diagnostics-dir",
            diagnosticsDir).ConfigureAwait(false);
        string[] secondLines = second.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        string cpu = File.ReadAllText(Path.Combine(diagnosticsDir, "cpu.json"));

        Assert.AreEqual(1, first.ExitCode);
        Assert.AreEqual(1, second.ExitCode);
        Assert.IsTrue(Directory.Exists(cachePath));
        Assert.HasCount(FileCount, secondLines);
        Assert.Contains("\"file\":\"secret-00.txt\"", secondLines[0]);
        Assert.Contains("\"file\":\"secret-15.txt\"", secondLines[^1]);
        Assert.DoesNotContain(".picket/cache", second.Stdout);
        Assert.Contains($"\"scanInputs\": {FileCount}", cpu);
        Assert.Contains($"\"findings\": {FileCount}", cpu);
        Assert.Contains($"\"cacheHits\": {FileCount}", cpu);
        Assert.Contains("\"cacheMisses\": 0", cpu);
        Assert.Contains("\"cacheWrites\": 0", cpu);
    }

    /// <summary>
    /// Verifies that fragmented local files use their complete content identity for native cache hits.
    /// </summary>
    [TestMethod]
    public async Task NativeScanCachesFragmentedFilesByWholeBlobIdentity()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        string diagnosticsDir = Path.Combine(root.Path, "diagnostics");
        File.WriteAllText(Path.Combine(root.Path, "large.txt"), string.Concat(new string('a', 130_000), " token-12345"));

        CliResult first = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--cache-dir",
            cachePath,
            "-f",
            "jsonl").ConfigureAwait(false);
        CliResult second = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--cache-dir",
            cachePath,
            "-f",
            "jsonl",
            "--diagnostics",
            "cpu",
            "--diagnostics-dir",
            diagnosticsDir).ConfigureAwait(false);

        Assert.AreEqual(1, first.ExitCode);
        Assert.AreEqual(1, second.ExitCode);
        Assert.HasCount(1, first.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        Assert.HasCount(1, second.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        string cpu = File.ReadAllText(Path.Combine(diagnosticsDir, "cpu.json"));
        Assert.Contains("\"cacheHits\": 1", cpu);
        Assert.Contains("\"cacheMisses\": 0", cpu);
        Assert.Contains("\"cacheWrites\": 0", cpu);
    }

    /// <summary>
    /// Verifies that native scan caching deduplicates identical same-extension blobs.
    /// </summary>
    [TestMethod]
    public async Task NativeScanCacheDeduplicatesSameExtensionBlobs()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteFindingWordConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(Path.Combine(root.Path, "first.txt"), "finding");
        File.WriteAllText(Path.Combine(root.Path, "second.txt"), "finding");

        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        CliResult stats = await RunCliAsync("cache", "stats", "--cache-dir", cachePath, "-c", configPath, "--source", root.Path).ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.Contains("\"file\":\"first.txt\"", scan.Stdout);
        Assert.Contains("\"file\":\"second.txt\"", scan.Stdout);
        Assert.AreEqual(0, stats.ExitCode);
        Assert.Contains("entries: 1", stats.Stdout);
        Assert.Contains("current-key entries: 1", stats.Stdout);
    }

    /// <summary>
    /// Verifies that native scan caching keeps path-sensitive rule results separate.
    /// </summary>
    [TestMethod]
    public async Task NativeScanCacheKeepsPathSensitiveRulesSeparate()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "word"
            regex = '''finding'''
            path = '''first\.txt$'''
            """);
        File.WriteAllText(Path.Combine(root.Path, "first.txt"), "finding");
        File.WriteAllText(Path.Combine(root.Path, "second.txt"), "finding");

        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        CliResult stats = await RunCliAsync("cache", "stats", "--cache-dir", cachePath, "-c", configPath, "--source", root.Path).ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.Contains("\"file\":\"first.txt\"", scan.Stdout);
        Assert.DoesNotContain("\"file\":\"second.txt\"", scan.Stdout);
        Assert.AreEqual(0, stats.ExitCode);
        Assert.Contains("entries: 2", stats.Stdout);
        Assert.Contains("current-key entries: 2", stats.Stdout);
    }

    /// <summary>
    /// Verifies that native scan cache defaults avoid persisted raw evidence.
    /// </summary>
    [TestMethod]
    public async Task NativeScanCacheDefaultsToSecretHashOnlyMode()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteFindingWordConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "prefix finding suffix");

        CliResult first = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        CliResult second = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        CliResult defaultStats = await RunCliAsync("cache", "stats", "--cache-dir", cachePath, "-c", configPath, "--source", root.Path).ConfigureAwait(false);
        CliResult rawStats = await RunCliAsync("cache", "stats", "--cache-dir", cachePath, "-c", configPath, "--source", root.Path, "--cache-mode", "raw").ConfigureAwait(false);
        string cacheEntry = File.ReadAllText(GetSingleCacheEntryPath(cachePath));
        string expectedHash = ComputeSha256("finding").ToLowerInvariant();

        Assert.AreEqual(1, first.ExitCode);
        Assert.Contains("\"secret\":\"finding\"", first.Stdout);
        Assert.AreEqual(1, second.ExitCode);
        Assert.Contains("\"match\":\"\"", second.Stdout);
        Assert.Contains("\"secret\":\"\"", second.Stdout);
        Assert.Contains($"\"secretSha256\":\"{expectedHash}\"", second.Stdout);
        Assert.Contains($"\"matchSha256\":\"{expectedHash}\"", second.Stdout);
        Assert.Contains("\"line\":\"\"", second.Stdout);
        Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes("finding")), cacheEntry);
        Assert.DoesNotContain(expectedHash, cacheEntry);
        Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes(expectedHash)), cacheEntry);
        Assert.Contains("storageMode\tSecretHashOnly", cacheEntry);
        Assert.AreEqual(0, defaultStats.ExitCode);
        Assert.Contains("current-key entries: 1", defaultStats.Stdout);
        Assert.AreEqual(0, rawStats.ExitCode);
        Assert.Contains("current-key entries: 0", rawStats.Stdout);
    }

    /// <summary>
    /// Verifies secret-hash-only cache hits preserve offline validation metadata.
    /// </summary>
    [TestMethod]
    public async Task NativeScanCachePreservesOfflineValidationState()
    {
        using TempDirectory root = TempDirectory.Create();
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        string apiKey = CreateGoogleApiKeyFixture();
        File.WriteAllText(Path.Combine(root.Path, "settings.txt"), $"api_key = \"{apiKey}\"");

        CliResult first = await RunCliAsync(
            "scan",
            root.Path,
            "--cache-dir",
            cachePath,
            "-f",
            "jsonl").ConfigureAwait(false);
        CliResult second = await RunCliAsync(
            "scan",
            root.Path,
            "--cache-dir",
            cachePath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, first.ExitCode);
        Assert.AreEqual(1, second.ExitCode);
        Assert.Contains("\"validationState\":\"structurally-valid\"", first.Stdout);
        Assert.Contains("\"validationState\":\"structurally-valid\"", second.Stdout);
        Assert.Contains("\"secret\":\"\"", second.Stdout);
    }

    /// <summary>
    /// Verifies redacted cache hits do not expose protected hashes of original evidence.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRedactsSecretHashOnlyCacheHitHashes()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteFindingWordConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "prefix finding suffix");

        CliResult first = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--cache-dir",
            cachePath,
            "-f",
            "jsonl",
            "--redact=100").ConfigureAwait(false);
        CliResult second = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--cache-dir",
            cachePath,
            "-f",
            "jsonl",
            "--redact=100").ConfigureAwait(false);

        Assert.AreEqual(1, first.ExitCode);
        Assert.AreEqual(1, second.ExitCode);
        string originalHash = ComputeSha256("finding").ToLowerInvariant();
        string redactedHash = ComputeSha256("REDACTED").ToLowerInvariant();
        Assert.DoesNotContain(originalHash, second.Stdout);
        Assert.Contains($"\"secretSha256\":\"{redactedHash}\"", second.Stdout);
        Assert.Contains($"\"matchSha256\":\"{redactedHash}\"", second.Stdout);
        using JsonDocument firstDocument = JsonDocument.Parse(first.Stdout);
        using JsonDocument secondDocument = JsonDocument.Parse(second.Stdout);
        Assert.AreEqual(
            firstDocument.RootElement.GetProperty("fingerprint").GetString(),
            secondDocument.RootElement.GetProperty("fingerprint").GetString());
    }

    /// <summary>
    /// Verifies that native scan cache entries are invalidated by inline allow behavior.
    /// </summary>
    [TestMethod]
    public async Task NativeScanCacheSeparatesGitleaksAllowBehavior()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345 # gitleaks:allow");

        CliResult honoringAllow = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        CliResult ignoringAllow = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "--ignore-gitleaks-allow", "-f", "jsonl").ConfigureAwait(false);
        CliResult stats = await RunCliAsync("cache", "stats", "--cache-dir", cachePath, "-c", configPath, "--source", root.Path, "--ignore-gitleaks-allow").ConfigureAwait(false);

        Assert.AreEqual(0, honoringAllow.ExitCode);
        Assert.IsEmpty(honoringAllow.Stdout);
        Assert.AreEqual(1, ignoringAllow.ExitCode);
        Assert.Contains("\"ruleId\":\"token\"", ignoringAllow.Stdout);
        Assert.AreEqual(0, stats.ExitCode);
        Assert.Contains("entries: 2", stats.Stdout);
        Assert.Contains("current-key entries: 1", stats.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can load config from PICKET_CONFIG_TOML.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesPicketConfigTomlEnvironmentVariable()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "native-only-secret");
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG_TOML"] = CreateRuleConfig("native-rule", "native-only-secret"),
        };

        CliResult result = await RunCliWithEnvironmentAsync(environment, "scan", root.Path, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"native-rule\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that strict compatibility directory scans ignore PICKET_CONFIG_TOML.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanIgnoresPicketConfigTomlEnvironmentVariable()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, ".gitleaks.toml"), CreateRuleConfig("compat-rule", "compat-only-secret"));
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "native-only-secret");
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG_TOML"] = CreateRuleConfig("native-rule", "native-only-secret"),
        };

        // Scanning "." keeps .gitleaks.toml out of the scan on Windows too, where Gitleaks compares the walked path,
        // written with forward slashes, with a config path written with backslashes.
        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, environment, "dir", ".", "-f", "json").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.DoesNotContain("native-rule", result.Stdout);
        Assert.DoesNotContain("native-only-secret", result.Stdout);
    }

    /// <summary>
    /// Verifies strict compatibility directory scans reject native cache flags.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsNativeCacheDirFlag()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--cache-dir", Path.Combine(root.Path, ".picket", "cache")).ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.Contains("unknown flag: --cache-dir", result.Stderr);
    }

    /// <summary>
    /// Verifies strict compatibility directory scans reject native archive entry-count caps.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsNativeArchiveEntryLimitFlag()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--max-archive-entries", "1").ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.Contains("unknown flag: --max-archive-entries", result.Stderr);
    }

    /// <summary>
    /// Verifies strict compatibility directory scans reject native archive byte caps.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsNativeArchiveByteLimitFlag()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--max-archive-megabytes", "1").ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.Contains("unknown flag: --max-archive-megabytes", result.Stderr);
    }

    /// <summary>
    /// Verifies strict compatibility directory scans reject native archive compression-ratio caps.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsNativeArchiveRatioFlag()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--max-archive-ratio", "1").ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.Contains("unknown flag: --max-archive-ratio", result.Stderr);
    }

    /// <summary>
    /// Verifies native scans can cap archive entries and emit a clear warning.
    /// </summary>
    [TestMethod]
    public async Task NativeScanHonorsArchiveEntryLimit()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        WriteZipFile(
            Path.Combine(root.Path, "secrets.zip"),
            ("first.txt", "token-12345"),
            ("second.txt", "token-23456"));

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--max-archive-depth",
            "1",
            "--max-archive-entries",
            "1",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"secrets.zip!first.txt\"", result.Stdout);
        Assert.DoesNotContain("secrets.zip!second.txt", result.Stdout);
        Assert.Contains("archive entry limit reached after 1 entries while reading secrets.zip", result.Stderr);
    }

    /// <summary>
    /// Verifies native scans include first-level archives by default with bounded archive traversal.
    /// </summary>
    [TestMethod]
    public async Task NativeScanFindsZipArchiveSecretByDefault()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        WriteZipFile(Path.Combine(root.Path, "secrets.zip"), ("nested/secret.txt", "token-12345"));

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"secrets.zip!nested/secret.txt\"", result.Stdout);
        Assert.Contains("\"secret\":\"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies native scans can explicitly disable archive traversal.
    /// </summary>
    [TestMethod]
    public async Task NativeScanCanDisableArchiveTraversal()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        WriteZipFile(Path.Combine(root.Path, "secrets.zip"), ("nested/secret.txt", "token-12345"));

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--max-archive-depth=0",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
    }

    /// <summary>
    /// Verifies native scans can cap decompressed archive bytes and emit a clear warning.
    /// </summary>
    [TestMethod]
    public async Task NativeScanHonorsArchiveByteLimit()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        WriteZipFile(
            Path.Combine(root.Path, "secrets.zip"),
            ("first.txt", string.Concat("token-12345\n", new string('!', 599_988))),
            ("second.txt", string.Concat("token-23456\n", new string('!', 599_988))));

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--max-archive-depth",
            "1",
            "--max-archive-megabytes",
            "1",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"secrets.zip!first.txt\"", result.Stdout);
        Assert.DoesNotContain("secrets.zip!second.txt", result.Stdout);
        Assert.Contains("archive byte limit reached while reading secrets.zip", result.Stderr);
    }

    /// <summary>
    /// Verifies native scans can cap archive compression ratios and emit a clear warning.
    /// </summary>
    [TestMethod]
    public async Task NativeScanHonorsArchiveCompressionRatioLimit()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        WriteCompressedZipFile(
            Path.Combine(root.Path, "secrets.zip"),
            ("secret.txt", string.Concat("token-12345\n", new string('!', 8192))));

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--max-archive-depth",
            "1",
            "--max-archive-ratio",
            "1",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("archive compression ratio limit reached while reading secrets.zip", result.Stderr);
    }

    /// <summary>
    /// Verifies that native cache stats summarize entries for the active scanner key.
    /// </summary>
    [TestMethod]
    public async Task CacheStatsWritesNativeCacheSummary()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteFindingWordConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "finding");

        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        CliResult stats = await RunCliAsync("cache", "stats", "--cache-dir", cachePath, "-c", configPath, "--source", root.Path).ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.AreEqual(0, stats.ExitCode);
        Assert.IsEmpty(stats.Stderr);
        Assert.Contains("cache: ", stats.Stdout);
        Assert.Contains("entries: 1", stats.Stdout);
        Assert.Contains("current-key entries: 1", stats.Stdout);
        Assert.Contains("bytes: ", stats.Stdout);
    }

    /// <summary>
    /// Verifies that cache pruning can remove entries from inactive scanner keys.
    /// </summary>
    [TestMethod]
    public async Task CachePruneDeletesInactiveScannerKeys()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteFindingWordConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "finding");

        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        string otherConfigPath = WriteTokenConfig(root.Path, "other.toml");
        CliResult prune = await RunCliAsync("cache", "prune", "--cache-dir", cachePath, "-c", otherConfigPath, "--source", root.Path, "--other-keys").ConfigureAwait(false);
        CliResult stats = await RunCliAsync("cache", "stats", "--cache-dir", cachePath, "-c", otherConfigPath, "--source", root.Path).ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.AreEqual(0, prune.ExitCode);
        Assert.Contains("deleted: 1", prune.Stdout);
        Assert.AreEqual(0, stats.ExitCode);
        Assert.Contains("entries: 0", stats.Stdout);
    }

    /// <summary>
    /// Verifies that cache pruning can remove entries older than the configured retention age.
    /// </summary>
    [TestMethod]
    public async Task CachePruneDeletesExpiredEntries()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteFindingWordConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "finding");

        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "--cache-dir", cachePath, "-f", "jsonl").ConfigureAwait(false);
        File.SetLastWriteTimeUtc(GetSingleCacheEntryPath(cachePath), DateTime.UtcNow - TimeSpan.FromDays(2));
        CliResult prune = await RunCliAsync("cache", "prune", "--cache-dir", cachePath, "-c", configPath, "--source", root.Path, "--older-than-days", "1").ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.AreEqual(0, prune.ExitCode);
        Assert.Contains("deleted: 1", prune.Stdout);
    }

    /// <summary>
    /// Verifies that cache export and import move active scanner-key entries between cache roots.
    /// </summary>
    [TestMethod]
    public async Task CacheExportImportRoundTripsActiveScannerKeyEntries()
    {
        using TempDirectory root = TempDirectory.Create();
        string sourcePath = Path.Combine(root.Path, "source");
        string destinationPath = Path.Combine(root.Path, "destination");
        Directory.CreateDirectory(sourcePath);
        Directory.CreateDirectory(destinationPath);
        string configPath = WriteFindingWordConfig(root.Path);
        string sourceCachePath = Path.Combine(root.Path, ".picket", "source-cache");
        string destinationCachePath = Path.Combine(root.Path, ".picket", "destination-cache");
        string archivePath = Path.Combine(root.Path, "cache.zip");
        File.WriteAllText(Path.Combine(sourcePath, "secret.txt"), "finding");
        File.WriteAllText(Path.Combine(destinationPath, "secret.txt"), "finding");

        CliResult scan = await RunCliAsync("scan", sourcePath, "-c", configPath, "--cache-dir", sourceCachePath, "-f", "jsonl").ConfigureAwait(false);
        CliResult export = await RunCliAsync("cache", "export", "--cache-dir", sourceCachePath, "-c", configPath, "--source", sourcePath, "--output", archivePath).ConfigureAwait(false);
        CliResult import = await RunCliAsync("cache", "import", "--cache-dir", destinationCachePath, "-c", configPath, "--source", destinationPath, "--input", archivePath).ConfigureAwait(false);
        CliResult stats = await RunCliAsync("cache", "stats", "--cache-dir", destinationCachePath, "-c", configPath, "--source", destinationPath).ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.AreEqual(0, export.ExitCode);
        Assert.Contains("exported: 1", export.Stdout);
        Assert.AreEqual(0, import.ExitCode);
        Assert.Contains("imported: 1", import.Stdout);
        Assert.AreEqual(0, stats.ExitCode);
        Assert.Contains("current-key entries: 1", stats.Stdout);
    }

    /// <summary>
    /// Verifies that cache import rejects malformed portable archives.
    /// </summary>
    [TestMethod]
    public async Task CacheImportRejectsMalformedArchive()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteFindingWordConfig(root.Path);
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        string archivePath = Path.Combine(root.Path, "cache.zip");
        WriteCompressedZipFile(archivePath, ("../evil.cache", "not a cache entry"));

        CliResult import = await RunCliAsync("cache", "import", "--cache-dir", cachePath, "-c", configPath, "--source", root.Path, "--input", archivePath).ConfigureAwait(false);

        Assert.AreEqual(1, import.ExitCode);
        Assert.Contains("failed to import cache: Invalid cache archive entry path", import.Stderr);
        Assert.IsFalse(File.Exists(Path.Combine(root.Path, "evil.cache")));
    }

    /// <summary>
    /// Verifies that cache help advertises supported maintenance commands.
    /// </summary>
    [TestMethod]
    public async Task CacheHelpAdvertisesStatsAndPrune()
    {
        CliResult result = await RunCliAsync("cache", "--help").ConfigureAwait(false);
        CliResult prune = await RunCliAsync("cache", "prune", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket cache [command] [options]", result.Stdout);
        Assert.Contains("stats <source>", result.Stdout);
        Assert.Contains("prune <source>", result.Stdout);
        Assert.Contains("export <source>", result.Stdout);
        Assert.Contains("import <source>", result.Stdout);
        Assert.AreEqual(0, prune.ExitCode);
        Assert.Contains("picket cache prune", prune.Stdout);
        Assert.Contains("--older-than-days", prune.Stdout);
        Assert.Contains("--ignore-gitleaks-allow", prune.Stdout);
        Assert.Contains("--cache-mode", prune.Stdout);
    }

    /// <summary>
    /// Verifies that native scans use the Picket SARIF report shape.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesPicketSarifReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "sarif").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"name\": \"picket\"", result.Stdout);
        Assert.DoesNotContain("\"name\": \"gitleaks\"", result.Stdout);
        Assert.Contains("\"informationUri\": \"https://github.com/willibrandon/picket\"", result.Stdout);
        Assert.Contains("\"ruleId\": \"token\"", result.Stdout);
        Assert.Contains("\"security-severity\": \"8.0\"", result.Stdout);
        Assert.Contains("\"picketFingerprint\": \"picket:v1:", result.Stdout);
        Assert.Contains("\"blobSha256\": \"7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad\"", result.Stdout);
        Assert.Contains("\"validationState\": \"unknown\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can write Picket TOON reports.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesToonReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "scan", "-f", "toon").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("schema: picket.report.v1", result.Stdout);
        Assert.Contains("summary:\n  findings: 1\n  rules: 1", result.Stdout);
        Assert.Contains("findings[1]{schema,ruleId,description,file,symlinkFile,startLine,endLine,startColumn,endColumn,positionKind,match,secret,secretSha256,matchSha256,blobSha256,decodePath,line,commit,entropy,randomnessModel,randomnessScore,randomnessClassification,randomnessSampleOffset,randomnessSampleLength,randomnessAlphabet,randomnessLengthScore,randomnessNormalizedEntropy,randomnessExpectedDistinctRatio,randomnessTransitionDiversity,randomnessLongestRunRatio,randomnessSequentialPairRatio,randomnessRepeatedPatternRatio,randomnessCommonBigramRatio,randomnessCharacterClassBalance,randomnessEncodedTextSignal,randomnessPlaceholderSignal,randomnessSignals,author,email,date,message,fingerprint,validationState,severity,confidence,rulePack,provider,provenanceType,baselineStatus,ignoreReason,link}:", result.Stdout);
        Assert.Contains("  picket.finding.v1,token,\"\",secret.txt,\"\",1,1,1,12,unicodeCodePointsExclusive,token-12345,token-12345,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,\"\",token-12345,\"\",", result.Stdout);
        Assert.Contains(",unknown,critical,high,\"\",\"\",filesystem,new,\"\",\"\"", result.Stdout);
        Assert.DoesNotContain("\r\n", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans infer JSONL from report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanInfersJsonlReportFormatFromPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.jsonl");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that native scans infer CSV from report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanInfersCsvReportFormatFromPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.csv");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("picket.finding.v1,token,,secret.txt,,1,1,1,12,unicodeCodePointsExclusive,token-12345,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,token-12345,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,7cfd2b702f674578ad5c302ea365a6fb7ec9bbea316a89a776759f71f5b232ad,,token-12345,,", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that native scans infer JUnit from report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanInfersJunitReportFormatFromPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.junit.xml");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("<testsuite failures=\"1\" name=\"picket\" tests=\"1\" time=\"\">", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that native scans infer GitLab Code Quality from report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanInfersGitLabCodeQualityReportPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "gl-code-quality-report.json");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("\"check_name\":\"token\"", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that native scans infer HTML from report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanInfersHtmlReportFormatFromPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.html");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("<h1>Picket Secret Scan Report</h1>", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that native scans infer TOON from report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanInfersToonReportFormatFromPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.toon");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("schema: picket.report.v1", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that native scans can write multiple inferred report formats in one run.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWritesMultipleReportPaths()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string jsonlReportPath = Path.Combine(root.Path, "report.jsonl");
        string sarifReportPath = Path.Combine(root.Path, "report.sarif");
        string toonReportPath = Path.Combine(root.Path, "report.toon");
        File.WriteAllText(jsonlReportPath, "token-99991");
        File.WriteAllText(sarifReportPath, "token-99992");
        File.WriteAllText(toonReportPath, "token-99993");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "-r",
            jsonlReportPath,
            "-r",
            sarifReportPath,
            "-r",
            toonReportPath).ConfigureAwait(false);

        string jsonl = File.ReadAllText(jsonlReportPath);
        string sarif = File.ReadAllText(sarifReportPath);
        string toon = File.ReadAllText(toonReportPath);
        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", jsonl);
        Assert.Contains("\"name\": \"picket\"", sarif);
        Assert.Contains("summary:\n  findings: 1\n  rules: 1", toon);
        Assert.DoesNotContain("token-99991", jsonl);
        Assert.DoesNotContain("token-99992", sarif);
        Assert.DoesNotContain("token-99993", toon);
    }

    /// <summary>
    /// Verifies that explicit report format is rejected for multiple native report paths.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRejectsReportFormatWithMultipleReportPaths()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string jsonReportPath = Path.Combine(root.Path, "report.json");
        string sarifReportPath = Path.Combine(root.Path, "report.sarif");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "-f",
            "json",
            "-r",
            jsonReportPath,
            "-r",
            sarifReportPath).ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("report format cannot be specified when multiple report paths are specified", result.Stderr);
    }

    /// <summary>
    /// Verifies that native report failures use the operational exit code after preserving earlier reports.
    /// </summary>
    [TestMethod]
    public async Task NativeScanReportFailureAfterFindingsUsesOperationalExitCode()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string jsonlReportPath = Path.Combine(root.Path, "report.jsonl");
        string unsupportedReportPath = Path.Combine(root.Path, "report.unsupported");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "-r",
            jsonlReportPath,
            "-r",
            unsupportedReportPath).ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("\"ruleId\":\"token\"", File.ReadAllText(jsonlReportPath));
        Assert.Contains($"report written: {jsonlReportPath}", result.Stderr);
        Assert.Contains($"unknown report format for report path: {unsupportedReportPath}", result.Stderr);
    }

    /// <summary>
    /// Verifies that native callers cannot assign the reserved operational exit code to findings.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRejectsReservedFindingsExitCode()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "--exit-code", "2").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("--exit-code 2 is reserved for incomplete or failed native scans", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scans accept --source as the scan root.
    /// </summary>
    [TestMethod]
    public async Task NativeScanUsesSourceFlag()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("scan", "--source", root.Path, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"ruleId\":\"token\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans honor .picketignore without scanning the ignore file itself.
    /// </summary>
    [TestMethod]
    public async Task NativeScanHonorsPicketIgnore()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), "ignored.txt\ntoken-99991\n");
        File.WriteAllText(Path.Combine(root.Path, "ignored.txt"), "token-12345");
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-23456");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"keep.txt\"", result.Stdout);
        Assert.Contains("\"secret\":\"token-23456\"", result.Stdout);
        Assert.DoesNotContain("ignored.txt", result.Stdout);
        Assert.DoesNotContain("token-12345", result.Stdout);
        Assert.DoesNotContain("token-99991", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans honor .picketignore SHA-256 content hashes.
    /// </summary>
    [TestMethod]
    public async Task NativeScanHonorsPicketIgnoreContentHash()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string ignoredContent = "token-12345";
        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), $"sha256:{ComputeSha256(ignoredContent)}\n");
        File.WriteAllText(Path.Combine(root.Path, "ignored.txt"), ignoredContent);
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-23456");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"keep.txt\"", result.Stdout);
        Assert.Contains("\"secret\":\"token-23456\"", result.Stdout);
        Assert.DoesNotContain("ignored.txt", result.Stdout);
        Assert.DoesNotContain("token-12345", result.Stdout);
        Assert.DoesNotContain("stale .picketignore content-hash ignore", result.Stderr);
    }

    /// <summary>
    /// Verifies that native ignore files accept emitted stable fingerprints directly.
    /// </summary>
    [TestMethod]
    public async Task NativeScanHonorsPicketIgnoreStableFingerprint()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "ignored.txt"), "token-12345");

        CliResult firstScan = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl", "--redact=100").ConfigureAwait(false);

        Assert.AreEqual(1, firstScan.ExitCode);
        using JsonDocument firstFinding = JsonDocument.Parse(firstScan.Stdout);
        string fingerprint = firstFinding.RootElement.GetProperty("fingerprint").GetString()
            ?? throw new InvalidDataException("The native finding did not contain a stable fingerprint.");
        Assert.StartsWith("picket:v1:", fingerprint);

        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), $"{fingerprint}\n");
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-23456");

        CliResult secondScan = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, secondScan.ExitCode);
        Assert.Contains("\"file\":\"keep.txt\"", secondScan.Stdout);
        Assert.Contains("\"secret\":\"token-23456\"", secondScan.Stdout);
        Assert.DoesNotContain("\"file\":\"ignored.txt\"", secondScan.Stdout);
        Assert.DoesNotContain("\"secret\":\"token-12345\"", secondScan.Stdout);
    }

    /// <summary>
    /// Verifies that native scans warn about stale .picketignore SHA-256 content hashes.
    /// </summary>
    [TestMethod]
    public async Task NativeScanWarnsAboutStalePicketIgnoreContentHash()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string staleHash = ComputeSha256("token-12345");
        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), $"sha256:{staleHash}\n");
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-23456");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"keep.txt\"", result.Stdout);
        Assert.Contains("warning: stale .picketignore content-hash ignore did not match any scanned file:", result.Stderr);
        Assert.Contains(staleHash, result.Stderr);
    }

    /// <summary>
    /// Verifies that native scans honor .gitignore, .ignore, and hidden-file policy.
    /// </summary>
    [TestMethod]
    public async Task NativeScanHonorsScoutIgnorePolicy()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        Directory.CreateDirectory(Path.Combine(root.Path, ".git"));
        File.WriteAllText(Path.Combine(root.Path, ".gitignore"), "git-ignored.txt\ntoken-99991\n");
        File.WriteAllText(Path.Combine(root.Path, ".ignore"), "dot-ignored.txt\ntoken-99992\n");
        File.WriteAllText(Path.Combine(root.Path, ".hidden.txt"), "token-12345");
        File.WriteAllText(Path.Combine(root.Path, "git-ignored.txt"), "token-23456");
        File.WriteAllText(Path.Combine(root.Path, "dot-ignored.txt"), "token-34567");
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-45678");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"keep.txt\"", result.Stdout);
        Assert.Contains("\"secret\":\"token-45678\"", result.Stdout);
        Assert.DoesNotContain(".hidden.txt", result.Stdout);
        Assert.DoesNotContain("git-ignored.txt", result.Stdout);
        Assert.DoesNotContain("dot-ignored.txt", result.Stdout);
        Assert.DoesNotContain("token-12345", result.Stdout);
        Assert.DoesNotContain("token-23456", result.Stdout);
        Assert.DoesNotContain("token-34567", result.Stdout);
        Assert.DoesNotContain("token-99991", result.Stdout);
        Assert.DoesNotContain("token-99992", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can disable native ignore handling.
    /// </summary>
    [TestMethod]
    public async Task NativeScanNoIgnoreDisablesNativeIgnorePolicy()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        Directory.CreateDirectory(Path.Combine(root.Path, ".git"));
        File.WriteAllText(Path.Combine(root.Path, ".gitignore"), "git-ignored.txt\n");
        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), "ignored.txt\n");
        File.WriteAllText(Path.Combine(root.Path, "ignored.txt"), "token-12345");
        File.WriteAllText(Path.Combine(root.Path, "git-ignored.txt"), "token-23456");
        File.WriteAllText(Path.Combine(root.Path, ".hidden.txt"), "token-34567");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "-f", "jsonl", "--no-ignore").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"ignored.txt\"", result.Stdout);
        Assert.Contains("\"file\":\"git-ignored.txt\"", result.Stdout);
        Assert.Contains("\"file\":\".hidden.txt\"", result.Stdout);
        Assert.Contains("\"secret\":\"token-12345\"", result.Stdout);
        Assert.Contains("\"secret\":\"token-23456\"", result.Stdout);
        Assert.Contains("\"secret\":\"token-34567\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans can apply explicit Scout ignore files.
    /// </summary>
    [TestMethod]
    public async Task NativeScanHonorsExplicitIgnorePath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string ignorePath = Path.Combine(root.Path, "picket.ignore");
        File.WriteAllText(ignorePath, "ignored.txt\ntoken-99991\n");
        File.WriteAllText(Path.Combine(root.Path, "ignored.txt"), "token-12345");
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-23456");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "--ignore-path", ignorePath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"file\":\"keep.txt\"", result.Stdout);
        Assert.DoesNotContain("ignored.txt", result.Stdout);
        Assert.DoesNotContain("token-12345", result.Stdout);
        Assert.DoesNotContain("token-99991", result.Stdout);
    }

    /// <summary>
    /// Verifies that native scans reject a directory passed as an explicit ignore file without crashing.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRejectsDirectoryIgnorePathWithoutStackTrace()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string ignorePath = Directory.CreateDirectory(Path.Combine(root.Path, "docs")).FullName;

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "--ignore-path", ignorePath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("invalid --ignore-path: path is a directory:", result.Stderr);
        Assert.Contains(ignorePath, result.Stderr);
        Assert.DoesNotContain("Unhandled exception", result.Stderr);
        Assert.DoesNotContain("Scout.IO.Ignore", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scans reject wildcard syntax where an explicit ignore-file path is required.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRejectsWildcardIgnorePathWithoutStackTrace()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string ignorePath = Path.Combine(root.Path, "docs", "*");
        Directory.CreateDirectory(Path.GetDirectoryName(ignorePath)!);

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "--ignore-path", ignorePath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains("invalid --ignore-path", result.Stderr);
        Assert.Contains(ignorePath, result.Stderr);
        Assert.DoesNotContain("Unhandled exception", result.Stderr);
        Assert.DoesNotContain("Scout.IO.Globbing", result.Stderr);
    }

    /// <summary>
    /// Verifies that native scans report invalid ignore-file patterns without exposing Scout stack traces.
    /// </summary>
    [TestMethod]
    public async Task NativeScanRejectsInvalidIgnorePatternWithoutStackTrace()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string ignorePath = Path.Combine(root.Path, "picket.ignore");
        File.WriteAllText(ignorePath, "[z-a]\n");

        CliResult result = await RunCliAsync("scan", root.Path, "-c", configPath, "--ignore-path", ignorePath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode);
        Assert.Contains($"failed to enumerate source: invalid ignore pattern in '{ignorePath}'", result.Stderr);
        Assert.DoesNotContain("Unhandled exception", result.Stderr);
        Assert.DoesNotContain("Scout.IO.Globbing", result.Stderr);
    }

    /// <summary>
    /// Verifies that compatibility directory scans are not affected by native .picketignore rules.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanIgnoresNativePicketIgnore()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        Directory.CreateDirectory(Path.Combine(root.Path, ".git"));
        File.WriteAllText(Path.Combine(root.Path, ".gitignore"), "git-ignored.txt\n");
        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), "ignored.txt\n");
        File.WriteAllText(Path.Combine(root.Path, "ignored.txt"), "token-12345");
        File.WriteAllText(Path.Combine(root.Path, "git-ignored.txt"), "token-23456");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"File\": \"ignored.txt\"", result.Stdout);
        Assert.Contains("\"File\": \"git-ignored.txt\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-23456\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that baseline creation writes a Gitleaks-compatible baseline that suppresses later scans.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreateWritesConsumableGitleaksBaseline()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string baselinePath = Path.Combine(root.Path, "baseline.json");
        File.WriteAllText(baselinePath, "token-99991");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult create = await RunCliAsync("baseline", "create", root.Path, "-c", configPath, "-r", baselinePath).ConfigureAwait(false);
        string baseline = File.ReadAllText(baselinePath);
        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "--baseline-path", baselinePath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, create.ExitCode);
        Assert.IsEmpty(create.Stdout);
        Assert.Contains("\"RuleID\": \"token\"", baseline);
        Assert.Contains("\"Secret\": \"token-12345\"", baseline);
        Assert.Contains("\"Fingerprint\": \"secret.txt:token:1\"", baseline);
        Assert.DoesNotContain("\"schema\":\"picket.report.v1\"", baseline);
        Assert.DoesNotContain("token-99991", baseline);
        Assert.AreEqual(0, scan.ExitCode);
        Assert.IsEmpty(scan.Stdout);
    }

    /// <summary>
    /// Verifies that baseline creation rejects a directory passed as an explicit ignore file without crashing.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreateRejectsDirectoryIgnorePathWithoutStackTrace()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string ignorePath = Directory.CreateDirectory(Path.Combine(root.Path, "docs")).FullName;

        CliResult result = await RunCliAsync("baseline", "create", root.Path, "-c", configPath, "--ignore-path", ignorePath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("invalid --ignore-path: path is a directory:", result.Stderr);
        Assert.Contains(ignorePath, result.Stderr);
        Assert.DoesNotContain("Unhandled exception", result.Stderr);
        Assert.DoesNotContain("Scout.IO.Ignore", result.Stderr);
    }

    /// <summary>
    /// Verifies that parallel baseline creation preserves deterministic file order.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreatePreservesFileOrderWhenScanningInParallel()
    {
        const int FileCount = 16;
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string baselinePath = Path.Combine(root.Path, "baseline.json");
        for (int fileIndex = 0; fileIndex < FileCount; fileIndex++)
        {
            File.WriteAllText(Path.Combine(root.Path, $"{fileIndex:D2}.txt"), $"token-{fileIndex:D5}");
        }

        CliResult result = await RunCliAsync(
            "baseline",
            "create",
            root.Path,
            "-c",
            configPath,
            "-r",
            baselinePath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        using JsonDocument baseline = JsonDocument.Parse(File.ReadAllText(baselinePath));
        string[] files = [.. baseline.RootElement
            .EnumerateArray()
            .Select(finding => finding.GetProperty("File").GetString()!)];
        Assert.HasCount(FileCount, files);
        for (int fileIndex = 0; fileIndex < FileCount; fileIndex++)
        {
            Assert.AreEqual($"{fileIndex:D2}.txt", files[fileIndex]);
        }
    }

    /// <summary>
    /// Verifies that baseline creation detects a native finding spanning a local-file fragment boundary.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreateScansFragmentedFilesWithNativeOverlap()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string baselinePath = Path.Combine(root.Path, "baseline.json");
        File.WriteAllText(
            Path.Combine(root.Path, "large.txt"),
            string.Concat(new string('a', 124_995), "token-12345", new string('z', 32)));

        CliResult result = await RunCliAsync(
            "baseline",
            "create",
            root.Path,
            "-c",
            configPath,
            "-r",
            baselinePath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        string baseline = File.ReadAllText(baselinePath);
        Assert.Contains("\"RuleID\": \"token\"", baseline);
        Assert.Contains("\"StartColumn\": 124996", baseline);
    }

    /// <summary>
    /// Verifies fragmented native scans apply generic-rule precedence with whole-file context, deciding duplicates by
    /// where each secret is in the file rather than by line.
    /// </summary>
    [TestMethod]
    public async Task NativeFragmentedScanMatchesWholeFileGenericPrecedence()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "rules.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "generic-oracle-token"
            description = "Generic token"
            regex = '''token\s*=\s*(?:prefix-)?(secret-[0-9]{5})'''
            secretGroup = 1
            keywords = ["token"]

            [[rules]]
            id = "provider-oracle-token"
            description = "Provider token"
            regex = '''prefix-secret-[0-9]{5}-suffix'''
            keywords = ["prefix-secret-"]
            """);
        const string Prefix = "token = secret-12345; ";
        const string Specific = "token = prefix-secret-12345-suffix";
        string smallPath = Path.Combine(root.Path, "small.txt");
        string largePath = Path.Combine(root.Path, "large.txt");
        File.WriteAllText(smallPath, string.Concat(Prefix, Specific));
        File.WriteAllText(largePath, string.Concat(Prefix, new string('a', 124_995 - Prefix.Length), Specific));

        CliResult whole = await RunCliAsync("scan", smallPath, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);
        CliResult fragmented = await RunCliAsync("scan", largePath, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, whole.ExitCode);
        Assert.AreEqual(1, fragmented.ExitCode);
        foreach (CliResult result in (CliResult[])[whole, fragmented])
        {
            string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.HasCount(2, lines);
            Assert.ContainsSingle(
                static line => line.Contains("\"ruleId\":\"provider-oracle-token\"", StringComparison.Ordinal),
                lines);
            Assert.ContainsSingle(
                static line => line.Contains("\"ruleId\":\"generic-oracle-token\"", StringComparison.Ordinal)
                    && line.Contains("\"startColumn\":1,", StringComparison.Ordinal),
                lines);
        }
    }

    /// <summary>
    /// Verifies native overlap scanning honors an inline allow comment after a forced fragment boundary.
    /// </summary>
    [TestMethod]
    public async Task NativeOverlapHonorsGitleaksAllowOnForceCutContinuedLine()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string smallPath = Path.Combine(root.Path, "small.txt");
        string largePath = Path.Combine(root.Path, "large.txt");
        File.WriteAllText(smallPath, "token-12345 # gitleaks:allow");
        File.WriteAllText(
            largePath,
            string.Concat(new string('a', 124_970), "token-12345", new string(' ', 30), "# gitleaks:allow"));

        CliResult whole = await RunCliAsync("scan", smallPath, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);
        CliResult fragmented = await RunCliAsync("scan", largePath, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, whole.ExitCode);
        Assert.AreEqual(0, fragmented.ExitCode);
        Assert.IsEmpty(whole.Stdout);
        Assert.IsEmpty(fragmented.Stdout);
    }

    /// <summary>
    /// Verifies native scans honor an allow comment on a source line spanning more than two fragments.
    /// </summary>
    [TestMethod]
    public async Task NativeOverlapHonorsGitleaksAllowAfterMultipleForceCuts()
    {
        const string Prefix = "prefix token-12345";
        const int CompleteSourcePassBufferSize = 128 * 1024;
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string largePath = Path.Combine(root.Path, "large.txt");
        File.WriteAllText(
            largePath,
            string.Concat(
                Prefix,
                new string(' ', (CompleteSourcePassBufferSize * 3) - Prefix.Length - 5),
                "# gitleaks:allow"));

        CliResult result = await RunCliAsync("scan", largePath, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
    }

    /// <summary>
    /// Verifies that a native scan keeps a multi-line secret that starts before the next fragment's overlap and runs into
    /// it, which the next fragment's scan cannot find again because it starts at the overlap.
    /// </summary>
    [TestMethod]
    public async Task NativeFragmentedScanKeepsSecretThatRunsIntoOverlap()
    {
        using TempDirectory root = TempDirectory.Create();
        string largePath = Path.Combine(root.Path, "large.txt");
        var content = new StringBuilder();
        int fillerLine = 0;
        void AppendFillerTo(int length)
        {
            while (content.Length < length)
            {
                content.Append(CultureInfo.InvariantCulture, $"filler line {fillerLine++:D6} lorem ipsum dolor sit amet\n");
            }
        }

        const int KeyCount = 12;
        AppendFillerTo(50_000);
        for (int key = 0; key < KeyCount; key++)
        {
            content.Append("-----BEGIN RSA PRIVATE KEY-----\n");
            for (int line = 0; line < 30; line++)
            {
                for (int i = 0; i < 64; i++)
                {
                    content.Append((char)('A' + ((key * 31 + line * 7 + i * 13) % 26)));
                }

                content.Append('\n');
            }

            content.Append("-----END RSA PRIVATE KEY-----\n");
            content.Append(CultureInfo.InvariantCulture, $"filler line {fillerLine++:D6} lorem ipsum dolor sit amet\n");
        }

        AppendFillerTo(260_000);
        File.WriteAllText(largePath, content.ToString());

        CliResult result = await RunCliAsync("scan", largePath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        int privateKeyFindings = result.Stdout
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Count(static line => line.Contains("\"ruleId\":\"private-key\"", StringComparison.Ordinal));
        Assert.AreEqual(KeyCount, privateKeyFindings, result.Stdout);
    }

    /// <summary>
    /// Verifies strict mode preserves Gitleaks' force-cut boundary while native mode scans across it.
    /// </summary>
    [TestMethod]
    public async Task FragmentBoundaryBehaviorSeparatesCompatibilityAndNativeModes()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string largePath = Path.Combine(root.Path, "large.txt");
        File.WriteAllText(
            largePath,
            string.Concat(new string('a', 124_995), "token-12345"));

        CliResult compatible = await RunCliAsync("dir", largePath, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);
        CliResult native = await RunCliAsync("scan", largePath, "-c", configPath, "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, compatible.ExitCode);
        Assert.AreEqual("[]\n", compatible.Stdout.ReplaceLineEndings("\n"));
        Assert.AreEqual(1, native.ExitCode);
        Assert.Contains("\"ruleId\":\"token\"", native.Stdout);
        Assert.Contains("\"startColumn\":124996", native.Stdout);
    }

    /// <summary>
    /// Verifies that secret-hash-only cache entries do not bypass baseline suppression.
    /// </summary>
    [TestMethod]
    public async Task NativeScanAppliesBaselineToSecretHashOnlyCacheHits()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string baselinePath = Path.Combine(root.Path, "baseline.json");
        string cachePath = Path.Combine(root.Path, ".picket-cache");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult create = await RunCliAsync("baseline", "create", root.Path, "-c", configPath, "-r", baselinePath).ConfigureAwait(false);
        CliResult firstScan = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--baseline-path",
            baselinePath,
            "--cache-dir",
            cachePath,
            "--cache-mode",
            "secret-hash-only",
            "-f",
            "jsonl").ConfigureAwait(false);
        CliResult secondScan = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--baseline-path",
            baselinePath,
            "--cache-dir",
            cachePath,
            "--cache-mode",
            "secret-hash-only",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, create.ExitCode);
        Assert.AreEqual(0, firstScan.ExitCode);
        Assert.AreEqual(0, secondScan.ExitCode);
        Assert.IsEmpty(firstScan.Stdout);
        Assert.IsEmpty(secondScan.Stdout);
    }

    /// <summary>
    /// Verifies that baseline creation can scan a --source path and write to standard output.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreateUsesSourceFlagAndStdout()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("baseline", "create", "--source", root.Path, "-c", configPath, "-f", "json").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"RuleID\": \"token\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that baseline creation honors native .picketignore rules.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreateHonorsPicketIgnore()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), "ignored.txt\ntoken-99991\n");
        File.WriteAllText(Path.Combine(root.Path, "ignored.txt"), "token-12345");
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-23456");

        CliResult result = await RunCliAsync("baseline", "create", root.Path, "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"File\": \"keep.txt\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-23456\"", result.Stdout);
        Assert.DoesNotContain("ignored.txt", result.Stdout);
        Assert.DoesNotContain("token-12345", result.Stdout);
        Assert.DoesNotContain("token-99991", result.Stdout);
    }

    /// <summary>
    /// Verifies that baseline creation honors .picketignore SHA-256 content hashes.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreateHonorsPicketIgnoreContentHash()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string ignoredContent = "token-12345";
        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), $"sha256:{ComputeSha256(ignoredContent)}\n");
        File.WriteAllText(Path.Combine(root.Path, "ignored.txt"), ignoredContent);
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-23456");

        CliResult result = await RunCliAsync("baseline", "create", root.Path, "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"File\": \"keep.txt\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-23456\"", result.Stdout);
        Assert.DoesNotContain("ignored.txt", result.Stdout);
        Assert.DoesNotContain("token-12345", result.Stdout);
        Assert.DoesNotContain("stale .picketignore content-hash ignore", result.Stderr);
    }

    /// <summary>
    /// Verifies that baseline creation warns about stale .picketignore SHA-256 content hashes.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreateWarnsAboutStalePicketIgnoreContentHash()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string staleHash = ComputeSha256("token-12345");
        File.WriteAllText(Path.Combine(root.Path, ".picketignore"), $"sha256:{staleHash}\n");
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-23456");

        CliResult result = await RunCliAsync("baseline", "create", root.Path, "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"File\": \"keep.txt\"", result.Stdout);
        Assert.Contains("warning: stale .picketignore content-hash ignore did not match any scanned file:", result.Stderr);
        Assert.Contains(staleHash, result.Stderr);
    }

    /// <summary>
    /// Verifies that baseline creation honors native Scout ignore policy.
    /// </summary>
    [TestMethod]
    public async Task BaselineCreateHonorsScoutIgnorePolicy()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        Directory.CreateDirectory(Path.Combine(root.Path, ".git"));
        File.WriteAllText(Path.Combine(root.Path, ".gitignore"), "git-ignored.txt\ntoken-99991\n");
        File.WriteAllText(Path.Combine(root.Path, ".ignore"), "dot-ignored.txt\ntoken-99992\n");
        File.WriteAllText(Path.Combine(root.Path, ".hidden.txt"), "token-12345");
        File.WriteAllText(Path.Combine(root.Path, "git-ignored.txt"), "token-23456");
        File.WriteAllText(Path.Combine(root.Path, "dot-ignored.txt"), "token-34567");
        File.WriteAllText(Path.Combine(root.Path, "keep.txt"), "token-45678");

        CliResult result = await RunCliAsync("baseline", "create", root.Path, "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"File\": \"keep.txt\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-45678\"", result.Stdout);
        Assert.DoesNotContain(".hidden.txt", result.Stdout);
        Assert.DoesNotContain("git-ignored.txt", result.Stdout);
        Assert.DoesNotContain("dot-ignored.txt", result.Stdout);
        Assert.DoesNotContain("token-12345", result.Stdout);
        Assert.DoesNotContain("token-23456", result.Stdout);
        Assert.DoesNotContain("token-34567", result.Stdout);
        Assert.DoesNotContain("token-99991", result.Stdout);
        Assert.DoesNotContain("token-99992", result.Stdout);
    }

    /// <summary>
    /// Verifies that baseline help advertises the baseline create workflow.
    /// </summary>
    [TestMethod]
    public async Task BaselineHelpShowsCreateCommand()
    {
        CliResult result = await RunCliAsync("baseline", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket baseline [command] [options]", result.Stdout);
        Assert.Contains("create <path>", result.Stdout);
    }

    /// <summary>
    /// Verifies that view summarizes a native report without printing the secret value.
    /// </summary>
    [TestMethod]
    public async Task ViewSummarizesNativeReportWithoutSecretValue()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.json");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");
        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        CliResult view = await RunCliAsync("view", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.AreEqual(0, view.ExitCode);
        Assert.Contains("format: picket-json", view.Stdout);
        Assert.Contains("findings: 1", view.Stdout);
        Assert.Contains("files: 1", view.Stdout);
        Assert.Contains("token secret.txt:1 picket:v1:", view.Stdout);
        Assert.DoesNotContain("token-12345", view.Stdout);
    }

    /// <summary>
    /// Verifies that view summarizes a native HTML report without printing the secret value.
    /// </summary>
    [TestMethod]
    public async Task ViewSummarizesNativeHtmlReportWithoutSecretValue()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.html");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");
        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        CliResult view = await RunCliAsync("view", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.AreEqual(0, view.ExitCode);
        Assert.Contains("format: picket-html", view.Stdout);
        Assert.Contains("findings: 1", view.Stdout);
        Assert.Contains("files: 1", view.Stdout);
        Assert.Contains("token secret.txt:1 picket:v1:", view.Stdout);
        Assert.DoesNotContain("token-12345", view.Stdout);
    }

    /// <summary>
    /// Verifies that view preserves the generic HTML fallback for non-Picket reports.
    /// </summary>
    [TestMethod]
    public async Task ViewSummarizesGenericHtmlReportWithUnknownCounts()
    {
        using TempDirectory root = TempDirectory.Create();
        string reportPath = Path.Combine(root.Path, "report.html");
        File.WriteAllText(reportPath, "<!doctype html><title>External report</title>");

        CliResult view = await RunCliAsync("view", reportPath).ConfigureAwait(false);

        Assert.AreEqual(0, view.ExitCode);
        Assert.Contains("format: html", view.Stdout);
        Assert.Contains("findings: unknown", view.Stdout);
        Assert.Contains("files: unknown", view.Stdout);
    }

    /// <summary>
    /// Verifies that view --open refuses to shell-open non-report file extensions.
    /// </summary>
    [TestMethod]
    public async Task ViewOpenRejectsUnsafeReportExtension()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string jsonReportPath = Path.Combine(root.Path, "report.json");
        string executableReportPath = Path.Combine(root.Path, "report.cmd");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");
        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", jsonReportPath).ConfigureAwait(false);
        File.Copy(jsonReportPath, executableReportPath);

        CliResult view = await RunCliAsync("view", executableReportPath, "--open").ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.AreEqual(1, view.ExitCode);
        Assert.Contains("format: picket-json", view.Stdout);
        Assert.Contains("refusing to open report: unsupported report extension: .cmd", view.Stderr);
    }

    /// <summary>
    /// Verifies that view --open refuses to shell-open report paths that are reparse points.
    /// </summary>
    [TestMethod]
    public async Task ViewOpenRejectsReparsePointReportPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.json");
        string linkPath = Path.Combine(root.Path, "report-link.json");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");
        CliResult scan = await RunCliAsync("scan", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);
        File.CreateSymbolicLink(linkPath, reportPath);

        CliResult view = await RunCliAsync("view", linkPath, "--open").ConfigureAwait(false);

        Assert.AreEqual(1, scan.ExitCode);
        Assert.AreEqual(1, view.ExitCode);
        Assert.Contains("format: picket-json", view.Stdout);
        Assert.Contains("refusing to open report: expected a regular file", view.Stderr);
    }

    /// <summary>
    /// Verifies that view summarizes TruffleHog JSONL without printing secret fields.
    /// </summary>
    [TestMethod]
    public async Task ViewSummarizesTruffleHogJsonlWithoutSecretValue()
    {
        using TempDirectory root = TempDirectory.Create();
        string reportPath = Path.Combine(root.Path, "trufflehog.jsonl");
        File.WriteAllText(
            reportPath,
            """
            {"SourceMetadata":{"Data":{"Git":{"commit":"abc","file":"keys.txt","line":4}}},"DetectorName":"AWS","Verified":true,"Raw":"AKIASECRET","RawV2":"AKIASECRET:secret","Redacted":"AKIA********","ExtraData":{"account":"123"}}
            """);

        CliResult view = await RunCliAsync("view", reportPath).ConfigureAwait(false);

        Assert.AreEqual(0, view.ExitCode);
        Assert.Contains("format: trufflehog-jsonl", view.Stdout);
        Assert.Contains("findings: 1", view.Stdout);
        Assert.Contains("AWS keys.txt:4 trufflehog:AWS:keys.txt:4", view.Stdout);
        Assert.DoesNotContain("AKIASECRET", view.Stdout);
        Assert.DoesNotContain("AKIA********", view.Stdout);
    }

    /// <summary>
    /// Verifies that view help advertises every supported imported report format.
    /// </summary>
    [TestMethod]
    public async Task ViewHelpListsImportedReportFormats()
    {
        CliResult view = await RunCliAsync("view", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, view.ExitCode);
        Assert.Contains("Picket JSON/JSONL", view.Stdout);
        Assert.Contains("Gitleaks JSON", view.Stdout);
        Assert.Contains("TruffleHog JSON/JSONL", view.Stdout);
        Assert.Contains("GitLab code-quality JSON", view.Stdout);
        Assert.Contains("SARIF", view.Stdout);
        Assert.Contains("HTML", view.Stdout);
    }

    /// <summary>
    /// Verifies that view summarizes GitLab code-quality reports without printing ignored secret-like fields.
    /// </summary>
    [TestMethod]
    public async Task ViewSummarizesGitLabCodeQualityReportWithoutSecretValue()
    {
        using TempDirectory root = TempDirectory.Create();
        string reportPath = Path.Combine(root.Path, "gl-code-quality-report.json");
        File.WriteAllText(
            reportPath,
            """
            [{"description":"secret token-12345","check_name":"gitlab-rule","fingerprint":"gitlab-fingerprint","severity":"critical","location":{"path":"src/secret.txt","lines":{"begin":7}}}]
            """);

        CliResult view = await RunCliAsync("view", reportPath).ConfigureAwait(false);

        Assert.AreEqual(0, view.ExitCode);
        Assert.Contains("format: gitlab-code-quality", view.Stdout);
        Assert.Contains("findings: 1", view.Stdout);
        Assert.Contains("gitlab-rule src/secret.txt:7 gitlab-fingerprint", view.Stdout);
        Assert.DoesNotContain("token-12345", view.Stdout);
    }

    /// <summary>
    /// Verifies that view summarizes SARIF reports without printing ignored secret-like properties.
    /// </summary>
    [TestMethod]
    public async Task ViewSummarizesSarifReportWithoutSecretValue()
    {
        using TempDirectory root = TempDirectory.Create();
        string reportPath = Path.Combine(root.Path, "report.sarif");
        File.WriteAllText(
            reportPath,
            """
            {"version":"2.1.0","runs":[{"results":[{"ruleId":"sarif-rule","locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/secret.txt"},"region":{"startLine":9}}}],"partialFingerprints":{"picketFingerprint":"sarif-fingerprint"},"properties":{"secret":"token-12345"}}]}]}
            """);

        CliResult view = await RunCliAsync("view", reportPath).ConfigureAwait(false);

        Assert.AreEqual(0, view.ExitCode);
        Assert.Contains("format: sarif", view.Stdout);
        Assert.Contains("findings: 1", view.Stdout);
        Assert.Contains("sarif-rule src/secret.txt:9 sarif-fingerprint", view.Stdout);
        Assert.DoesNotContain("token-12345", view.Stdout);
    }

    /// <summary>
    /// Verifies that report paths ending in .sarif infer SARIF when -f is omitted.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanInfersSarifReportFormatFromPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.sarif");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-r", reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("\"ruleId\": \"token\"", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that template output can be written to standard output explicitly.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesTemplateReport()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string templatePath = Path.Combine(root.Path, "report.tmpl");
        File.WriteAllText(
            templatePath,
            "{{ range . -}}{{ .RuleID }}|{{ .File }}|{{ quote .Secret }}|{{ .Line }}\n{{ end -}}");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "prefix token-12345 suffix");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--report-template",
            templatePath,
            "-f",
            "template",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.AreEqual("token|secret.txt|\"token-12345\"|prefix token-12345 suffix\n", result.Stdout);
    }

    /// <summary>
    /// Verifies that a template that recurses through a dict containing itself writes the output before the call, then
    /// stops with Go's fatal stack overflow lines and exit code 2, as Gitleaks 8.30.1 does, instead of crashing.
    /// </summary>
    [TestMethod]
    [Timeout(300000, CooperativeCancellation = true)]
    public async Task DirectoryScanStopsSelfReferentialTemplateWithGoStackOverflow()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string templatePath = Path.Combine(root.Path, "report.tmpl");
        File.WriteAllText(templatePath, "before|{{ $d := dict }}{{ $_ := set $d \"self\" $d }}{{ join \",\" (list $d) }}|after");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "prefix token-12345 suffix");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-color",
            "--report-template",
            templatePath,
            "-f",
            "template",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(2, result.ExitCode, result.Stderr);
        Assert.AreEqual("before|", result.Stdout);
        Assert.EndsWith(
            "WRN leaks found: 1\nruntime: goroutine stack exceeds 1000000000-byte limit\nfatal error: stack overflow\n",
            result.Stderr.ReplaceLineEndings("\n"));
    }

    /// <summary>
    /// Verifies that a template that calls itself stops at text/template's call limit, or with Go's stack overflow
    /// when nested actions use up the stack first, as Gitleaks 8.30.1 does for the same templates.
    /// </summary>
    /// <param name="withActions">The number of <c>with</c> actions around the recursive call.</param>
    /// <param name="exitCode">The exit code Gitleaks returns.</param>
    /// <param name="stderrEnd">The end of Gitleaks' stderr.</param>
    [TestMethod]
    [DataRow(
        0,
        1,
        "FTL failed to write report error=\"template: custom:1:32: executing \\\"x\\\" at <{{template \\\"x\\\" .}}>: exceeded maximum template depth (100000)\"\n",
        DisplayName = "call-limit")]
    [DataRow(
        12,
        2,
        "WRN leaks found: 1\nruntime: goroutine stack exceeds 1000000000-byte limit\nfatal error: stack overflow\n",
        DisplayName = "stack-overflow")]
    public async Task DirectoryScanStopsSelfCallingTemplateAsGitleaksDoes(int withActions, int exitCode, string stderrEnd)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string templatePath = Path.Combine(root.Path, "report.tmpl");
        File.WriteAllText(
            templatePath,
            "before|{{define \"x\"}}"
                + string.Concat(Enumerable.Repeat("{{with .}}", withActions))
                + "{{template \"x\" .}}"
                + string.Concat(Enumerable.Repeat("{{end}}", withActions))
                + "{{end}}{{template \"x\" .}}|after");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "prefix token-12345 suffix");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-color",
            "--report-template",
            templatePath,
            "-f",
            "template",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(exitCode, result.ExitCode, result.Stderr);
        Assert.AreEqual("before|", result.Stdout);
        Assert.EndsWith(stderrEnd, result.Stderr.ReplaceLineEndings("\n"));
    }

    /// <summary>
    /// Verifies that template reports can be written to a report path.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesTemplateReportPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string templatePath = Path.Combine(root.Path, "report.tmpl");
        string reportPath = Path.Combine(root.Path, "report.txt");
        File.WriteAllText(templatePath, "findings={{ len . }}\n");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync(
            "dir",
            root.Path,
            "-c",
            configPath,
            "--report-template",
            templatePath,
            "-f",
            "template",
            "-r",
            reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.AreEqual("findings=1\n", File.ReadAllText(reportPath));
    }

    /// <summary>
    /// Verifies that --report-template rejects contradictory explicit formats.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsTemplateWithNonTemplateFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string templatePath = Path.Combine(root.Path, "report.tmpl");
        File.WriteAllText(templatePath, "{{ len . }}\n");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--report-template", templatePath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("FTL", result.Stderr);
        Assert.Contains("Report format must be 'template' if --report-template is specified", result.Stderr);
        Assert.DoesNotContain("scanned ~", result.Stderr);
    }

    /// <summary>
    /// Verifies report option errors stop a compatibility scan before it starts, with Gitleaks' fatal log line.
    /// </summary>
    /// <remarks>
    /// Messages are those of Gitleaks 8.30.1, which checks report options when it builds its detector
    /// (cmd/root.go Detector).
    /// </remarks>
    /// <param name="reportFormat">The <c>-f</c> value, or <see langword="null" /> to omit it.</param>
    /// <param name="reportTemplate">The <c>--report-template</c> value, or <see langword="null" /> to omit it.</param>
    /// <param name="reportPath">The <c>-r</c> value.</param>
    /// <param name="expected">The expected log line after its timestamp.</param>
    [TestMethod]
    [DataRow("bogus", null, "report.json", "FTL unknown report format bogus")]
    [DataRow(null, null, "report.txt", "FTL Unknown report format: ")]
    [DataRow("template", null, "report.txt", "FTL Invalid report template error=\"template path cannot be empty\"")]
    [DataRow("json", "report.tmpl", "report.json", "FTL Report format must be 'template' if --report-template is specified")]
    [DataRow(null, "report.tmpl", "report.txt", "FTL Unknown report format: ")]
    [DataRow(null, "report.tmpl", "-", "FTL Unknown report format: ")]
    public async Task DirectoryScanStopsOnGitleaksReportOptionErrors(
        string? reportFormat,
        string? reportTemplate,
        string reportPath,
        string expected)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "report.tmpl"), "{{ len . }}\n");
        Directory.CreateDirectory(Path.Combine(root.Path, "source"));
        File.WriteAllText(Path.Combine(root.Path, "source", "secret.txt"), "token-12345");
        List<string> arguments = ["dir", "source", "-c", configPath, "--no-banner", "--no-color", "-r", reportPath];
        if (reportFormat is not null)
        {
            arguments.Add("-f");
            arguments.Add(reportFormat);
        }

        if (reportTemplate is not null)
        {
            arguments.Add("--report-template");
            arguments.Add(reportTemplate);
        }

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, [.. arguments]).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        string line = Assert.ContainsSingle(result.Stderr.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        Assert.AreEqual(expected, line[(line.IndexOf(' ', StringComparison.Ordinal) + 1)..]);
        Assert.IsFalse(File.Exists(Path.Combine(root.Path, reportPath)));
    }

    /// <summary>
    /// Verifies an unreadable report template or unwritable report path stops a compatibility scan with Gitleaks' Go
    /// error text.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanReportsGitleaksFileErrorsForReportOptions()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");
        string missingFile = OperatingSystem.IsWindows() ? "The system cannot find the file specified." : "no such file or directory";
        string missingPath = OperatingSystem.IsWindows() ? "The system cannot find the path specified." : "no such file or directory";

        CliResult template = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "-f",
            "template",
            "--report-template",
            "missing.tmpl",
            "-r",
            "report.txt").ConfigureAwait(false);
        CliResult reportPath = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "-r",
            "missing/report.json").ConfigureAwait(false);

        Assert.AreEqual(1, template.ExitCode);
        Assert.Contains(
            $"FTL Invalid report template error=\"error reading file: open missing.tmpl: {missingFile}\"\n",
            template.Stderr);
        Assert.DoesNotContain("scanned ~", template.Stderr);
        Assert.AreEqual(1, reportPath.ExitCode);
        Assert.Contains(
            $"FTL Report path is not writable: missing/report.json error=\"open missing/report.json: {missingPath}\"\n",
            reportPath.Stderr);
        Assert.DoesNotContain("scanned ~", reportPath.Stderr);
    }

    /// <summary>
    /// Verifies compatibility scans read configs nested deeper than a .NET main thread's stack allows, as Gitleaks'
    /// growable goroutine stack does.
    /// </summary>
    /// <param name="depth">The number of nested arrays or table header parts.</param>
    /// <param name="tableHeader">A value indicating whether the config nests a table header instead of arrays.</param>
    [TestMethod]
    [DataRow(200_000, false, DisplayName = "nested-arrays")]
    [DataRow(50_000, true, DisplayName = "table-header-parts")]
    public async Task DirectoryScanReadsDeeplyNestedConfigsAsGitleaksDoes(int depth, bool tableHeader)
    {
        using TempDirectory root = TempDirectory.Create();
        string config = tableHeader
            ? string.Concat("[", string.Join('.', Enumerable.Repeat("a", depth)), "]\n")
            : string.Concat("x = ", new string('[', depth), new string(']', depth), "\n");
        File.WriteAllText(Path.Combine(root.Path, ".gitleaks.toml"), config);
        File.WriteAllText(Path.Combine(root.Path, "a.txt"), "token-12345");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "dir", ".", "--no-banner", "--no-color").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.Contains("INF no leaks found\n", result.Stderr);
    }

    /// <summary>
    /// Verifies compatibility scans apply rule values that Gitleaks accepts and native rules reject, with the findings
    /// Gitleaks 8.30.1 reports.
    /// </summary>
    /// <param name="ruleToml">The TOML that follows the rule's ID and regex.</param>
    /// <param name="expected">The findings as <c>rule:line:secret</c> joined with <c>|</c>, or the fatal log line.</param>
    [TestMethod]
    [DataRow("entropy = -1.0\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "entropy-negative")]
    [DataRow("entropy = \"-1\"\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "entropy-negative-string")]
    [DataRow("entropy = nan\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "entropy-nan")]
    [DataRow("entropy = inf\n", "", DisplayName = "entropy-inf")]
    [DataRow("entropy = \"Inf\"\n", "", DisplayName = "entropy-inf-string")]
    [DataRow("secretGroup = -1\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "secret-group-negative")]
    [DataRow("secretGroup = \"-0x10\"\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "secret-group-negative-hex")]
    [DataRow("keywords = [\"\"]\n", "", DisplayName = "keyword-empty")]
    [DataRow("keywords = [\"\", \"zzz\"]\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "keyword-empty-and-other")]
    [DataRow("[[rules.allowlists]]\nstopwords = [\"\"]\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "stopword-empty")]
    [DataRow("[[rules.allowlists]]\ncondition = \"AND\"\nstopwords = [\"\"]\nregexes = ['.']\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "stopword-empty-and")]
    [DataRow("[[rules.allowlists]]\ncommits = [\"\"]\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "commit-empty")]
    [DataRow("[[rules.allowlists]]\ncondition = \"AND\"\ncommits = [\"\"]\nregexes = ['.']\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "commit-empty-and")]
    [DataRow("[[rules]]\nid = \"r2\"\nregex = 'token'\n[[rules.required]]\nid = \"r1\"\nwithinLines = -1\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "within-lines-negative")]
    [DataRow("[[rules]]\nid = \"r2\"\nregex = 'token'\n[[rules.required]]\nid = \"r1\"\nwithinColumns = -5\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "within-columns-negative")]
    [DataRow("[[rules]]\nid = \"r2\"\nregex = ' '\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz|r2:1: |r2:1: |r2:2: |r2:2: ", DisplayName = "regex-space")]
    [DataRow("[[rules]]\nid = \"r2\"\npath = ' '\n", "r1:1:abcdef0123456789|r1:2:zzzzzzzzzzzzzzzz", DisplayName = "path-space")]
    [DataRow("[[rules.required]]\nid = \" \"\n", "FTL Failed to load config error=\"r1: [[rules.required]] rule ID ' ' does not exist\"\n", DisplayName = "required-id-space")]
    public async Task DirectoryScanAppliesRuleValuesAsGitleaksDoes(string ruleToml, string expected)
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(
            Path.Combine(root.Path, ".gitleaks.toml"),
            string.Concat("[[rules]]\nid = \"r1\"\nregex = '''secret_([a-z0-9]{16})'''\n", ruleToml));
        File.WriteAllText(Path.Combine(root.Path, "a.txt"), "token = secret_abcdef0123456789\nother = secret_zzzzzzzzzzzzzzzz\n");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            s_noColorEnvironment,
            "dir",
            ".",
            "--no-banner",
            "--no-color",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        if (expected.StartsWith("FTL ", StringComparison.Ordinal))
        {
            Assert.AreEqual(1, result.ExitCode, result.Stderr);
            Assert.Contains(expected, result.Stderr);
            return;
        }

        Assert.AreEqual(expected.Length == 0 ? 0 : 1, result.ExitCode, result.Stderr);
        using JsonDocument report = JsonDocument.Parse(result.Stdout);
        var findings = new List<string>();
        foreach (JsonElement finding in report.RootElement.EnumerateArray())
        {
            findings.Add(string.Concat(
                finding.GetProperty("RuleID").GetString(),
                ":",
                finding.GetProperty("StartLine").GetInt32().ToString(CultureInfo.InvariantCulture),
                ":",
                finding.GetProperty("Secret").GetString()));
        }

        findings.Sort(StringComparer.Ordinal);
        Assert.AreEqual(expected, string.Join('|', findings));
    }

    /// <summary>
    /// Verifies native profiles keep ignoring empty keywords, so a rule whose keywords are all empty still runs, while
    /// strict compatibility never runs it.
    /// </summary>
    [TestMethod]
    public async Task NativeProfileRunsRuleWhoseKeywordsAreEmpty()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(
            Path.Combine(root.Path, ".gitleaks.toml"),
            "[[rules]]\nid = \"r1\"\nregex = '''secret_([a-z0-9]{16})'''\nkeywords = [\"\"]\n");
        File.WriteAllText(Path.Combine(root.Path, "a.txt"), "token = secret_abcdef0123456789\n");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "--profile",
            "picket",
            "--no-banner",
            "--no-color",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        using JsonDocument report = JsonDocument.Parse(result.Stdout);
        JsonElement finding = report.RootElement.GetProperty("findings")[0];
        Assert.AreEqual("r1", finding.GetProperty("ruleId").GetString());
        Assert.AreEqual("abcdef0123456789", finding.GetProperty("secret").GetString());
    }

    /// <summary>
    /// Verifies a NUL in an extended config path fails as Go's <c>os.Open</c> does.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanReportsInvalidExtendPathAsGitleaksDoes()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, ".gitleaks.toml"), "[extend]\npath = \"a\\u0000b.toml\"\n");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, s_noColorEnvironment, "dir", ".", "--no-banner", "--no-color").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains(
            "FTL Failed to load config error=\"failed to load extended config, err: open a\\x00b.toml: invalid argument\"\n",
            result.Stderr);
        Assert.DoesNotContain("scanned ~", result.Stderr);
    }

    /// <summary>
    /// Verifies a scan whose <c>.gitleaks.toml</c> viper cannot read names viper's cleaned, absolute search path.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanReportsCleanViperSearchPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string target = Path.Combine(root.Path, "target");
        Directory.CreateDirectory(Path.Combine(target, ".gitleaks.toml"));
        string source = string.Concat(target, Path.DirectorySeparatorChar.ToString(), ".", Path.DirectorySeparatorChar.ToString());

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, s_noColorEnvironment, "dir", source, "--no-banner", "--no-color").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains(
            string.Concat("FTL unable to load gitleaks config, err: Config File \".gitleaks\" Not Found in \"[", target.Replace("\\", "\\\\", StringComparison.Ordinal), "]\"\n"),
            result.Stderr);
    }

    /// <summary>
    /// Verifies viper expands environment variables in the config search path and quotes it with Go's <c>%q</c>.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task DirectoryScanExpandsAndQuotesViperSearchPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string expanded = Path.Combine(root.Path, "d$HOME");
        Directory.CreateDirectory(expanded);
        File.WriteAllText(Path.Combine(expanded, ".gitleaks.toml"), "title = \"x\"\n");
        string quoted = Path.Combine(root.Path, "q\"y");
        Directory.CreateDirectory(Path.Combine(quoted, ".gitleaks.toml"));
        var environment = new Dictionary<string, string?> { ["HOME"] = "/picket-home", ["NO_COLOR"] = "1" };

        CliResult expandedResult = await RunCliWithInputFromDirectoryAsync(root.Path, null, environment, "dir", expanded, "--no-banner", "--no-color").ConfigureAwait(false);
        CliResult quotedResult = await RunCliWithInputFromDirectoryAsync(root.Path, null, s_noColorEnvironment, "dir", quoted, "--no-banner", "--no-color").ConfigureAwait(false);

        Assert.AreEqual(1, expandedResult.ExitCode, expandedResult.Stderr);
        Assert.Contains(
            string.Concat("FTL unable to load gitleaks config, err: Config File \".gitleaks\" Not Found in \"[", root.Path, "/d/picket-home]\"\n"),
            expandedResult.Stderr);
        Assert.AreEqual(1, quotedResult.ExitCode, quotedResult.Stderr);
        Assert.Contains(
            string.Concat("FTL unable to load gitleaks config, err: Config File \".gitleaks\" Not Found in \"[", root.Path, "/q\\\"y]\"\n"),
            quotedResult.Stderr);
    }

    /// <summary>
    /// Verifies a relative source joins <c>$PWD</c> when it names the working directory through a symbolic link, as
    /// Go's <c>os.Getwd</c> does.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task DirectoryScanJoinsPwdToViperSearchPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string real = Path.Combine(root.Path, "real");
        Directory.CreateDirectory(Path.Combine(real, "sub", ".gitleaks.toml"));
        string link = Path.Combine(root.Path, "link");
        Directory.CreateSymbolicLink(link, real);

        CliResult linked = await RunCliWithInputFromDirectoryAsync(
            real,
            null,
            new Dictionary<string, string?> { ["PWD"] = link, ["NO_COLOR"] = "1" },
            "dir",
            "sub",
            "--no-banner",
            "--no-color").ConfigureAwait(false);
        CliResult elsewhere = await RunCliWithInputFromDirectoryAsync(
            real,
            null,
            new Dictionary<string, string?> { ["PWD"] = root.Path, ["NO_COLOR"] = "1" },
            "dir",
            "sub",
            "--no-banner",
            "--no-color").ConfigureAwait(false);

        Assert.AreEqual(1, linked.ExitCode, linked.Stderr);
        Assert.Contains(
            string.Concat("FTL unable to load gitleaks config, err: Config File \".gitleaks\" Not Found in \"[", link, "/sub]\"\n"),
            linked.Stderr);
        Assert.AreEqual(1, elsewhere.ExitCode, elsewhere.Stderr);
        Assert.DoesNotContain(string.Concat("[", root.Path, "/sub]"), elsewhere.Stderr);
        Assert.Contains("/real/sub]\"\n", elsewhere.Stderr);
    }

    /// <summary>
    /// Verifies <c>--config</c> paths that Go cannot open fail with Go's Unix error text.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    [SupportedOSPlatform("freebsd")]
    public async Task DirectoryScanReportsUnixConfigOpenErrorsAsGitleaksDoes()
    {
        using TempDirectory root = TempDirectory.Create();
        CreateUnixFileErrorTargets(root.Path);
        string longName = string.Concat("w/", new string('n', 300));
        string locked = Path.Combine(root.Path, "w", "locked");
        Directory.CreateDirectory(locked);
        File.SetUnixFileMode(locked, UnixFileMode.None);
        try
        {
            string[] configs = ["w/plain.txt/x", "w/loop1", longName, "w/locked"];
            string[] reasons = ["not a directory", "too many levels of symbolic links", "file name too long", "permission denied"];
            for (int i = 0; i < configs.Length; i++)
            {
                if (configs[i] == "w/locked" && CanListDirectory(locked))
                {
                    // A user who bypasses permission checks, such as root, reads the directory.
                    continue;
                }

                CliResult result = await RunCliWithInputFromDirectoryAsync(
                    root.Path,
                    null,
                    s_noColorEnvironment,
                    "dir",
                    ".",
                    "--config",
                    configs[i],
                    "--no-banner",
                    "--no-color").ConfigureAwait(false);

                Assert.AreEqual(1, result.ExitCode, result.Stderr);
                Assert.Contains(
                    string.Concat("FTL unable to load gitleaks config, err: open ", configs[i], ": ", reasons[i], "\n"),
                    result.Stderr);
            }
        }
        finally
        {
            File.SetUnixFileMode(locked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    /// <summary>
    /// Verifies scan targets that Go cannot stat fail with Go's Unix error text, and that a <c>.gitleaks.toml</c>
    /// symbolic link is followed as Go's <c>os.Stat</c> does.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task DirectoryScanReportsUnixTargetStatErrorsAsGitleaksDoes()
    {
        using TempDirectory root = TempDirectory.Create();
        CreateUnixFileErrorTargets(root.Path);
        string dangling = Path.Combine(root.Path, "dangling-config");
        Directory.CreateDirectory(dangling);
        File.CreateSymbolicLink(Path.Combine(dangling, ".gitleaks.toml"), "nowhere");
        File.WriteAllText(Path.Combine(dangling, "a.txt"), "hi\n");
        string looping = Path.Combine(root.Path, "looping-config");
        Directory.CreateDirectory(looping);
        File.CreateSymbolicLink(Path.Combine(looping, ".gitleaks.toml"), ".gitleaks.toml");

        string[] targets = ["w/loop1", "w/dangling", "w/plain.txt/x"];
        string[] reasons = ["too many levels of symbolic links", "no such file or directory", "not a directory"];
        for (int i = 0; i < targets.Length; i++)
        {
            CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, s_noColorEnvironment, "dir", targets[i], "--no-banner", "--no-color").ConfigureAwait(false);

            Assert.AreEqual(1, result.ExitCode, result.Stderr);
            Assert.Contains(string.Concat("FTL stat ", targets[i], ": ", reasons[i], "\n"), result.Stderr);
        }

        CliResult danglingResult = await RunCliWithInputFromDirectoryAsync(root.Path, null, s_noColorEnvironment, "dir", dangling, "--no-banner", "--no-color").ConfigureAwait(false);
        CliResult loopingResult = await RunCliWithInputFromDirectoryAsync(root.Path, null, s_noColorEnvironment, "dir", looping, "--no-banner", "--no-color").ConfigureAwait(false);

        Assert.AreEqual(0, danglingResult.ExitCode, danglingResult.Stderr);
        Assert.Contains("INF no leaks found\n", danglingResult.Stderr);
        Assert.AreEqual(1, loopingResult.ExitCode, loopingResult.Stderr);
        Assert.Contains(
            string.Concat("FTL unable to load gitleaks config, err: Config File \".gitleaks\" Not Found in \"[", looping, "]\"\n"),
            loopingResult.Stderr);
    }

    /// <summary>
    /// Verifies compatibility scans without a report path ignore the report format and template, as Gitleaks does.
    /// </summary>
    /// <param name="option">The report option.</param>
    /// <param name="value">The report option value.</param>
    [TestMethod]
    [DataRow("-f", "bogus")]
    [DataRow("--report-template", "missing.tmpl")]
    public async Task DirectoryScanIgnoresReportOptionsWithoutReportPath(string option, string value)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--no-banner", "--no-color", option, value).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains(" WRN leaks found: 1\n", result.Stderr);
        Assert.DoesNotContain("FTL", result.Stderr);
        Assert.DoesNotContain("report", result.Stderr);
    }

    /// <summary>
    /// Verifies compatibility scans read integer limits as Gitleaks' flag library does, including negative values and
    /// Go integer prefixes.
    /// </summary>
    /// <param name="option">The limit option.</param>
    [TestMethod]
    [DataRow("--max-decode-depth=-1")]
    [DataRow("--max-decode-depth=0b1")]
    [DataRow("--max-target-megabytes=-1")]
    [DataRow("--max-archive-depth=-1")]
    [DataRow("--timeout=-1")]
    [DataRow("--timeout=1_000")]
    [DataRow("--timeout=0x3C")]
    [DataRow("--timeout=017")]
    [DataRow("--timeout=+60")]
    [DataRow("--max-target-megabytes=0o17")]
    [DataRow("--redact=0x0")]
    public async Task DirectoryScanAcceptsGitleaksIntegerLimits(string option)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, option, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies compatibility scans reject integer text that Go's <c>strconv</c> parsing rejects.
    /// </summary>
    /// <param name="option">The limit option.</param>
    [TestMethod]
    [DataRow("--timeout=08")]
    [DataRow("--timeout=1__0")]
    [DataRow("--timeout=_1")]
    [DataRow("--timeout=0x")]
    [DataRow("--timeout=1.5")]
    [DataRow("--max-decode-depth=9223372036854775808")]
    [DataRow("--redact=-1")]
    [DataRow("--redact=+1")]
    public async Task DirectoryScanRejectsInvalidGoIntegerLimits(string option)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, option, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains(option[..option.IndexOf('=', StringComparison.Ordinal)], result.Stderr);
    }

    /// <summary>
    /// Verifies a negative decode depth disables decoding and a redaction above 100 percent redacts everything, as in
    /// Gitleaks.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanAppliesGitleaksOutOfRangeLimits()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\nencoded=dG9rZW4tMTIzNDU2Nzg5\n");

        CliResult noDecoding = await RunCliAsync("dir", root.Path, "-c", configPath, "--max-decode-depth=-3", "-f", "json", "-r", "-").ConfigureAwait(false);
        CliResult decoding = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);
        CliResult redacted = await RunCliAsync("dir", root.Path, "-c", configPath, "--redact=250", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, noDecoding.ExitCode, noDecoding.Stderr);
        Assert.Contains("\"Secret\": \"token-12345\"", noDecoding.Stdout);
        Assert.DoesNotContain("token-123456789", noDecoding.Stdout);
        Assert.Contains("\"Secret\": \"token-123456789\"", decoding.Stdout);
        Assert.AreEqual(1, redacted.ExitCode, redacted.Stderr);
        Assert.Contains("\"Secret\": \"REDACTED\"", redacted.Stdout);
        Assert.DoesNotContain("token-12345", redacted.Stdout);
    }

    /// <summary>
    /// Verifies compatibility scans write Gitleaks' warnings for skipped archives and oversized files.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 warns from sources/file.go and sources/files.go; a depth of zero logs the archive at trace level.
    /// </remarks>
    [TestMethod]
    public async Task DirectoryScanWritesGitleaksSkipWarnings()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path, "config.toml");
        string sourcePath = Path.Combine(root.Path, "source");
        Directory.CreateDirectory(sourcePath);
        using (var nestedStream = new MemoryStream())
        {
            using (var nested = new ZipArchive(nestedStream, ZipArchiveMode.Create, leaveOpen: true))
            {
                using Stream entry = nested.CreateEntry("in.txt").Open();
                entry.Write("token-111\n"u8);
            }

            using var outerStream = new MemoryStream();
            using (var outer = new ZipArchive(outerStream, ZipArchiveMode.Create, leaveOpen: true))
            {
                using (Stream entry = outer.CreateEntry("nested.zip").Open())
                {
                    entry.Write(nestedStream.ToArray());
                }

                using Stream top = outer.CreateEntry("top.txt").Open();
                top.Write("token-222\n"u8);
            }

            File.WriteAllBytes(Path.Combine(sourcePath, "outer.zip"), outerStream.ToArray());
        }

        File.WriteAllText(Path.Combine(sourcePath, "big.txt"), new string('x', 2_100_000));

        CliResult nestedLimit = await RunCliWithInputFromDirectoryAsync(
            sourcePath,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "--max-archive-depth=1",
            "--max-target-megabytes=1").ConfigureAwait(false);
        CliResult negative = await RunCliWithInputFromDirectoryAsync(
            sourcePath,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "--max-archive-depth=-1").ConfigureAwait(false);
        CliResult zeroTrace = await RunCliWithInputFromDirectoryAsync(
            sourcePath,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "-l",
            "trace").ConfigureAwait(false);

        Assert.AreEqual(1, nestedLimit.ExitCode, nestedLimit.Stderr);
        Assert.Contains(" WRN skipping archive: exceeds max archive depth max_archive_depth=1 path=outer.zip!nested.zip\n", nestedLimit.Stderr);
        Assert.Contains(" WRN skipping file: too large max_size=1MB, size=2MB path=big.txt\n", nestedLimit.Stderr);
        Assert.AreEqual(0, negative.ExitCode, negative.Stderr);
        Assert.Contains(" WRN skipping archive: exceeds max archive depth max_archive_depth=-1 path=outer.zip\n", negative.Stderr);
        Assert.Contains(" TRC skipping archive: exceeds max archive depth max_archive_depth=0 path=outer.zip\n", zeroTrace.Stderr);
    }

    /// <summary>
    /// Verifies strict directory scans compare the size of a followed symbolic link itself with
    /// <c>--max-target-megabytes</c>, as Gitleaks does, so a link to an oversized file is scanned in full while the
    /// file itself is skipped (sources/files.go scanTargets).
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task DirectoryScanFollowsSymlinkToFileLargerThanMaxTarget()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path, "config.toml");
        string sourcePath = Path.Combine(root.Path, "source");
        Directory.CreateDirectory(sourcePath);
        File.WriteAllText(Path.Combine(sourcePath, "big.txt"), string.Concat(new string('x', 2_100_000), "\ntoken-333\n"));
        File.CreateSymbolicLink(Path.Combine(sourcePath, "link.txt"), "big.txt");

        CliResult directory = await RunCliWithInputFromDirectoryAsync(
            sourcePath,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "--follow-symlinks",
            "--max-target-megabytes=1").ConfigureAwait(false);
        CliResult link = await RunCliWithInputFromDirectoryAsync(
            sourcePath,
            null,
            "dir",
            "link.txt",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "--follow-symlinks",
            "--max-target-megabytes=1").ConfigureAwait(false);

        Assert.AreEqual(1, directory.ExitCode, directory.Stderr);
        Assert.AreEqual(1, directory.Stderr.Split("skipping file: too large").Length - 1, directory.Stderr);
        Assert.Contains(" WRN skipping file: too large max_size=1MB, size=2MB path=big.txt\n", directory.Stderr);
        Assert.Contains(" INF scanned ~2100011 bytes (2.10 MB) in ", directory.Stderr);
        Assert.Contains(" WRN leaks found: 1\n", directory.Stderr);
        Assert.AreEqual(1, link.ExitCode, link.Stderr);
        Assert.DoesNotContain("skipping file", link.Stderr);
        Assert.Contains(" WRN leaks found: 1\n", link.Stderr);
    }

    /// <summary>
    /// Verifies strict log lines below info level are not bold, as zerolog's console writer bolds only info and
    /// higher messages (console.go consoleDefaultFormatMessage).
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesTraceLinesWithoutBold()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path, "config.toml");
        WriteZipFile(Path.Combine(root.Path, "outer.zip"), ("in.txt", "token-111\n"));

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            "outer.zip",
            "-c",
            configPath,
            "--no-banner",
            "-l",
            "trace").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.Contains(
            "\u001b[34mTRC\u001b[0m skipping archive: exceeds max archive depth \u001b[36mmax_archive_depth=\u001b[0m0 \u001b[36mpath=\u001b[0mouter.zip\n",
            result.Stderr);
        Assert.Contains("\u001b[32mINF\u001b[0m \u001b[1mno leaks found\u001b[0m\n", result.Stderr);
    }

    /// <summary>
    /// Verifies strict git scans write Gitleaks' warning for a committed archive skipped by the archive depth.
    /// </summary>
    [TestMethod]
    public async Task GitScanWritesGitleaksSkippedArchiveWarning()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path, "config.toml");
        string repositoryPath = Path.Combine(root.Path, "repo");
        Directory.CreateDirectory(repositoryPath);
        await InitializeGitRepositoryAsync(repositoryPath).ConfigureAwait(false);
        WriteZipFile(Path.Combine(repositoryPath, "outer.zip"), ("in.txt", "token-111\n"));
        File.WriteAllText(Path.Combine(repositoryPath, "plain.txt"), "token-222\n");
        await RunGitCommandAsync(repositoryPath, "add", ".").ConfigureAwait(false);
        await RunGitCommandAsync(repositoryPath, "commit", "-m", "add").ConfigureAwait(false);

        CliResult result = await RunCliAsync("git", repositoryPath, "-c", configPath, "--no-banner", "--no-color", "--max-archive-depth=-1").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains(" WRN skipping archive: exceeds max archive depth max_archive_depth=-1 path=outer.zip\n", result.Stderr);
        Assert.Contains(" WRN leaks found: 1\n", result.Stderr);
    }

    /// <summary>
    /// Verifies compatibility log lines honor the <c>NO_COLOR</c> environment variable, as Gitleaks' zerolog writer does.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanHonorsNoColorEnvironmentVariable()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult colored = await RunCliAsync("dir", root.Path, "-c", configPath, "--no-banner").ConfigureAwait(false);
        CliResult plain = await RunCliWithEnvironmentAsync(
            new Dictionary<string, string?>(StringComparer.Ordinal) { ["NO_COLOR"] = "1" },
            "dir",
            root.Path,
            "-c",
            configPath,
            "--no-banner").ConfigureAwait(false);

        Assert.Contains("\u001b[", colored.Stderr);
        Assert.DoesNotContain("\u001b[", plain.Stderr);
        Assert.Contains(" WRN leaks found: 1\n", plain.Stderr);
    }

    /// <summary>
    /// Verifies strict scans apply <c>--no-color</c> where Gitleaks' <c>Detector</c> rebuilds its logger, after the
    /// config loads: config warnings and failures keep color and later lines lose it, while <c>NO_COLOR</c> removes
    /// color from every line (cmd/root.go).
    /// </summary>
    [TestMethod]
    public async Task StrictNoColorAppliesAfterConfigLoads()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(
            Path.Combine(root.Path, "min-version.toml"),
            """
            minVersion = "v99.0.0"
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            """);
        File.WriteAllText(Path.Combine(root.Path, "a.txt"), "hello\n");

        CliResult missing = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            "a.txt",
            "-c",
            "missing.toml",
            "--no-banner",
            "--no-color").ConfigureAwait(false);
        CliResult warned = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            "a.txt",
            "-c",
            "min-version.toml",
            "--no-banner",
            "--no-color").ConfigureAwait(false);
        CliResult plain = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            new Dictionary<string, string?>(StringComparer.Ordinal) { ["NO_COLOR"] = "1" },
            "dir",
            "a.txt",
            "-c",
            "missing.toml",
            "--no-banner",
            "--no-color").ConfigureAwait(false);

        string notFound = OperatingSystem.IsWindows() ? "The system cannot find the file specified." : "no such file or directory";
        Assert.AreEqual(1, missing.ExitCode, missing.Stderr);
        Assert.Contains(
            $"\u001b[31mFTL\u001b[0m \u001b[1munable to load gitleaks config, err: open missing.toml: {notFound}\u001b[0m\n",
            missing.Stderr);
        Assert.AreEqual(0, warned.ExitCode, warned.Stderr);
        Assert.Contains(
            "\u001b[33mWRN\u001b[0m \u001b[1mconfig requires a newer Gitleaks version...\u001b[0m \u001b[36mconfig path=\u001b[0mmin-version.toml",
            warned.Stderr);
        Assert.Contains(" INF no leaks found\n", warned.Stderr);
        Assert.AreEqual(1, plain.ExitCode, plain.Stderr);
        Assert.DoesNotContain("\u001b[", plain.Stderr);
        Assert.Contains($" FTL unable to load gitleaks config, err: open missing.toml: {notFound}\n", plain.Stderr);
    }

    /// <summary>
    /// Verifies strict log fields are quoted as Go's <c>strconv.Quote</c> quotes them, escaping every rune that
    /// <c>strconv.IsPrint</c> rejects, such as a byte order mark (zerolog console.go writeFields).
    /// </summary>
    [TestMethod]
    public async Task StrictLogFieldsEscapeRunesThatGoDoesNotPrint()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "a.txt"), "hello\n");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["GITLEAKS_CONFIG_TOML"] = "\uFEFF# \u00AD\u200B\u2028\u007F\n[[rules]]\nid = 5",
                ["NO_COLOR"] = "1",
            },
            "dir",
            "a.txt",
            "--no-banner",
            "--no-color").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains(" content=\"\\ufeff# \\u00ad\\u200b\\u2028\\x7f\\n[[rules]]\\nid = 5\"\n", result.Stderr);
    }

    /// <summary>
    /// Verifies <c>GITLEAKS_CONFIG_TOML</c> reaches the TOML parser as the bytes Go reads, so a byte that is not valid
    /// UTF-8 fails it as it fails a config file, while the logged content shows U+FFFD as zerolog writes it.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task StrictConfigFromEnvironmentKeepsBytesThatAreNotUtf8()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "a.txt"), "hello\n");
        File.WriteAllBytes(
            Path.Combine(root.Path, "invalid.toml"),
            [.. "# "u8, 0xFF, .. "\n[[rules]]\nid = \"token\"\nregex = \"token-[0-9]+\"\n"u8]);

        (int environmentExitCode, byte[] environmentStderr) = await RunCliThroughShellAsync(
            root.Path,
            """
            export NO_COLOR=1 GITLEAKS_CONFIG_TOML="$(printf '# \377\n[[rules]]\nid = "token"\nregex = "token-[0-9]+"\n')"
            exec "$0" dir a.txt --no-banner
            """).ConfigureAwait(false);
        CliResult file = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            "a.txt",
            "-c",
            "invalid.toml",
            "--no-banner",
            "--no-color").ConfigureAwait(false);

        // Config failures keep color under --no-color, as in Gitleaks, so NO_COLOR keeps these lines plain.
        string stderr = Encoding.UTF8.GetString(environmentStderr);
        Assert.AreEqual(1, environmentExitCode, stderr);
        Assert.Contains(
            string.Concat(
                " FTL unable to load gitleaks config from GITLEAKS_CONFIG_TOML env var",
                " error=\"While parsing config: toml: invalid character in comment\"",
                " content=\"# \uFFFD\\n[[rules]]\\nid = \\\"token\\\"\\nregex = \\\"token-[0-9]+\\\"\"\n"),
            stderr);
        Assert.AreEqual(1, file.ExitCode, file.Stderr);
        Assert.Contains(
            "\u001b[31mFTL\u001b[0m \u001b[1munable to load gitleaks config, err: While parsing config: toml: invalid character in comment\u001b[0m\n",
            file.Stderr);
    }

    /// <summary>
    /// Verifies strict command-line errors carry argument bytes that are not valid UTF-8 as Go does: pflag and Cobra
    /// quote them as <c>\x</c> escapes, and Cobra writes an unquoted one as the byte itself.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task StrictCommandLineErrorsKeepArgumentBytes()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "a.txt"), "hello\n");

        (int valueExitCode, byte[] valueStderr) = await RunCliThroughShellAsync(
            root.Path,
            """NO_COLOR=1 exec "$0" dir "$(printf '%s\377' --exit-code=)" a.txt --no-banner""").ConfigureAwait(false);
        (int flagExitCode, byte[] flagStderr) = await RunCliThroughShellAsync(
            root.Path,
            """exec "$0" dir "$(printf '%s\377' --)" a.txt --no-banner""").ConfigureAwait(false);
        (int commandExitCode, byte[] commandStderr) = await RunCliThroughShellAsync(
            root.Path,
            """exec "$0" "$(printf 'di\377')" a.txt""").ConfigureAwait(false);

        const string InvalidValue = """invalid argument "\xff" for "--exit-code" flag: strconv.ParseInt: parsing "\xff": invalid syntax""";
        string value = Encoding.UTF8.GetString(valueStderr);
        Assert.AreEqual(1, valueExitCode, value);
        Assert.StartsWith(string.Concat("Error: ", InvalidValue, "\n"), value);
        Assert.Contains(string.Concat(" FTL ", InvalidValue, "\n"), value);
        Assert.AreEqual(126, flagExitCode);
        CollectionAssert.AreEqual(
            (byte[])[.. "Error: unknown flag: --"u8, 0xFF, (byte)'\n'],
            flagStderr[..("Error: unknown flag: --".Length + 2)]);
        string command = Encoding.UTF8.GetString(commandStderr);
        Assert.AreEqual(1, commandExitCode, command);
        Assert.StartsWith("Error: unknown command \"di\\xff\" for \"picket\"\nRun 'picket --help' for usage.\n", command);
    }

    /// <summary>
    /// Verifies partial redaction cuts secrets by bytes and leaves an empty secret empty, as Gitleaks does, and that
    /// reports write the resulting bytes as Gitleaks writes them.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 writes the cut secret <c>tok\xFFEN_\xC3...</c> as those bytes in CSV and as
    /// <c>tok\ufffdEN_\ufffd...</c> in JSON (report/finding.go maskSecret).
    /// </remarks>
    [TestMethod]
    public async Task DirectoryScanRedactsSecretBytesLikeGitleaks()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "config.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "bytes"
            regex = '''tok[^ ]+'''

            [[rules]]
            id = "empty"
            regex = '''nil=(x?)END'''
            secretGroup = 1
            """);
        string sourcePath = Path.Combine(root.Path, "source");
        Directory.CreateDirectory(sourcePath);
        File.WriteAllBytes(
            Path.Combine(sourcePath, "a.txt"),
            [.. "key = tok"u8, 0xFF, .. "EN_"u8, 0xC3, 0xA9, 0xC3, 0xA9, .. "_12"u8, 0xE2, 0x82, .. " trailing\nnil=END here\n"u8]);
        string csvPath = Path.Combine(root.Path, "report.csv");
        string jsonPath = Path.Combine(root.Path, "report.json");

        CliResult csv = await RunCliAsync("dir", sourcePath, "-c", configPath, "--redact=50", "-f", "csv", "-r", csvPath).ConfigureAwait(false);
        CliResult json = await RunCliAsync("dir", sourcePath, "-c", configPath, "--redact=50", "-f", "json", "-r", jsonPath).ConfigureAwait(false);

        Assert.AreEqual(1, csv.ExitCode, csv.Stderr);
        Assert.AreEqual(1, json.ExitCode, json.Stderr);
        byte[] csvBytes = File.ReadAllBytes(csvPath);
        byte[] expectedSecret = [.. ",tok"u8, 0xFF, .. "EN_"u8, 0xC3, .. "...,tok"u8, 0xFF, .. "EN_"u8, 0xC3, .. "...,"u8];
        Assert.IsGreaterThanOrEqualTo(0, csvBytes.AsSpan().IndexOf(expectedSecret));
        Assert.IsGreaterThanOrEqualTo(0, csvBytes.AsSpan().IndexOf(",,nil=END,"u8));
        string jsonReport = File.ReadAllText(jsonPath);
        Assert.Contains("\"Secret\": \"tok\\ufffdEN_\\ufffd...\"", jsonReport);
        Assert.Contains("\"Match\": \"nil=END\",\n  \"Secret\": \"\",", jsonReport);
    }

    /// <summary>
    /// Verifies that mixed singular and plural allowlist tables fail during CLI config loading.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsMixedAllowlistForms()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [allowlist]
            paths = ['''vendor/''']

            [[allowlists]]
            paths = ['''README\.md$''']

            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            """);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("[allowlist] is deprecated, it cannot be used alongside [[allowlists]]", result.Stderr);
    }

    /// <summary>
    /// Verifies that invalid secretGroup values fail during CLI config loading.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsInvalidSecretGroup()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-([0-9]+)'''
            secretGroup = 2
            """);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("token: invalid regex secret group 2, max regex secret group 1", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules without regex or path fail during CLI config loading.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsRuleWithoutRegexOrPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            description = "Token rule"
            """);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("token: both |regex| and |path| are empty, this rule will have no effect", result.Stderr);
    }

    /// <summary>
    /// Verifies that invalid rule regex patterns fail during CLI config loading.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsInvalidRuleRegex()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-([0-9]+'''
            """);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--no-banner").ConfigureAwait(false);

        // Gitleaks 8.30.1 compiles rule regexes with regexp.MustCompile (config/config.go Translate), so a bad pattern
        // panics with Go's parse error and exits 2.
        Assert.AreEqual(2, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.StartsWith("panic: regexp: Compile(`token-([0-9]+`): error parsing regexp: missing closing ): `token-([0-9]+`\n", result.Stderr.ReplaceLineEndings("\n"));
    }

    /// <summary>
    /// Verifies that invalid allowlist regex patterns fail during CLI config loading.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsInvalidAllowlistRegex()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''

            [[rules.allowlists]]
            regexes = ['''(''']
            """);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--no-banner").ConfigureAwait(false);

        // Allowlist regexes also go through regexp.MustCompile (config/config.go parseAllowlist).
        Assert.AreEqual(2, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.StartsWith("panic: regexp: Compile(`(`): error parsing regexp: missing closing ): `(`\n", result.Stderr.ReplaceLineEndings("\n"));
    }

    /// <summary>
    /// Verifies that common Gitleaks global flags and equals-value spellings are accepted.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanAcceptsGitleaksGlobalFlagSpellings()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string ignoreRoot = Path.Combine(root.Path, "ignore");
        Directory.CreateDirectory(ignoreRoot);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync(
            "dir",
            root.Path,
            $"--config={configPath}",
            $"--gitleaks-ignore-path={ignoreRoot}",
            "--log-level=debug",
            "-v",
            "--no-color",
            "--no-banner",
            "--timeout=30",
            "--max-target-megabytes=0",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that an absolute compatibility source produces absolute report paths.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanPreservesAbsoluteSourcePath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string sourcePath = Path.Combine(root.Path, "secret.txt");
        File.WriteAllText(sourcePath, "token-12345");

        CliResult result = await RunCliAsync(
            "dir",
            root.Path,
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        using JsonDocument report = JsonDocument.Parse(result.Stdout);
        JsonElement[] findings = [.. report.RootElement.EnumerateArray()];
        Assert.HasCount(1, findings);
        string expectedPath = sourcePath.Replace('\\', '/');
        Assert.AreEqual(expectedPath, findings[0].GetProperty("File").GetString());
        Assert.AreEqual(
            $"{expectedPath}:token:1",
            findings[0].GetProperty("Fingerprint").GetString());
    }

    /// <summary>
    /// Verifies that NUL bytes alone do not trigger Gitleaks application MIME skipping.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanDoesNotTreatNulAsApplicationMimeType()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        byte[] secretBytes = Encoding.UTF8.GetBytes("token-12345");
        byte[] binaryBytes = new byte[secretBytes.Length + 1];
        secretBytes.CopyTo(binaryBytes, 1);
        File.WriteAllBytes(Path.Combine(root.Path, "secret.bin"), binaryBytes);

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        using JsonDocument report = JsonDocument.Parse(result.Stdout);
        JsonElement[] findings = [.. report.RootElement.EnumerateArray()];
        Assert.HasCount(1, findings);
        Assert.AreEqual("token", findings[0].GetProperty("RuleID").GetString());
        Assert.AreEqual("token-12345", findings[0].GetProperty("Secret").GetString());
    }

    /// <summary>
    /// Verifies that binary classification does not suppress path-only findings.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanKeepsPathOnlyFindingForBinaryFile()
    {
        using TempDirectory root = TempDirectory.Create();
        string sourcePath = Path.Combine(root.Path, "source");
        Directory.CreateDirectory(sourcePath);
        string configPath = WritePkcs12PathOnlyConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.json");
        File.WriteAllBytes(Path.Combine(sourcePath, "certificate.pfx"), [0, 1, 2, 3, 65, 66, 67]);

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            sourcePath,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "-v",
            "-f",
            "json",
            "-r",
            reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        using JsonDocument report = JsonDocument.Parse(File.ReadAllText(reportPath));
        JsonElement[] findings = [.. report.RootElement.EnumerateArray()];
        Assert.HasCount(1, findings);
        Assert.AreEqual("pkcs12-file", findings[0].GetProperty("RuleID").GetString());
        Assert.AreEqual("file detected: certificate.pfx", findings[0].GetProperty("Match").GetString());
        Assert.AreEqual("certificate.pfx", findings[0].GetProperty("File").GetString());
        Assert.AreEqual(0, findings[0].GetProperty("StartLine").GetInt32());
        Assert.Contains("INF scanned ~7 bytes (7 bytes)", result.Stderr);
    }

    /// <summary>
    /// Verifies that fragmented binary files retain path-only findings and whole-file byte accounting.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanKeepsPathOnlyFindingForFragmentedBinaryFile()
    {
        const int FileLength = 250_007;
        using TempDirectory root = TempDirectory.Create();
        string sourcePath = Path.Combine(root.Path, "source");
        Directory.CreateDirectory(sourcePath);
        string configPath = WritePkcs12PathOnlyConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.json");
        var content = new byte[FileLength];
        for (int index = 1; index < content.Length; index++)
        {
            content[index] = index % 2 == 0 ? (byte)'\n' : (byte)'x';
        }

        File.WriteAllBytes(Path.Combine(sourcePath, "certificate.pfx"), content);

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            sourcePath,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--no-banner",
            "--no-color",
            "-v",
            "-f",
            "json",
            "-r",
            reportPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        using JsonDocument report = JsonDocument.Parse(File.ReadAllText(reportPath));
        JsonElement[] findings = [.. report.RootElement.EnumerateArray()];
        Assert.IsNotEmpty(findings);
        foreach (JsonElement finding in findings)
        {
            Assert.AreEqual("pkcs12-file", finding.GetProperty("RuleID").GetString());
            Assert.AreEqual("file detected: certificate.pfx", finding.GetProperty("Match").GetString());
            Assert.AreEqual("certificate.pfx", finding.GetProperty("File").GetString());
        }

        Assert.Contains("INF scanned ~250007 bytes (250.01 KB)", result.Stderr);
    }

    /// <summary>
    /// Verifies that binary classification does not inspect Gitleaks safe-boundary read-ahead bytes.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanLimitsBinaryProbeToCompatiblePrimaryFragment()
    {
        const int SkippablePayloadLength = 100_000;
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        byte[] content = new byte[8 + SkippablePayloadLength + 4 + " token-12345".Length];
        BinaryPrimitives.WriteUInt32LittleEndian(content, 0x184D2A50);
        BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(4), SkippablePayloadLength);
        content.AsSpan(8, SkippablePayloadLength).Fill((byte)'a');
        Convert.FromHexString("28B52FFD").CopyTo(content, 8 + SkippablePayloadLength);
        Encoding.UTF8.GetBytes(" token-12345", content.AsSpan(12 + SkippablePayloadLength));
        File.WriteAllBytes(Path.Combine(root.Path, "large.txt"), content);

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies native small-file scans decode BOM-marked UTF-16 without changing strict binary detection.
    /// </summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task NativeScanDecodesSmallUtf16File(bool bigEndian)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string sourcePath = Path.Combine(root.Path, "secret.txt");
        File.WriteAllBytes(
            sourcePath,
            EncodeUtf16WithBom("heading\né token-12345", bigEndian));

        CliResult compatible = await RunCliAsync(
            "dir",
            sourcePath,
            "-c",
            configPath,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);
        CliResult native = await RunCliAsync(
            "scan",
            sourcePath,
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, compatible.ExitCode);
        Assert.AreEqual("[]\n", compatible.Stdout.ReplaceLineEndings("\n"));
        Assert.AreEqual(1, native.ExitCode);
        Assert.Contains("\"ruleId\":\"token\"", native.Stdout);
        Assert.Contains("\"startLine\":2", native.Stdout);
        Assert.Contains("\"startColumn\":3", native.Stdout);
    }

    /// <summary>
    /// Verifies that strict scans preserve Gitleaks hard boundaries while native overlap recovers a split finding.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanUsesCompatibleChunksAndNativeOverlap()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string sourcePath = Path.Combine(root.Path, "large.txt");
        string reportPath = Path.Combine(root.Path, "report.jsonl");
        string content = string.Concat(new string('a', 124_995), "token-12345", new string('z', 32));
        File.WriteAllText(sourcePath, content);

        CliResult compatible = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);
        CliResult native = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--report-format",
            "jsonl",
            "--report-path",
            reportPath,
            "--redact=100").ConfigureAwait(false);

        Assert.AreEqual(0, compatible.ExitCode);
        Assert.AreEqual("[]\n", compatible.Stdout);
        Assert.AreEqual(1, native.ExitCode);
        string[] reportLines = File.ReadAllLines(reportPath);
        Assert.HasCount(1, reportLines);
        Assert.Contains("\"ruleId\":\"token\"", reportLines[0]);
        Assert.Contains("\"startColumn\":124996", reportLines[0]);
        Assert.Contains($"\"blobSha256\":\"{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content)))}\"", reportLines[0]);
    }

    /// <summary>
    /// Verifies native fragmented scans decode UTF-16 while strict directory scans preserve byte behavior.
    /// </summary>
    [TestMethod]
    public async Task NativeFragmentedScanDecodesUtf16WithoutChangingCompatibility()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string sourcePath = Path.Combine(root.Path, "large.txt");
        string reportPath = Path.Combine(root.Path, "report.jsonl");
        string content = string.Concat(
            new string('é', 62_497),
            "a",
            "token-12345",
            new string('z', 32));
        byte[] sourceBytes = EncodeUtf16WithBom(content, bigEndian: false);
        File.WriteAllBytes(sourcePath, sourceBytes);

        CliResult compatible = await RunCliAsync(
            "dir",
            sourcePath,
            "-c",
            configPath,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);
        CliResult native = await RunCliAsync(
            "scan",
            sourcePath,
            "-c",
            configPath,
            "--report-format",
            "jsonl",
            "--report-path",
            reportPath).ConfigureAwait(false);

        Assert.AreEqual(0, compatible.ExitCode);
        Assert.AreEqual("[]\n", compatible.Stdout.ReplaceLineEndings("\n"));
        Assert.AreEqual(1, native.ExitCode);
        string report = File.ReadAllText(reportPath);
        Assert.Contains("\"ruleId\":\"token\"", report);
        Assert.Contains("\"startColumn\":62499", report);
        Assert.Contains(
            $"\"blobSha256\":\"{Convert.ToHexStringLower(SHA256.HashData(sourceBytes))}\"",
            report);
    }

    /// <summary>
    /// Verifies that files beyond the single-array limit are probed and skipped as binary without a full-buffer failure.
    /// </summary>
    [TestMethod]
    [Timeout(30000, CooperativeCancellation = true)]
    public async Task NativeScanHandlesSparseBinaryFileBeyondArrayLimit()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string sourcePath = Path.Combine(root.Path, "large.bin");
        string reportPath = Path.Combine(root.Path, "report.jsonl");
        string cachePath = Path.Combine(root.Path, ".picket", "cache");
        using (FileStream stream = File.Create(sourcePath))
        {
            stream.SetLength((long)int.MaxValue + 1);
        }

        CliResult result = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "--report-format",
            "jsonl",
            "--report-path",
            reportPath,
            "--cache-dir",
            cachePath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.IsTrue(File.Exists(reportPath));
        Assert.AreEqual(0, new FileInfo(reportPath).Length);
        Assert.Contains($"report written: {reportPath}", result.Stderr);
        Assert.DoesNotContain("less than 2 gigabytes", result.Stderr);
        Assert.DoesNotContain("scan incomplete", result.Stderr);
    }

    /// <summary>
    /// Verifies that directory scans report symlink metadata when symlink following is enabled.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanReportsSymlinkFileWhenFollowingSymlinks()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string hiddenPath = Path.Combine(root.Path, ".hidden");
        Directory.CreateDirectory(hiddenPath);
        string targetPath = Path.Combine(hiddenPath, "target.txt");
        string linkPath = Path.Combine(root.Path, "link.txt");
        File.WriteAllText(targetPath, "token-12345");
        File.CreateSymbolicLink(linkPath, targetPath);

        CliResult disabled = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);
        CliResult enabled = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--follow-symlinks",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, disabled.ExitCode);
        Assert.DoesNotContain("\"SymlinkFile\": \"link.txt\"", disabled.Stdout);
        Assert.AreEqual(1, enabled.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", enabled.Stdout);
        if (OperatingSystem.IsWindows())
        {
            // Go reads an entry's size from the Windows directory listing, where a link has no data, so Gitleaks skips
            // the link as an empty file before it looks at --follow-symlinks (sources/files.go, os/types_windows.go).
            Assert.DoesNotContain("\"SymlinkFile\": \"link.txt\"", enabled.Stdout);
        }
        else
        {
            Assert.Contains("\"SymlinkFile\": \"link.txt\"", enabled.Stdout);
        }
    }

    /// <summary>
    /// Verifies that --max-decode-depth controls recursive decoded scanning.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanHonorsMaxDecodeDepth()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "encoded=dG9rZW4tMTIzNDU2Nzg5");

        CliResult decoded = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);
        CliResult disabled = await RunCliAsync("dir", root.Path, "-c", configPath, "--max-decode-depth=0", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, decoded.ExitCode);
        Assert.Contains("\"Secret\": \"token-123456789\"", decoded.Stdout);
        Assert.Contains("\"decoded:base64\"", decoded.Stdout);
        Assert.AreEqual(0, disabled.ExitCode);
        Assert.AreEqual("[]\n", disabled.Stdout);
    }

    /// <summary>
    /// Verifies that directory scans include Unicode decoded findings.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanFindsUnicodeDecodedSecret()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(
            Path.Combine(root.Path, "secret.txt"),
            "encoded=\\u0074\\u006f\\u006b\\u0065\\u006e\\u002d\\u0031\\u0032\\u0033\\u0034\\u0035");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
        Assert.Contains("\"decoded:unicode\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that directory scans find secrets inside zip archives when archive traversal is enabled.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanFindsZipArchiveSecretWhenArchiveDepthEnabled()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        WriteZipFile(Path.Combine(root.Path, "secrets.zip"), ("nested/secret.txt", "token-12345"));

        CliResult disabled = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);
        CliResult enabled = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            configPath,
            "--max-archive-depth=1",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(0, disabled.ExitCode);
        Assert.AreEqual("[]\n", disabled.Stdout);
        Assert.AreEqual(1, enabled.ExitCode);
        Assert.Contains("\"File\": \"secrets.zip!nested/secret.txt\"", enabled.Stdout);
        Assert.Contains("\"Secret\": \"token-12345\"", enabled.Stdout);
    }

    /// <summary>
    /// Verifies that directory archive extraction honors anchored global allowlist paths against inner entry names.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanArchiveHonorsInnerPathGlobalAllowlist()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteArchiveInnerAllowlistConfig(root.Path);
        WriteZipFile(
            Path.Combine(root.Path, "secrets.zip"),
            ("ignored.txt", "token-11111"),
            ("kept.txt", "token-22222"));

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--max-archive-depth=1", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.DoesNotContain("\"Secret\": \"token-11111\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-22222\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that git scans find secrets inside zip archives when archive traversal is enabled.
    /// </summary>
    [TestMethod]
    public async Task GitScanFindsZipArchiveSecretWhenArchiveDepthEnabled()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        WriteZipFile(Path.Combine(root.Path, "secrets.zip"), ("nested/secret.txt", "token-12345"));
        await RunGitCommandAsync(root.Path, "add", "secrets.zip").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add archive").ConfigureAwait(false);
        string commit = (await RunGitCommandAsync(root.Path, "rev-parse", "HEAD").ConfigureAwait(false)).Trim();

        CliResult disabled = await RunCliAsync("git", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);
        CliResult enabled = await RunCliAsync("git", root.Path, "-c", configPath, "--max-archive-depth=1", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(0, disabled.ExitCode);
        Assert.AreEqual("[]\n", disabled.Stdout);
        Assert.AreEqual(1, enabled.ExitCode);
        Assert.DoesNotContain("context deadline exceeded", enabled.Stderr);
        Assert.Contains("\"File\": \"secrets.zip!nested/secret.txt\"", enabled.Stdout);
        Assert.Contains("\"Secret\": \"token-12345\"", enabled.Stdout);
        Assert.Contains($"\"Commit\": \"{commit}\"", enabled.Stdout);
        Assert.Contains($"\"Fingerprint\": \"{commit}:secrets.zip!nested/secret.txt:token:1\"", enabled.Stdout);
    }

    /// <summary>
    /// Verifies that git archive extraction honors anchored global allowlist paths against inner entry names.
    /// </summary>
    [TestMethod]
    public async Task GitScanArchiveHonorsInnerPathGlobalAllowlist()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteArchiveInnerAllowlistConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        WriteZipFile(
            Path.Combine(root.Path, "secrets.zip"),
            ("ignored.txt", "token-11111"),
            ("kept.txt", "token-22222"));
        await RunGitCommandAsync(root.Path, "add", "secrets.zip").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add archive").ConfigureAwait(false);

        CliResult result = await RunCliAsync("git", root.Path, "-c", configPath, "--max-archive-depth=1", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.DoesNotContain("\"Secret\": \"token-11111\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-22222\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that diagnostics modes write scan artifacts without changing scan output.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWritesDiagnosticsArtifacts()
    {
        using TempDirectory root = TempDirectory.Create();
        using TempDirectory configRoot = TempDirectory.Create();

        // The config lives outside the scanned tree, so the scan has one input on every platform; on Windows a
        // config path written with backslashes never equals a walked path, so Gitleaks would scan it.
        string configPath = WriteTokenConfig(configRoot.Path);
        string diagnosticsDir = Path.Combine(root.Path, "diagnostics");
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync(
            "dir",
            root.Path,
            "-c",
            configPath,
            "--diagnostics",
            "cpu,mem,trace",
            "--diagnostics-dir",
            diagnosticsDir,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
        string cpu = File.ReadAllText(Path.Combine(diagnosticsDir, "cpu.json"));
        string memory = File.ReadAllText(Path.Combine(diagnosticsDir, "mem.json"));
        string trace = File.ReadAllText(Path.Combine(diagnosticsDir, "trace.jsonl"));
        Assert.Contains("\"diagnostic\": \"cpu\"", cpu);
        Assert.Contains("\"command\": \"dir\"", cpu);
        Assert.Contains("\"exitCode\": 1", cpu);
        Assert.Contains("\"scanInputs\": 1", cpu);
        Assert.Contains("\"findings\": 1", cpu);
        Assert.Contains("\"cacheHits\": 0", cpu);
        Assert.Contains("\"diagnostic\": \"mem\"", memory);
        Assert.Contains("\"allocatedBytes\"", memory);
        Assert.Contains("\"cacheMisses\": 0", memory);
        Assert.Contains("\"event\":\"scan.start\"", trace);
        Assert.Contains("\"event\":\"scan.stop\"", trace);
        Assert.Contains("\"scanInputs\":1", trace);
    }

    /// <summary>
    /// Verifies that HTTP diagnostics start a loopback endpoint while stdin scans are waiting for input.
    /// </summary>
    [TestMethod]
    public async Task StdinScanServesHttpDiagnostics()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo(GetCliExecutablePath())
        {
            RedirectStandardError = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            WorkingDirectory = root.Path,
        };
        process.StartInfo.ArgumentList.Add("stdin");
        process.StartInfo.ArgumentList.Add("-c");
        process.StartInfo.ArgumentList.Add(configPath);
        process.StartInfo.ArgumentList.Add("--diagnostics=http");
        process.StartInfo.ArgumentList.Add("--no-banner");
        process.StartInfo.ArgumentList.Add("-f");
        process.StartInfo.ArgumentList.Add("json");
        process.StartInfo.ArgumentList.Add("-r");
        process.StartInfo.ArgumentList.Add("-");

        process.Start();
        string firstErrorLine = await process.StandardError.ReadLineAsync(TestContext.CancellationToken).ConfigureAwait(false) ?? string.Empty;
        const string DiagnosticsStartedPrefix = "diagnostics server started at ";
        Assert.StartsWith(DiagnosticsStartedPrefix, firstErrorLine);
        var diagnosticsUri = new Uri(firstErrorLine[DiagnosticsStartedPrefix.Length..]);
        Assert.AreEqual("127.0.0.1", diagnosticsUri.Host);
        var profileUriBuilder = new UriBuilder(diagnosticsUri)
        {
            Path = "/debug/pprof/profile",
        };

        using var client = new HttpClient();
        using var slowClient = new TcpClient();
        await slowClient.ConnectAsync(diagnosticsUri.Host, diagnosticsUri.Port, TestContext.CancellationToken).ConfigureAwait(false);
        await slowClient.GetStream().WriteAsync(Encoding.ASCII.GetBytes("G"), TestContext.CancellationToken).ConfigureAwait(false);
        await slowClient.GetStream().FlushAsync(TestContext.CancellationToken).ConfigureAwait(false);
        using var concurrentRequestCancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.CancellationToken);
        concurrentRequestCancellation.CancelAfter(TimeSpan.FromMilliseconds(750));
        string concurrentIndex = await client.GetStringAsync(diagnosticsUri, concurrentRequestCancellation.Token).ConfigureAwait(false);
        using HttpResponseMessage unauthorized = await client.GetAsync(
            new Uri($"{diagnosticsUri.GetLeftPart(UriPartial.Path)}"),
            TestContext.CancellationToken).ConfigureAwait(false);
        using var headRequest = new HttpRequestMessage(HttpMethod.Head, diagnosticsUri);
        using HttpResponseMessage head = await client.SendAsync(headRequest, TestContext.CancellationToken).ConfigureAwait(false);
        string headBody = await head.Content.ReadAsStringAsync(TestContext.CancellationToken).ConfigureAwait(false);
        using var postRequest = new HttpRequestMessage(HttpMethod.Post, diagnosticsUri);
        using HttpResponseMessage post = await client.SendAsync(postRequest, TestContext.CancellationToken).ConfigureAwait(false);
        string postBody = await post.Content.ReadAsStringAsync(TestContext.CancellationToken).ConfigureAwait(false);
        string malformedResponse = await SendRawHttpRequestAsync(
            diagnosticsUri,
            "not-http\r\n\r\n",
            TestContext.CancellationToken).ConfigureAwait(false);
        string cappedHeaderPrefix = string.Concat(
            "GET ",
            diagnosticsUri.PathAndQuery,
            " HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Fill: ");
        string cappedHeaderResponse = await SendRawHttpRequestAsync(
            diagnosticsUri,
            cappedHeaderPrefix + new string('x', 8192 - Encoding.ASCII.GetByteCount(cappedHeaderPrefix)),
            TestContext.CancellationToken).ConfigureAwait(false);
        string index = await client.GetStringAsync(diagnosticsUri, TestContext.CancellationToken).ConfigureAwait(false);
        string cpu = await client.GetStringAsync(profileUriBuilder.Uri, TestContext.CancellationToken).ConfigureAwait(false);

        await process.StandardInput.WriteAsync("token-12345".AsMemory(), TestContext.CancellationToken).ConfigureAwait(false);
        await process.StandardInput.FlushAsync(TestContext.CancellationToken).ConfigureAwait(false);
        process.StandardInput.Close();

        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync(TestContext.CancellationToken);
        Task<string> stderrTask = process.StandardError.ReadToEndAsync(TestContext.CancellationToken);
        string stdout = await stdoutTask.ConfigureAwait(false);
        string stderr = firstErrorLine + '\n' + await stderrTask.ConfigureAwait(false);
        await process.WaitForExitAsync(TestContext.CancellationToken).ConfigureAwait(false);

        Assert.AreEqual(1, process.ExitCode);
        Assert.AreEqual(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        Assert.AreEqual(HttpStatusCode.OK, head.StatusCode);
        Assert.IsEmpty(headBody);
        Assert.AreEqual(0, head.Content.Headers.ContentLength);
        Assert.AreEqual(HttpStatusCode.MethodNotAllowed, post.StatusCode);
        Assert.AreEqual("method not allowed\n", postBody);
        Assert.Contains("HTTP/1.1 400 Bad Request", malformedResponse);
        Assert.Contains("bad request\n", malformedResponse);
        Assert.Contains("HTTP/1.1 200 OK", cappedHeaderResponse);
        Assert.Contains("Content-Length:", cappedHeaderResponse);
        Assert.Contains("\"diagnostic\": \"http\"", concurrentIndex);
        Assert.Contains("\"diagnostic\": \"http\"", index);
        Assert.Contains("\"endpoints\"", index);
        Assert.Contains("\"diagnostic\": \"cpu\"", cpu);
        Assert.Contains("\"Secret\": \"token-12345\"", stdout);
        Assert.DoesNotContain("not supported yet", stderr);
    }

    /// <summary>
    /// Verifies that HTTP diagnostics reject diagnostics-dir like Gitleaks.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsHttpDiagnosticsDirectory()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--diagnostics=http", "--diagnostics-dir", root.Path).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("the diagnostics directory should not be set in http mode", result.Stderr);
    }

    /// <summary>
    /// Verifies that HTTP diagnostics cannot be combined with file diagnostics.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanRejectsMixedHttpDiagnostics()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--diagnostics=http,cpu").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("other diagnostics modes should not be enabled when http mode is enabled", result.Stderr);
    }

    /// <summary>
    /// Verifies that inline gitleaks:allow comments suppress CLI findings by default.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanSuppressesInlineGitleaksAllowByDefault()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345 // gitleaks:allow");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.AreEqual("[]\n", result.Stdout);
    }

    /// <summary>
    /// Verifies that --ignore-gitleaks-allow reports otherwise suppressed CLI findings.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanReportsInlineGitleaksAllowWhenIgnored()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345 // gitleaks:allow");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--ignore-gitleaks-allow", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that skipReport rules suppress normal CLI findings.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanSuppressesSkipReportRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "supporting-rule"
            regex = '''token-[0-9]+'''
            skipReport = true
            """);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.AreEqual("[]\n", result.Stdout);
    }

    /// <summary>
    /// Verifies that no-config directory scans use the embedded Gitleaks default ruleset.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanUsesEmbeddedGitleaksDefaultConfig()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "picket_key = abc123def456ghi7890");

        CliResult result = await RunCliAsync("dir", root.Path, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"generic-api-key\"", result.Stdout);
        Assert.Contains("\"Secret\": \"abc123def456ghi7890\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that deeply nested repetitions match as Gitleaks does instead of overflowing the stack.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanMatchesDeeplyNestedRepetitions()
    {
        using TempDirectory root = TempDirectory.Create();
        string nested = "a*";
        string nestedGroups = "a*";
        for (int i = 0; i < 20; i++)
        {
            nested = "(?:" + nested + ")*";
            nestedGroups = "(" + nestedGroups + ")*";
        }

        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            CreateRuleConfig("nested", "tok_" + nested) + "\n\n" + CreateRuleConfig("nested-groups", "key_" + nestedGroups));
        string secretPath = Path.Combine(root.Path, "secret.txt");
        File.WriteAllText(secretPath, "x tok_aaaa\ny key_aaaa\n");

        CliResult result = await RunCliAsync("dir", secretPath, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains("\"Secret\": \"tok_aaaa\"", result.Stdout);
        Assert.Contains("\"Match\": \"key_aaaa\"", result.Stdout);
        Assert.Contains("\"Secret\": \"aaaa\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that a Unicode class before a secret group finds Gitleaks' secret instead of failing the scan.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanFindsSecretAfterUnicodeClass()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            CreateRuleConfig("letter", @"\pL([^a])(abc)") + "\n\n" + CreateRuleConfig("greek", @"\p{Greek}(.)(abd)"));
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "\u00E9xabc \u03B1yabd\n");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains("\"RuleID\": \"letter\"", result.Stdout);
        Assert.Contains("\"Secret\": \"x\"", result.Stdout);
        Assert.Contains("\"RuleID\": \"greek\"", result.Stdout);
        Assert.Contains("\"Secret\": \"y\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that the default generic-api-key allowlist folds the Kelvin sign to k as Gitleaks does.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanAppliesDefaultAllowlistToKelvinSign()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(
            Path.Combine(root.Path, "secret.txt"),
            "api_key = \"Ab3Cd5Ef7Gh9Ij1Kl3Mn\"\nsecret_token = \"Qw8Er6Ty4Ui2Op0As9Df\"\nmy_bucket_\u212Aey = \"Zx9Lq2Wm8Rt4Yp6Hs3Qc\"\n");

        CliResult result = await RunCliAsync("dir", root.Path, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains("\"Secret\": \"Ab3Cd5Ef7Gh9Ij1Kl3Mn\"", result.Stdout);
        Assert.Contains("\"Secret\": \"Qw8Er6Ty4Ui2Op0As9Df\"", result.Stdout);
        Assert.DoesNotContain("Zx9Lq2Wm8Rt4Yp6Hs3Qc", result.Stdout);
    }

    /// <summary>
    /// Verifies that --enable-rule limits directory scans to requested rule IDs.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanEnableRuleFiltersConfiguredRules()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTwoRuleConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "alpha-12345\nbeta-12345\n");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--enable-rule", "alpha-token", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"alpha-token\"", result.Stdout);
        Assert.Contains("\"Secret\": \"alpha-12345\"", result.Stdout);
        Assert.DoesNotContain("\"RuleID\": \"beta-token\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that comma-separated --enable-rule values select multiple rules like Gitleaks string slices.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanEnableRuleAcceptsCommaSeparatedValues()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTwoRuleConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "alpha-12345\nbeta-12345\n");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--enable-rule=alpha-token,beta-token", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"alpha-token\"", result.Stdout);
        Assert.Contains("\"RuleID\": \"beta-token\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that --enable-rule rejects missing rule IDs during rule loading.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanEnableRuleRejectsMissingRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "--enable-rule", "missing-token").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("Requested rule missing-token not found in rules", result.Stderr);
    }

    /// <summary>
    /// Verifies that --enable-rule applies to stdin scans.
    /// </summary>
    [TestMethod]
    public async Task StdinScanEnableRuleFiltersConfiguredRules()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTwoRuleConfig(root.Path);

        CliResult result = await RunCliWithInputAsync("alpha-12345\nbeta-12345\n", "stdin", "-c", configPath, "--enable-rule", "beta-token", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.DoesNotContain("\"RuleID\": \"alpha-token\"", result.Stdout);
        Assert.Contains("\"RuleID\": \"beta-token\"", result.Stdout);
        Assert.Contains("\"Secret\": \"beta-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that --profile picket opts stdin scans into native config and report behavior.
    /// </summary>
    [TestMethod]
    public async Task StdinProfilePicketUsesNativeConfigAndReports()
    {
        using TempDirectory root = TempDirectory.Create();
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG_TOML"] = CreateRuleConfig("native-stdin-rule", "native-only-secret"),
        };

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            "native-only-secret",
            environment,
            "stdin",
            "--profile",
            "picket",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"native-stdin-rule\"", result.Stdout);
        Assert.Contains("\"validationState\":\"unknown\"", result.Stdout);
        Assert.DoesNotContain("\"RuleID\"", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies native standard-input scans decode BOM-marked UTF-16 without changing strict behavior.
    /// </summary>
    [TestMethod]
    public async Task StdinProfilePicketDecodesUtf16()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        byte[] input = EncodeUtf16WithBom("é token-12345", bigEndian: true);

        CliResult compatible = await RunCliWithInputBytesAsync(
            input,
            "stdin",
            "-c",
            configPath,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);
        CliResult native = await RunCliWithInputBytesAsync(
            input,
            "stdin",
            "--profile",
            "picket",
            "-c",
            configPath,
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, compatible.ExitCode);
        Assert.AreEqual("[]\n", compatible.Stdout.ReplaceLineEndings("\n"));
        Assert.AreEqual(1, native.ExitCode);
        Assert.Contains("\"ruleId\":\"token\"", native.Stdout);
        Assert.Contains("\"startColumn\":3", native.Stdout);
        Assert.Contains(
            $"\"blobSha256\":\"{Convert.ToHexStringLower(SHA256.HashData(input))}\"",
            native.Stdout);
    }

    /// <summary>
    /// Verifies that strict compatibility stdin scans ignore PICKET_CONFIG_TOML.
    /// </summary>
    [TestMethod]
    public async Task StdinScanIgnoresPicketConfigTomlEnvironmentVariable()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, ".gitleaks.toml"), CreateRuleConfig("compat-rule", "compat-only-secret"));
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG_TOML"] = CreateRuleConfig("native-rule", "native-only-secret"),
        };

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            "native-only-secret",
            environment,
            "stdin",
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.AreEqual("[]\n", result.Stdout);
        Assert.DoesNotContain("native-rule", result.Stdout);
    }

    /// <summary>
    /// Verifies that unsupported stdin profiles are rejected before scanning.
    /// </summary>
    [TestMethod]
    public async Task StdinScanRejectsUnsupportedProfile()
    {
        CliResult result = await RunCliWithInputAsync("token-12345", "stdin", "--profile", "strict").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("unsupported profile: strict", result.Stderr);
    }

    /// <summary>
    /// Verifies that stdin scans discover .gitleaks.toml from the current directory.
    /// </summary>
    [TestMethod]
    public async Task StdinScanUsesCurrentDirectoryConfig()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, "token-12345", "stdin", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"token\"", result.Stdout);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that strict scans write a report to a path made of spaces as a file, as Gitleaks does, and send only
    /// <c>-</c> to standard output.
    /// </summary>
    /// <param name="format">The report format.</param>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    [DataRow("json", DisplayName = "json")]
    [DataRow("template", DisplayName = "template")]
    public async Task StdinScanWritesReportPathOfSpacesAsFile(string format)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string templatePath = Path.Combine(root.Path, "report.tmpl");
        File.WriteAllText(templatePath, "findings={{ len . }}\n");
        string[] arguments = format.Equals("template", StringComparison.Ordinal)
            ? ["stdin", "-c", configPath, "-f", "template", "--report-template", templatePath, "-r", " "]
            : ["stdin", "-c", configPath, "-f", "json", "-r", " "];

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, "token-12345", arguments).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.IsEmpty(result.Stdout);
        string report = File.ReadAllText(Path.Combine(root.Path, " "));
        if (format.Equals("template", StringComparison.Ordinal))
        {
            Assert.AreEqual("findings=1\n", report);
        }
        else
        {
            Assert.Contains("\"Secret\": \"token-12345\"", report);
        }
    }

    /// <summary>
    /// Verifies that stdin scans honor .gitleaksignore fingerprints.
    /// </summary>
    [TestMethod]
    public async Task StdinScanHonorsGitleaksIgnoreFingerprint()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, ".gitleaksignore"), ":token:1\n");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, "token-12345", "stdin", "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.AreEqual("[]\n", result.Stdout);
    }

    /// <summary>
    /// Verifies that stdin scans accept the Gitleaks-compatible timeout flag.
    /// </summary>
    [TestMethod]
    public async Task StdinScanAcceptsTimeoutFlag()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliWithInputAsync("token-12345", "stdin", "-c", configPath, "--timeout=30", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that stdin scans accept the Gitleaks-compatible archive depth flag.
    /// </summary>
    [TestMethod]
    public async Task StdinScanAcceptsMaxArchiveDepthFlag()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliWithInputAsync("token-12345", "stdin", "-c", configPath, "--max-archive-depth=1", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that stdin scans honor the Gitleaks-compatible max-target flag.
    /// </summary>
    [TestMethod]
    public async Task StdinScanHonorsMaxTargetMegabytes()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string input = new string('x', 2_000_001) + "token-12345";

        CliResult result = await RunCliWithInputAsync(input, "stdin", "-c", configPath, "--max-target-megabytes=1", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that required supporting rules gate normal CLI findings.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanReportsCompositeRuleWhenRequiredRuleMatches()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "primary-rule"
            regex = '''password="([^"]+)"'''

            [[rules.required]]
            id = "username-rule"

            [[rules]]
            id = "username-rule"
            regex = '''username="([^"]+)"'''
            skipReport = true
            """);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "username=\"alice\"\npassword=\"secret\"");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"primary-rule\"", result.Stdout);
        Assert.Contains("\"Secret\": \"secret\"", result.Stdout);
        Assert.DoesNotContain("\"RuleID\": \"username-rule\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that directory scans honor rules inherited through Gitleaks extend.path configs.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanUsesExtendedConfigRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string baseConfigPath = Path.Combine(root.Path, "base.toml");
        string childConfigPath = Path.Combine(root.Path, "child.toml");
        File.WriteAllText(baseConfigPath, CreateRuleConfig("base-token", "base-[0-9]+"));
        File.WriteAllText(
            childConfigPath,
            $$"""
            [extend]
            path = {{CreateTomlLiteral(baseConfigPath)}}
            """);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "base-12345");

        CliResult result = await RunCliAsync("dir", root.Path, "-c", childConfigPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"base-token\"", result.Stdout);
        Assert.Contains("\"Secret\": \"base-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that git history scans report committed secrets with commit metadata and fingerprints.
    /// </summary>
    [TestMethod]
    public async Task GitScanReportsCommittedSecret()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add secret").ConfigureAwait(false);
        string commit = (await RunGitCommandAsync(root.Path, "rev-parse", "HEAD").ConfigureAwait(false)).Trim();

        CliResult result = await RunCliAsync("git", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"token\"", result.Stdout);
        Assert.Contains($"\"Commit\": \"{commit}\"", result.Stdout);
        Assert.Contains("\"File\": \"secret.txt\"", result.Stdout);
        Assert.Contains("\"Author\": \"Picket Test\"", result.Stdout);
        Assert.Contains("\"Email\": \"picket@example.com\"", result.Stdout);
        Assert.Contains("\"Message\": \"add secret\"", result.Stdout);
        Assert.Contains($"\"Fingerprint\": \"{commit}:secret.txt:token:1\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that --profile picket opts git scans into native config and report behavior.
    /// </summary>
    [TestMethod]
    public async Task GitProfilePicketUsesNativeConfigAndReports()
    {
        using TempDirectory root = TempDirectory.Create();
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "native-only-secret\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add native secret").ConfigureAwait(false);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG_TOML"] = CreateRuleConfig("native-git-rule", "native-only-secret"),
        };

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            environment,
            "git",
            root.Path,
            "--profile",
            "picket",
            "-f",
            "jsonl").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"native-git-rule\"", result.Stdout);
        Assert.Contains("\"validationState\":\"unknown\"", result.Stdout);
        Assert.DoesNotContain("\"RuleID\"", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that strict compatibility git scans ignore PICKET_CONFIG_TOML.
    /// </summary>
    [TestMethod]
    public async Task GitScanIgnoresPicketConfigTomlEnvironmentVariable()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, ".gitleaks.toml"), CreateRuleConfig("compat-rule", "compat-only-secret"));
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "native-only-secret\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add native secret").ConfigureAwait(false);
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG_TOML"] = CreateRuleConfig("native-rule", "native-only-secret"),
        };

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            environment,
            "git",
            root.Path,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.AreEqual("[]\n", result.Stdout);
        Assert.DoesNotContain("native-rule", result.Stdout);
    }

    /// <summary>
    /// Verifies that unsupported git profiles are rejected before scanning.
    /// </summary>
    [TestMethod]
    public async Task GitScanRejectsUnsupportedProfile()
    {
        CliResult result = await RunCliAsync("git", "--profile", "strict").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("unsupported profile: strict", result.Stderr);
    }

    /// <summary>
    /// Verifies that max-target filtering does not suppress path-only git findings.
    /// </summary>
    [TestMethod]
    public async Task GitScanKeepsPathOnlyRuleWhenMaxTargetMegabytesIsExceeded()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WritePathOnlyConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), new string('x', 2_000_001));
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add oversized path secret").ConfigureAwait(false);

        CliResult result = await RunCliAsync("git", root.Path, "-c", configPath, "--max-target-megabytes=1", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"RuleID\": \"path-secret\"", result.Stdout);
        Assert.Contains("\"Match\": \"file detected: secret.txt\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that git history scans include Gitleaks-compatible source-control links.
    /// </summary>
    [TestMethod]
    public async Task GitScanReportsSourceControlLinks()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "remote", "add", "origin", "git@github.com:gitleaks/test.git").ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add secret").ConfigureAwait(false);
        string commit = (await RunGitCommandAsync(root.Path, "rev-parse", "HEAD").ConfigureAwait(false)).Trim();
        string expectedLink = $"https://github.com/gitleaks/test/blob/{commit}/secret.txt#L1";

        CliResult json = await RunCliAsync("git", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);
        CliResult csv = await RunCliAsync("git", root.Path, "-c", configPath, "--platform", "github", "-f", "csv", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, json.ExitCode);
        Assert.Contains($"\"Link\": \"{expectedLink}\"", json.Stdout);
        Assert.AreEqual(1, csv.ExitCode);
        Assert.Contains("RuleID,Commit,File,SymlinkFile,Secret,Match,StartLine,EndLine,StartColumn,EndColumn,Author,Message,Date,Email,Fingerprint,Tags,Link\n", csv.Stdout);
        Assert.Contains(expectedLink, csv.Stdout);
    }

    /// <summary>
    /// Verifies that --enable-rule limits git history scans to requested rule IDs.
    /// </summary>
    [TestMethod]
    public async Task GitScanEnableRuleFiltersConfiguredRules()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTwoRuleConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "alpha-12345\nbeta-12345\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add secrets").ConfigureAwait(false);

        CliResult result = await RunCliAsync("git", root.Path, "-c", configPath, "--enable-rule", "beta-token", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.DoesNotContain("\"RuleID\": \"alpha-token\"", result.Stdout);
        Assert.Contains("\"RuleID\": \"beta-token\"", result.Stdout);
        Assert.Contains("\"Secret\": \"beta-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that git scans honor Gitleaks-compatible global fingerprint ignore entries.
    /// </summary>
    [TestMethod]
    public async Task GitScanHonorsGlobalGitleaksIgnoreFingerprint()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add secret").ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, ".gitleaksignore"), "secret.txt:token:1\n");

        CliResult result = await RunCliAsync("git", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.AreEqual("[]\n", result.Stdout);
    }

    /// <summary>
    /// Verifies that staged git scans report index additions without commit metadata.
    /// </summary>
    [TestMethod]
    public async Task GitScanReportsStagedSecret()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);

        CliResult result = await RunCliAsync("git", root.Path, "-c", configPath, "--staged", "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Commit\": \"\"", result.Stdout);
        Assert.Contains("\"File\": \"secret.txt\"", result.Stdout);
        Assert.Contains("\"Fingerprint\": \"secret.txt:token:1\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that the deprecated detect shim maps to a git history scan by default.
    /// </summary>
    [TestMethod]
    public async Task DetectShimMapsDefaultToGitScan()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add secret").ConfigureAwait(false);
        string commit = (await RunGitCommandAsync(root.Path, "rev-parse", "HEAD").ConfigureAwait(false)).Trim();

        CliResult result = await RunCliAsync("detect", "--source", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains($"\"Commit\": \"{commit}\"", result.Stdout);
        Assert.Contains($"\"Fingerprint\": \"{commit}:secret.txt:token:1\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that the deprecated detect --no-git shim maps to a directory scan.
    /// </summary>
    [TestMethod]
    public async Task DetectShimNoGitMapsToDirectoryScan()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\n");

        CliResult result = await RunCliAsync("detect", "--no-git", "--source", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Commit\": \"\"", result.Stdout);
        string expectedPath = Path.Combine(root.Path, "secret.txt")
            .Replace(Path.DirectorySeparatorChar, '/')
            .Replace(Path.AltDirectorySeparatorChar, '/');
        Assert.Contains($"\"Fingerprint\": \"{expectedPath}:token:1\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that the deprecated detect --pipe shim maps to stdin scanning.
    /// </summary>
    [TestMethod]
    public async Task DetectShimPipeMapsToStdinScan()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliWithInputAsync("token-12345", "detect", "--pipe", "--source", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"File\": \"\"", result.Stdout);
        Assert.Contains("\"Fingerprint\": \":token:1\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that the deprecated protect shim maps to a pre-commit git diff scan.
    /// </summary>
    [TestMethod]
    public async Task ProtectShimMapsToPreCommitScan()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "clean\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "seed").ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\n");

        CliResult result = await RunCliAsync("protect", "--source", root.Path, "-c", configPath, "-f", "json", "-r", "-").ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("\"Commit\": \"\"", result.Stdout);
        Assert.Contains("\"Fingerprint\": \"secret.txt:token:1\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that the native hook installer writes a managed pre-commit hook using the public git workflow.
    /// </summary>
    [TestMethod]
    public async Task HooksInstallWritesManagedPreCommitHook()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);

        CliResult result = await RunCliAsync(
            "hooks",
            "install",
            "pre-commit",
            "--repo",
            root.Path,
            "--config",
            configPath,
            "--command",
            "picket-dev").ConfigureAwait(false);
        string hookPath = Path.Combine(root.Path, ".git", "hooks", "pre-commit");
        string hook = File.ReadAllText(hookPath);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("installed pre-commit:", result.Stdout);
        Assert.IsEmpty(result.Stderr);
        Assert.Contains("#!/bin/sh\n", hook);
        Assert.Contains("# managed by picket hooks install", hook);
        Assert.Contains("'picket-dev' git \"$repo_root\" --pre-commit --staged", hook);
        Assert.Contains("'--hook-context=pre-commit'", hook);
        Assert.Contains("'--exit-code=3'", hook);
        Assert.Contains("Picket could not scan staged changes; commit blocked.", hook);
        Assert.DoesNotContain(" protect ", hook);
        Assert.Contains("--config", hook);
        Assert.Contains(configPath, hook);
        Assert.Contains("'--redact=100'", hook);
    }

    /// <summary>
    /// Verifies that generated hook scripts quote command paths with shell metacharacters.
    /// </summary>
    [TestMethod]
    public async Task HooksInstallQuotesCommandPathWithShellMetacharacters()
    {
        using TempDirectory root = TempDirectory.Create();
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        const string CommandPath = "picket dev's $HOME `whoami`;x";
        const string QuotedCommandPath = "'picket dev'\"'\"'s $HOME `whoami`;x'";

        CliResult result = await RunCliAsync(
            "hooks",
            "install",
            "pre-commit",
            "--repo",
            root.Path,
            "--command",
            CommandPath).ConfigureAwait(false);
        string hook = File.ReadAllText(Path.Combine(root.Path, ".git", "hooks", "pre-commit"));

        Assert.AreEqual(0, result.ExitCode);
        Assert.IsEmpty(result.Stderr);
        Assert.Contains(string.Concat(QuotedCommandPath, " git \"$repo_root\" --pre-commit --staged"), hook);
        Assert.DoesNotContain(string.Concat(CommandPath, " git"), hook);
    }

    /// <summary>
    /// Verifies that all hook installation covers pre-push and pre-receive range scans.
    /// </summary>
    [TestMethod]
    public async Task HooksInstallWritesPushAndReceiveHooks()
    {
        using TempDirectory root = TempDirectory.Create();
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);

        CliResult result = await RunCliAsync("hooks", "install", "all", "--repo", root.Path).ConfigureAwait(false);
        string prePush = File.ReadAllText(Path.Combine(root.Path, ".git", "hooks", "pre-push"));
        string preReceive = File.ReadAllText(Path.Combine(root.Path, ".git", "hooks", "pre-receive"));

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("installed pre-commit:", result.Stdout);
        Assert.Contains("installed pre-push:", result.Stdout);
        Assert.Contains("installed pre-receive:", result.Stdout);
        Assert.Contains("while read local_ref local_sha remote_ref remote_sha", prePush);
        Assert.Contains("remote_sha..$local_sha", prePush);
        Assert.Contains("git \"$repo_root\" --log-opts \"$range\"", prePush);
        Assert.Contains("'--hook-context=pre-push'", prePush);
        Assert.Contains("Picket could not scan outgoing commits; push blocked.", prePush);
        Assert.Contains("while read old_sha new_sha ref_name", preReceive);
        Assert.Contains("old_sha..$new_sha", preReceive);
        Assert.Contains("git \"$repo_root\" --log-opts \"$range\"", preReceive);
        Assert.Contains("'--hook-context=pre-receive'", preReceive);
        Assert.Contains("Picket could not scan received commits; push rejected.", preReceive);
    }

    /// <summary>
    /// Verifies that hook installation does not overwrite unmanaged hooks unless forced.
    /// </summary>
    [TestMethod]
    public async Task HooksInstallRefusesUnmanagedHookWithoutForce()
    {
        using TempDirectory root = TempDirectory.Create();
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        string hookPath = Path.Combine(root.Path, ".git", "hooks", "pre-commit");
        File.WriteAllText(hookPath, "custom hook\n");

        CliResult refused = await RunCliAsync("hooks", "install", "pre-commit", "--repo", root.Path).ConfigureAwait(false);
        CliResult forced = await RunCliAsync("hooks", "install", "pre-commit", "--repo", root.Path, "--force").ConfigureAwait(false);
        string hook = File.ReadAllText(hookPath);

        Assert.AreEqual(1, refused.ExitCode);
        Assert.Contains("use --force to overwrite it", refused.Stderr);
        Assert.AreEqual(0, forced.ExitCode);
        Assert.Contains("# managed by picket hooks install", hook);
    }

    /// <summary>
    /// Verifies that hooks help advertises the installation workflow.
    /// </summary>
    [TestMethod]
    public async Task HooksHelpAdvertisesInstall()
    {
        CliResult root = await RunCliAsync("--help").ConfigureAwait(false);
        CliResult result = await RunCliAsync("hooks", "--help").ConfigureAwait(false);
        CliResult git = await RunCliAsync("git", "--help").ConfigureAwait(false);
        CliResult install = await RunCliAsync("hooks", "install", "--help").ConfigureAwait(false);
        CliResult protect = await RunCliAsync("protect", "--help").ConfigureAwait(false);

        Assert.AreEqual(0, root.ExitCode);
        Assert.Contains("hooks", root.Stdout);
        Assert.DoesNotContain("\n  protect", root.Stdout);
        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("picket hooks [command] [options]", result.Stdout);
        Assert.Contains("block commits and pushes containing findings", result.Stdout);
        Assert.Contains("install <pre-commit|pre-push|pre-receive|all>", result.Stdout);
        Assert.AreEqual(0, install.ExitCode);
        Assert.Contains("picket hooks install", install.Stdout);
        Assert.Contains("pre-commit|pre-push|pre-receive|all", result.Stdout);
        Assert.Contains("Installs pre-commit when no hook name is provided", install.Stdout);
        Assert.DoesNotContain("--hook-context", git.Stdout);
        Assert.Contains("Deprecated Gitleaks-compatible pre-commit shim", protect.Stdout);
    }

    /// <summary>
    /// Verifies that the Gitleaks-compatible git platform set is accepted and native auto is rejected.
    /// </summary>
    [TestMethod]
    public async Task GitScanValidatesCompatiblePlatformValues()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        await InitializeGitRepositoryAsync(root.Path).ConfigureAwait(false);
        File.WriteAllText(Path.Combine(root.Path, "secret.txt"), "token-12345\n");
        await RunGitCommandAsync(root.Path, "add", "secret.txt").ConfigureAwait(false);
        await RunGitCommandAsync(root.Path, "commit", "-m", "add secret").ConfigureAwait(false);

        CliResult accepted = await RunCliAsync("git", root.Path, "-c", configPath, "--platform", "github").ConfigureAwait(false);
        CliResult rejected = await RunCliAsync("git", root.Path, "-c", configPath, "--platform", "auto").ConfigureAwait(false);

        Assert.AreEqual(1, accepted.ExitCode);
        Assert.AreEqual(1, rejected.ExitCode);
        Assert.Contains("invalid scm platform value: auto", rejected.Stderr);
    }

    /// <summary>
    /// Verifies that rules check accepts a valid Gitleaks-compatible config.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckAcceptsValidConfig()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("rules ok: 1 rule", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies native scans evaluate predicates while strict compatibility scans leave them inert.
    /// </summary>
    [TestMethod]
    public async Task NativeScanEvaluatesPredicatesWithoutAffectingCompatibilityScan()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            filter = 'true'

            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            """);
        File.WriteAllText(
            Path.Combine(root.Path, "secret.txt"),
            "token-12345");

        CliResult nativeResult = await RunCliAsync(
            "scan",
            root.Path,
            "-c",
            configPath,
            "-f",
            "jsonl",
            "-r",
            "-").ConfigureAwait(false);
        CliResult strictResult = await RunCliAsync(
            "dir",
            root.Path,
            "-c",
            configPath,
            "-f",
            "json",
            "-r",
            "-").ConfigureAwait(false);

        Assert.AreEqual(0, nativeResult.ExitCode);
        Assert.IsEmpty(nativeResult.Stdout);
        Assert.AreEqual(1, strictResult.ExitCode);
        Assert.Contains("\"Secret\": \"token-12345\"", strictResult.Stdout);
    }

    /// <summary>
    /// Verifies that rules check rejects invalid Gitleaks-compatible configs.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsInvalidConfig()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-([0-9]+'''
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("token: invalid regex pattern 'token-([0-9]+'", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects duplicate rule IDs before scanning.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsDuplicateRuleIds()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''alpha-[0-9]+'''

            [[rules]]
            id = "token"
            regex = '''beta-[0-9]+'''
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("duplicate rule ID: token", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check discovers a source-local Gitleaks-compatible config.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckDiscoversSourceConfig()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTokenConfig(root.Path, ".gitleaks.toml");

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "rules", "check").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("rules ok: 1 rule", result.Stdout);
    }

    /// <summary>
    /// Verifies that rules check uses Picket-native environment precedence by default.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckUsesPicketConfigTomlEnvironmentVariable()
    {
        using TempDirectory root = TempDirectory.Create();
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG_TOML"] = CreateRuleConfig("native-rule", "native-only-secret"),
        };

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            environment,
            "rules",
            "check").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("rules ok: 1 rule", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check can print the Picket-native profile with layered rule packs.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckProfilePicketPrintsLayeredRulePacks()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult printed = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "rules",
            "check",
            "--profile",
            "picket",
            "--print-config").ConfigureAwait(false);

        Assert.AreEqual(0, printed.ExitCode, printed.Stderr);
        Assert.Contains("id = \"aws-access-token\"", printed.Stdout);
        Assert.Contains("id = \"picket-azure-storage-connection-string\"", printed.Stdout);
        Assert.Contains("rulePack = \"picket-default\"", printed.Stdout);
        Assert.Contains("provider = \"Azure\"", printed.Stdout);
        Assert.Contains("examples = [", printed.Stdout);
        Assert.Contains("negativeExamples = [", printed.Stdout);
    }

    /// <summary>
    /// Verifies that rules check layers repeated built-in rule-pack selections.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckLayersRepeatedBuiltInRulePacks()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "rules",
            "check",
            "--rule-pack",
            PicketRulePackNames.Strict,
            "--rule-pack",
            PicketRulePackNames.Experimental).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.Contains("rules ok: 265 rules", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that cache maintenance accepts the rule-pack selector used by native scans.
    /// </summary>
    [TestMethod]
    public async Task CacheStatsAcceptsBuiltInRulePack()
    {
        using TempDirectory root = TempDirectory.Create();
        string cachePath = Path.Combine(root.Path, "cache");

        CliResult result = await RunCliWithInputFromDirectoryAsync(
            root.Path,
            null,
            "cache",
            "stats",
            "--cache-dir",
            cachePath,
            "--rule-pack",
            PicketRulePackNames.Experimental).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.Contains("entries: 0", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that unsupported rules check profiles are rejected before validation.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsUnsupportedProfile()
    {
        using TempDirectory root = TempDirectory.Create();

        CliResult result = await RunCliWithInputFromDirectoryAsync(root.Path, null, "rules", "check", "--profile", "strict").ConfigureAwait(false);

        Assert.AreEqual(126, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("unsupported profile: strict", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check can print a resolved config that can be loaded again.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckPrintConfigWritesRoundTrippableResolvedConfig()
    {
        using TempDirectory root = TempDirectory.Create();
        string baseConfigPath = Path.Combine(root.Path, "base.toml");
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(baseConfigPath, CreateRuleConfig("base-token", "base-[0-9]+"));
        File.WriteAllText(
            configPath,
            $$"""
            [extend]
            path = '{{baseConfigPath}}'

            [[rules]]
            id = "picket-github-personal-access-token"
            regex = '''\b(ghp_[0-9A-Za-z]{36})\b'''
            secretGroup = 1
            keywords = ["ghp_"]
            severity = "high"
            confidence = "medium"
            rulePack = "picket-default"
            provider = "GitHub"
            documentationUrl = "https://docs.github.com/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens"
            validation = ["offline:github-classic-token", "live:github-rest-user-v1"]
            revocation = ["revocation:github-credentials-api"]
            deprecated = true
            examples = ["ghp_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"]
            negativeExamples = ["ghp_invalid"]
            """);

        CliResult printed = await RunCliAsync("rules", "check", "-c", configPath, "--print-config").ConfigureAwait(false);
        string resolvedConfigPath = Path.Combine(root.Path, "resolved.toml");
        File.WriteAllText(resolvedConfigPath, printed.Stdout);
        CliResult checkedAgain = await RunCliAsync("rules", "check", "-c", resolvedConfigPath).ConfigureAwait(false);

        Assert.AreEqual(0, printed.ExitCode, printed.Stderr);
        Assert.DoesNotContain("rules ok", printed.Stdout);
        Assert.Contains("[[rules]]", printed.Stdout);
        Assert.Contains("id = \"base-token\"", printed.Stdout);
        Assert.Contains("id = \"picket-github-personal-access-token\"", printed.Stdout);
        Assert.Contains("severity = \"high\"", printed.Stdout);
        Assert.Contains("confidence = \"medium\"", printed.Stdout);
        Assert.Contains("rulePack = \"picket-default\"", printed.Stdout);
        Assert.Contains("provider = \"GitHub\"", printed.Stdout);
        Assert.Contains("documentationUrl = \"https://docs.github.com/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens\"", printed.Stdout);
        Assert.Contains("validation = [\"offline:github-classic-token\", \"live:github-rest-user-v1\"]", printed.Stdout);
        Assert.Contains("revocation = [\"revocation:github-credentials-api\"]", printed.Stdout);
        Assert.Contains("deprecated = true", printed.Stdout);
        Assert.Contains("examples = [\"ghp_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\"]", printed.Stdout);
        Assert.Contains("negativeExamples = [\"ghp_invalid\"]", printed.Stdout);
        Assert.AreEqual(0, checkedAgain.ExitCode, checkedAgain.Stderr);
        Assert.Contains("rules ok: 2 rules", checkedAgain.Stdout);
    }

    /// <summary>
    /// Verifies that rules check rejects validation templates that cannot be honored by the current verifier.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsUnsupportedValidationTemplate()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "custom-token"
            regex = '''token-[0-9]+'''
            validation = ["offline:missing-validator"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("rule custom-token: unsupported validation template: offline:missing-validator", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects revocation templates that cannot be emitted by the current analyzer.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsUnsupportedRevocationTemplate()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "custom-token"
            regex = '''token-[0-9]+'''
            revocation = ["revocation:missing-provider"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("rule custom-token: unsupported revocation template: revocation:missing-provider", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check accepts rule examples that match and negative examples that do not.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckValidatesRuleExamples()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            examples = ["token-12345"]
            negativeExamples = ["token-value"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("rules ok: 1 rule", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects positive examples that do not produce findings.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsUnmatchedRuleExample()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            examples = ["token-value"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("rule token: example 1 did not produce a finding", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects negative examples that produce findings.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsMatchedNegativeRuleExample()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            negativeExamples = ["token-12345"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("rule token: negative example 1 produced a finding", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check requires positive examples for Picket-native rules.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsNativeRuleWithoutPositiveExample()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "picket-custom-token"
            regex = '''picket-[0-9]+'''
            keywords = ["picket"]
            rulePack = "picket-default"
            negativeExamples = ["picket-token"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("rule picket-custom-token: native rules require at least one positive example", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check requires negative examples for Picket-native rules.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsNativeRuleWithoutNegativeExample()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "custom-token"
            regex = '''picket-[0-9]+'''
            keywords = ["picket"]
            rulePack = "picket-default"
            examples = ["picket-12345"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("rule custom-token: native rules require at least one negative example", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check requires keyword prefilters for Picket-native content rules.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsNativeContentRuleWithoutKeywordPrefilter()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "picket-custom-token"
            regex = '''picket-[0-9]+'''
            rulePack = "picket-default"
            examples = ["picket-12345"]
            negativeExamples = ["picket-token"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("rule picket-custom-token: native content rules require at least one keyword prefilter", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects obvious unbounded wildcard spans in Picket-native content rules.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsNativeContentRuleWithUnboundedWildcard()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "picket-custom-token"
            regex = '''picket-.*'''
            keywords = ["picket"]
            rulePack = "picket-default"
            examples = ["picket-12345"]
            negativeExamples = ["token"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("rule picket-custom-token: regex contains an unbounded wildcard span", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects empty keyword entries during rule QA.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsEmptyKeyword()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            keywords = [""]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("rule token: keyword entries must not be empty", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects duplicate tag entries during rule QA.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsDuplicateTag()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            tags = ["credential", "credential"]
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("rule token: duplicate tag: credential", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects self-referential required rules during rule QA.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsSelfReferentialRequiredRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''

              [[rules.required]]
              id = "token"
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("rule token: required rule must not reference itself", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules check rejects required rules whose target rule does not exist.
    /// </summary>
    [TestMethod]
    public async Task RulesCheckRejectsMissingRequiredRuleTarget()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''

              [[rules.required]]
              id = "missing"
            """);

        CliResult result = await RunCliAsync("rules", "check", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("[[rules.required]] rule ID 'missing' does not exist", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules test scans sample text with a selected rule.
    /// </summary>
    [TestMethod]
    public async Task RulesTestWritesMatchingFindings()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync(
            "rules",
            "test",
            "token",
            "token-12345",
            "-c",
            configPath,
            "--path",
            "sample.txt").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"schema\":\"picket.report.v1\"", result.Stdout);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", result.Stdout);
        Assert.Contains("\"ruleId\":\"token\"", result.Stdout);
        Assert.Contains("\"file\":\"sample.txt\"", result.Stdout);
        Assert.Contains("\"fingerprint\":\"picket:v1:", result.Stdout);
        Assert.DoesNotContain("\"RuleID\"", result.Stdout);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that rules test writes native JSONL reports on request.
    /// </summary>
    [TestMethod]
    public async Task RulesTestWritesJsonlReportFormat()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("rules", "test", "token", "token-12345", "-c", configPath, "-f", "jsonl").ConfigureAwait(false);
        string[] lines = result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        Assert.AreEqual(0, result.ExitCode);
        Assert.HasCount(1, lines);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", lines[0]);
        Assert.Contains("\"ruleId\":\"token\"", lines[0]);
        Assert.IsEmpty(result.Stderr);
    }

    /// <summary>
    /// Verifies that rules test can infer a native report format from a report path.
    /// </summary>
    [TestMethod]
    public async Task RulesTestWritesReportPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);
        string reportPath = Path.Combine(root.Path, "report.jsonl");

        CliResult result = await RunCliAsync("rules", "test", "token", "token-12345", "-c", configPath, "-r", reportPath).ConfigureAwait(false);
        string report = File.ReadAllText(reportPath);

        Assert.AreEqual(0, result.ExitCode);
        Assert.IsEmpty(result.Stdout);
        Assert.Contains("\"schema\":\"picket.finding.v1\"", report);
        Assert.Contains("\"ruleId\":\"token\"", report);
    }

    /// <summary>
    /// Verifies that rules test uses Picket-native config environment variables by default.
    /// </summary>
    [TestMethod]
    public async Task RulesTestUsesPicketConfigTomlEnvironmentVariable()
    {
        var environment = new Dictionary<string, string?>
        {
            ["PICKET_CONFIG_TOML"] = CreateRuleConfig("native-rule", "native-only-secret"),
        };

        CliResult result = await RunCliWithEnvironmentAsync(environment, "rules", "test", "native-rule", "native-only-secret", "-f", "jsonl").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"ruleId\":\"native-rule\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that rules test accepts dash-prefixed sample text after the option delimiter.
    /// </summary>
    [TestMethod]
    public async Task RulesTestAcceptsDashPrefixedInputAfterDelimiter()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "dash-secret"
            regex = '''---secret-[0-9]+'''
            """);

        CliResult result = await RunCliAsync("rules", "test", "dash-secret", "-c", configPath, "-f", "jsonl", "--", "---secret-12345").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"ruleId\":\"dash-secret\"", result.Stdout);
        Assert.Contains("\"secret\":\"---secret-12345\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that rules test can print the resolved selected rule config.
    /// </summary>
    [TestMethod]
    public async Task RulesTestPrintConfigWritesSelectedRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("rules", "test", "token", "token-12345", "-c", configPath, "--print-config").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("[[rules]]", result.Stdout);
        Assert.Contains("id = \"token\"", result.Stdout);
        Assert.DoesNotContain("\"schema\":\"picket.report.v1\"", result.Stdout);
    }

    /// <summary>
    /// Verifies that rules test rejects missing selected rules.
    /// </summary>
    [TestMethod]
    public async Task RulesTestRejectsMissingRule()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WriteTokenConfig(root.Path);

        CliResult result = await RunCliAsync("rules", "test", "missing", "token-12345", "-c", configPath).ConfigureAwait(false);

        Assert.AreEqual(1, result.ExitCode);
        Assert.Contains("Requested rule missing not found in rules", result.Stderr);
    }

    /// <summary>
    /// Verifies that rules test can exercise path-only rules with a logical path.
    /// </summary>
    [TestMethod]
    public async Task RulesTestHonorsLogicalPath()
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = WritePathOnlyConfig(root.Path);

        CliResult result = await RunCliAsync(
            "rules",
            "test",
            "path-secret",
            "",
            "-c",
            configPath,
            "--path=secret.txt").ConfigureAwait(false);

        Assert.AreEqual(0, result.ExitCode);
        Assert.Contains("\"ruleId\":\"path-secret\"", result.Stdout);
        Assert.Contains("\"file\":\"secret.txt\"", result.Stdout);
    }

    private static (string File, string Secret) ReadSingleFindingFileAndSecret(string jsonLines)
    {
        var findings = new List<(string File, string Secret)>();
        foreach (string line in jsonLines.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using JsonDocument document = JsonDocument.Parse(line);
            if (document.RootElement.TryGetProperty("ruleId", out _))
            {
                findings.Add((
                    Path.GetFileName(document.RootElement.GetProperty("file").GetString() ?? string.Empty),
                    document.RootElement.GetProperty("secret").GetString() ?? string.Empty));
            }
        }

        return Assert.ContainsSingle(findings);
    }

    private static void CreateUnixFileErrorTargets(string root)
    {
        string directory = Path.Combine(root, "w");
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "plain.txt"), "x\n");
        File.CreateSymbolicLink(Path.Combine(directory, "loop1"), "loop2");
        File.CreateSymbolicLink(Path.Combine(directory, "loop2"), "loop1");
        File.CreateSymbolicLink(Path.Combine(directory, "dangling"), "nonexistent");
    }

    private static bool CanListDirectory(string path)
    {
        try
        {
            _ = Directory.GetFileSystemEntries(path);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string WriteTokenConfig(string root, string fileName = "gitleaks.toml")
    {
        string configPath = Path.Combine(root, fileName);
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            """);
        return configPath;
    }

    private static byte[] EncodeUtf16WithBom(string value, bool bigEndian)
    {
        var encoding = new UnicodeEncoding(bigEndian, byteOrderMark: true, throwOnInvalidBytes: true);
        byte[] preamble = encoding.GetPreamble();
        byte[] content = encoding.GetBytes(value);
        var result = new byte[preamble.Length + content.Length];
        preamble.CopyTo(result, 0);
        content.CopyTo(result, preamble.Length);
        return result;
    }

    private static string WriteGitHubPatConfig(string root, string fileName = "gitleaks.toml")
    {
        string configPath = Path.Combine(root, fileName);
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "github-pat"
            regex = '''ghp_[0-9A-Za-z]{36}'''
            """);
        return configPath;
    }

    private static string WriteFindingWordConfig(string root)
    {
        string configPath = Path.Combine(root, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "word"
            regex = '''finding'''
            """);
        return configPath;
    }

    private static string WriteVerificationFilterConfig(string root)
    {
        string configPath = Path.Combine(root, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "github-pat"
            regex = '''ghp_[0-9A-Za-z_]+'''

            [[rules]]
            id = "custom-token"
            regex = '''custom-[0-9]+'''
            """);
        return configPath;
    }

    private static void WriteActiveGitHubValidationCache(string cachePath, string configPath, string token, Uri endpoint)
    {
        RuleSet ruleSet = GitleaksConfigLoader.LoadFile(configPath);
        CompiledRuleSet rules = CompiledRuleSet.Compile(ruleSet);
        GitHubSecretLiveValidatorOptions options = GitHubSecretLiveValidatorOptions.CreateDefault();
        options.UserEndpoint = endpoint;
        SecretValidationCache cache = SecretValidationCache.Open(
            Path.Combine(cachePath, "validation"),
            string.Concat(
                "rules:",
                rules.Fingerprint,
                ";github:",
                options.UserEndpoint,
                ";github-proxy:",
                string.Empty,
                ";github-tls:",
                options.TlsMode.ToString()));
        SecretValidationCacheKey key = SecretValidationCacheKey.FromFinding(
            "github",
            "github-rest-user-v1",
            CreateGitHubPatFinding(token),
            options.UserEndpoint);
        cache.Write(
            key,
            new SecretValidationResult(SecretValidationState.Active, "GitHub accepted the token"),
            DateTimeOffset.UtcNow.AddHours(1));
    }

    private static Finding CreateGitHubPatFinding(string token)
    {
        return new Finding(
            "github-pat",
            string.Empty,
            1,
            1,
            1,
            token.Length,
            token,
            token,
            "secret.txt",
            string.Empty,
            string.Empty,
            0,
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            [],
            "secret.txt:github-pat:1");
    }

    private static string WritePathOnlyConfig(string root)
    {
        string configPath = Path.Combine(root, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "path-secret"
            path = '''secret\.txt$'''
            """);
        return configPath;
    }

    private static string WritePkcs12PathOnlyConfig(string root)
    {
        string configPath = Path.Combine(root, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "pkcs12-file"
            description = "Found a PKCS #12 file."
            path = '''(?i)(?:^|/)[^/]+\.p(?:12|fx)$'''
            """);
        return configPath;
    }

    private static void WriteZipFile(string path, params (string Name, string Content)[] entries)
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, string content) in entries)
            {
                ZipArchiveEntry entry = archive.CreateEntry(name, CompressionLevel.NoCompression);
                using Stream entryStream = entry.Open();
                entryStream.Write(Encoding.UTF8.GetBytes(content));
            }
        }

        File.WriteAllBytes(path, stream.ToArray());
    }

    private static void WriteCompressedZipFile(string path, params (string Name, string Content)[] entries)
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, string content) in entries)
            {
                ZipArchiveEntry entry = archive.CreateEntry(name, CompressionLevel.SmallestSize);
                using Stream entryStream = entry.Open();
                entryStream.Write(Encoding.UTF8.GetBytes(content));
            }
        }

        File.WriteAllBytes(path, stream.ToArray());
    }

    private static string WriteTwoRuleConfig(string root)
    {
        string configPath = Path.Combine(root, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[rules]]
            id = "alpha-token"
            regex = '''alpha-[0-9]+'''

            [[rules]]
            id = "beta-token"
            regex = '''beta-[0-9]+'''
            """);
        return configPath;
    }

    private static string WriteArchiveInnerAllowlistConfig(string root)
    {
        string configPath = Path.Combine(root, "gitleaks.toml");
        File.WriteAllText(
            configPath,
            """
            [[allowlists]]
            paths = ['''^ignored\.txt$''']

            [[rules]]
            id = "token"
            regex = '''token-[0-9]+'''
            """);
        return configPath;
    }

    private static string CreateRuleConfig(string id, string pattern)
    {
        return $$"""
            [[rules]]
            id = "{{id}}"
            regex = '''{{pattern}}'''
            """;
    }

    private static string CreateSarifSummaryReport()
    {
        return """
            {"version":"2.1.0","runs":[{"results":[{"ruleId":"sarif-rule","locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/secret.txt"},"region":{"startLine":9}}}],"partialFingerprints":{"picketFingerprint":"sarif-fingerprint"},"properties":{"secret":"token-12345"}}]}]}
            """;
    }

    private static string CreateAzureStorageAccountKeyFixture()
    {
        return string.Concat(
            "MDEyMzQ1Njc4OUFCQ0RFRkdISktMTU5PUFFS",
            "U1RVVldYWVoxMjM0NTY3ODlBQkNERUZHSElK",
            "S0xNTk9QUVJTVA==");
    }

    private static string CreateAwsAccessKeyIdFixture()
    {
        return string.Concat("AKIA", "XYZDQCEN4B6JSJQI");
    }

    private static string CreateAwsSecretAccessKeyFixture()
    {
        return string.Concat("Tg0pz8Jii8hkLx4+", "PnUisM8GmKs3a2", "DK+9qz/lie");
    }

    private static string CreateDatabaseConnectionUrlFixture()
    {
        return "postgresql://app_user:picket-db-password-123@db.internal.local:5432/appdb?sslmode=require";
    }

    private static string CreateSourcegraphAccessTokenFixture()
    {
        return string.Concat("sgp_", "0123456789abcdef", "_", "0123456789abcdef0123456789abcdef01234567");
    }

    private static string CreateGcpServiceAccountKeyJsonFixture()
    {
        return """
            {
              "type": "service_account",
              "project_id": "picket-prod-123",
              "private_key_id": "0123456789abcdef0123456789abcdef01234567",
              "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7Yz0123456789abcd\n-----END PRIVATE KEY-----\n",
              "client_email": "scanner-sa@picket-prod-123.iam.gserviceaccount.com",
              "client_id": "123456789012345678901",
              "auth_uri": "https://accounts.google.com/o/oauth2/auth",
              "token_uri": "https://oauth2.googleapis.com/token"
            }
            """;
    }

    private static string CreateSerializedGenericTypeResx()
    {
        // A BinaryFormatter-style payload whose type name is a .NET generic type. Designers wrap the base64 text at 80
        // characters, and each line is decoded on its own, so the header is padded until one decoded line starts in
        // the middle of "PublicKeyToken", as "ublicKeyToken=b77a5c561934e089]], mscorlib, Version=4.0.0.0,".
        const int DecodedLineLength = 60;
        const string TypeName =
            "System.Collections.Generic.List`1[[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, " +
            "PublicKeyToken=b77a5c561934e089]], mscorlib, Version=4.0.0.0, Culture=neutral, " +
            "PublicKeyToken=b77a5c561934e089";
        byte[] header = [0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01];
        int split = TypeName.IndexOf("PublicKeyToken", StringComparison.Ordinal) + 1;
        int padding = (DecodedLineLength - ((header.Length + split) % DecodedLineLength)) % DecodedLineLength;
        byte[] payload = [.. header, .. new byte[padding], .. Encoding.ASCII.GetBytes(TypeName)];
        string encoded = Convert.ToBase64String(payload);

        var resx = new StringBuilder();
        resx.Append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<root>\n");
        resx.Append("  <data name=\"listView1.State\" mimetype=\"application/x-microsoft.net.object.binary.base64\">\n");
        resx.Append("    <value>\n");
        for (int offset = 0; offset < encoded.Length; offset += 80)
        {
            resx.Append("        ").Append(encoded.AsSpan(offset, Math.Min(80, encoded.Length - offset))).Append('\n');
        }

        resx.Append("</value>\n  </data>\n</root>\n");
        return resx.ToString();
    }

    private static string CreateGoogleApiKeyFixture()
    {
        return string.Concat("AIza", "SyDabcdefghijklmnopqrstuvwxyz123456");
    }

    private static string CreateGitHubPatFixture()
    {
        return CreateGitHubClassicTokenFixture("ghp_");
    }

    private static string CreateGitLabPatFixture()
    {
        return "glpat-0123456789abcdefghij";
    }

    private static string CreateGitHubClassicTokenFixture(string prefix)
    {
        return string.Concat(prefix, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    }

    private static string CreateTomlLiteral(string value)
    {
        if (value.Contains("'''", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Test path cannot be represented as a TOML literal string.");
        }

        return $"'''{value}'''";
    }

    private static string ComputeSha256(string value)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    }

    private static string GetSingleCacheEntryPath(string cachePath)
    {
        string[] entries = Directory.GetFiles(Path.Combine(cachePath, "entries"), "*.cache", SearchOption.AllDirectories);
        Assert.HasCount(1, entries);
        return entries[0];
    }

    private static async Task InitializeGitRepositoryAsync(string root)
    {
        await RunGitCommandAsync(root, "init").ConfigureAwait(false);
        await RunGitCommandAsync(root, "config", "core.autocrlf", "false").ConfigureAwait(false);
        await RunGitCommandAsync(root, "config", "user.name", "Picket Test").ConfigureAwait(false);
        await RunGitCommandAsync(root, "config", "user.email", "picket@example.com").ConfigureAwait(false);
    }

    private static async Task<string> SendRawHttpRequestAsync(Uri uri, string request, CancellationToken cancellationToken)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(uri.Host, uri.Port, cancellationToken).ConfigureAwait(false);
        using NetworkStream stream = client.GetStream();
        byte[] requestBytes = Encoding.ASCII.GetBytes(request);
        await stream.WriteAsync(requestBytes, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        byte[] buffer = new byte[4096];
        using var response = new MemoryStream();
        try
        {
            int read;
            while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) != 0)
            {
                response.Write(buffer.AsSpan(0, read));
                if (HasCompleteHttpResponse(response))
                {
                    break;
                }
            }
        }
        catch (IOException) when (HasCompleteHttpResponse(response))
        {
        }

        return Encoding.UTF8.GetString(response.ToArray());
    }

    private static bool HasCompleteHttpResponse(MemoryStream response)
    {
        if (response.Length == 0 || response.Length > int.MaxValue || !response.TryGetBuffer(out ArraySegment<byte> segment))
        {
            return false;
        }

        byte[]? bytes = segment.Array;
        if (bytes is null)
        {
            return false;
        }

        ReadOnlySpan<byte> data = bytes.AsSpan(segment.Offset, (int)response.Length);
        int headerEnd = GetHttpHeaderEnd(data);
        if (headerEnd < 0)
        {
            return false;
        }

        if (!TryGetHttpContentLength(data[..headerEnd], out int contentLength))
        {
            return true;
        }

        return data.Length >= headerEnd + 4 + contentLength;
    }

    private static int GetHttpHeaderEnd(ReadOnlySpan<byte> data)
    {
        for (int i = 0; i <= data.Length - 4; i++)
        {
            if (data[i] == '\r'
                && data[i + 1] == '\n'
                && data[i + 2] == '\r'
                && data[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }

    private static bool TryGetHttpContentLength(ReadOnlySpan<byte> headersBytes, out int contentLength)
    {
        contentLength = 0;
        string headers = Encoding.ASCII.GetString(headersBytes);
        const string HeaderName = "Content-Length:";
        int lineStart = 0;
        while (lineStart < headers.Length)
        {
            int lineEnd = headers.IndexOf("\r\n", lineStart, StringComparison.Ordinal);
            if (lineEnd < 0)
            {
                lineEnd = headers.Length;
            }

            ReadOnlySpan<char> line = headers.AsSpan(lineStart, lineEnd - lineStart);
            if (line.StartsWith(HeaderName.AsSpan(), StringComparison.OrdinalIgnoreCase))
            {
                return int.TryParse(line[HeaderName.Length..].Trim(), out contentLength);
            }

            lineStart = lineEnd + 2;
        }

        return false;
    }

    private static async Task<string> RunGitCommandAsync(string workingDirectory, params string[] arguments)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo("git")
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

        process.Start();
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        string stdout = await stdoutTask.ConfigureAwait(false);
        string stderr = await stderrTask.ConfigureAwait(false);
        await process.WaitForExitAsync().ConfigureAwait(false);
        if (process.ExitCode != 0)
        {
            Assert.Fail($"git {string.Join(' ', arguments)} failed with exit code {process.ExitCode}: {stderr}");
        }

        return stdout;
    }

    private static async Task<CliResult> RunCliAsync(params string[] arguments)
    {
        return await RunCliWithInputAsync(null, arguments).ConfigureAwait(false);
    }

    private static async Task<CliResult> RunCliWithEnvironmentAsync(IReadOnlyDictionary<string, string?> environment, params string[] arguments)
    {
        return await RunCliWithInputFromDirectoryAsync(GetRepositoryRoot(), null, environment, arguments).ConfigureAwait(false);
    }

    private static async Task<CliResult> RunCliWithInputAsync(string? standardInput, params string[] arguments)
    {
        return await RunCliWithInputFromDirectoryAsync(GetRepositoryRoot(), standardInput, arguments).ConfigureAwait(false);
    }

    private static async Task<CliResult> RunCliWithInputBytesAsync(
        byte[] standardInput,
        params string[] arguments)
    {
        return await RunCliWithInputBytesFromDirectoryAsync(
            GetRepositoryRoot(),
            standardInput,
            environment: null,
            arguments).ConfigureAwait(false);
    }

    private static async Task<CliResult> RunCliWithInputFromDirectoryAsync(string workingDirectory, string? standardInput, params string[] arguments)
    {
        return await RunCliWithInputFromDirectoryAsync(workingDirectory, standardInput, environment: null, arguments).ConfigureAwait(false);
    }

    private static async Task<CliResult> RunCliWithInputFromDirectoryAsync(
        string workingDirectory,
        string? standardInput,
        IReadOnlyDictionary<string, string?>? environment,
        params string[] arguments)
    {
        byte[]? standardInputBytes = standardInput is null
            ? null
            : Encoding.UTF8.GetBytes(standardInput);
        return await RunCliWithInputBytesFromDirectoryAsync(
            workingDirectory,
            standardInputBytes,
            environment,
            arguments).ConfigureAwait(false);
    }

    private static async Task<CliResult> RunCliWithInputBytesFromDirectoryAsync(
        string workingDirectory,
        byte[]? standardInput,
        IReadOnlyDictionary<string, string?>? environment,
        params string[] arguments)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo(GetCliExecutablePath())
        {
            RedirectStandardError = true,
            RedirectStandardInput = standardInput is not null,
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
        process.StartInfo.Environment.Remove("NO_COLOR");
        if (environment is not null)
        {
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
        }

        process.Start();

        // Read both streams at once so a crash that writes a long trace to stderr cannot block on a full pipe.
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        if (standardInput is not null)
        {
            try
            {
                await process.StandardInput.BaseStream.WriteAsync(standardInput).ConfigureAwait(false);
                await process.StandardInput.BaseStream.FlushAsync().ConfigureAwait(false);
                process.StandardInput.Close();
            }
            catch (IOException)
            {
                // A command that fails on its arguments exits before reading standard input, which closes the pipe
                // under the write; the exit code and output still show what happened.
            }
        }

        await Task.WhenAll(stdout, stderr).ConfigureAwait(false);
        await process.WaitForExitAsync().ConfigureAwait(false);
        return new CliResult(process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
    }

    /// <summary>
    /// Runs a <c>/bin/sh</c> script with the CLI path as <c>$0</c>, so arguments and environment variables can carry
    /// bytes that are not valid UTF-8, which <see cref="ProcessStartInfo" /> cannot pass.
    /// </summary>
    private static async Task<(int ExitCode, byte[] Stderr)> RunCliThroughShellAsync(string workingDirectory, string script)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo("/bin/sh")
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            WorkingDirectory = workingDirectory,
        };
        process.StartInfo.ArgumentList.Add("-c");
        process.StartInfo.ArgumentList.Add(script);
        process.StartInfo.ArgumentList.Add(GetCliExecutablePath());
        process.StartInfo.Environment.Remove("GITLEAKS_CONFIG");
        process.StartInfo.Environment.Remove("GITLEAKS_CONFIG_TOML");
        process.StartInfo.Environment.Remove("PICKET_CONFIG");
        process.StartInfo.Environment.Remove("PICKET_CONFIG_TOML");
        process.StartInfo.Environment.Remove("NO_COLOR");
        process.Start();

        using var stdout = new MemoryStream();
        using var stderr = new MemoryStream();
        await Task.WhenAll(
            process.StandardOutput.BaseStream.CopyToAsync(stdout),
            process.StandardError.BaseStream.CopyToAsync(stderr),
            process.WaitForExitAsync()).ConfigureAwait(false);
        return (process.ExitCode, stderr.ToArray());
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
