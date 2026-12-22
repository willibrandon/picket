using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Picket.Tests;

/// <summary>
/// Compares strict command-line, flag-value, config, baseline, and report-option failures with the output the pinned
/// Gitleaks 8.30.1 binary produces for them.
/// </summary>
/// <remarks>
/// <c>tests/fixtures/oracles/cli-errors/expected.json</c> comes from <c>scripts/Capture-GitleaksCliErrorOracle.cs</c>,
/// which runs each case in <c>cases.json</c> in a copy of <c>tests/fixtures/oracle-inputs/cli-errors</c>, committed as
/// a Git repository for cases marked <c>Git</c>. The error texts are Linux's, so the test runs only on Linux.
/// </remarks>
[TestClass]
public sealed partial class GitleaksCliErrorOracleTests
{
    private const string GoroutineLine = "\ngoroutine 1 [running]:\n";

    /// <summary>
    /// Gets or sets the test context.
    /// </summary>
    public TestContext TestContext { get; set; } = null!;

    /// <summary>
    /// Verifies every captured case exits with the same code and writes the same stdout and stderr as Gitleaks.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Include, OperatingSystems.Linux)]
    public async Task StrictCommandErrorsMatchGitleaksOutput()
    {
        string repositoryRoot = GetRepositoryRoot();
        string oracleRoot = Path.Combine(repositoryRoot, "tests", "fixtures", "oracles", "cli-errors");
        string inputsRoot = Path.Combine(repositoryRoot, "tests", "fixtures", "oracle-inputs", "cli-errors");
        using JsonDocument cases = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(oracleRoot, "cases.json")));
        using JsonDocument expected = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(oracleRoot, "expected.json")));
        JsonElement[] caseElements = [.. cases.RootElement.EnumerateArray()];
        JsonElement[] expectedElements = [.. expected.RootElement.EnumerateArray()];
        Assert.HasCount(caseElements.Length, expectedElements);
        Assert.IsGreaterThan(100, caseElements.Length);

        var failures = new ConcurrentBag<string>();
        await Parallel.ForEachAsync(
            Enumerable.Range(0, caseElements.Length),
            new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount / 2), CancellationToken = TestContext.CancellationToken },
            async (index, cancellationToken) =>
            {
                JsonElement testCase = caseElements[index];
                JsonElement oracle = expectedElements[index];
                string name = testCase.GetProperty("Name").GetString()!;
                Assert.AreEqual(name, oracle.GetProperty("Name").GetString());
                string[] arguments = [.. testCase.GetProperty("Args").EnumerateArray().Select(static argument => argument.GetString()!)];
                string? standardInput = testCase.TryGetProperty("Stdin", out JsonElement stdin) ? stdin.GetString() : null;
                bool git = testCase.TryGetProperty("Git", out JsonElement gitElement) && gitElement.GetBoolean();
                string root = await CreateWorkingCopyAsync(inputsRoot, git, cancellationToken).ConfigureAwait(false);
                try
                {
                    (int exitCode, string stdout, string stderr) = await RunPicketAsync(root, arguments, standardInput, cancellationToken).ConfigureAwait(false);
                    stdout = Normalize(stdout, root);
                    stderr = Normalize(stderr, root);
                    int expectedExitCode = oracle.GetProperty("ExitCode").GetInt32();
                    string expectedStdout = oracle.GetProperty("Stdout").GetString()!;
                    string expectedStderr = oracle.GetProperty("Stderr").GetString()!;
                    if (exitCode != expectedExitCode
                        || !string.Equals(stdout, expectedStdout, StringComparison.Ordinal)
                        || !string.Equals(stderr, expectedStderr, StringComparison.Ordinal))
                    {
                        failures.Add(string.Concat(
                            name,
                            $"\n  exit: expected {expectedExitCode}, actual {exitCode}",
                            "\n  stdout expected: ",
                            JsonSerializer.Serialize(expectedStdout),
                            "\n  stdout actual:   ",
                            JsonSerializer.Serialize(stdout),
                            "\n  stderr expected: ",
                            JsonSerializer.Serialize(expectedStderr),
                            "\n  stderr actual:   ",
                            JsonSerializer.Serialize(stderr)));
                    }
                }
                finally
                {
                    Directory.Delete(root, recursive: true);
                }
            }).ConfigureAwait(false);

        Assert.IsEmpty(failures, string.Join("\n\n", failures.Take(10)));
    }

    // Only cases that scan Git history get a repository: dir scans .git, and its size depends on the Git version.
    private static async Task<string> CreateWorkingCopyAsync(string inputsRoot, bool git, CancellationToken cancellationToken)
    {
        string root = Path.Combine(Path.GetTempPath(), "picket-cli-errors-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        foreach (string file in Directory.GetFiles(inputsRoot))
        {
            File.Copy(file, Path.Combine(root, Path.GetFileName(file)));
        }

        if (!git)
        {
            return root;
        }

        await RunGitAsync(root, cancellationToken, "init", "--quiet", "--initial-branch=main").ConfigureAwait(false);
        await RunGitAsync(root, cancellationToken, "add", "--all").ConfigureAwait(false);
        await RunGitAsync(root, cancellationToken, "commit", "--quiet", "--no-gpg-sign", "--message", "fixture").ConfigureAwait(false);
        return root;
    }

    private static async Task RunGitAsync(string root, CancellationToken cancellationToken, params string[] arguments)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo("git")
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            WorkingDirectory = root,
        };
        foreach (string argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }

        // The capture script commits with the same identity and date, so commit hashes match.
        process.StartInfo.Environment["GIT_AUTHOR_NAME"] = "Fixture Author";
        process.StartInfo.Environment["GIT_AUTHOR_EMAIL"] = "fixture@example.invalid";
        process.StartInfo.Environment["GIT_AUTHOR_DATE"] = "2024-01-02T03:04:05Z";
        process.StartInfo.Environment["GIT_COMMITTER_NAME"] = "Fixture Author";
        process.StartInfo.Environment["GIT_COMMITTER_EMAIL"] = "fixture@example.invalid";
        process.StartInfo.Environment["GIT_COMMITTER_DATE"] = "2024-01-02T03:04:05Z";
        process.StartInfo.Environment["GIT_CONFIG_GLOBAL"] = "/dev/null";
        process.StartInfo.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        process.Start();
        Task<string> stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        _ = await process.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        Assert.AreEqual(0, process.ExitCode, await stderr.ConfigureAwait(false));
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunPicketAsync(
        string root,
        string[] arguments,
        string? standardInput,
        CancellationToken cancellationToken)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo(CliExecutablePath.Resolve(GetRepositoryRoot(), GetBuildConfiguration()))
        {
            RedirectStandardError = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            WorkingDirectory = root,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (string argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }

        process.StartInfo.Environment.Remove("GITLEAKS_CONFIG");
        process.StartInfo.Environment.Remove("GITLEAKS_CONFIG_TOML");
        process.StartInfo.Environment.Remove("PICKET_CONFIG");
        process.StartInfo.Environment.Remove("PICKET_CONFIG_TOML");
        process.StartInfo.Environment["GIT_CONFIG_GLOBAL"] = "/dev/null";
        process.StartInfo.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        process.Start();
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        try
        {
            await process.StandardInput.WriteAsync(standardInput ?? string.Empty).ConfigureAwait(false);
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // Cases that fail on their arguments exit before reading standard input, as Gitleaks does, which closes
            // the pipe under the write.
        }

        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return (process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
    }

    private static string Normalize(string text, string root)
    {
        // The same rules scripts/Capture-GitleaksCliErrorOracle.cs applies to Gitleaks' output.
        text = text.Replace(root, "<root>", StringComparison.Ordinal);
        int panic = text.StartsWith("panic: ", StringComparison.Ordinal) ? 0 : text.IndexOf("\npanic: ", StringComparison.Ordinal);
        int goroutine = panic < 0 ? -1 : text.IndexOf(GoroutineLine, panic, StringComparison.Ordinal);
        if (goroutine >= 0)
        {
            text = text[..(goroutine + GoroutineLine.Length)];
        }

        text = ClockTime().Replace(text, "<time>");
        return ScanDuration().Replace(text, ") in <duration>");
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

    [GeneratedRegex("[0-9]{1,2}:[0-9]{2}[AP]M")]
    private static partial Regex ClockTime();

    [GeneratedRegex("\\) in [0-9][^\\u001b\\s]*")]
    private static partial Regex ScanDuration();
}
