#!/usr/bin/env -S dotnet --
#:property TargetFramework=net10.0
#:property PackAsTool=false
#:include ScriptSupport.cs

using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

try
{
    return CaptureGitleaksCliErrorOracleApp.Run(args);
}
catch (Exception ex) when (ex is ArgumentException or DirectoryNotFoundException or FileNotFoundException or InvalidDataException or InvalidOperationException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}

/// <summary>
/// Captures the pinned Gitleaks binary's stdout, stderr, and exit code for the command-line and config error cases in
/// <c>tests/fixtures/oracles/cli-errors/cases.json</c>.
/// </summary>
/// <remarks>
/// Each case runs in a fresh copy of <c>tests/fixtures/oracle-inputs/cli-errors</c>. A case marked <c>Git</c> runs in a
/// copy committed as a Git repository with a fixed author and date. Output is normalized as <c>GitleaksCliErrorOracleTests</c> normalizes Picket's output: the
/// copy's path becomes <c>&lt;root&gt;</c>, clock times become <c>&lt;time&gt;</c>, scan durations become
/// <c>&lt;duration&gt;</c>, Go panic output stops after its <c>goroutine 1 [running]:</c> line, and the program name in
/// Cobra usage lines and the banner becomes <c>picket</c>.
/// </remarks>
internal static partial class CaptureGitleaksCliErrorOracleApp
{
    /// <summary>
    /// Runs the capture.
    /// </summary>
    /// <param name="args">The command-line arguments.</param>
    /// <returns>The process exit code.</returns>
    internal static int Run(string[] args)
    {
        (Dictionary<string, List<string>> values, HashSet<string> _) = ScriptSupport.ParseArguments(
            args,
            ["GitleaksPath", "Cases", "Inputs", "Output"],
            [],
            []);
        string repositoryRoot = ScriptSupport.FindRepositoryRoot();
        string gitleaksPath = ScriptSupport.ResolveCommandPath(ScriptSupport.GetString(values, "GitleaksPath"), "Gitleaks binary");
        string casesPath = ScriptSupport.GetString(
            values,
            "Cases",
            Path.Combine(repositoryRoot, "tests", "fixtures", "oracles", "cli-errors", "cases.json"));
        string inputsPath = ScriptSupport.ResolveExistingDirectory(
            ScriptSupport.GetString(values, "Inputs", Path.Combine(repositoryRoot, "tests", "fixtures", "oracle-inputs", "cli-errors")),
            "inputs directory");
        string outputPath = ScriptSupport.GetString(
            values,
            "Output",
            Path.Combine(repositoryRoot, "tests", "fixtures", "oracles", "cli-errors", "expected.json"));

        JsonArray cases = JsonNode.Parse(File.ReadAllText(casesPath))?.AsArray()
            ?? throw new InvalidDataException($"'{casesPath}' does not hold a JSON array.");
        var results = new JsonArray();
        foreach (JsonNode? testCase in cases)
        {
            string name = ScriptSupport.GetString(testCase, "Name");
            string[] arguments = [.. testCase!["Args"]!.AsArray().Select(static argument => argument!.GetValue<string>())];
            string? standardInput = testCase["Stdin"]?.GetValue<string>();
            string root = CreateWorkingCopy(inputsPath, testCase["Git"]?.GetValue<bool>() == true);
            try
            {
                (int exitCode, string stdout, string stderr) = RunGitleaks(gitleaksPath, root, arguments, standardInput);
                ScriptSupport.AddNode(results, new JsonObject
                {
                    ["Name"] = name,
                    ["ExitCode"] = exitCode,
                    ["Stdout"] = Normalize(stdout, root),
                    ["Stderr"] = Normalize(stderr, root),
                });
            }
            finally
            {
                Directory.Delete(root, recursive: true);
            }
        }

        ScriptSupport.WriteJsonFile(outputPath, results);
        Console.WriteLine($"Captured {results.Count} cases in '{outputPath}'.");
        return 0;
    }

    /// <summary>
    /// Copies the inputs into a new temporary directory and, for cases that scan Git history, commits them as a Git
    /// repository. Other cases get no <c>.git</c> directory, because <c>dir</c> scans it and its size depends on the
    /// installed Git version.
    /// </summary>
    /// <param name="inputsPath">The fixture inputs directory.</param>
    /// <param name="git">Whether the case scans Git history.</param>
    /// <returns>The working copy's path.</returns>
    private static string CreateWorkingCopy(string inputsPath, bool git)
    {
        string root = Path.Combine(Path.GetTempPath(), "picket-cli-errors-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        foreach (string file in Directory.GetFiles(inputsPath))
        {
            File.Copy(file, Path.Combine(root, Path.GetFileName(file)));
        }

        if (!git)
        {
            return root;
        }

        RunGit(root, "init", "--quiet", "--initial-branch=main");
        RunGit(root, "add", "--all");
        RunGit(root, "commit", "--quiet", "--no-gpg-sign", "--message", "fixture");
        return root;
    }

    /// <summary>
    /// Runs Git in a working copy with the fixed fixture author and date.
    /// </summary>
    /// <param name="root">The working copy.</param>
    /// <param name="arguments">The Git arguments.</param>
    private static void RunGit(string root, params string[] arguments)
    {
        var startInfo = new ProcessStartInfo("git")
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            WorkingDirectory = root,
        };
        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        startInfo.Environment["GIT_AUTHOR_NAME"] = "Fixture Author";
        startInfo.Environment["GIT_AUTHOR_EMAIL"] = "fixture@example.invalid";
        startInfo.Environment["GIT_AUTHOR_DATE"] = "2024-01-02T03:04:05Z";
        startInfo.Environment["GIT_COMMITTER_NAME"] = "Fixture Author";
        startInfo.Environment["GIT_COMMITTER_EMAIL"] = "fixture@example.invalid";
        startInfo.Environment["GIT_COMMITTER_DATE"] = "2024-01-02T03:04:05Z";
        startInfo.Environment["GIT_CONFIG_GLOBAL"] = "/dev/null";
        startInfo.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("Failed to start git.");
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException($"git {string.Join(' ', arguments)} failed: {process.StandardError.ReadToEnd()}");
        }
    }

    /// <summary>
    /// Runs Gitleaks in a working copy without Gitleaks config environment variables.
    /// </summary>
    /// <param name="gitleaksPath">The Gitleaks executable.</param>
    /// <param name="root">The working copy.</param>
    /// <param name="arguments">The Gitleaks arguments.</param>
    /// <param name="standardInput">The standard input text, or <see langword="null"/> for none.</param>
    /// <returns>The exit code, standard output, and standard error.</returns>
    private static (int ExitCode, string Stdout, string Stderr) RunGitleaks(
        string gitleaksPath,
        string root,
        string[] arguments,
        string? standardInput)
    {
        var startInfo = new ProcessStartInfo(gitleaksPath)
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
            startInfo.ArgumentList.Add(argument);
        }

        startInfo.Environment.Remove("GITLEAKS_CONFIG");
        startInfo.Environment.Remove("GITLEAKS_CONFIG_TOML");
        startInfo.Environment["GIT_CONFIG_GLOBAL"] = "/dev/null";
        startInfo.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException($"Failed to start '{gitleaksPath}'.");
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        process.StandardInput.Write(standardInput ?? string.Empty);
        process.StandardInput.Close();
        process.WaitForExit();
        return (process.ExitCode, stdoutTask.GetAwaiter().GetResult(), stderrTask.GetAwaiter().GetResult());
    }

    /// <summary>
    /// Normalizes the working copy path, clock times, durations, panic stack frames, and program name.
    /// </summary>
    /// <param name="text">The captured output.</param>
    /// <param name="root">The working copy.</param>
    /// <returns>The normalized output.</returns>
    private static string Normalize(string text, string root)
    {
        text = text.Replace(root, "<root>", StringComparison.Ordinal);
        int panic = text.StartsWith("panic: ", StringComparison.Ordinal) ? 0 : text.IndexOf("\npanic: ", StringComparison.Ordinal);
        int goroutine = panic < 0 ? -1 : text.IndexOf("\ngoroutine 1 [running]:\n", panic, StringComparison.Ordinal);
        if (goroutine >= 0)
        {
            // Picket does not print Go's goroutine stack frames.
            text = text[..(goroutine + "\ngoroutine 1 [running]:\n".Length)];
        }

        text = ClockTime().Replace(text, "<time>");
        text = ScanDuration().Replace(text, ") in <duration>");
        text = UsageLine().Replace(text, "  picket $1 ");
        return text.Replace("\u2591    gitleaks", "\u2591    picket", StringComparison.Ordinal);
    }

    /// <summary>
    /// Matches the clock time in a console log line.
    /// </summary>
    /// <returns>The regular expression.</returns>
    [GeneratedRegex("[0-9]{1,2}:[0-9]{2}[AP]M")]
    private static partial Regex ClockTime();

    /// <summary>
    /// Matches the scan duration in the summary line.
    /// </summary>
    /// <returns>The regular expression.</returns>
    [GeneratedRegex("\\) in [0-9][^\\u001b\\s]*")]
    private static partial Regex ScanDuration();

    /// <summary>
    /// Matches the program name in a Cobra usage line.
    /// </summary>
    /// <returns>The regular expression.</returns>
    [GeneratedRegex("(?m)^  gitleaks (dir|git|stdin|detect|protect) ")]
    private static partial Regex UsageLine();
}
