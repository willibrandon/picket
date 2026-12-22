using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using Picket.Sources;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;

namespace Picket;

internal static partial class Program
{
    static GitleaksIgnore LoadGitleaksIgnore(string gitleaksIgnorePath, string source)
    {
        return GitleaksIgnore.LoadExisting([
            gitleaksIgnorePath,
            Path.Combine(gitleaksIgnorePath, ".gitleaksignore"),
            Path.Combine(source, ".gitleaksignore"),
        ]);
    }

    /// <summary>
    /// Loads the <c>.gitleaksignore</c> files of a strict scan as Gitleaks' <c>Detector</c> does: the
    /// <c>--gitleaks-ignore-path</c> file, then <c>.gitleaksignore</c> in that directory and in the source, each when it
    /// is a file, with Gitleaks' debug line for each file and warning for each invalid entry (cmd/root.go).
    /// </summary>
    static GitleaksIgnore LoadStrictGitleaksIgnore(string gitleaksIgnorePath, string source, CompatibilityConsoleOptions consoleOptions)
    {
        var fingerprints = new HashSet<string>(StringComparer.Ordinal);
        string[] paths =
        [
            gitleaksIgnorePath,
            GoStringsFilepath.Join(gitleaksIgnorePath, ".gitleaksignore"),
            GoStringsFilepath.Join(source, ".gitleaksignore"),
        ];
        foreach (string path in paths)
        {
            if (path.Length == 0 || !File.Exists(path))
            {
                continue;
            }

            CompatibilityConsoleWriter.WriteDebug(consoleOptions, "found .gitleaksignore file", ("path", path));
            byte[] content;
            try
            {
                content = File.ReadAllBytes(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            GitleaksIgnore.AddGitleaksEntries(
                fingerprints,
                content,
                entry => CompatibilityConsoleWriter.WriteWarning(consoleOptions, "Invalid .gitleaksignore entry", ("fingerprint", entry)));
        }

        return fingerprints.Count == 0 ? GitleaksIgnore.Empty : new GitleaksIgnore(fingerprints);
    }

    /// <summary>
    /// Drops findings that a <c>.gitleaksignore</c> entry or the baseline covers, writing Gitleaks' debug line for each
    /// as <c>AddFinding</c> does (detect/detect.go). The line names the secret as reported, so it is redacted with
    /// <c>--redact</c>.
    /// </summary>
    static IReadOnlyList<Finding> FilterGitleaksFindings(
        IReadOnlyList<Finding> findings,
        GitleaksIgnore gitleaksIgnore,
        GitleaksBaseline baseline,
        int redactionPercent,
        GitleaksLog? log)
    {
        if (log is not { IsDebugEnabled: true })
        {
            return baseline.Filter(gitleaksIgnore.Filter(findings), redactionPercent);
        }

        var kept = new List<Finding>(findings.Count);
        foreach (Finding finding in findings)
        {
            string secret = redactionPercent > 0
                ? GitleaksFindingRedactor.Redact(finding, redactionPercent).Secret
                : finding.Secret;
            if (gitleaksIgnore.TryGetIgnoringFingerprint(finding, out string fingerprint, out bool isGlobal))
            {
                log.Debug(
                    isGlobal ? "skipping finding: global fingerprint" : "skipping finding: fingerprint",
                    ("finding", secret),
                    ("fingerprint", fingerprint));
                continue;
            }

            if (!baseline.IsNew(finding, redactionPercent))
            {
                log.Debug("skipping finding: baseline", ("finding", secret), ("fingerprint", finding.Fingerprint));
                continue;
            }

            kept.Add(finding);
        }

        return kept;
    }

    static bool TryLoadPicketIgnore(
        string root,
        IReadOnlyList<string> nativeIgnorePaths,
        bool respectNativeIgnoreFiles,
        [NotNullWhen(true)] out PicketIgnore? picketIgnore)
    {
        if (!respectNativeIgnoreFiles)
        {
            picketIgnore = PicketIgnore.Empty;
            return true;
        }

        if (!TryValidateNativeIgnoreFilePaths(nativeIgnorePaths))
        {
            picketIgnore = null;
            return false;
        }

        try
        {
            picketIgnore = PicketIgnore.LoadExisting(root, nativeIgnorePaths);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(ex.Message);
            picketIgnore = null;
            return false;
        }
    }

    static bool TryLoadPicketIgnore(
        IReadOnlyList<string> nativeIgnorePaths,
        bool respectNativeIgnoreFiles,
        [NotNullWhen(true)] out PicketIgnore? picketIgnore)
    {
        if (!respectNativeIgnoreFiles)
        {
            picketIgnore = PicketIgnore.Empty;
            return true;
        }

        if (!TryValidateNativeIgnoreFilePaths(nativeIgnorePaths))
        {
            picketIgnore = null;
            return false;
        }

        try
        {
            picketIgnore = PicketIgnore.LoadExisting(nativeIgnorePaths);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(ex.Message);
            picketIgnore = null;
            return false;
        }
    }

    static List<Finding> FilterNativeIgnoredFindings(IReadOnlyList<Finding> findings, PicketIgnore picketIgnore)
    {
        var filteredFindings = new List<Finding>(findings.Count);
        for (int i = 0; i < findings.Count; i++)
        {
            Finding finding = findings[i];
            string fingerprint = StableFindingFingerprint.Create(finding);
            if (!picketIgnore.IsFindingFingerprintIgnored(fingerprint))
            {
                filteredFindings.Add(finding);
            }
        }

        return filteredFindings;
    }

    static bool TryValidateNativeIgnoreFilePaths(IReadOnlyList<string> nativeIgnorePaths)
    {
        for (int i = 0; i < nativeIgnorePaths.Count; i++)
        {
            string path = nativeIgnorePaths[i];
            try
            {
                FileAttributes attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.Directory) != 0)
                {
                    Console.Error.WriteLine($"invalid --ignore-path: path is a directory: {path}");
                    return false;
                }
            }
            catch (FileNotFoundException)
            {
                Console.Error.WriteLine($"invalid --ignore-path: file does not exist: {path}");
                return false;
            }
            catch (DirectoryNotFoundException)
            {
                Console.Error.WriteLine($"invalid --ignore-path: file does not exist: {path}");
                return false;
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"invalid --ignore-path '{path}': {ex.Message}");
                return false;
            }
        }

        return true;
    }

    static void WritePicketIgnoreStaleWarnings(PicketIgnore picketIgnore)
    {
        List<string> unmatchedContentHashEntries = picketIgnore.GetUnmatchedContentHashEntries();
        for (int i = 0; i < unmatchedContentHashEntries.Count; i++)
        {
            Console.Error.WriteLine($"warning: stale .picketignore content-hash ignore did not match any scanned file: {unmatchedContentHashEntries[i]}");
        }
    }

    static List<string?> CreateControlFileDisplayPaths(
        string root,
        string? reportPath,
        List<string> reportPaths,
        bool preserveSourcePath = false)
    {
        var displayPaths = new List<string?>();
        if (reportPaths.Count == 0)
        {
            displayPaths.Add(CreateControlFileDisplayPath(root, reportPath, preserveSourcePath));
            return displayPaths;
        }

        for (int i = 0; i < reportPaths.Count; i++)
        {
            displayPaths.Add(CreateControlFileDisplayPath(root, reportPaths[i], preserveSourcePath));
        }

        return displayPaths;
    }

    static string? CreateControlFileDisplayPath(
        string root,
        string? path,
        bool preserveSourcePath = false)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(root))
        {
            return null;
        }

        string relativePath = Path.GetRelativePath(Path.GetFullPath(root), Path.GetFullPath(path));
        if (relativePath.Equals(".", StringComparison.Ordinal)
            || relativePath.StartsWith("..", StringComparison.Ordinal)
            || Path.IsPathRooted(relativePath))
        {
            return null;
        }

        string displayPath = preserveSourcePath
            ? Path.IsPathFullyQualified(root)
                ? Path.GetFullPath(path)
                : Path.GetRelativePath(Environment.CurrentDirectory, Path.GetFullPath(path))
            : relativePath;
        return displayPath.Replace(Path.DirectorySeparatorChar, '/').Replace(Path.AltDirectorySeparatorChar, '/');
    }

    static bool IsNativeIgnoreFile(SourceFile file)
    {
        string fileName = Path.GetFileName(file.DisplayPath);
        return fileName.Equals(".picketignore", StringComparison.Ordinal)
            || fileName.Equals(".gitignore", StringComparison.Ordinal)
            || fileName.Equals(".ignore", StringComparison.Ordinal)
            || fileName.Equals(".rgignore", StringComparison.Ordinal)
            || fileName.Equals(".scoutignore", StringComparison.Ordinal)
            || file.DisplayPath.Equals(".git/info/exclude", StringComparison.Ordinal);
    }

    /// <summary>
    /// Returns the paths a strict scan skips as its config and baseline: the <c>--config</c> value as given, or
    /// <c>{source}/.gitleaks.toml</c> even when the config came from the environment, and the baseline path relative to
    /// the source (cmd/root.go <c>Detector</c>, detect/baseline.go <c>AddBaseline</c>).
    /// </summary>
    /// <remarks>
    /// <c>DetectContext</c> compares each fragment's path with these strings as they are, so a spelling such as
    /// <c>./config.toml</c> skips nothing. A baseline that failed to load is not skipped, because <c>AddBaseline</c>
    /// returns before it records the path.
    /// </remarks>
    static string?[] GetGitleaksControlPaths(string? configPath, string source, string? baselinePath, GitleaksBaseline? baseline)
    {
        string config = string.IsNullOrEmpty(configPath) ? GoStringsFilepath.Join(source, ".gitleaks.toml") : configPath;
        string? baselineControlPath = string.IsNullOrEmpty(baselinePath) || baseline is null || ReferenceEquals(baseline, GitleaksBaseline.Empty)
            ? null
            : Path.GetRelativePath(Path.GetFullPath(source), Path.GetFullPath(baselinePath));
        return [config, baselineControlPath];
    }

    /// <summary>
    /// Skips a strict git fragment whose path is the config or baseline, as <c>DetectContext</c> does after it counts
    /// the fragment's bytes.
    /// </summary>
    static bool SkipGitleaksControlFragment(GitPatchFragment fragment, string?[] controlPaths, CompatibilityScanMetrics metrics)
    {
        if (fragment.FilePath.Length == 0
            || (!fragment.FilePath.Equals(controlPaths[0], StringComparison.Ordinal)
                && !fragment.FilePath.Equals(controlPaths[1], StringComparison.Ordinal)))
        {
            return false;
        }

        if (!fragment.IsBinary)
        {
            metrics.AddBytes(fragment.Input.Length);
        }

        s_gitleaksDebugLog?.Trace("skipping file: matches config or baseline path");
        return true;
    }

    static string? ResolveConfigControlPath(string? configPath, string source)
    {
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            return configPath;
        }

        string? environmentPath = Environment.GetEnvironmentVariable(GitleaksConfigEnvironmentVariable);
        if (!string.IsNullOrWhiteSpace(environmentPath))
        {
            return environmentPath;
        }

        string? environmentToml = Environment.GetEnvironmentVariable(GitleaksConfigTomlEnvironmentVariable);
        return string.IsNullOrWhiteSpace(environmentToml) ? Path.Combine(source, ".gitleaks.toml") : null;
    }

    static bool IsControlFile(SourceFile file, params string?[] displayPaths)
    {
        foreach (string? displayPath in displayPaths)
        {
            if (displayPath is not null && file.DisplayPath.Equals(displayPath, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    static bool IsControlDirectoryFile(SourceFile file, string? displayPath)
    {
        if (displayPath is null)
        {
            return false;
        }

        string prefix = displayPath.EndsWith('/') ? displayPath : string.Concat(displayPath, '/');
        return file.DisplayPath.Equals(displayPath, StringComparison.Ordinal)
            || file.DisplayPath.StartsWith(prefix, StringComparison.Ordinal);
    }

    static void WriteReportViewSummary(string reportPath, ReportSummary summary)
    {
        Console.Out.WriteLine($"report: {reportPath}");
        Console.Out.WriteLine($"format: {summary.Format}");
        Console.Out.WriteLine($"findings: {summary.FindingCount}");
        Console.Out.WriteLine($"files: {summary.FileCount}");
        if (summary.Findings.Count == 0)
        {
            return;
        }

        Console.Out.WriteLine();
        Console.Out.WriteLine("findings:");
        int count = Math.Min(summary.Findings.Count, 10);
        for (int i = 0; i < count; i++)
        {
            ReportFindingSummary finding = summary.Findings[i];
            string location = finding.Line == 0 ? finding.Path : $"{finding.Path}:{finding.Line}";
            if (finding.Fingerprint.Length == 0)
            {
                Console.Out.WriteLine($"  {finding.RuleId} {location}");
            }
            else
            {
                Console.Out.WriteLine($"  {finding.RuleId} {location} {finding.Fingerprint}");
            }
        }

        int remaining = summary.Findings.Count - count;
        if (remaining != 0)
        {
            Console.Out.WriteLine($"  ... {remaining} more");
        }
    }

    static void WriteHtmlViewSummary(string reportPath)
    {
        Console.Out.WriteLine($"report: {reportPath}");
        Console.Out.WriteLine("format: html");
        Console.Out.WriteLine("findings: unknown");
        Console.Out.WriteLine("files: unknown");
    }

    static bool TryOpenReport(string reportPath)
    {
        try
        {
            if (!TryValidateOpenReportPath(reportPath, out string? fullPath))
            {
                return false;
            }

            _ = Process.Start(new ProcessStartInfo(fullPath)
            {
                UseShellExecute = true,
            });
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException or Win32Exception)
        {
            Console.Error.WriteLine($"failed to open report: {ex.Message}");
            return false;
        }
    }

    static bool TryValidateOpenReportPath(string reportPath, [NotNullWhen(true)] out string? fullPath)
    {
        fullPath = null;
        try
        {
            fullPath = Path.GetFullPath(reportPath);
            if (!File.Exists(fullPath))
            {
                Console.Error.WriteLine($"refusing to open report: file does not exist: {reportPath}");
                return false;
            }

            FileAttributes attributes = File.GetAttributes(fullPath);
            if ((attributes & FileAttributes.Directory) != 0 || (attributes & FileAttributes.ReparsePoint) != 0)
            {
                Console.Error.WriteLine($"refusing to open report: expected a regular file: {reportPath}");
                return false;
            }

            if (!HasOpenableReportExtension(fullPath))
            {
                Console.Error.WriteLine($"refusing to open report: unsupported report extension: {Path.GetExtension(reportPath)}");
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or PathTooLongException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"refusing to open report: {ex.Message}");
            return false;
        }
    }

    static bool HasOpenableReportExtension(string reportPath)
    {
        string extension = Path.GetExtension(reportPath);
        return extension.Equals(".csv", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".htm", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".html", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".json", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".jsonl", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".sarif", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".toon", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".xml", StringComparison.OrdinalIgnoreCase);
    }
}
