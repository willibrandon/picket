using Picket.Analyze;
using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using Picket.Rules;
using System.Diagnostics.CodeAnalysis;

namespace Picket;

internal static partial class Program
{
    static GitleaksTemplateReportWriter? s_gitleaksTemplateWriter;

    // The rules Gitleaks lists in SARIF reports: every configured rule, even with --enable-rule (cmd/root.go uses
    // cfg.GetOrderedRules(), not the detector's narrowed rules).
    static IReadOnlyList<SecretRule>? s_gitleaksSarifRules;

    /// <summary>
    /// The log a strict scan writes Gitleaks' debug and trace lines to, or <see langword="null" /> when
    /// <c>--log-level</c> hides them. Set when the strict config loads.
    /// </summary>
    static GitleaksLog? s_gitleaksDebugLog;
    static CompatibilityConsoleOptions? s_gitleaksReportConsole;

    static bool TryLoadBaseline(
        string? baselinePath,
        GitleaksBaselineComparisonMode comparisonMode,
        [NotNullWhen(true)] out GitleaksBaseline? baseline,
        CompatibilityConsoleOptions? consoleOptions = null)
    {
        if (string.IsNullOrWhiteSpace(baselinePath))
        {
            baseline = GitleaksBaseline.Empty;
            return true;
        }

        try
        {
            // Strict commands pass their console and read the baseline exactly as Gitleaks does; native commands also
            // skip a UTF-8 byte order mark, which Go's JSON decoder rejects.
            baseline = GitleaksBaseline.Load(baselinePath, comparisonMode, allowByteOrderMark: consoleOptions is null);
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException)
        {
            if (consoleOptions is null)
            {
                Console.Error.WriteLine($"could not load baseline: {ex.Message}");
            }
            else
            {
                // cmd/root.go Detector logs the failure and scans without a baseline.
                CompatibilityConsoleWriter.WriteError(
                    consoleOptions,
                    "Could not load baseline. The path must point of a gitleaks report generated using the default format: " + ex.Message);
            }

            baseline = GitleaksBaseline.Empty;
            return true;
        }
    }

    static bool TryWriteReports(
        IReadOnlyList<Finding> findings,
        IReadOnlyList<SecretRule> rules,
        string? reportPath,
        List<string> reportPaths,
        string? reportFormat,
        string? reportTemplatePath,
        bool nativeReportFormats = false,
        bool scanComplete = true)
    {
        if (!nativeReportFormats || reportPaths.Count <= 1)
        {
            return TryWriteReport(findings, rules, reportPath, reportFormat, reportTemplatePath, nativeReportFormats, scanComplete);
        }

        if (!string.IsNullOrWhiteSpace(reportFormat))
        {
            Console.Error.WriteLine("report format cannot be specified when multiple report paths are specified");
            return false;
        }

        if (!string.IsNullOrWhiteSpace(reportTemplatePath))
        {
            Console.Error.WriteLine("report template cannot be specified when multiple report paths are specified");
            return false;
        }

        bool wroteStdout = false;
        foreach (string path in reportPaths)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Equals("-", StringComparison.Ordinal))
            {
                if (wroteStdout)
                {
                    Console.Error.WriteLine("standard output can be specified only once when multiple report paths are specified");
                    return false;
                }

                wroteStdout = true;
            }

            if (!TryWriteReport(findings, rules, path, reportFormat: null, reportTemplatePath: null, nativeReportFormats, scanComplete))
            {
                return false;
            }
        }

        return true;
    }

    static bool TryWriteAnalysisReports(
        IReadOnlyList<Finding> findings,
        string? reportPath,
        List<string> reportPaths,
        string? reportFormat,
        string? reportTemplatePath,
        IReadOnlyDictionary<string, CredentialAnalysisMetadata>? analysisMetadata)
    {
        if (!string.IsNullOrWhiteSpace(reportTemplatePath))
        {
            Console.Error.WriteLine("report templates are not supported for analyze");
            return false;
        }

        if (reportPaths.Count <= 1)
        {
            return TryWriteAnalysisReport(findings, reportPath, reportFormat, analysisMetadata);
        }

        if (!string.IsNullOrWhiteSpace(reportFormat))
        {
            Console.Error.WriteLine("report format cannot be specified when multiple report paths are specified");
            return false;
        }

        bool wroteStdout = false;
        foreach (string path in reportPaths)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Equals("-", StringComparison.Ordinal))
            {
                if (wroteStdout)
                {
                    Console.Error.WriteLine("standard output can be specified only once when multiple report paths are specified");
                    return false;
                }

                wroteStdout = true;
            }

            if (!TryWriteAnalysisReport(findings, path, reportFormat: null, analysisMetadata))
            {
                return false;
            }
        }

        return true;
    }

    static bool TryWriteAnalysisReport(
        IReadOnlyList<Finding> findings,
        string? reportPath,
        string? reportFormat,
        IReadOnlyDictionary<string, CredentialAnalysisMetadata>? analysisMetadata)
    {
        if (!TryResolveAnalysisReportFormat(reportPath, reportFormat, out string? resolvedReportFormat))
        {
            return false;
        }

        List<CredentialAnalysis> analyses = CredentialAnalyzer.Analyze(findings, analysisMetadata);
        string report = resolvedReportFormat switch
        {
            "json" => CredentialAnalysisReportWriter.WriteJson(analyses),
            "jsonl" => CredentialAnalysisReportWriter.WriteJsonLines(analyses),
            "text" => CredentialAnalysisReportWriter.WriteText(analyses),
            _ => throw new InvalidOperationException($"unsupported analyze report format: {resolvedReportFormat}"),
        };

        return TryWriteTextReport(report, reportPath, announceReportPath: true);
    }

    static bool TryResolveAnalysisReportFormat(string? reportPath, string? reportFormat, [NotNullWhen(true)] out string? resolvedReportFormat)
    {
        if (!string.IsNullOrWhiteSpace(reportFormat))
        {
            resolvedReportFormat = reportFormat.Trim().ToLowerInvariant();
            if (resolvedReportFormat.StartsWith('.'))
            {
                resolvedReportFormat = resolvedReportFormat.Equals(".txt", StringComparison.Ordinal)
                    ? "text"
                    : resolvedReportFormat[1..];
            }

            if (resolvedReportFormat is "json" or "jsonl" or "text")
            {
                return true;
            }

            Console.Error.WriteLine($"unsupported analyze report format: {reportFormat}");
            resolvedReportFormat = null;
            return false;
        }

        resolvedReportFormat = InferAnalysisReportFormat(reportPath);
        return true;
    }

    static string InferAnalysisReportFormat(string? reportPath)
    {
        if (string.IsNullOrWhiteSpace(reportPath) || reportPath.Equals("-", StringComparison.Ordinal))
        {
            return "json";
        }

        string extension = Path.GetExtension(reportPath);
        return extension.ToLowerInvariant() switch
        {
            ".jsonl" => "jsonl",
            ".txt" or ".text" => "text",
            _ => "json",
        };
    }

    /// <summary>
    /// Checks the Gitleaks-compatible report options before a scan starts, as Gitleaks does when it builds its reporter.
    /// </summary>
    /// <remarks>
    /// Gitleaks ignores the report format and template when no report path is set, and otherwise exits with a fatal log
    /// line for a path it cannot create, an unknown format, an unreadable template, or a template with another format
    /// (cmd/root.go Detector).
    /// A template is read and parsed here, before the scan, and the parsed template is used when the report is written.
    /// </remarks>
    static bool TryValidateGitleaksReportOptions(
        CompatibilityConsoleOptions consoleOptions,
        string? reportPath,
        string? reportFormat,
        string? reportTemplatePath)
    {
        if (string.IsNullOrEmpty(reportPath))
        {
            return true;
        }

        if (!reportPath.Equals("-", StringComparison.Ordinal))
        {
            // Gitleaks proves the path is writable by creating the file, then removes it and ignores a removal failure.
            try
            {
                File.Create(reportPath).Dispose();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                CompatibilityConsoleWriter.WriteFatal(
                    consoleOptions,
                    $"Report path is not writable: {reportPath}",
                    ("error", DescribeGoFileError(reportPath, ex, creating: true)));
                return false;
            }

            try
            {
                File.Delete(reportPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The report is written over the path later.
            }
        }

        string format = reportFormat ?? string.Empty;
        if (format.Length == 0)
        {
            string extension = Path.GetExtension(reportPath).ToLowerInvariant();
            format = extension switch
            {
                ".csv" => "csv",
                ".json" => "json",
                ".sarif" => "sarif",
                _ => string.Empty,
            };
            if (format.Length == 0)
            {
                CompatibilityConsoleWriter.WriteFatal(consoleOptions, "Unknown report format: ");
                return false;
            }

            // Detector names the extension it read with %q, as Go's filepath.Ext returns it.
            string goExtension = GitleaksText.Decode(GoStringsFilepath.Ext(GitleaksText.GetBytes(reportPath))).ToLowerInvariant();
            CompatibilityConsoleWriter.WriteDebug(
                consoleOptions,
                string.Concat(
                    "No report format specified, inferred \"",
                    format,
                    "\" from ",
                    GitleaksText.Decode(GoStrconv.Quote(GitleaksText.GetBytes(goExtension)))));
        }

        switch (format.Trim().ToLowerInvariant())
        {
            case "csv" or "json" or "junit" or "sarif":
                break;
            case "template":
                if (!TryReadGitleaksReportTemplate(reportTemplatePath, out byte[]? templateText, out string? error)
                    || !TryParseReportTemplate(templateText, out GitleaksTemplateReportWriter? templateWriter, out error))
                {
                    CompatibilityConsoleWriter.WriteFatal(consoleOptions, "Invalid report template", ("error", error));
                    return false;
                }

                s_gitleaksTemplateWriter = templateWriter;
                s_gitleaksReportConsole = consoleOptions;
                break;
            default:
                CompatibilityConsoleWriter.WriteFatal(consoleOptions, $"unknown report format {format}");
                return false;
        }

        if (!string.IsNullOrEmpty(reportTemplatePath) && !format.Equals("template", StringComparison.Ordinal))
        {
            CompatibilityConsoleWriter.WriteFatal(
                consoleOptions,
                "Report format must be 'template' if --report-template is specified");
            return false;
        }

        return true;
    }

    /// <summary>
    /// Reads a report template and describes a failure with the text Gitleaks' Go runtime would use.
    /// </summary>
    static bool TryReadGitleaksReportTemplate(
        string? reportTemplatePath,
        [NotNullWhen(true)] out byte[]? templateText,
        [NotNullWhen(false)] out string? error)
    {
        templateText = null;
        if (string.IsNullOrEmpty(reportTemplatePath))
        {
            error = "template path cannot be empty";
            return false;
        }

        try
        {
            // Gitleaks reads the raw bytes with os.ReadFile; text/template parses them without decoding.
            templateText = File.ReadAllBytes(reportTemplatePath);
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = string.Concat("error reading file: ", DescribeGoFileError(reportTemplatePath, ex));
            return false;
        }
    }

    /// <summary>
    /// Parses a report template, describing a failure as Gitleaks' <c>NewTemplateReporter</c> does.
    /// </summary>
    static bool TryParseReportTemplate(
        byte[] templateText,
        [NotNullWhen(true)] out GitleaksTemplateReportWriter? writer,
        [NotNullWhen(false)] out string? error)
    {
        if (GitleaksTemplateReportWriter.TryCreate(templateText, out writer, out string? parseError))
        {
            error = null;
            return true;
        }

        error = string.Concat("error parsing file: ", parseError);
        return false;
    }

    /// <summary>
    /// Executes a report template and writes what it produced, as Gitleaks' <c>TemplateReporter.Write</c> does:
    /// output written before an execution error stays in the report, and the error ends the run with a fatal log line.
    /// </summary>
    static bool TryWriteTemplateReport(
        IReadOnlyList<Finding> findings,
        string? reportPath,
        string? reportTemplatePath,
        bool nativeReportFormats)
    {
        GitleaksTemplateReportWriter? writer = nativeReportFormats ? null : s_gitleaksTemplateWriter;
        if (writer is null)
        {
            if (!TryReadGitleaksReportTemplate(reportTemplatePath, out byte[]? templateText, out string? readError)
                || !TryParseReportTemplate(templateText, out writer, out readError))
            {
                Console.Error.WriteLine($"invalid report template: {readError}");
                return false;
            }
        }

        GitleaksTemplateResult result = writer.Execute(findings);
        if (!TryWriteTextReport(
            result.Output,
            reportPath,
            announceReportPath: nativeReportFormats && result.Error is null,
            nativeReportPath: nativeReportFormats))
        {
            return false;
        }

        if (result.Error is null)
        {
            return true;
        }

        if (result.IsFatal)
        {
            // Go cannot recover a fatal runtime error; the process prints the fatal error and exits with status 2.
            throw GoRuntimeExitException.Fatal(result.Error);
        }

        if (!nativeReportFormats && s_gitleaksReportConsole is { } consoleOptions)
        {
            CompatibilityConsoleWriter.WriteFatal(consoleOptions, "failed to write report", ("error", result.Error));
        }
        else
        {
            Console.Error.WriteLine($"failed to write report: {result.Error}");
        }

        return false;
    }

    static string DescribeGoFileError(string path, Exception exception, bool creating = false)
    {
        return GoFileErrorText.Describe(path, exception, creating);
    }

    static bool TryWriteReport(
        IReadOnlyList<Finding> findings,
        IReadOnlyList<SecretRule> rules,
        string? reportPath,
        string? reportFormat,
        string? reportTemplatePath,
        bool nativeReportFormats = false,
        bool scanComplete = true)
    {
        // Gitleaks builds no reporter without a report path, so it never reads the format or template.
        if (!nativeReportFormats && string.IsNullOrEmpty(reportPath))
        {
            return true;
        }

        if (!TryResolveReportFormat(reportPath, reportFormat, reportTemplatePath, nativeReportFormats, out string? resolvedReportFormat))
        {
            return false;
        }

        if (resolvedReportFormat.Equals("template", StringComparison.Ordinal))
        {
            return TryWriteTemplateReport(findings, reportPath, reportTemplatePath, nativeReportFormats);
        }

        string report;
        try
        {
            report = resolvedReportFormat switch
            {
                "csv" => nativeReportFormats ? PicketCsvReportWriter.Write(findings, rules) : GitleaksCsvReportWriter.Write(findings),
                "gitlab" => PicketGitLabCodeQualityReportWriter.Write(findings),
                "html" => PicketHtmlReportWriter.Write(findings, rules),
                "junit" => nativeReportFormats ? PicketJunitReportWriter.Write(findings, rules) : GitleaksJunitReportWriter.Write(findings),
                "json" => nativeReportFormats ? PicketJsonReportWriter.Write(findings, rules, scanComplete) : GitleaksJsonReportWriter.Write(findings),
                "jsonl" => PicketJsonlReportWriter.Write(findings, rules),
                "sarif" => nativeReportFormats ? PicketSarifReportWriter.Write(findings, rules, scanComplete) : GitleaksSarifReportWriter.Write(findings, s_gitleaksSarifRules ?? rules),
                "toon" => PicketToonReportWriter.Write(findings, rules),
                _ => throw new InvalidOperationException($"unsupported report format: {resolvedReportFormat}"),
            };
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"failed to write report: {ex.Message}");
            return false;
        }

        return TryWriteTextReport(report, reportPath, announceReportPath: nativeReportFormats, nativeReportPath: nativeReportFormats);
    }

    static bool TryWriteTextReport(string report, string? reportPath, bool announceReportPath = false, bool nativeReportPath = true)
    {
        // Gitleaks writes to stdout only for "-" and treats any other path, even one of spaces, as a file name
        // (cmd/root.go); native commands also send a blank path to stdout.
        if (string.IsNullOrEmpty(reportPath)
            || reportPath.Equals("-", StringComparison.Ordinal)
            || (nativeReportPath && string.IsNullOrWhiteSpace(reportPath)))
        {
            try
            {
                StandardOutputText.Write(report);
                return true;
            }
            catch (IOException ex)
            {
                Console.Error.WriteLine($"failed to write report: {ex.Message}");
                return false;
            }
        }

        try
        {
            if (announceReportPath && !TryCreateReportDirectory(reportPath))
            {
                return false;
            }

            File.WriteAllBytes(reportPath, GitleaksText.GetBytes(report));
            if (announceReportPath)
            {
                Console.Error.WriteLine($"report written: {reportPath}");
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"failed to write report: {ex.Message}");
            return false;
        }
    }

    static bool TryCreateReportDirectory(string reportPath)
    {
        string? directory = Path.GetDirectoryName(Path.GetFullPath(reportPath));
        if (string.IsNullOrEmpty(directory) || Directory.Exists(directory))
        {
            return true;
        }

        try
        {
            Directory.CreateDirectory(directory);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"failed to create report directory: {ex.Message}");
            return false;
        }
    }

    static bool TryResolveReportFormat(
        string? reportPath,
        string? reportFormat,
        string? reportTemplatePath,
        bool nativeReportFormats,
        [NotNullWhen(true)] out string? resolvedReportFormat)
    {
        if (!string.IsNullOrWhiteSpace(reportTemplatePath) && string.IsNullOrWhiteSpace(reportFormat))
        {
            Console.Error.WriteLine("report format must be 'template' if --report-template is specified");
            resolvedReportFormat = null;
            return false;
        }

        if (!string.IsNullOrWhiteSpace(reportFormat))
        {
            if (!TryNormalizeReportFormat(reportFormat, nativeReportFormats, out resolvedReportFormat))
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(reportTemplatePath)
                && !resolvedReportFormat.Equals("template", StringComparison.Ordinal))
            {
                Console.Error.WriteLine("report format must be 'template' if --report-template is specified");
                resolvedReportFormat = null;
                return false;
            }

            return true;
        }

        if (string.IsNullOrWhiteSpace(reportPath) || reportPath.Equals("-", StringComparison.Ordinal))
        {
            resolvedReportFormat = "json";
            return true;
        }

        string extension = Path.GetExtension(reportPath);
        if (nativeReportFormats && IsGitLabCodeQualityReportPath(reportPath))
        {
            resolvedReportFormat = "gitlab";
            return true;
        }

        if (extension.Equals(".csv", StringComparison.OrdinalIgnoreCase))
        {
            resolvedReportFormat = "csv";
            return true;
        }

        if (nativeReportFormats && (extension.Equals(".html", StringComparison.OrdinalIgnoreCase) || extension.Equals(".htm", StringComparison.OrdinalIgnoreCase)))
        {
            resolvedReportFormat = "html";
            return true;
        }

        if (nativeReportFormats && IsJunitReportPath(reportPath))
        {
            resolvedReportFormat = "junit";
            return true;
        }

        if (extension.Equals(".json", StringComparison.OrdinalIgnoreCase))
        {
            resolvedReportFormat = "json";
            return true;
        }

        if (nativeReportFormats && extension.Equals(".jsonl", StringComparison.OrdinalIgnoreCase))
        {
            resolvedReportFormat = "jsonl";
            return true;
        }

        if (extension.Equals(".sarif", StringComparison.OrdinalIgnoreCase))
        {
            resolvedReportFormat = "sarif";
            return true;
        }

        if (nativeReportFormats && extension.Equals(".toon", StringComparison.OrdinalIgnoreCase))
        {
            resolvedReportFormat = "toon";
            return true;
        }

        Console.Error.WriteLine($"unknown report format for report path: {reportPath}");
        resolvedReportFormat = null;
        return false;
    }

    static bool TryNormalizeReportFormat(string reportFormat, bool nativeReportFormats, [NotNullWhen(true)] out string? resolvedReportFormat)
    {
        string normalizedReportFormat = reportFormat.Trim().ToLowerInvariant();
        if (nativeReportFormats && normalizedReportFormat.StartsWith('.'))
        {
            if (normalizedReportFormat.Equals(".junit.xml", StringComparison.Ordinal))
            {
                normalizedReportFormat = "junit";
            }
            else if (normalizedReportFormat.Equals(".htm", StringComparison.Ordinal))
            {
                normalizedReportFormat = "html";
            }
            else
            {
                normalizedReportFormat = normalizedReportFormat[1..];
            }
        }

        if (nativeReportFormats && IsGitLabCodeQualityReportFormat(normalizedReportFormat))
        {
            resolvedReportFormat = "gitlab";
            return true;
        }

        if (normalizedReportFormat is "csv" or "json" or "junit" or "sarif" or "template"
            || (nativeReportFormats && normalizedReportFormat.Equals("html", StringComparison.Ordinal))
            || (nativeReportFormats && normalizedReportFormat.Equals("jsonl", StringComparison.Ordinal))
            || (nativeReportFormats && normalizedReportFormat.Equals("toon", StringComparison.Ordinal)))
        {
            resolvedReportFormat = normalizedReportFormat;
            return true;
        }

        Console.Error.WriteLine($"unsupported report format: {reportFormat}");
        resolvedReportFormat = null;
        return false;
    }

    static bool IsGitLabCodeQualityReportFormat(string reportFormat)
    {
        return reportFormat is "gitlab" or "gitlab-code-quality" or "codequality" or "code-quality" or "gl-code-quality";
    }

    static bool IsGitLabCodeQualityReportPath(string reportPath)
    {
        string fileName = Path.GetFileName(reportPath);
        return fileName.Equals("gl-code-quality-report.json", StringComparison.OrdinalIgnoreCase)
            || fileName.EndsWith(".gitlab-code-quality.json", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsJunitReportPath(string reportPath)
    {
        string fileName = Path.GetFileName(reportPath);
        return fileName.EndsWith(".junit.xml", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsHtmlReportPath(string reportPath)
    {
        string extension = Path.GetExtension(reportPath);
        return extension.Equals(".html", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".htm", StringComparison.OrdinalIgnoreCase);
    }
}
