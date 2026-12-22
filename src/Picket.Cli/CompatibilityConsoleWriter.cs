using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Picket;

internal static class CompatibilityConsoleWriter
{
    private const string AnsiBlue = "\u001b[34m";
    private const string AnsiBold = "\u001b[1m";
    private const string AnsiCyan = "\u001b[36m";
    private const string AnsiGray = "\u001b[90m";
    private const string AnsiGreen = "\u001b[32m";
    private const string AnsiMatch = "\u001b[38;2;245;212;69m";
    private const string AnsiRed = "\u001b[31m";
    private const string AnsiReset = "\u001b[0m";
    private const string AnsiSecret = "\u001b[1;3;38;2;240;92;7m";
    private const string AnsiSecretRedirected = "\u001b[1;3;m";
    private const string AnsiWarn = "\u001b[33m";
    private const string ErrorFieldName = "error";
    private const string Banner = """

            ○
            │╲
            │ ○
            ○ ░
            ░    picket


        """;

    internal static void WriteBanner(CompatibilityConsoleOptions options)
    {
        if (!options.NoBanner)
        {
            Console.Error.Write(Banner);
        }
    }

    internal static void WriteGitCommitCount(CompatibilityConsoleOptions options, int commitCount)
    {
        WriteLog(
            options,
            CompatibilityLogLevel.Info,
            $"{commitCount.ToString(CultureInfo.InvariantCulture)} commits scanned.");
        WriteLog(
            options,
            CompatibilityLogLevel.Debug,
            "Note: this number might be smaller than expected due to commits with no additions");
    }

    internal static void WriteSummary(
        CompatibilityConsoleOptions options,
        IReadOnlyList<Finding> findings,
        bool partialScan)
    {
        long totalBytes = options.Metrics.TotalBytes;
        string bytesMessage = $"scanned ~{totalBytes.ToString(CultureInfo.InvariantCulture)} bytes ({FormatBytes(totalBytes)})";
        if (!partialScan)
        {
            WriteLog(
                options,
                CompatibilityLogLevel.Info,
                $"{bytesMessage} in {GitleaksDurationFormatter.Format(Stopwatch.GetElapsedTime(options.StartTimestamp))}");
            WriteLog(
                options,
                findings.Count == 0 ? CompatibilityLogLevel.Info : CompatibilityLogLevel.Warn,
                findings.Count == 0
                    ? "no leaks found"
                    : $"leaks found: {findings.Count.ToString(CultureInfo.InvariantCulture)}");
            return;
        }

        WriteLog(options, CompatibilityLogLevel.Warn, bytesMessage);
        WriteLog(
            options,
            CompatibilityLogLevel.Warn,
            $"partial scan completed in {GitleaksDurationFormatter.Format(Stopwatch.GetElapsedTime(options.StartTimestamp))}");
        WriteLog(
            options,
            CompatibilityLogLevel.Warn,
            findings.Count == 0
                ? "no leaks found in partial scan"
                : $"{findings.Count.ToString(CultureInfo.InvariantCulture)} leaks found in partial scan");
    }

    internal static void WriteUnknownLogLevel(string value)
    {
        WriteColoredLog(CompatibilityLogLevel.Warn, $"unknown log level: {value}");
    }

    internal static void WriteInfo(CompatibilityConsoleOptions options, string message)
    {
        WriteLog(options, CompatibilityLogLevel.Info, message);
    }

    /// <summary>
    /// Writes an info line with zerolog fields, as Gitleaks does.
    /// </summary>
    internal static void WriteInfo(
        CompatibilityConsoleOptions options,
        string message,
        params ReadOnlySpan<(string Name, string Value)> fields)
    {
        WriteLog(options, CompatibilityLogLevel.Info, message, fields);
    }

    internal static void WriteError(CompatibilityConsoleOptions options, string message)
    {
        WriteLog(options, CompatibilityLogLevel.Error, message);
    }

    /// <summary>
    /// Writes an error line with zerolog fields, as Gitleaks does.
    /// </summary>
    internal static void WriteError(
        CompatibilityConsoleOptions options,
        string message,
        params ReadOnlySpan<(string Name, string Value)> fields)
    {
        WriteLog(options, CompatibilityLogLevel.Error, message, fields);
    }

    internal static void WriteWarning(CompatibilityConsoleOptions options, string message)
    {
        WriteLog(options, CompatibilityLogLevel.Warn, message);
    }

    /// <summary>
    /// Writes a warning with zerolog fields, as Gitleaks does.
    /// </summary>
    internal static void WriteWarning(
        CompatibilityConsoleOptions options,
        string message,
        params ReadOnlySpan<(string Name, string Value)> fields)
    {
        WriteLog(options, CompatibilityLogLevel.Warn, message, fields);
    }

    /// <summary>
    /// Writes a debug line with zerolog fields, as Gitleaks does.
    /// </summary>
    internal static void WriteDebug(
        CompatibilityConsoleOptions options,
        string message,
        params ReadOnlySpan<(string Name, string Value)> fields)
    {
        WriteLog(options, CompatibilityLogLevel.Debug, message, fields);
    }

    /// <summary>
    /// Writes a trace line with zerolog fields, as Gitleaks does.
    /// </summary>
    internal static void WriteTrace(
        CompatibilityConsoleOptions options,
        string message,
        params ReadOnlySpan<(string Name, string Value)> fields)
    {
        WriteLog(options, CompatibilityLogLevel.Trace, message, fields);
    }

    /// <summary>
    /// Creates the log that scan components write Gitleaks' lines to.
    /// </summary>
    internal static GitleaksLog CreateLog(CompatibilityConsoleOptions options)
    {
        GitleaksLogLevel minimumLevel = options.LogLevel switch
        {
            CompatibilityLogLevel.Trace => GitleaksLogLevel.Trace,
            CompatibilityLogLevel.Debug => GitleaksLogLevel.Debug,
            CompatibilityLogLevel.Info => GitleaksLogLevel.Info,
            CompatibilityLogLevel.Warn => GitleaksLogLevel.Warn,
            CompatibilityLogLevel.Error => GitleaksLogLevel.Error,
            _ => GitleaksLogLevel.Fatal,
        };
        return new GitleaksLog(minimumLevel, (level, message, fields) => WriteLog(
            options,
            level switch
            {
                GitleaksLogLevel.Trace => CompatibilityLogLevel.Trace,
                GitleaksLogLevel.Debug => CompatibilityLogLevel.Debug,
                GitleaksLogLevel.Info => CompatibilityLogLevel.Info,
                GitleaksLogLevel.Warn => CompatibilityLogLevel.Warn,
                GitleaksLogLevel.Error => CompatibilityLogLevel.Error,
                _ => CompatibilityLogLevel.Fatal,
            },
            message,
            fields))
        {
            SecretRedactor = value => options.LogRedactionPercent > 0
                ? GitleaksFindingRedactor.RedactSecret(value, options.LogRedactionPercent)
                : value,
        };
    }

    /// <summary>
    /// Reports an archive skipped for depth: a warning when archive scanning is enabled, otherwise a trace line
    /// (sources/file.go).
    /// </summary>
    internal static void WriteSkippedArchive(CompatibilityConsoleOptions options, int maxArchiveDepth, string path)
    {
        WriteLog(
            options,
            maxArchiveDepth != 0 ? CompatibilityLogLevel.Warn : CompatibilityLogLevel.Trace,
            "skipping archive: exceeds max archive depth",
            ("max_archive_depth", maxArchiveDepth.ToString(CultureInfo.InvariantCulture)),
            ("path", path));
    }

    /// <summary>
    /// Reports a file skipped because it exceeds <c>--max-target-megabytes</c> (sources/files.go).
    /// </summary>
    internal static void WriteSkippedLargeFile(CompatibilityConsoleOptions options, long maxTargetBytes, string path, long length)
    {
        WriteLog(
            options,
            CompatibilityLogLevel.Warn,
            string.Concat(
                "skipping file: too large max_size=",
                (maxTargetBytes / 1_000_000).ToString(CultureInfo.InvariantCulture),
                "MB, size=",
                (length / 1_000_000).ToString(CultureInfo.InvariantCulture),
                "MB"),
            ("path", path));
    }

    /// <summary>
    /// Writes a fatal error line as Gitleaks does before it exits.
    /// </summary>
    internal static void WriteFatal(
        CompatibilityConsoleOptions options,
        string message,
        params ReadOnlySpan<(string Name, string Value)> fields)
    {
        WriteLog(options, CompatibilityLogLevel.Fatal, message, fields);
    }

    internal static void WriteVerboseFindings(
        CompatibilityConsoleOptions options,
        IReadOnlyList<Finding> findings)
    {
        if (!options.Verbose)
        {
            return;
        }

        for (int i = 0; i < findings.Count; i++)
        {
            using var writer = new StringWriter(CultureInfo.InvariantCulture);
            WriteVerboseFinding(options, findings[i], writer);
            StandardOutputText.Write(writer.ToString());
        }
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes == 0)
        {
            return "0";
        }

        const long Kilobyte = 1_000;
        const long Megabyte = Kilobyte * 1_000;
        const long Gigabyte = Megabyte * 1_000;
        float value = bytes;
        string unit = "bytes";
        if (bytes >= Gigabyte)
        {
            value /= Gigabyte;
            unit = "GB";
        }
        else if (bytes >= Megabyte)
        {
            value /= Megabyte;
            unit = "MB";
        }
        else if (bytes >= Kilobyte)
        {
            value /= Kilobyte;
            unit = "KB";
        }

        // cmd/root.go bytesConvert formats the float32 with %.2f, which rounds its exact binary value: 36925 bytes is
        // 36.92499923... KB and prints as 36.92, where .NET's "0.00" would round the shortest form 36.925 up.
        string formatted = GoStrconv.FormatFloat(value, 'f', 2, 32);
        if (formatted.EndsWith(".00", StringComparison.Ordinal))
        {
            formatted = formatted[..^3];
        }

        return $"{formatted} {unit}";
    }

    private static bool IsEnabled(
        CompatibilityConsoleOptions options,
        CompatibilityLogLevel messageLevel)
    {
        return messageLevel >= options.LogLevel;
    }

    private static void WriteField(TextWriter writer, string label, object value)
    {
        writer.Write(label.PadRight(12));
        writer.Write(' ');
        writer.Write(value);
        writer.Write('\n');
    }

    private static void WriteLog(
        CompatibilityConsoleOptions options,
        CompatibilityLogLevel level,
        string message,
        params ReadOnlySpan<(string Name, string Value)> fields)
    {
        if (!IsEnabled(options, level))
        {
            return;
        }

        WriteZerologLine(level, message, options.LogNoColor, fields);
    }

    /// <summary>
    /// Writes one log line in the format of the zerolog console writer that Gitleaks uses.
    /// </summary>
    /// <remarks>
    /// Fields are sorted by name with <c>error</c> first, string values that need it are quoted, and the
    /// <c>NO_COLOR</c> environment variable disables color as <c>--no-color</c> does (zerolog console.go).
    /// </remarks>
    private static void WriteZerologLine(
        CompatibilityLogLevel level,
        string message,
        bool noColor,
        ReadOnlySpan<(string Name, string Value)> fields)
    {
        noColor |= !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR"));
        var builder = new StringBuilder(message.Length + 32);
        AppendColorized(builder, DateTime.Now.ToString("h:mmtt", CultureInfo.InvariantCulture), AnsiGray, noColor);
        builder.Append(' ');
        AppendColorized(builder, GetLevelName(level), GetLevelColor(level), noColor);

        // zerolog omits an empty message part, as in logging.Fatal().Err(err).Send(), and bolds the message only
        // at info level and above (console.go consoleDefaultFormatMessage).
        if (message.Length != 0)
        {
            builder.Append(' ');
            AppendColorized(builder, message, level >= CompatibilityLogLevel.Info ? AnsiBold : string.Empty, noColor);
        }
        if (!fields.IsEmpty)
        {
            (string Name, string Value)[] sortedFields = fields.ToArray();
            Array.Sort(sortedFields, static (left, right) => CompareFieldNames(left.Name, right.Name));
            foreach ((string name, string value) in sortedFields)
            {
                builder.Append(' ');
                AppendColorized(builder, string.Concat(name, "="), AnsiCyan, noColor);
                string formattedValue = NeedsQuote(value) ? QuoteGoString(value) : value;
                if (name.Equals(ErrorFieldName, StringComparison.Ordinal) && !noColor)
                {
                    builder.Append(AnsiRed).Append(AnsiBold).Append(formattedValue).Append(AnsiReset).Append(AnsiReset);
                }
                else
                {
                    builder.Append(formattedValue);
                }
            }
        }

        builder.Append('\n');
        Console.Error.Write(builder.ToString());
    }

    private static void WriteColoredLog(CompatibilityLogLevel level, string message)
    {
        WriteZerologLine(level, message, noColor: false, []);
    }

    private static void AppendColorized(StringBuilder builder, string value, string color, bool noColor)
    {
        if (noColor || color.Length == 0)
        {
            builder.Append(value);
            return;
        }

        builder.Append(color).Append(value).Append(AnsiReset);
    }

    private static int CompareFieldNames(string left, string right)
    {
        bool leftIsError = left.Equals(ErrorFieldName, StringComparison.Ordinal);
        bool rightIsError = right.Equals(ErrorFieldName, StringComparison.Ordinal);
        if (leftIsError != rightIsError)
        {
            return leftIsError ? -1 : 1;
        }

        return string.CompareOrdinal(left, right);
    }

    private static string GetLevelName(CompatibilityLogLevel level)
    {
        return level switch
        {
            CompatibilityLogLevel.Trace => "TRC",
            CompatibilityLogLevel.Debug => "DBG",
            CompatibilityLogLevel.Info => "INF",
            CompatibilityLogLevel.Warn => "WRN",
            CompatibilityLogLevel.Error => "ERR",
            _ => "FTL",
        };
    }

    private static string GetLevelColor(CompatibilityLogLevel level)
    {
        return level switch
        {
            CompatibilityLogLevel.Trace => AnsiBlue,
            CompatibilityLogLevel.Debug => string.Empty,
            CompatibilityLogLevel.Info => AnsiGreen,
            CompatibilityLogLevel.Warn => AnsiWarn,
            _ => AnsiRed,
        };
    }

    private static bool NeedsQuote(string value)
    {
        foreach (char character in value)
        {
            if (character < 0x20 || character > 0x7E || character is ' ' or '\\' or '"')
            {
                return true;
            }
        }

        return false;
    }

    private static string QuoteGoString(string value)
    {
        // The console writer quotes a field with strconv.Quote, which escapes every rune that strconv.IsPrint
        // rejects, such as U+FEFF and U+2028. zerolog has already encoded the event as JSON by then, which writes
        // each byte that is not valid UTF-8 as U+FFFD, so an escaped source byte is quoted as U+FFFD, not as \x.
        return Encoding.UTF8.GetString(GoStrconv.Quote(Encoding.UTF8.GetBytes(value)));
    }

    private static void WriteVerboseFinding(
        CompatibilityConsoleOptions options,
        Finding finding,
        TextWriter writer)
    {
        string line = finding.Line.Trim();
        string match = finding.Match.Trim();
        string secret = finding.Secret.Trim();
        CreateFindingDisplay(
            options,
            line,
            match,
            secret,
            out string displayMatch,
            out string displaySecret);
        WriteField(writer, "Finding:", displayMatch);
        WriteField(writer, "Secret:", displaySecret);
        WriteField(writer, "RuleID:", finding.RuleID);
        WriteField(writer, "Entropy:", finding.Entropy.ToString("F6", CultureInfo.InvariantCulture));
        if (finding.File.Length == 0)
        {
            WriteRequiredFindings(options, writer, finding.RequiredFindings);
            writer.Write('\n');
            return;
        }

        if (finding.Tags.Count != 0)
        {
            WriteField(writer, "Tags:", $"[{string.Join(' ', finding.Tags)}]");
        }

        WriteField(writer, "File:", finding.File);
        WriteField(writer, "Line:", finding.StartLine.ToString(CultureInfo.InvariantCulture));
        if (finding.Commit.Length == 0)
        {
            WriteField(writer, "Fingerprint:", finding.Fingerprint);
            WriteRequiredFindings(options, writer, finding.RequiredFindings);
            writer.Write('\n');
            return;
        }

        WriteField(writer, "Commit:", finding.Commit);
        WriteField(writer, "Author:", finding.Author);
        WriteField(writer, "Email:", finding.Email);
        WriteField(writer, "Date:", finding.Date);
        WriteField(writer, "Fingerprint:", finding.Fingerprint);
        if (finding.Link.Length != 0)
        {
            WriteField(writer, "Link:", finding.Link);
        }

        WriteRequiredFindings(options, writer, finding.RequiredFindings);
        writer.Write('\n');
    }

    private static void CreateFindingDisplay(
        CompatibilityConsoleOptions options,
        string line,
        string match,
        string secret,
        out string displayMatch,
        out string displaySecret)
    {
        bool isFileMatch = match.StartsWith("file detected:", StringComparison.Ordinal);
        int matchIndex = line.IndexOf(match, StringComparison.Ordinal);
        int secretIndex = match.IndexOf(secret, StringComparison.Ordinal);
        if (options.NoColor || isFileMatch || matchIndex < 0 || secretIndex < 0)
        {
            displayMatch = match;
            displaySecret = secret;
            return;
        }

        string prefix = line[..matchIndex];
        if (matchIndex > 20)
        {
            prefix = string.Concat("...", line.AsSpan(matchIndex - 20, 20));
        }

        prefix = prefix.TrimStart(' ');
        if (prefix.StartsWith('\n'))
        {
            prefix = prefix[1..];
        }

        int suffixIndex = matchIndex + match.Length;
        if (line.Length - 1 <= suffixIndex)
        {
            suffixIndex = line.Length;
        }

        ReadOnlySpan<char> suffix = line.AsSpan(suffixIndex);
        string suffixText = suffix.Length > 20
            ? string.Concat(suffix[..20], "...")
            : suffix.ToString();
        displayMatch = string.Concat(prefix, ColorizeMatch(match, secret), suffixText);
        displaySecret = ColorizeSecret(secret);
    }

    private static void WriteRequiredFindings(
        CompatibilityConsoleOptions options,
        TextWriter writer,
        IReadOnlyList<RequiredFinding> requiredFindings)
    {
        for (int i = 0; i < requiredFindings.Count; i++)
        {
            RequiredFinding requiredFinding = requiredFindings[i];
            string secret = requiredFinding.Secret.Trim();
            if (secret.Length > 40)
            {
                secret = string.Concat(secret.AsSpan(0, 37), "...");
            }

            writer.Write(i == 0 ? "Required:".PadRight(12) : new string(' ', 12));
            writer.Write(' ');
            writer.Write(requiredFinding.RuleID);
            writer.Write(':');
            writer.Write(requiredFinding.StartLine.ToString(CultureInfo.InvariantCulture));
            writer.Write(':');
            if (!options.NoColor)
            {
                writer.Write("\u001b[38;2;191;148;120m");
            }

            writer.Write(secret);
            if (!options.NoColor)
            {
                writer.Write(AnsiReset);
            }

            writer.Write('\n');
        }
    }

    private static string ColorizeMatch(string match, string secret)
    {
        int secretIndex = match.IndexOf(secret, StringComparison.Ordinal);
        if (secretIndex < 0)
        {
            return match;
        }

        var builder = new StringBuilder(match.Length + 32);
        if (!Console.IsOutputRedirected)
        {
            builder.Append(AnsiMatch);
        }

        builder.Append(match.AsSpan(0, secretIndex));
        builder.Append(Console.IsOutputRedirected ? AnsiSecretRedirected : AnsiSecret);
        builder.Append(TruncateSecret(secret));
        builder.Append(AnsiReset);
        if (!Console.IsOutputRedirected)
        {
            builder.Append(AnsiMatch);
        }

        builder.Append(match.AsSpan(secretIndex + secret.Length));
        if (!Console.IsOutputRedirected)
        {
            builder.Append(AnsiReset);
        }

        return builder.ToString();
    }

    private static string ColorizeSecret(string secret)
    {
        string style = Console.IsOutputRedirected ? AnsiSecretRedirected : AnsiSecret;
        return string.Concat(style, TruncateSecret(secret), AnsiReset);
    }

    private static string TruncateSecret(string secret)
    {
        return secret.Length > 100
            ? string.Concat(secret.AsSpan(0, 100), "...")
            : secret;
    }
}
