using Picket.Engine;

namespace Picket.Compat;

/// <summary>
/// Represents Gitleaks-compatible fingerprint ignore entries.
/// </summary>
/// <param name="fingerprints">Fingerprint entries to store exactly.</param>
public sealed class GitleaksIgnore(IEnumerable<string> fingerprints)
{
    private readonly HashSet<string> _fingerprints = CreateFingerprintSet(fingerprints);

    /// <summary>
    /// Gets an empty ignore set.
    /// </summary>
    public static GitleaksIgnore Empty { get; } = new([]);

    /// <summary>
    /// Gets the number of loaded fingerprint entries.
    /// </summary>
    public int Count => _fingerprints.Count;

    /// <summary>
    /// Loads ignore entries from a .gitleaksignore file.
    /// </summary>
    /// <param name="path">The file path to load.</param>
    /// <returns>The loaded ignore set.</returns>
    public static GitleaksIgnore Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return FromLines(File.ReadLines(path));
    }

    /// <summary>
    /// Loads ignore entries from every existing file path in order.
    /// </summary>
    /// <param name="paths">Candidate .gitleaksignore file paths.</param>
    /// <returns>The loaded ignore set.</returns>
    public static GitleaksIgnore LoadExisting(IEnumerable<string> paths)
    {
        ArgumentNullException.ThrowIfNull(paths);

        var fingerprints = new HashSet<string>(StringComparer.Ordinal);
        foreach (string path in paths)
        {
            if (!File.Exists(path))
            {
                continue;
            }

            foreach (string line in File.ReadLines(path))
            {
                AddLine(fingerprints, line);
            }
        }

        return fingerprints.Count == 0 ? Empty : new GitleaksIgnore(fingerprints);
    }

    /// <summary>
    /// Parses ignore entries from lines using Gitleaks-compatible rules.
    /// </summary>
    /// <param name="lines">The lines to parse.</param>
    /// <returns>The parsed ignore set.</returns>
    public static GitleaksIgnore FromLines(IEnumerable<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);

        var fingerprints = new HashSet<string>(StringComparer.Ordinal);
        foreach (string line in lines)
        {
            AddLine(fingerprints, line);
        }

        return fingerprints.Count == 0 ? Empty : new GitleaksIgnore(fingerprints);
    }

    /// <summary>
    /// Returns findings not suppressed by this ignore set.
    /// </summary>
    /// <param name="findings">Findings to filter.</param>
    /// <returns>The non-ignored findings in input order.</returns>
    public IReadOnlyList<Finding> Filter(IReadOnlyList<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        if (_fingerprints.Count == 0 || findings.Count == 0)
        {
            return findings;
        }

        var filtered = new List<Finding>(findings.Count);
        foreach (Finding finding in findings)
        {
            if (!IsIgnored(finding))
            {
                filtered.Add(finding);
            }
        }

        return filtered;
    }

    /// <summary>
    /// Returns a value indicating whether a finding is suppressed.
    /// </summary>
    /// <param name="finding">The finding to test.</param>
    /// <returns><see langword="true" /> when the finding is ignored.</returns>
    public bool IsIgnored(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);

        string globalFingerprint = CreateGlobalFingerprint(finding);
        if (_fingerprints.Contains(globalFingerprint))
        {
            return true;
        }

        return finding.Commit.Length != 0 && _fingerprints.Contains(finding.Fingerprint);
    }

    /// <summary>
    /// Adds the entries of a <c>.gitleaksignore</c> file as Gitleaks' <c>AddGitleaksIgnore</c> reads them
    /// (detect/detect.go): each line is trimmed, blank and <c>#</c> lines are skipped, and the path part of a
    /// three- or four-part entry gets forward slashes. Any other entry is kept as written and reported.
    /// </summary>
    /// <param name="fingerprints">The set that receives the entries.</param>
    /// <param name="content">The file content.</param>
    /// <param name="invalidEntrySink">Receives each entry that does not have three or four parts.</param>
    internal static void AddGitleaksEntries(HashSet<string> fingerprints, byte[] content, Action<string> invalidEntrySink)
    {
        ArgumentNullException.ThrowIfNull(fingerprints);
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(invalidEntrySink);

        // bufio.ScanLines splits at each line feed and drops one carriage return before it.
        ReadOnlySpan<byte> remaining = content;
        while (!remaining.IsEmpty)
        {
            int lineFeed = remaining.IndexOf((byte)'\n');
            ReadOnlySpan<byte> lineBytes = lineFeed < 0 ? remaining : remaining[..lineFeed];
            remaining = lineFeed < 0 ? [] : remaining[(lineFeed + 1)..];
            if (!lineBytes.IsEmpty && lineBytes[^1] == '\r')
            {
                lineBytes = lineBytes[..^1];
            }

            string line = GitleaksText.Decode(lineBytes).Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] parts = line.Split(':');
            switch (parts.Length)
            {
                case 3:
                    parts[0] = NormalizePath(parts[0]);
                    break;
                case 4:
                    parts[1] = NormalizePath(parts[1]);
                    break;
                default:
                    invalidEntrySink(line);
                    break;
            }

            fingerprints.Add(string.Join(':', parts));
        }
    }

    /// <summary>
    /// Returns whether an entry ignores a finding, and which entry, as Gitleaks' <c>AddFinding</c> checks: the global
    /// fingerprint first, then the commit fingerprint of a git finding.
    /// </summary>
    /// <param name="finding">The finding.</param>
    /// <param name="fingerprint">The entry that ignores the finding.</param>
    /// <param name="isGlobal">Whether the entry is the finding's global fingerprint.</param>
    /// <returns><see langword="true" /> when an entry ignores the finding.</returns>
    internal bool TryGetIgnoringFingerprint(Finding finding, out string fingerprint, out bool isGlobal)
    {
        ArgumentNullException.ThrowIfNull(finding);

        string globalFingerprint = CreateGlobalFingerprint(finding);
        if (_fingerprints.Contains(globalFingerprint))
        {
            fingerprint = globalFingerprint;
            isGlobal = true;
            return true;
        }

        isGlobal = false;
        if (finding.Commit.Length != 0 && _fingerprints.Contains(finding.Fingerprint))
        {
            fingerprint = finding.Fingerprint;
            return true;
        }

        fingerprint = string.Empty;
        return false;
    }

    private static void AddLine(HashSet<string> fingerprints, string line)
    {
        string trimmed = line.Trim();
        if (trimmed.Length == 0 || trimmed.StartsWith('#'))
        {
            return;
        }

        fingerprints.Add(NormalizeFingerprint(trimmed));
    }

    private static string NormalizeFingerprint(string fingerprint)
    {
        int lineSeparator = fingerprint.LastIndexOf(':');
        if (lineSeparator <= 0)
        {
            return fingerprint;
        }

        int ruleSeparator = fingerprint.LastIndexOf(':', lineSeparator - 1);
        if (ruleSeparator <= 0)
        {
            return fingerprint;
        }

        string leading = fingerprint[..ruleSeparator];
        string suffix = fingerprint[ruleSeparator..];
        int commitSeparator = leading.IndexOf(':', StringComparison.Ordinal);
        if (commitSeparator > 0 && IsCommitSha(leading.AsSpan(0, commitSeparator)))
        {
            return string.Concat(
                leading.AsSpan(0, commitSeparator),
                ":",
                NormalizePath(leading[(commitSeparator + 1)..]),
                suffix);
        }

        return string.Concat(NormalizePath(leading), suffix);
    }

    private static string CreateGlobalFingerprint(Finding finding)
    {
        return $"{finding.File}:{finding.RuleID}:{finding.StartLine}";
    }

    private static string NormalizePath(string path)
    {
        return path.Replace('\\', '/');
    }

    private static bool IsCommitSha(ReadOnlySpan<char> value)
    {
        if (value.Length is not (7 or 40))
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            char ch = value[i];
            if (ch is not (>= '0' and <= '9') and not (>= 'a' and <= 'f') and not (>= 'A' and <= 'F'))
            {
                return false;
            }
        }

        return true;
    }

    private static HashSet<string> CreateFingerprintSet(IEnumerable<string> fingerprints)
    {
        ArgumentNullException.ThrowIfNull(fingerprints);
        return new HashSet<string>(fingerprints, StringComparer.Ordinal);
    }
}
