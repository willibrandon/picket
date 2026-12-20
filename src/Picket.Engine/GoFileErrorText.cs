namespace Picket.Engine;

/// <summary>
/// Describes a failed file operation with the text Go's <c>os</c> package reports, such as
/// <c>open x.toml: no such file or directory</c>.
/// </summary>
internal static class GoFileErrorText
{
    /// <summary>
    /// Describes a failure to open or read <paramref name="path" />.
    /// </summary>
    /// <param name="path">The path as the program passed it to Go.</param>
    /// <param name="exception">The .NET failure.</param>
    /// <param name="creating">Whether the file was being created rather than read.</param>
    internal static string Describe(string path, Exception exception, bool creating = false)
    {
        ArgumentNullException.ThrowIfNull(exception);
        bool windows = OperatingSystem.IsWindows();
        if (Directory.Exists(path))
        {
            // Go opens a directory for reading and fails on the read; creating a file over a directory fails on open.
            return (creating, windows) switch
            {
                (true, true) => $"open {path}: Access is denied.",
                (true, false) => $"open {path}: is a directory",
                (false, true) => $"read {path}: Incorrect function.",
                (false, false) => $"read {path}: is a directory",
            };
        }

        return string.Concat("open ", path, ": ", DescribeReason(exception, windows));
    }

    /// <summary>
    /// Describes a failed <c>os.Stat</c> of <paramref name="path" />.
    /// </summary>
    internal static string DescribeStat(string path, Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        string operation = OperatingSystem.IsWindows() ? "CreateFile" : "stat";
        return string.Concat(operation, " ", path, ": ", DescribeReason(exception, OperatingSystem.IsWindows()));
    }

    private static string DescribeReason(Exception exception, bool windows)
    {
        return exception switch
        {
            FileNotFoundException => windows ? "The system cannot find the file specified." : "no such file or directory",
            DirectoryNotFoundException => windows ? "The system cannot find the path specified." : "no such file or directory",
            UnauthorizedAccessException => windows ? "Access is denied." : "permission denied",
            _ => exception.Message,
        };
    }
}
