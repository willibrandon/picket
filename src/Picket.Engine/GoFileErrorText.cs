using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

namespace Picket.Engine;

/// <summary>
/// Describes a failed file operation with the text Go's <c>os</c> package reports, such as
/// <c>open x.toml: no such file or directory</c>.
/// </summary>
/// <remarks>
/// On Unix the reason is Go's text for the <c>errno</c> the system call returned (<see cref="GoErrnoText" />). .NET
/// reports <c>ENOENT</c> and <c>ENOTDIR</c> with the same exception types, so those cases ask the kernel again with
/// <c>access</c>; other failures carry the <c>errno</c> in the exception. On Windows the reason is the system message
/// Go's <c>syscall.Errno.Error</c> returns.
/// </remarks>
internal static class GoFileErrorText
{
    /// <summary>
    /// Describes a failure to open or read <paramref name="path" /> as <c>os.ReadFile</c>, or to create it as
    /// <c>os.Create</c>, reports it.
    /// </summary>
    /// <param name="path">The path as the program passed it to Go.</param>
    /// <param name="exception">The .NET failure.</param>
    /// <param name="creating">Whether the file was being created rather than read.</param>
    /// <returns>The Go error text.</returns>
    internal static string Describe(string path, Exception exception, bool creating = false)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(exception);
        bool windows = OperatingSystem.IsWindows();
        if (path.Contains('\0'))
        {
            // Go converts the path to a C or UTF-16 string first and rejects a NUL byte with EINVAL.
            return string.Concat("open ", path, ": invalid argument");
        }

        if (Directory.Exists(path))
        {
            if (windows)
            {
                // Go opens a directory for reading and fails on the read; creating a file over a directory fails on open.
                return creating ? $"open {path}: Access is denied." : $"read {path}: Incorrect function.";
            }

            if (creating)
            {
                return $"open {path}: is a directory";
            }

            // open(2) needs read permission on a directory; when it succeeds, the read fails with EISDIR.
            int openError = UnixPathAccess.GetError(path, UnixPathAccess.Read);
            return openError == 0
                ? $"read {path}: is a directory"
                : string.Concat("open ", path, ": ", GoErrnoText.Describe(openError));
        }

        return string.Concat("open ", path, ": ", windows ? DescribeWindowsReason(exception) : DescribeUnixReason(path, exception));
    }

    /// <summary>
    /// Reads a path's type as <c>os.Stat</c> does, following symbolic links, and describes a failure with Go's text.
    /// </summary>
    /// <param name="path">The path as the program passed it to Go.</param>
    /// <param name="isDirectory">Whether the path is a directory.</param>
    /// <param name="error">On failure, the Go error text, such as <c>stat x: not a directory</c>.</param>
    /// <param name="notExist">Whether the failure is one <c>os.IsNotExist</c> accepts.</param>
    /// <returns><see langword="true" /> when the path exists.</returns>
    internal static bool TryStat(string path, out bool isDirectory, [NotNullWhen(false)] out string? error, out bool notExist)
    {
        ArgumentNullException.ThrowIfNull(path);
        isDirectory = false;
        notExist = false;
        bool windows = OperatingSystem.IsWindows();
        string operation = windows ? "CreateFile" : "stat";
        if (path.Contains('\0'))
        {
            error = string.Concat(operation, " ", path, ": invalid argument");
            return false;
        }

        if (Directory.Exists(path))
        {
            isDirectory = true;
            error = null;
            return true;
        }

        if (!windows)
        {
            int errno = UnixPathAccess.GetError(path, UnixPathAccess.Exists);
            if (errno == 0)
            {
                error = null;
                return true;
            }

            notExist = errno == GoErrnoText.NoSuchFileOrDirectory;
            error = string.Concat(operation, " ", path, ": ", GoErrnoText.Describe(errno));
            return false;
        }

        if (path.Length == 0)
        {
            notExist = true;
            error = "CreateFile : The system cannot find the path specified.";
            return false;
        }

        try
        {
            isDirectory = (File.GetAttributes(path) & FileAttributes.Directory) != 0;
            error = null;
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            notExist = exception is FileNotFoundException or DirectoryNotFoundException;
            error = string.Concat(operation, " ", path, ": ", DescribeWindowsReason(exception));
            return false;
        }
    }

    private static string DescribeUnixReason(string path, Exception exception)
    {
        int errno = exception switch
        {
            PathTooLongException => GoErrnoText.NameTooLong,
            FileNotFoundException or DirectoryNotFoundException => ResolveError(path),
            UnauthorizedAccessException { InnerException: IOException { HResult: > 0 } inner } => inner.HResult,
            UnauthorizedAccessException => GoErrnoText.PermissionDenied,
            IOException { HResult: > 0 } io => io.HResult,
            ArgumentException when path.Length == 0 => GoErrnoText.NoSuchFileOrDirectory,
            _ => 0,
        };
        return errno == 0 ? exception.Message : GoErrnoText.Describe(errno);
    }

    private static int ResolveError(string path)
    {
        // .NET raises the same exceptions for ENOENT and ENOTDIR; the kernel's path lookup tells them apart.
        int errno = UnixPathAccess.GetError(path, UnixPathAccess.Exists);
        return errno == 0 ? GoErrnoText.NoSuchFileOrDirectory : errno;
    }

    private static string DescribeWindowsReason(Exception exception)
    {
        return exception switch
        {
            FileNotFoundException => "The system cannot find the file specified.",
            DirectoryNotFoundException => "The system cannot find the path specified.",
            PathTooLongException => "The filename or extension is too long.",
            UnauthorizedAccessException => "Access is denied.",
            IOException { HResult: var result } when ((uint)result >> 16) == 0x8007 => Marshal.GetPInvokeErrorMessage(result & 0xFFFF),
            _ => exception.Message,
        };
    }
}
