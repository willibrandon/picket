using System.Globalization;
using System.Runtime.InteropServices;

namespace Picket.Engine;

/// <summary>
/// Returns the text Go's <c>syscall.Errno.Error</c> gives a Unix error number, such as
/// <c>too many levels of symbolic links</c> for <c>ELOOP</c>.
/// </summary>
/// <remarks>
/// Go keeps its own table of error strings for each operating system (<c>syscall/zerrors_linux_amd64.go</c> and
/// <c>syscall/zerrors_darwin_arm64.go</c> in Go 1.24), which mostly matches glibc's <c>strerror</c> text in lower case
/// but not musl's. This type lists the error numbers file operations report; any other number falls back to the C
/// library's text with its first letter in lower case.
/// </remarks>
internal static class GoErrnoText
{
    /// <summary>The Unix <c>EPERM</c> error number.</summary>
    internal const int OperationNotPermitted = 1;

    /// <summary>The Unix <c>ENOENT</c> error number.</summary>
    internal const int NoSuchFileOrDirectory = 2;

    /// <summary>The Unix <c>EACCES</c> error number.</summary>
    internal const int PermissionDenied = 13;

    private static readonly Dictionary<int, string> s_linux = new()
    {
        [1] = "operation not permitted",
        [2] = "no such file or directory",
        [4] = "interrupted system call",
        [5] = "input/output error",
        [6] = "no such device or address",
        [9] = "bad file descriptor",
        [11] = "resource temporarily unavailable",
        [12] = "cannot allocate memory",
        [13] = "permission denied",
        [16] = "device or resource busy",
        [19] = "no such device",
        [20] = "not a directory",
        [21] = "is a directory",
        [22] = "invalid argument",
        [23] = "too many open files in system",
        [24] = "too many open files",
        [26] = "text file busy",
        [27] = "file too large",
        [28] = "no space left on device",
        [30] = "read-only file system",
        [36] = "file name too long",
        [40] = "too many levels of symbolic links",
        [75] = "value too large for defined data type",
        [122] = "disk quota exceeded",
    };

    private static readonly Dictionary<int, string> s_darwin = new()
    {
        [1] = "operation not permitted",
        [2] = "no such file or directory",
        [4] = "interrupted system call",
        [5] = "input/output error",
        [6] = "device not configured",
        [9] = "bad file descriptor",
        [12] = "cannot allocate memory",
        [13] = "permission denied",
        [16] = "resource busy",
        [19] = "operation not supported by device",
        [20] = "not a directory",
        [21] = "is a directory",
        [22] = "invalid argument",
        [23] = "too many open files in system",
        [24] = "too many open files",
        [26] = "text file busy",
        [27] = "file too large",
        [28] = "no space left on device",
        [30] = "read-only file system",
        [35] = "resource temporarily unavailable",
        [62] = "too many levels of symbolic links",
        [63] = "file name too long",
        [69] = "disc quota exceeded",
        [84] = "value too large to be stored in data type",
    };

    /// <summary>Gets the <c>ENAMETOOLONG</c> error number on this operating system.</summary>
    internal static int NameTooLong => OperatingSystem.IsLinux() ? 36 : 63;

    /// <summary>Returns Go's text for a Unix error number on this operating system.</summary>
    /// <param name="errno">The error number.</param>
    /// <returns>The text, such as <c>not a directory</c>.</returns>
    internal static string Describe(int errno)
    {
        Dictionary<int, string> table = OperatingSystem.IsLinux() ? s_linux : s_darwin;
        if (table.TryGetValue(errno, out string? text))
        {
            return text;
        }

        string message = Marshal.GetPInvokeErrorMessage(errno);
        if (message.Length == 0)
        {
            return string.Concat("errno ", errno.ToString(CultureInfo.InvariantCulture));
        }

        return string.Concat(char.ToLowerInvariant(message[0]).ToString(), message.AsSpan(1));
    }
}
