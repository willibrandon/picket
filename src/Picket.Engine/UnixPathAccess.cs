using System.Runtime.InteropServices;

namespace Picket.Engine;

/// <summary>
/// Calls the Unix <c>access</c> and <c>realpath</c> functions to learn how the kernel resolves a path.
/// </summary>
/// <remarks>
/// <c>access(path, F_OK)</c> fails with the same <c>errno</c> as <c>stat</c> and <c>open</c> when a path does not
/// resolve, such as <c>ENOTDIR</c> for a regular file used as a directory or <c>ELOOP</c> for a symbolic link loop.
/// .NET reports several of these as the same exception type, and its file-existence checks fall back to
/// <c>lstat</c>, so they cannot tell a dangling link from a file.
/// </remarks>
internal static partial class UnixPathAccess
{
    /// <summary>The <c>F_OK</c> mode, which tests only that the path resolves.</summary>
    internal const int Exists = 0;

    /// <summary>The <c>R_OK</c> mode, which also tests read permission.</summary>
    internal const int Read = 4;

    /// <summary>
    /// Returns the <c>errno</c> of <c>access(path, mode)</c>, or 0 when the call succeeds.
    /// </summary>
    /// <param name="path">The path.</param>
    /// <param name="mode"><see cref="Exists" /> or <see cref="Read" />.</param>
    /// <returns>The error number, or 0.</returns>
    internal static int GetError(string path, int mode)
    {
        return Access(path, mode) == 0 ? 0 : Marshal.GetLastPInvokeError();
    }

    /// <summary>
    /// Returns the absolute path with no symbolic links, <c>.</c>, or <c>..</c> that names the same file.
    /// </summary>
    /// <param name="path">The path.</param>
    /// <returns>The resolved path, or <see langword="null" /> when the path does not resolve.</returns>
    internal static unsafe string? GetRealPath(string path)
    {
        byte* resolved = RealPath(path, null);
        if (resolved is null)
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUTF8((nint)resolved);
        }
        finally
        {
            NativeMemory.Free(resolved);
        }
    }

    [LibraryImport("libc", EntryPoint = "access", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Access(string path, int mode);

    [LibraryImport("libc", EntryPoint = "realpath", StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial byte* RealPath(string path, byte* resolvedPath);
}
