using Picket.Engine;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Reads environment variables and command-line arguments as the bytes Go's <c>os</c> package returns.
/// </summary>
/// <remarks>
/// <para>
/// On Unix environment variables and arguments are byte strings. .NET decodes them as UTF-8 and replaces each byte
/// that is not valid UTF-8 with U+FFFD, while Go keeps the bytes. On Linux and macOS the bytes are read again from
/// libc and used only when they decode to the value .NET reports, so a variable set in-process through
/// <see cref="Environment.SetEnvironmentVariable(string, string)" /> still wins.
/// </para>
/// <para>
/// On Windows both are UTF-16. Go decodes them with <c>utf16.Decode</c>, which writes U+FFFD for a lone surrogate,
/// as <see cref="Encoding.UTF8" /> does, so .NET's strings already hold what Go sees.
/// </para>
/// </remarks>
internal static partial class GoEnvironment
{
    private const string ProcessCommandLinePath = "/proc/self/cmdline";

    /// <summary>
    /// Returns the process arguments with each byte that is not valid UTF-8 kept as a <see cref="GitleaksText" />
    /// escape, as Go's <c>os.Args</c> keeps it.
    /// </summary>
    /// <param name="args">The arguments .NET passed to <c>Main</c>.</param>
    /// <returns><paramref name="args" /> itself when no argument lost a byte or the bytes cannot be read.</returns>
    internal static string[] GetCommandLineArgs(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if ((!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            || Array.FindIndex(args, static arg => arg.Contains('\uFFFD', StringComparison.Ordinal)) < 0
            || !TryGetNativeArguments(out List<byte[]>? nativeArgs)
            || nativeArgs.Count < args.Length)
        {
            return args;
        }

        // The host's own arguments, such as the executable or "dotnet picket.dll", come first.
        int offset = nativeArgs.Count - args.Length;
        string[] result = new string[args.Length];
        for (int i = 0; i < args.Length; i++)
        {
            byte[] bytes = nativeArgs[offset + i];
            if (!Encoding.UTF8.GetString(bytes).Equals(args[i], StringComparison.Ordinal))
            {
                return args;
            }

            result[i] = GitleaksText.Decode(bytes);
        }

        return result;
    }
    /// <summary>
    /// Returns the bytes of an environment variable, or <see langword="null" /> when it is not set.
    /// </summary>
    /// <param name="name">The variable name.</param>
    /// <returns>The value as Go reads it.</returns>
    internal static byte[]? GetBytes(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        if (value is null)
        {
            return null;
        }

        if ((OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            && TryGetNativeBytes(name, out byte[]? nativeValue)
            && Encoding.UTF8.GetString(nativeValue).Equals(value, StringComparison.Ordinal))
        {
            return nativeValue;
        }

        return Encoding.UTF8.GetBytes(value);
    }

    private static bool TryGetNativeBytes(string name, [NotNullWhen(true)] out byte[]? value)
    {
        value = null;
        try
        {
            nint pointer = GetEnv(name);
            if (pointer == 0)
            {
                return false;
            }

            value = ReadNullTerminated(pointer);
            return true;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or OverflowException)
        {
            return false;
        }
    }

    private static bool TryGetNativeArguments([NotNullWhen(true)] out List<byte[]>? arguments)
    {
        arguments = null;
        try
        {
            if (OperatingSystem.IsLinux())
            {
                // Each argument ends with a NUL byte.
                byte[] commandLine = File.ReadAllBytes(ProcessCommandLinePath);
                arguments = [];
                int start = 0;
                for (int i = 0; i < commandLine.Length; i++)
                {
                    if (commandLine[i] == 0)
                    {
                        arguments.Add(commandLine[start..i]);
                        start = i + 1;
                    }
                }

                return true;
            }

            // macOS keeps the process's argc and argv for _NSGetArgc and _NSGetArgv (crt_externs.h).
            int count = Marshal.ReadInt32(NSGetArgc());
            nint vector = Marshal.ReadIntPtr(NSGetArgv());
            arguments = new List<byte[]>(count);
            for (int i = 0; i < count; i++)
            {
                arguments.Add(ReadNullTerminated(Marshal.ReadIntPtr(vector, i * IntPtr.Size)));
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException or OverflowException)
        {
            arguments = null;
            return false;
        }
    }

    private static byte[] ReadNullTerminated(nint pointer)
    {
        nuint length = StrLen(pointer);
        byte[] value = new byte[checked((int)length)];
        Marshal.Copy(pointer, value, 0, value.Length);
        return value;
    }

    [LibraryImport("libc", EntryPoint = "getenv", StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint GetEnv(string name);

    [LibraryImport("libc", EntryPoint = "strlen")]
    private static partial nuint StrLen(nint value);

    [LibraryImport("libc", EntryPoint = "_NSGetArgc")]
    private static partial nint NSGetArgc();

    [LibraryImport("libc", EntryPoint = "_NSGetArgv")]
    private static partial nint NSGetArgv();
}
