namespace Picket;

/// <summary>
/// Ends the process with a Go runtime exit code after the panic or fatal error text was written, as an unrecovered
/// Go panic or runtime fatal error ends Gitleaks with exit code 2.
/// </summary>
internal sealed class GoRuntimeExitException : Exception
{
    /// <summary>
    /// Creates an exception for exit code 2.
    /// </summary>
    public GoRuntimeExitException()
        : base("go runtime exit")
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public GoRuntimeExitException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception that wraps another.</summary>
    public GoRuntimeExitException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Gets the process exit code.</summary>
    internal static int ExitCode => 2;

    /// <summary>
    /// Writes a Go panic as the runtime prints its first line, then ends the process.
    /// </summary>
    /// <remarks>
    /// Go follows the value with the goroutine stack trace, which describes Gitleaks' Go frames; Picket prints the
    /// panic line and the goroutine header without frames (docs/PARITY.md).
    /// </remarks>
    internal static GoRuntimeExitException Panic(string value)
    {
        Console.Error.Write(string.Concat("panic: ", value, "\n\ngoroutine 1 [running]:\n"));
        Console.Error.Flush();
        return new GoRuntimeExitException();
    }

    /// <summary>
    /// Writes a Go runtime fatal error, which no recover can stop, then ends the process.
    /// </summary>
    /// <param name="error">The error, such as <c>stack overflow</c>.</param>
    /// <remarks>
    /// A stack overflow first names the goroutine stack limit. Go then prints the stack pointer and bounds and the
    /// goroutine stacks, which Picket omits (docs/PARITY.md).
    /// </remarks>
    internal static GoRuntimeExitException Fatal(string error)
    {
        Console.Error.Write(string.Equals(error, "stack overflow", StringComparison.Ordinal)
            ? "runtime: goroutine stack exceeds 1000000000-byte limit\nfatal error: stack overflow\n"
            : string.Concat("fatal error: ", error, "\n"));
        Console.Error.Flush();
        return new GoRuntimeExitException();
    }
}
