using System.Globalization;

namespace Picket.Report;

/// <summary>
/// A Go panic raised by a Go library or Sprig template function.
/// </summary>
/// <remarks>
/// Go's <c>text/template</c> recovers a panic in a called function and reports it as the call's error, so
/// <see cref="Exception.Message" /> is the exact text Go reports after <c>error calling NAME: </c>. Runtime errors
/// carry Go's <c>runtime error: </c> prefix, for example
/// <c>runtime error: slice bounds out of range [:10] with length 5</c>; panics with a string value carry the
/// string, for example <c>strings: negative Repeat count</c>.
/// </remarks>
internal sealed class SprigGoPanicException : Exception
{
    /// <summary>The prefix Go's <c>runtime.Error</c> messages start with.</summary>
    internal const string RuntimeErrorPrefix = "runtime error: ";

    /// <summary>
    /// Creates an exception for a panic with the given Go message.
    /// </summary>
    /// <param name="message">The text Go reports for the panic value.</param>
    internal SprigGoPanicException(string message)
        : base(message)
    {
    }

    /// <summary>Gets whether the panic value is a Go <c>runtime.Error</c>.</summary>
    internal bool IsRuntimeError => Message.StartsWith(RuntimeErrorPrefix, StringComparison.Ordinal);

    /// <summary>
    /// Creates the panic Go raises for an out-of-range <c>s[:high]</c> string slice.
    /// </summary>
    /// <param name="high">The high bound.</param>
    /// <param name="length">The string length.</param>
    /// <returns>The exception.</returns>
    internal static SprigGoPanicException SliceHighOutOfRange(long high, long length)
    {
        return high < 0
            ? new SprigGoPanicException(string.Concat(RuntimeErrorPrefix, "slice bounds out of range [:", Format(high), "]"))
            : new SprigGoPanicException(string.Concat(
                RuntimeErrorPrefix,
                "slice bounds out of range [:",
                Format(high),
                "] with length ",
                Format(length)));
    }

    /// <summary>
    /// Creates the panic Go raises when a string slice's low bound exceeds its high bound.
    /// </summary>
    /// <param name="low">The low bound.</param>
    /// <param name="high">The high bound.</param>
    /// <returns>The exception.</returns>
    internal static SprigGoPanicException SliceLowOutOfRange(long low, long high)
    {
        return low < 0
            ? new SprigGoPanicException(string.Concat(RuntimeErrorPrefix, "slice bounds out of range [", Format(low), ":]"))
            : new SprigGoPanicException(string.Concat(
                RuntimeErrorPrefix,
                "slice bounds out of range [",
                Format(low),
                ":",
                Format(high),
                "]"));
    }

    /// <summary>
    /// Creates the panic Go raises when an allocation is larger than the runtime allows.
    /// </summary>
    /// <returns>The exception.</returns>
    internal static SprigGoPanicException MakeSliceLengthOutOfRange()
    {
        return new SprigGoPanicException(RuntimeErrorPrefix + "makeslice: len out of range");
    }

    /// <summary>
    /// Creates the panic Go raises for a method call through a nil pointer.
    /// </summary>
    /// <returns>The exception.</returns>
    internal static SprigGoPanicException NilPointerDereference()
    {
        return new SprigGoPanicException(RuntimeErrorPrefix + "invalid memory address or nil pointer dereference");
    }

    private static string Format(long value)
    {
        return value.ToString(CultureInfo.InvariantCulture);
    }
}
