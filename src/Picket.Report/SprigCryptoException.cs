using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// The failure of a Sprig crypto template function: either the error value the Go function returns or a Go panic
/// raised inside it.
/// </summary>
/// <remarks>
/// <para>
/// Go's <c>text/template</c> reports both cases the same way, as <c>error calling NAME: TEXT</c>, where TEXT is
/// <see cref="GoMessage" />. A panic's text is the Go runtime error text (for example
/// <c>runtime error: slice bounds out of range [:16] with capacity 3</c>) or the panic string (for example
/// <c>crypto/cipher: input not full blocks</c>).
/// </para>
/// <para>
/// Go strings are byte sequences, so <see cref="GoMessage" /> keeps the exact bytes, including bytes from the input
/// that are not valid UTF-8. <see cref="Exception.Message" /> carries the same text decoded with
/// <see cref="GitleaksText" />.
/// </para>
/// </remarks>
internal sealed class SprigCryptoException : Exception
{
    /// <summary>Creates a failure.</summary>
    /// <param name="message">The Go error or panic text.</param>
    /// <param name="isPanic">Whether the failure is a Go panic rather than a returned error.</param>
    internal SprigCryptoException(byte[] message, bool isPanic)
        : base(GitleaksText.Decode(message))
    {
        GoMessage = message;
        IsPanic = isPanic;
    }

    /// <summary>Gets the Go error or panic text bytes.</summary>
    internal byte[] GoMessage { get; }

    /// <summary>Gets whether Go panics here instead of returning an error.</summary>
    internal bool IsPanic { get; }

    /// <summary>Creates a returned-error failure with ASCII text.</summary>
    /// <param name="message">The Go error text.</param>
    /// <returns>The exception.</returns>
    internal static SprigCryptoException Error(string message)
    {
        return new SprigCryptoException(SprigCryptoText.Ascii(message), isPanic: false);
    }

    /// <summary>Creates a returned-error failure.</summary>
    /// <param name="message">The Go error text bytes.</param>
    /// <returns>The exception.</returns>
    internal static SprigCryptoException Error(byte[] message)
    {
        return new SprigCryptoException(message, isPanic: false);
    }

    /// <summary>Creates a panic failure.</summary>
    /// <param name="message">The Go panic text.</param>
    /// <returns>The exception.</returns>
    internal static SprigCryptoException Panic(string message)
    {
        return new SprigCryptoException(SprigCryptoText.Ascii(message), isPanic: true);
    }
}
