using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// An error value returned by an emulated Go crypto, <c>encoding/asn1</c>, or <c>encoding/pem</c> function.
/// </summary>
/// <remarks>
/// Go strings are byte sequences, so <see cref="GoMessage" /> keeps the exact error bytes, including bytes that are
/// not valid UTF-8 (for example a PEM block type taken from the input). <see cref="Exception.Message" /> carries the
/// same text decoded with <see cref="GitleaksText" />.
/// </remarks>
internal sealed class GoX509Exception : Exception
{
    /// <summary>Creates an error with ASCII text.</summary>
    /// <param name="message">The Go error text.</param>
    internal GoX509Exception(string message)
        : base(message)
    {
        GoMessage = GitleaksText.GetBytes(message);
    }

    /// <summary>Creates an error with raw text bytes.</summary>
    /// <param name="message">The Go error text.</param>
    internal GoX509Exception(byte[] message)
        : base(GitleaksText.Decode(message))
    {
        GoMessage = message;
    }

    /// <summary>Gets the Go error text bytes.</summary>
    internal byte[] GoMessage { get; }

    /// <summary>Creates an error whose text is <paramref name="prefix" /> followed by another error's text.</summary>
    /// <param name="prefix">The ASCII prefix.</param>
    /// <param name="inner">The wrapped error.</param>
    /// <returns>The error.</returns>
    internal static GoX509Exception Wrap(string prefix, GoX509Exception inner)
    {
        return new GoX509Exception(SprigCryptoText.Concat(prefix, inner.GoMessage));
    }
}
