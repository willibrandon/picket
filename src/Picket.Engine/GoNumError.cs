namespace Picket.Engine;

/// <summary>
/// A failed Go <c>strconv</c> conversion, with Go's <c>*strconv.NumError</c> message.
/// </summary>
/// <param name="Function">The Go function name, such as <c>ParseInt</c>.</param>
/// <param name="Input">The input bytes.</param>
/// <param name="Reason">The reason text, such as <c>invalid syntax</c> or <c>value out of range</c>.</param>
internal sealed record GoNumError(string Function, byte[] Input, string Reason)
{
    /// <summary>Go's <c>strconv.ErrSyntax</c> text.</summary>
    internal const string SyntaxReason = "invalid syntax";

    /// <summary>Go's <c>strconv.ErrRange</c> text.</summary>
    internal const string RangeReason = "value out of range";

    /// <summary>Gets whether the input was out of range rather than malformed.</summary>
    internal bool IsRange => Reason.Equals(RangeReason, StringComparison.Ordinal);

    /// <summary>Gets whether the input was malformed.</summary>
    internal bool IsSyntax => Reason.Equals(SyntaxReason, StringComparison.Ordinal);

    /// <summary>Gets the message Go's <c>NumError.Error</c> returns.</summary>
    internal string Message => string.Concat(
        "strconv.",
        Function,
        ": parsing ",
        GitleaksText.Decode(GoStrconv.Quote(Input)),
        ": ",
        Reason);

    /// <summary>Returns <see cref="Message" />.</summary>
    /// <returns>The Go error text.</returns>
    public override string ToString()
    {
        return Message;
    }
}
