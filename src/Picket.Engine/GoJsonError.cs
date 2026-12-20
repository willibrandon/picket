namespace Picket.Engine;

/// <summary>
/// An error from Go's <c>encoding/json</c>, with the text its <c>Error</c> method returns.
/// </summary>
/// <param name="Kind">The Go error type.</param>
/// <param name="Message">The text of Go's <c>err.Error()</c>.</param>
/// <param name="Offset">
/// The <c>Offset</c> field of a syntax or unmarshal type error: the number of input bytes Go had read; 0 for other kinds.
/// </param>
internal sealed record GoJsonError(GoJsonErrorKind Kind, string Message, long Offset)
{
    /// <summary>Returns <see cref="Message" />.</summary>
    /// <returns>The Go error text.</returns>
    public override string ToString()
    {
        return Message;
    }
}
