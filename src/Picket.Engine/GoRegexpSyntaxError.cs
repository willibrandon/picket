using System.Text;

namespace Picket.Engine;

/// <summary>
/// A pattern Go's <c>regexp.Compile</c> rejects, with the error text Go reports.
/// </summary>
internal sealed class GoRegexpSyntaxError
{
    private static readonly byte[] s_messagePrefix = Encoding.ASCII.GetBytes("error parsing regexp: ");
    private static readonly byte[] s_panicPrefix = Encoding.ASCII.GetBytes("regexp: Compile(");

    /// <summary>
    /// Creates an error.
    /// </summary>
    /// <param name="code">The error code, one of <see cref="GoRegexpErrorCode" />.</param>
    /// <param name="expression">The part of the pattern the error names.</param>
    /// <param name="pattern">The whole pattern.</param>
    internal GoRegexpSyntaxError(string code, byte[] expression, byte[] pattern)
    {
        Code = code;
        Expression = expression;
        Pattern = pattern;
    }

    /// <summary>Gets the error code, one of <see cref="GoRegexpErrorCode" />.</summary>
    internal string Code { get; }

    /// <summary>Gets the part of the pattern the error names, which need not be valid UTF-8.</summary>
    internal byte[] Expression { get; }

    /// <summary>Gets the whole pattern.</summary>
    internal byte[] Pattern { get; }

    /// <summary>Gets <c>err.Error()</c>, with bytes that are not valid UTF-8 escaped as <see cref="GitleaksText" /> does.</summary>
    internal string Message => GitleaksText.Decode(GetMessageBytes());

    /// <summary>Gets the text <c>regexp.MustCompile</c> panics with, escaped as <see cref="Message" /> is.</summary>
    internal string PanicMessage => GitleaksText.Decode(GetPanicMessageBytes());

    /// <summary>Returns <c>err.Error()</c>: <c>error parsing regexp: </c>, the code, and the backquoted expression.</summary>
    /// <returns>The message bytes.</returns>
    internal byte[] GetMessageBytes()
    {
        var builder = new GoByteBuilder(s_messagePrefix.Length + Code.Length + Expression.Length + 4);
        AppendMessage(builder);
        return builder.ToArray();
    }

    /// <summary>
    /// Returns the text <c>regexp.MustCompile</c> panics with: <c>regexp: Compile(</c>, the pattern quoted as Go's
    /// <c>regexp</c> package quotes it, <c>): </c>, and the message.
    /// </summary>
    /// <returns>The panic message bytes.</returns>
    internal byte[] GetPanicMessageBytes()
    {
        var builder = new GoByteBuilder(s_panicPrefix.Length + (2 * Pattern.Length) + Expression.Length + 64);
        builder.Append(s_panicPrefix);
        if (GoStrconv.CanBackquote(Pattern))
        {
            builder.Append((byte)'`');
            builder.Append(Pattern);
            builder.Append((byte)'`');
        }
        else
        {
            builder.Append(GoStrconv.Quote(Pattern));
        }

        builder.AppendAscii("): ");
        AppendMessage(builder);
        return builder.ToArray();
    }

    /// <inheritdoc />
    public override string ToString() => Message;

    private void AppendMessage(GoByteBuilder builder)
    {
        builder.Append(s_messagePrefix);
        builder.AppendAscii(Code);
        builder.AppendAscii(": `");
        builder.Append(Expression);
        builder.Append((byte)'`');
    }
}
