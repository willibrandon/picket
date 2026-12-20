namespace Picket.Engine;

/// <summary>
/// Validates patterns the way Go's <c>regexp.Compile</c> does.
/// </summary>
/// <remarks>
/// Gitleaks compiles every configured regex with <c>regexp.MustCompile</c>, and its report templates compile regexes
/// through Sprig with <c>regexp.Compile</c>, <c>regexp.MustCompile</c>, and <c>regexp.MatchString</c>. Picket matches with
/// Scout's dialect, which accepts a different set of patterns, so strict compatibility validates with Go's rules first.
/// </remarks>
internal static class GoRegexpSyntax
{
    /// <summary>
    /// Returns the error <c>regexp.Compile</c> reports for a pattern, or <see langword="null" /> when Go accepts it.
    /// </summary>
    /// <param name="pattern">The pattern bytes, which need not be valid UTF-8, as a Go string need not be.</param>
    /// <returns>The error, or <see langword="null" />.</returns>
    internal static GoRegexpSyntaxError? Validate(ReadOnlySpan<byte> pattern)
    {
        return GoRegexpParser.TryParse(pattern, out _, out GoRegexpSyntaxError? error) ? null : error;
    }

    /// <summary>
    /// Returns the error <c>regexp.Compile</c> reports for a pattern, or <see langword="null" /> when Go accepts it.
    /// </summary>
    /// <param name="pattern">The pattern, with bytes that are not valid UTF-8 escaped as <see cref="GitleaksText" /> does.</param>
    /// <returns>The error, or <see langword="null" />.</returns>
    internal static GoRegexpSyntaxError? Validate(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        return Validate(GitleaksText.GetBytes(pattern));
    }
}
