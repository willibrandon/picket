namespace Picket.Engine;

/// <summary>
/// An encoded value found by the Gitleaks-compatible decoder before it is decoded.
/// </summary>
internal readonly struct GitleaksEncodingCandidate(int start, int end, DecodedEncoding encoding)
{
    internal int Start { get; } = start;

    internal int End { get; } = end;

    internal DecodedEncoding Encoding { get; } = encoding;

    /// <summary>
    /// Gets the Gitleaks precedence that decides which of two touching candidates waits for the next pass.
    /// </summary>
    internal int Precedence => Encoding switch
    {
        DecodedEncoding.Percent => 4,
        DecodedEncoding.Unicode => 3,
        DecodedEncoding.Hex => 2,
        _ => 1,
    };

    /// <summary>
    /// Returns whether two candidates overlap or touch, using Gitleaks' inclusive range comparison.
    /// </summary>
    internal bool Touches(GitleaksEncodingCandidate other)
    {
        return other.Start <= End && other.End >= Start;
    }
}
