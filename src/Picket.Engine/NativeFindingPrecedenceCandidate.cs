namespace Picket.Engine;

/// <summary>
/// Holds a native finding with the values the duplicate check compares.
/// </summary>
/// <param name="index">The finding's position in the scanner's finding list.</param>
/// <param name="finding">The finding.</param>
/// <param name="location">Where the finding's secret starts and ends in the file.</param>
/// <param name="rank">The rule's precedence rank, where a lower rank is more specific.</param>
internal sealed class NativeFindingPrecedenceCandidate(int index, Finding finding, FindingSecretLocation location, int rank)
{
    private string? _normalizedSecret;
    private string? _trimmedSecret;

    internal int Index { get; } = index;

    internal Finding Finding { get; } = finding;

    internal FindingSecretLocation Location { get; } = location;

    internal int Rank { get; } = rank;

    /// <summary>
    /// Gets the secret with escaped newlines turned into real ones, so a private key read from a JSON string compares
    /// equal to the same key read from the raw text.
    /// </summary>
    internal string NormalizedSecret => _normalizedSecret ??= NormalizeNewlines(Finding.Secret);

    /// <summary>
    /// Gets the normalized secret without surrounding whitespace.
    /// </summary>
    internal string TrimmedSecret => _trimmedSecret ??= NormalizedSecret.Trim();

    private static string NormalizeNewlines(string secret)
    {
        if (!secret.Contains('\\') && !secret.Contains('\r'))
        {
            return secret;
        }

        return secret
            .Replace("\\r\\n", "\n", StringComparison.Ordinal)
            .Replace("\\n", "\n", StringComparison.Ordinal)
            .Replace("\r\n", "\n", StringComparison.Ordinal);
    }
}
