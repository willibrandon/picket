using Picket.Engine;

namespace Picket.Tests;

/// <summary>
/// Converts Go regexp test data to the <see cref="GitleaksText" /> convention for invalid UTF-8 bytes.
/// </summary>
/// <remarks>
/// Attribute strings are stored as UTF-8, so they cannot hold the lone surrogates U+DC80 through U+DCFF that
/// <see cref="GitleaksText" /> uses for invalid bytes. Test data writes invalid byte 0xNN as the private-use
/// character U+F7NN instead.
/// </remarks>
internal static class GoRegexpTestData
{
    private const char FirstByteMarker = '\uF780';
    private const char LastByteMarker = '\uF7FF';
    private const char FirstEscapedByte = '\uDC80';

    /// <summary>
    /// Replaces each byte marker with the escape <see cref="GitleaksText" /> uses for that byte.
    /// </summary>
    /// <param name="data">The test data.</param>
    /// <returns>The text with invalid bytes escaped as <see cref="GitleaksText" /> escapes them.</returns>
    internal static string Text(string data) =>
        string.Create(data.Length, data, static (span, source) =>
        {
            for (int i = 0; i < source.Length; i++)
            {
                char value = source[i];
                span[i] = value is >= FirstByteMarker and <= LastByteMarker
                    ? (char)(FirstEscapedByte + (value - FirstByteMarker))
                    : value;
            }
        });
}
