namespace Picket.Engine;

/// <summary>
/// Writes one zerolog line for a strict scan.
/// </summary>
/// <param name="level">The line's level.</param>
/// <param name="message">The message.</param>
/// <param name="fields">The fields, in any order; zerolog's console writer sorts them.</param>
internal delegate void GitleaksLogWriter(GitleaksLogLevel level, string message, ReadOnlySpan<(string Name, string Value)> fields);
