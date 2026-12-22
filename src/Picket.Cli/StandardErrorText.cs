using Picket.Engine;

namespace Picket;

/// <summary>
/// Writes text that Gitleaks writes directly to standard error, such as Cobra's error lines, with its bytes.
/// </summary>
/// <remarks>
/// An argument byte that is not valid UTF-8 is kept as an escape (see <see cref="GitleaksText" />). Text without one
/// goes through <see cref="Console.Error" />; text with one is written as bytes, as Cobra writes its Go strings. An
/// attached Windows console keeps using <see cref="Console.Error" />. Log lines do not use this writer, because
/// zerolog writes such a byte as U+FFFD.
/// </remarks>
internal static class StandardErrorText
{
    private static Stream? s_standardError;

    internal static void Write(string text)
    {
        if (!GitleaksText.ContainsEscapedBytes(text) || (OperatingSystem.IsWindows() && !Console.IsErrorRedirected))
        {
            Console.Error.Write(text);
            Console.Error.Flush();
            return;
        }

        Console.Error.Flush();
        s_standardError ??= Console.OpenStandardError();
        s_standardError.Write(GitleaksText.GetBytes(text));
        s_standardError.Flush();
    }
}
