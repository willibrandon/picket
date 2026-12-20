using Picket.Engine;

namespace Picket;

/// <summary>
/// Writes compatibility output to standard output with the bytes Gitleaks would write.
/// </summary>
/// <remarks>
/// Strict findings keep bytes that are not valid UTF-8 as escapes (see <see cref="GitleaksText" />). Text without them
/// goes through <see cref="Console.Out" />; text with them is written as bytes, as Gitleaks writes its Go strings. An
/// attached Windows console keeps using <see cref="Console.Out" />, which shows such bytes as U+FFFD.
/// </remarks>
internal static class StandardOutputText
{
    private static Stream? s_standardOutput;

    internal static void Write(string text)
    {
        if (!GitleaksText.ContainsEscapedBytes(text) || (OperatingSystem.IsWindows() && !Console.IsOutputRedirected))
        {
            Console.Out.Write(text);
            Console.Out.Flush();
            return;
        }

        Console.Out.Flush();
        s_standardOutput ??= Console.OpenStandardOutput();
        s_standardOutput.Write(GitleaksText.GetBytes(text));
        s_standardOutput.Flush();
    }
}
