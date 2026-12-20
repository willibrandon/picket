using System.Diagnostics.CodeAnalysis;

namespace Picket.Compat;

/// <summary>
/// Reads a Gitleaks TOML config into <see cref="GitleaksViperConfig" /> exactly as Gitleaks 8.30.1 does, with the exact
/// text of the errors it reports.
/// </summary>
/// <remarks>
/// Gitleaks (<c>cmd/root.go</c> <c>initConfig</c> and <c>Config</c>) calls <c>viper.SetConfigType("toml")</c>,
/// <c>viper.ReadConfig</c> or <c>viper.ReadInConfig</c>, and then <c>viper.Unmarshal(&amp;vc)</c>. This reader runs
/// the same three steps: <see cref="GoTomlParser" /> for go-toml v2.2.3, <see cref="GitleaksViperSettings" /> for
/// viper's key lowercasing and <c>AllSettings</c>, and <see cref="GitleaksViperDecoder" /> for mapstructure.
/// <c>Translate</c> and its validation are not part of this step.
/// </remarks>
internal static class GitleaksViperConfigReader
{
    private const string ParseErrorPrefix = "While parsing config: ";

    /// <summary>Reads a config as Gitleaks does when its <c>--config</c> flag was not set.</summary>
    /// <param name="toml">The config bytes.</param>
    /// <param name="config">The decoded config when Gitleaks accepts it.</param>
    /// <param name="error">The error Gitleaks reports when it does not.</param>
    /// <returns><see langword="true" /> when the config reads and decodes.</returns>
    internal static bool TryRead(ReadOnlySpan<byte> toml, [NotNullWhen(true)] out GitleaksViperConfig? config, [NotNullWhen(false)] out GitleaksViperConfigError? error)
    {
        return TryRead(toml, configFlagValue: null, out config, out error);
    }

    /// <summary>Reads a config as Gitleaks does.</summary>
    /// <param name="toml">The config bytes.</param>
    /// <param name="configFlagValue">
    /// The <c>--config</c> flag value when the flag was set, otherwise <see langword="null" />; it only affects the
    /// <c>config</c> key of <see cref="GitleaksViperConfig.Settings" />.
    /// </param>
    /// <param name="config">The decoded config when Gitleaks accepts it.</param>
    /// <param name="error">The error Gitleaks reports when it does not.</param>
    /// <returns><see langword="true" /> when the config reads and decodes.</returns>
    internal static bool TryRead(
        ReadOnlySpan<byte> toml,
        string? configFlagValue,
        [NotNullWhen(true)] out GitleaksViperConfig? config,
        [NotNullWhen(false)] out GitleaksViperConfigError? error)
    {
        config = null;
        if (!GoTomlParser.TryParse(toml, out GoTomlTable? document, out string? parseError))
        {
            error = new GitleaksViperConfigError(GitleaksViperConfigErrorKind.Parse, string.Concat(ParseErrorPrefix, parseError));
            return false;
        }

        GoTomlTable settings;
        try
        {
            settings = GitleaksViperSettings.AllSettings(GitleaksViperSettings.Insensitivise(document), configFlagValue);
        }
        catch (GitleaksViperPanicException exception)
        {
            error = new GitleaksViperConfigError(GitleaksViperConfigErrorKind.Panic, exception.Message);
            return false;
        }

        if (!GitleaksViperDecoder.TryDecode(settings, out config, out string? decodeError))
        {
            error = new GitleaksViperConfigError(GitleaksViperConfigErrorKind.Decode, decodeError);
            return false;
        }

        error = null;
        return true;
    }
}
