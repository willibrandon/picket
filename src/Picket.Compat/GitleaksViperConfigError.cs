namespace Picket.Compat;

/// <summary>
/// Why Gitleaks would reject a config, with the exact text of the Go error.
/// </summary>
/// <param name="Kind">The step that failed.</param>
/// <param name="Message">
/// The Go error text: viper's <c>While parsing config: toml: ...</c> for <see cref="GitleaksViperConfigErrorKind.Parse" />,
/// mapstructure's <c>N error(s) decoding:</c> list for <see cref="GitleaksViperConfigErrorKind.Decode" />, or the panic
/// value for <see cref="GitleaksViperConfigErrorKind.Panic" />.
/// </param>
internal sealed record GitleaksViperConfigError(GitleaksViperConfigErrorKind Kind, string Message);
