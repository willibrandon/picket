namespace Picket.Compat;

/// <summary>
/// The Gitleaks step that rejected a config.
/// </summary>
internal enum GitleaksViperConfigErrorKind
{
    /// <summary><c>viper.ReadConfig</c> failed: go-toml rejected the document.</summary>
    Parse,

    /// <summary><c>viper.Unmarshal</c> failed: mapstructure could not decode a value.</summary>
    Decode,

    /// <summary><c>viper.Unmarshal</c> would panic; Gitleaks would crash instead of reporting an error.</summary>
    Panic,
}
