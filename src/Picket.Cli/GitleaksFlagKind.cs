namespace Picket;

/// <summary>
/// Names the pflag value types Gitleaks 8.30.1 declares.
/// </summary>
internal enum GitleaksFlagKind
{
    /// <summary>A <c>string</c> flag.</summary>
    String,

    /// <summary>A <c>bool</c> flag, parsed with <c>strconv.ParseBool</c>.</summary>
    Bool,

    /// <summary>An <c>int</c> flag, parsed with <c>strconv.ParseInt(s, 0, 64)</c>.</summary>
    Int,

    /// <summary>A <c>uint</c> flag, parsed with <c>strconv.ParseUint(s, 0, 64)</c>.</summary>
    Uint,

    /// <summary>A <c>strings</c> flag, read as one CSV record per value.</summary>
    StringSlice,
}
