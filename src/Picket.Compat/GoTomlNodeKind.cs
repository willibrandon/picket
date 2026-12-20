namespace Picket.Compat;

/// <summary>
/// The kinds of go-toml v2 <c>unstable.Node</c> that the parser produces for a document.
/// </summary>
internal enum GoTomlNodeKind
{
    /// <summary>A key part.</summary>
    Key,

    /// <summary>A <c>[table]</c> header.</summary>
    Table,

    /// <summary>An <c>[[array table]]</c> header.</summary>
    ArrayTable,

    /// <summary>A <c>key = value</c> pair.</summary>
    KeyValue,

    /// <summary>An array value.</summary>
    Array,

    /// <summary>An inline table value.</summary>
    InlineTable,

    /// <summary>A string value.</summary>
    String,

    /// <summary>A boolean value.</summary>
    Bool,

    /// <summary>A floating-point value, not yet converted.</summary>
    Float,

    /// <summary>An integer value, not yet converted.</summary>
    Integer,

    /// <summary>A local date value, not yet converted.</summary>
    LocalDate,

    /// <summary>A local time value, not yet converted.</summary>
    LocalTime,

    /// <summary>A local date-time value, not yet converted.</summary>
    LocalDateTime,

    /// <summary>An offset date-time value, not yet converted.</summary>
    DateTime,
}
