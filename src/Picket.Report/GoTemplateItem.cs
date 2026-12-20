namespace Picket.Report;

/// <summary>
/// Mirrors a text/template lexer item.
/// </summary>
internal readonly struct GoTemplateItem(GoTemplateItemType type, int pos, byte[] value, int line)
{
    /// <summary>Gets the item type.</summary>
    public GoTemplateItemType Type { get; } = type;

    /// <summary>Gets the byte offset in the template text.</summary>
    public int Pos { get; } = pos;

    /// <summary>Gets the item text.</summary>
    public byte[] Value { get; } = value;

    /// <summary>Gets the line number at the start of the item.</summary>
    public int Line { get; } = line;

    /// <summary>
    /// Formats the item as Go's item.String does.
    /// </summary>
    public byte[] Describe()
    {
        if (Type == GoTemplateItemType.Eof)
        {
            return "EOF"u8.ToArray();
        }

        if (Type == GoTemplateItemType.Error)
        {
            return Value;
        }

        if (Type > GoTemplateItemType.Keyword)
        {
            return GoFmt.Sprintf("<%s>"u8, GoValue.FromString(Value));
        }

        if (Value.Length > 10)
        {
            return GoFmt.Sprintf("%.10q..."u8, GoValue.FromString(Value));
        }

        return GoFmt.Sprintf("%q"u8, GoValue.FromString(Value));
    }
}
