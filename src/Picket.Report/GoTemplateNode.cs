using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// One node of a parsed Go text/template tree. A single class holds every
/// node kind; <see cref="Type"/> selects which members are meaningful.
/// </summary>
internal sealed class GoTemplateNode(GoTemplateNodeType type, int pos, GoTemplateTree tree)
{
    /// <summary>Gets the node type.</summary>
    public GoTemplateNodeType Type { get; } = type;

    /// <summary>Gets the byte position in the template text.</summary>
    public int Pos { get; } = pos;

    /// <summary>Gets the tree the node belongs to.</summary>
    public GoTemplateTree Tree { get; } = tree;

    /// <summary>Gets the child nodes of a list.</summary>
    public List<GoTemplateNode> Nodes { get; } = [];

    /// <summary>Gets or sets the text of a text or comment node.</summary>
    public byte[] Text { get; set; } = [];

    /// <summary>Gets or sets the line of an action, pipe, branch, or template node.</summary>
    public int Line { get; set; }

    /// <summary>Gets or sets a value indicating whether a pipeline assigns instead of declaring.</summary>
    public bool IsAssign { get; set; }

    /// <summary>Gets the declared variables of a pipeline.</summary>
    public List<GoTemplateNode> Decl { get; } = [];

    /// <summary>Gets the commands of a pipeline.</summary>
    public List<GoTemplateNode> Cmds { get; } = [];

    /// <summary>Gets the arguments of a command.</summary>
    public List<GoTemplateNode> Args { get; } = [];

    /// <summary>Gets or sets the pipeline of an action, branch, or template node.</summary>
    public GoTemplateNode? Pipe { get; set; }

    /// <summary>Gets or sets the body of a branch node.</summary>
    public GoTemplateNode? List { get; set; }

    /// <summary>Gets or sets the else body of a branch node.</summary>
    public GoTemplateNode? ElseList { get; set; }

    /// <summary>Gets or sets the identifiers of an identifier, field, or variable node.</summary>
    public string[] Ident { get; set; } = [];

    /// <summary>Gets or sets the base node of a chain.</summary>
    public GoTemplateNode? ChainBase { get; set; }

    /// <summary>Gets the field names of a chain.</summary>
    public List<string> ChainFields { get; } = [];

    /// <summary>Gets or sets the value of a bool node.</summary>
    public bool BoolValue { get; set; }

    /// <summary>Gets or sets a value indicating whether a number is integral.</summary>
    public bool IsInt { get; set; }

    /// <summary>Gets or sets a value indicating whether a number is an unsigned integer.</summary>
    public bool IsUint { get; set; }

    /// <summary>Gets or sets a value indicating whether a number is a float.</summary>
    public bool IsFloat { get; set; }

    /// <summary>Gets or sets a value indicating whether a number is complex.</summary>
    public bool IsComplex { get; set; }

    /// <summary>Gets or sets the signed value of a number.</summary>
    public long Int64 { get; set; }

    /// <summary>Gets or sets the unsigned value of a number.</summary>
    public ulong Uint64 { get; set; }

    /// <summary>Gets or sets the float value of a number.</summary>
    public double Float64 { get; set; }

    /// <summary>Gets or sets the complex value of a number.</summary>
    public System.Numerics.Complex Complex128 { get; set; }

    /// <summary>Gets or sets the quoted source of a string node, or the source of a number.</summary>
    public byte[] Quoted { get; set; } = [];

    /// <summary>Gets or sets the template name of a template node.</summary>
    public byte[] Name { get; set; } = [];

    /// <summary>
    /// Formats the node as Go's Node.String does.
    /// </summary>
    public byte[] Describe()
    {
        var builder = new GoByteBuilder();
        WriteTo(builder);
        return builder.ToArray();
    }

    /// <summary>
    /// Writes the node as Go's writeTo does.
    /// </summary>
    public void WriteTo(GoByteBuilder builder)
    {
        switch (Type)
        {
            case GoTemplateNodeType.List:
                foreach (GoTemplateNode node in Nodes)
                {
                    node.WriteTo(builder);
                }

                break;
            case GoTemplateNodeType.Text:
                builder.Append(Text);
                break;
            case GoTemplateNodeType.Comment:
                builder.AppendAscii("{{");
                builder.Append(Text);
                builder.AppendAscii("}}");
                break;
            case GoTemplateNodeType.Pipe:
                if (Decl.Count > 0)
                {
                    for (int i = 0; i < Decl.Count; i++)
                    {
                        if (i > 0)
                        {
                            builder.AppendAscii(", ");
                        }

                        Decl[i].WriteTo(builder);
                    }

                    builder.AppendAscii(IsAssign ? " = " : " := ");
                }

                for (int i = 0; i < Cmds.Count; i++)
                {
                    if (i > 0)
                    {
                        builder.AppendAscii(" | ");
                    }

                    Cmds[i].WriteTo(builder);
                }

                break;
            case GoTemplateNodeType.Action:
                builder.AppendAscii("{{");
                Pipe!.WriteTo(builder);
                builder.AppendAscii("}}");
                break;
            case GoTemplateNodeType.Command:
                for (int i = 0; i < Args.Count; i++)
                {
                    if (i > 0)
                    {
                        builder.Append((byte)' ');
                    }

                    if (Args[i].Type == GoTemplateNodeType.Pipe)
                    {
                        builder.Append((byte)'(');
                        Args[i].WriteTo(builder);
                        builder.Append((byte)')');
                        continue;
                    }

                    Args[i].WriteTo(builder);
                }

                break;
            case GoTemplateNodeType.Identifier:
                builder.AppendText(Ident[0]);
                break;
            case GoTemplateNodeType.Variable:
                for (int i = 0; i < Ident.Length; i++)
                {
                    if (i > 0)
                    {
                        builder.Append((byte)'.');
                    }

                    builder.AppendText(Ident[i]);
                }

                break;
            case GoTemplateNodeType.Dot:
                builder.Append((byte)'.');
                break;
            case GoTemplateNodeType.Nil:
                builder.AppendAscii("nil");
                break;
            case GoTemplateNodeType.Field:
                foreach (string ident in Ident)
                {
                    builder.Append((byte)'.');
                    builder.AppendText(ident);
                }

                break;
            case GoTemplateNodeType.Chain:
                if (ChainBase!.Type == GoTemplateNodeType.Pipe)
                {
                    builder.Append((byte)'(');
                    ChainBase.WriteTo(builder);
                    builder.Append((byte)')');
                }
                else
                {
                    ChainBase.WriteTo(builder);
                }

                foreach (string field in ChainFields)
                {
                    builder.Append((byte)'.');
                    builder.AppendText(field);
                }

                break;
            case GoTemplateNodeType.Bool:
                builder.AppendAscii(BoolValue ? "true" : "false");
                break;
            case GoTemplateNodeType.Number:
            case GoTemplateNodeType.String:
                builder.Append(Quoted);
                break;
            case GoTemplateNodeType.End:
                builder.AppendAscii("{{end}}");
                break;
            case GoTemplateNodeType.Else:
                builder.AppendAscii("{{else}}");
                break;
            case GoTemplateNodeType.If:
            case GoTemplateNodeType.Range:
            case GoTemplateNodeType.With:
                builder.AppendAscii("{{");
                builder.AppendAscii(Type == GoTemplateNodeType.If ? "if" : Type == GoTemplateNodeType.Range ? "range" : "with");
                builder.Append((byte)' ');
                Pipe!.WriteTo(builder);
                builder.AppendAscii("}}");
                List!.WriteTo(builder);
                if (ElseList is not null)
                {
                    builder.AppendAscii("{{else}}");
                    ElseList.WriteTo(builder);
                }

                builder.AppendAscii("{{end}}");
                break;
            case GoTemplateNodeType.Break:
                builder.AppendAscii("{{break}}");
                break;
            case GoTemplateNodeType.Continue:
                builder.AppendAscii("{{continue}}");
                break;
            case GoTemplateNodeType.Template:
                builder.AppendAscii("{{template ");
                builder.Append(GoStrconv.Quote(Name));
                if (Pipe is not null)
                {
                    builder.Append((byte)' ');
                    Pipe.WriteTo(builder);
                }

                builder.AppendAscii("}}");
                break;
        }
    }
}
