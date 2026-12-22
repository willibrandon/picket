using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// A parsed Go text/template with its associated templates and functions.
/// </summary>
internal sealed class GoTemplate
{
    private GoTemplate(byte[] name, Dictionary<string, GoTemplateTree> templates, IReadOnlyDictionary<string, GoFunction> functions)
    {
        Name = name;
        Templates = templates;
        Functions = functions;
    }

    /// <summary>Gets the name of the template to execute.</summary>
    public byte[] Name { get; }

    /// <summary>Gets the associated templates by name.</summary>
    public Dictionary<string, GoTemplateTree> Templates { get; }

    /// <summary>Gets the function map added with Funcs.</summary>
    public IReadOnlyDictionary<string, GoFunction> Functions { get; }

    /// <summary>
    /// Parses template text as template.New(name).Funcs(functions).Parse(text) does.
    /// </summary>
    public static GoTemplate Parse(byte[] name, byte[] text, IReadOnlyDictionary<string, GoFunction> functions)
    {
        Dictionary<string, GoTemplateTree> trees = GoTemplateTree.Parse(
            name,
            text,
            functionName => functions.ContainsKey(functionName) || GoTemplateBuiltins.Functions.ContainsKey(functionName));
        return new GoTemplate(name, trees, functions);
    }

    /// <summary>
    /// Executes the template, appending output as it is produced. On error the
    /// output written so far stays in the builder, as with Go's io.Writer.
    /// </summary>
    public void Execute(GoByteBuilder output, GoValue data)
    {
        var executor = new GoTemplateExecutor(this, output);
        executor.Run(GitleaksText.Decode(Name), data);
    }

    /// <summary>
    /// Finds a function as text/template's findFunction does.
    /// </summary>
    public bool TryFindFunction(string name, out GoFunction function, out bool isBuiltin)
    {
        if (Functions.TryGetValue(name, out GoFunction? found))
        {
            function = found;
            isBuiltin = false;
            return true;
        }

        if (GoTemplateBuiltins.Functions.TryGetValue(name, out found))
        {
            function = found;
            isBuiltin = true;
            return true;
        }

        function = null!;
        isBuiltin = false;
        return false;
    }
}
