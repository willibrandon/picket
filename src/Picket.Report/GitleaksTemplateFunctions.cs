namespace Picket.Report;

/// <summary>
/// Holds the function map Gitleaks gives report templates: Sprig's
/// TxtFuncMap without env, expandenv, and getHostByName.
/// </summary>
internal static class GitleaksTemplateFunctions
{
    private static readonly byte[] s_templateName = "custom"u8.ToArray();

    /// <summary>Gets the functions by name.</summary>
    public static IReadOnlyDictionary<string, GoFunction> Functions { get; } = SprigFunctions.Create();

    /// <summary>
    /// Parses template text as Gitleaks' NewTemplateReporter does.
    /// </summary>
    public static GoTemplate ParseTemplate(byte[] text)
    {
        return GoTemplate.Parse(s_templateName, text, Functions);
    }
}
