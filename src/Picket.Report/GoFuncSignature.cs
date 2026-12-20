namespace Picket.Report;

/// <summary>
/// Describes the parameters and results of a Go function or method.
/// </summary>
internal sealed class GoFuncSignature(GoType[] parameters, bool isVariadic, GoType[] results)
{
    /// <summary>
    /// Gets the parameter types. A variadic signature ends with a slice type.
    /// </summary>
    public GoType[] Parameters { get; } = parameters;

    /// <summary>
    /// Gets a value indicating whether the last parameter is variadic.
    /// </summary>
    public bool IsVariadic { get; } = isVariadic;

    /// <summary>
    /// Gets the result types.
    /// </summary>
    public GoType[] Results { get; } = results;

    /// <summary>
    /// Gets the Go spelling of the signature after the func keyword.
    /// </summary>
    public string Describe()
    {
        var builder = new System.Text.StringBuilder();
        builder.Append('(');
        for (int i = 0; i < Parameters.Length; i++)
        {
            if (i > 0)
            {
                builder.Append(", ");
            }

            if (IsVariadic && i == Parameters.Length - 1)
            {
                builder.Append("...").Append(Parameters[i].Elem!.Name);
            }
            else
            {
                builder.Append(Parameters[i].Name);
            }
        }

        builder.Append(')');
        if (Results.Length == 1)
        {
            builder.Append(' ').Append(Results[0].Name);
        }
        else if (Results.Length > 1)
        {
            builder.Append(" (");
            for (int i = 0; i < Results.Length; i++)
            {
                if (i > 0)
                {
                    builder.Append(", ");
                }

                builder.Append(Results[i].Name);
            }

            builder.Append(')');
        }

        return builder.ToString();
    }
}
