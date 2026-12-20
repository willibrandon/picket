namespace Picket.Report;

/// <summary>
/// Builds Sprig v3.3.0's text function map.
/// </summary>
internal static class SprigFunctions
{
    /// <summary>
    /// Creates the function map without env, expandenv, and getHostByName.
    /// </summary>
    public static Dictionary<string, GoFunction> Create()
    {
        var functions = new Dictionary<string, GoFunction>(StringComparer.Ordinal);
        SprigStringFunctions.Register(functions);
        SprigNumericFunctions.Register(functions);
        SprigDefaultFunctions.Register(functions);
        SprigListFunctions.Register(functions);
        SprigDictFunctions.Register(functions);
        SprigDateFunctions.Register(functions);
        SprigJsonFunctions.Register(functions);
        SprigRegexFunctions.Register(functions);
        SprigCryptoFunctions.Register(functions);
        return functions;
    }

    /// <summary>
    /// Adds one function.
    /// </summary>
    public static void Add(Dictionary<string, GoFunction> functions, string name, GoFuncSignature signature, GoFuncBody body)
    {
        functions.Add(name, new GoFunction(name, signature, body));
    }
}
