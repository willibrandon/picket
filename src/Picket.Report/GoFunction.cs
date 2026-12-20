namespace Picket.Report;

/// <summary>
/// A function a template can call: a Go func type plus its body.
/// </summary>
internal sealed class GoFunction(string name, GoFuncSignature signature, GoFuncBody body)
{
    /// <summary>Gets the function name in the function map.</summary>
    public string Name { get; } = name;

    /// <summary>Gets the function signature.</summary>
    public GoFuncSignature Signature { get; } = signature;

    /// <summary>Gets the Go func type.</summary>
    public GoType Type { get; } = GoType.CreateFunc(signature);

    /// <summary>Gets the function body.</summary>
    public GoFuncBody Body { get; } = body;
}
