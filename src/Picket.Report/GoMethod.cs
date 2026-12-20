namespace Picket.Report;

/// <summary>
/// Describes a method of a Go named type.
/// </summary>
internal sealed class GoMethod(string name, bool pointerReceiver, GoFuncSignature signature, Func<GoValue, GoValue[], GoValue> invoke)
{
    /// <summary>
    /// Gets the method name.
    /// </summary>
    public string Name { get; } = name;

    /// <summary>
    /// Gets a value indicating whether the method has a pointer receiver.
    /// </summary>
    public bool PointerReceiver { get; } = pointerReceiver;

    /// <summary>
    /// Gets the method signature without the receiver.
    /// </summary>
    public GoFuncSignature Signature { get; } = signature;

    /// <summary>
    /// Gets the method body. It receives the receiver value (the pointer for
    /// pointer receivers, the dereferenced value otherwise) and the arguments.
    /// </summary>
    public Func<GoValue, GoValue[], GoValue> Invoke { get; } = invoke;
}
