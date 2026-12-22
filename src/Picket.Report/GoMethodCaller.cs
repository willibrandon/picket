namespace Picket.Report;

/// <summary>
/// Calls Go methods with reflect's receiver adjustments.
/// </summary>
internal static class GoMethodCaller
{
    /// <summary>
    /// Gets the nil dereference runtime error text.
    /// </summary>
    public const string NilDereference = "runtime error: invalid memory address or nil pointer dereference";

    /// <summary>
    /// Calls a method from the method set of the receiver's type.
    /// </summary>
    public static GoValue Call(GoValue receiver, GoMethod method, GoValue[] arguments)
    {
        if (method.PointerReceiver)
        {
            if (receiver.Kind != GoKind.Pointer)
            {
                receiver = receiver.Addr();
            }

            return method.Invoke(receiver.StripFlags(), arguments);
        }

        if (receiver.Kind == GoKind.Pointer)
        {
            if (receiver.IsNil)
            {
                throw new GoCallException(NilDereference);
            }

            receiver = receiver.Elem();
        }

        return method.Invoke(receiver.StripFlags(), arguments);
    }

    /// <summary>
    /// Calls a String-like method with no parameters and a string result if
    /// the value's method set has it.
    /// </summary>
    public static bool TryCallStringMethod(GoValue value, string name, out byte[] result)
    {
        result = [];
        if (!value.IsValid || !value.Type!.HasStringMethod(name))
        {
            return false;
        }

        GoMethod method = value.Type.MethodByName(name)!;
        result = Call(value, method, []).StringBytes;
        return true;
    }
}
