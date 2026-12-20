namespace Picket.Report;

/// <summary>
/// Models Go error values created by errors.New.
/// </summary>
internal static class GoErrors
{
    static GoErrors()
    {
        ErrorStringType = GoType.CreateStruct("errors.errorString", new GoStructField("s", GoType.String));
        ErrorStringType.AddMethod(new GoMethod(
            "Error",
            pointerReceiver: true,
            new GoFuncSignature([], isVariadic: false, [GoType.String]),
            static (receiver, _) => receiver.IsNil ? throw new GoCallException(GoMethodCaller.NilDereference) : receiver.Elem().Field(0).StripFlags()));
    }

    /// <summary>Gets the errors.errorString struct type.</summary>
    public static GoType ErrorStringType { get; }

    /// <summary>
    /// Creates the *errors.errorString errors.New returns.
    /// </summary>
    public static GoValue New(byte[] message)
    {
        return GoValue.PointerTo(GoValue.FromStruct(ErrorStringType, GoValue.FromString(message)));
    }

    /// <summary>
    /// Creates a nil error interface value.
    /// </summary>
    public static GoValue Nil => GoValue.Zero(GoType.Error);
}
