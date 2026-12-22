namespace Picket.Report;

/// <summary>
/// A settable location mergo can store into, as a settable reflect.Value is.
/// </summary>
internal sealed class GoMergoLocation(Action<GoValue> store, object identity, int index = -1)
{
    /// <summary>Gets the object that identifies the location for cycle checks.</summary>
    public object Identity { get; } = index < 0 ? identity : (identity, index);

    /// <summary>
    /// Stores a value as reflect.Value.Set does, checking assignability.
    /// </summary>
    public void Set(GoValue current, GoValue value)
    {
        GoType target = current.Type!;
        if (!value.Type!.AssignableTo(target))
        {
            throw new GoCallException("reflect.Set: value of type " + value.Type.Name + " is not assignable to type " + target.Name);
        }

        if (target.Kind == GoKind.Interface && value.Kind != GoKind.Interface)
        {
            value = GoValue.FromInterface(target, value);
        }

        store(Copy(value));
    }

    /// <summary>
    /// Copies a value for assignment: structs and arrays are values in Go.
    /// </summary>
    public static GoValue Copy(GoValue value)
    {
        value = value.StripFlags();
        if (value.Kind == GoKind.Struct && value.Payload is GoStruct holder)
        {
            return GoValue.FromStruct(value.Type!, [.. holder.Fields]);
        }

        return value;
    }
}
