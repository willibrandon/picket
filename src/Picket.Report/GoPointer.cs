using System.Runtime.CompilerServices;

namespace Picket.Report;

/// <summary>
/// Holds a non-nil Go pointer.
/// </summary>
internal sealed class GoPointer
{
    private static readonly ConditionalWeakTable<object, GoPointer> s_owners = [];

    /// <summary>
    /// Creates a pointer to a value.
    /// </summary>
    public GoPointer(GoValue target)
    {
        Target = target.StripFlags().WithFlags(GoValueFlags.Addressable);
        Register();
    }

    /// <summary>
    /// Gets the value the pointer points to.
    /// </summary>
    public GoValue Target { get; private set; }

    /// <summary>Gets the fake address used when printing the pointer.</summary>
    public ulong Address { get; } = GoAddress.Next();

    /// <summary>
    /// Stores a new value at the pointed-to location, as *p = v does.
    /// </summary>
    public void Assign(GoValue value)
    {
        Target = value.StripFlags().WithFlags(GoValueFlags.Addressable);
        Register();
    }

    /// <summary>
    /// Finds the pointer whose target is this addressable value, so taking
    /// its address again yields the same pointer, as in Go.
    /// </summary>
    public static GoPointer? FindOwner(GoValue value)
    {
        if (value.Payload is GoStruct payload && s_owners.TryGetValue(payload, out GoPointer? owner)
            && ReferenceEquals(owner.Target.Payload, payload) && ReferenceEquals(owner.Target.Type, value.Type))
        {
            return owner;
        }

        return null;
    }

    private void Register()
    {
        if (Target.Payload is GoStruct payload)
        {
            s_owners.AddOrUpdate(payload, this);
        }
    }
}
