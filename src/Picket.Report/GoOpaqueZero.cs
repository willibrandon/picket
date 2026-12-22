namespace Picket.Report;

/// <summary>
/// Registers zero values for opaque struct types such as time.Time.
/// </summary>
internal static class GoOpaqueZero
{
    private static readonly Dictionary<GoType, Func<GoValue>> s_factories = [];
    private static readonly Lock s_gate = new();

    /// <summary>
    /// Registers a zero value factory for an opaque type.
    /// </summary>
    public static void Register(GoType type, Func<GoValue> factory)
    {
        lock (s_gate)
        {
            s_factories[type] = factory;
        }
    }

    /// <summary>
    /// Gets the zero value of an opaque type.
    /// </summary>
    public static bool TryGet(GoType type, out GoValue value)
    {
        Func<GoValue>? factory;
        lock (s_gate)
        {
            s_factories.TryGetValue(type, out factory);
        }

        value = factory is null ? default : factory();
        return factory is not null;
    }
}
