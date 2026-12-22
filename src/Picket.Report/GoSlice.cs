namespace Picket.Report;

/// <summary>
/// Holds a Go slice or array: a window over a shared backing array.
/// </summary>
internal sealed class GoSlice
{
    private GoSlice(GoValue[] backing, int offset, int length, int capacity, bool isNil, ulong address)
    {
        Backing = backing;
        Offset = offset;
        Length = length;
        Capacity = capacity;
        IsNil = isNil;
        Address = address;
    }

    /// <summary>
    /// Gets the nil slice.
    /// </summary>
    public static GoSlice Nil { get; } = new([], 0, 0, 0, isNil: true, address: 0);

    /// <summary>
    /// Gets the backing array.
    /// </summary>
    public GoValue[] Backing { get; }

    /// <summary>
    /// Gets the index of the first element in the backing array.
    /// </summary>
    public int Offset { get; }

    /// <summary>
    /// Gets the slice length.
    /// </summary>
    public int Length { get; }

    /// <summary>
    /// Gets the slice capacity.
    /// </summary>
    public int Capacity { get; }

    /// <summary>
    /// Gets a value indicating whether this is a nil slice.
    /// </summary>
    public bool IsNil { get; }

    /// <summary>
    /// Gets the fake address of the first element.
    /// </summary>
    public ulong Address { get; }

    /// <summary>
    /// Creates a slice that owns the given elements.
    /// </summary>
    public static GoSlice Create(GoValue[] elements)
    {
        return new GoSlice(elements, 0, elements.Length, elements.Length, isNil: false, elements.Length == 0 ? GoAddress.Next() : GoAddress.Next());
    }

    /// <summary>
    /// Creates a slice with extra capacity.
    /// </summary>
    public static GoSlice Create(GoValue[] backing, int length)
    {
        return new GoSlice(backing, 0, length, backing.Length, isNil: false, GoAddress.Next());
    }

    /// <summary>
    /// Gets an element.
    /// </summary>
    public GoValue this[int index] => Backing[Offset + index];

    /// <summary>
    /// Sets an element in the shared backing array.
    /// </summary>
    public void Set(int index, GoValue value)
    {
        Backing[Offset + index] = value;
    }

    /// <summary>
    /// Returns s[low:high:max] sharing the backing array.
    /// </summary>
    public GoSlice Reslice(int low, int high, int max)
    {
        return new GoSlice(Backing, Offset + low, high - low, max - low, isNil: false, Address + (ulong)low * 16);
    }

    /// <summary>
    /// Copies the elements into a new array.
    /// </summary>
    public GoValue[] ToArray()
    {
        return Backing.AsSpan(Offset, Length).ToArray();
    }
}
