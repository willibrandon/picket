namespace Picket.Report;

/// <summary>
/// Mirrors the reflect.Value flags that change text/template and fmt behavior.
/// </summary>
[Flags]
internal enum GoValueFlags : byte
{
    None = 0,
    Addressable = 1,
    ReadOnly = 2,
}
