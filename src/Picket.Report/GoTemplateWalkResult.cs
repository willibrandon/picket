namespace Picket.Report;

/// <summary>
/// Signals break and continue out of a template walk, as Go's walk panics do.
/// </summary>
internal enum GoTemplateWalkResult
{
    None,
    Break,
    Continue,
}
