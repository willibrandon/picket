namespace Picket.Report;

/// <summary>
/// Stops runaway recursion the way Go's stack limit does, without
/// overflowing the .NET stack.
/// </summary>
internal static class GoStackGuard
{
    /// <summary>The recursion depth treated as Go's stack overflow.</summary>
    public const int MaxDepth = 20000;

    /// <summary>
    /// Throws <see cref="GoFatalException"/> when the depth exceeds the limit.
    /// </summary>
    public static void Enter(int depth)
    {
        if (depth > MaxDepth)
        {
            throw new GoFatalException("stack overflow");
        }
    }
}
