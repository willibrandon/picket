namespace Picket.Engine;

/// <summary>
/// Runs work that recurses as deeply as a Go goroutine can, on a thread with a large stack, and returns Go's
/// stack-overflow result without waiting for that thread to unwind.
/// </summary>
/// <remarks>
/// <para>
/// A goroutine that outgrows its stack ends the process with <c>fatal error: stack overflow</c>, and nothing unwinds.
/// .NET work can only stop by throwing, and an exception that crosses millions of frames takes .NET tens of seconds to
/// unwind. So the stack guard calls <see cref="ReportExhausted" /> where the stack ran out, which hands the caller the
/// work's stack-overflow result at once. The thread then unwinds in the background.
/// </para>
/// <para>
/// The thread is a background thread, so the CLI can exit, as Gitleaks does after its fatal error, while the thread is
/// still unwinding.
/// </para>
/// </remarks>
internal static class GoDeepStack
{
    [ThreadStatic]
    private static Action? s_exhausted;

    /// <summary>
    /// Runs work on a new thread with the given stack size and waits for its result.
    /// </summary>
    /// <typeparam name="T">The result type.</typeparam>
    /// <param name="work">The work.</param>
    /// <param name="exhaustedResult">
    /// Creates the result to return when the work runs out of stack. It runs on the work's thread where the stack ran
    /// out, so it must not recurse, and it must copy any state the work could still change while it unwinds.
    /// </param>
    /// <param name="maxStackSize">The stack size of the work's thread, in bytes.</param>
    /// <returns>The work's result, or the result of <paramref name="exhaustedResult" />.</returns>
    internal static T Run<T>(Func<T> work, Func<T> exhaustedResult, int maxStackSize)
    {
        ArgumentNullException.ThrowIfNull(work);
        ArgumentNullException.ThrowIfNull(exhaustedResult);

        var completion = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(
            () =>
            {
                s_exhausted = () => completion.TrySetResult(exhaustedResult());
                try
                {
                    completion.TrySetResult(work());
                }
                catch (Exception exception)
                {
                    completion.TrySetException(exception);
                }
                finally
                {
                    s_exhausted = null;
                }
            },
            maxStackSize)
        {
            IsBackground = true,
        };
        thread.Start();
        return completion.Task.GetAwaiter().GetResult();
    }

    /// <summary>
    /// Hands the caller of <see cref="Run{T}" /> the stack-overflow result of the work on the current thread. Does
    /// nothing on other threads, or when the result was already handed over.
    /// </summary>
    internal static void ReportExhausted()
    {
        Action? exhausted = s_exhausted;
        s_exhausted = null;
        exhausted?.Invoke();
    }
}
