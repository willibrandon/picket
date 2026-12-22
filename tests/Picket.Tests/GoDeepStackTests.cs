using Picket.Engine;
using System.Runtime.CompilerServices;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GoDeepStack" />.
/// </summary>
[TestClass]
public sealed class GoDeepStackTests
{
    /// <summary>
    /// Verifies that the caller gets the stack-overflow result as soon as the work's stack runs out, while the work's
    /// thread has yet to unwind, as Go's fatal error ends Gitleaks without unwinding.
    /// </summary>
    [TestMethod]
    public void RunReturnsExhaustedResultWithoutWaitingForTheThreadToUnwind()
    {
        var unwind = new TaskCompletionSource();
        Task<string> run = Task.Run(() => GoDeepStack.Run(
            () =>
            {
                try
                {
                    RecurseUntilExhausted();
                    return "finished";
                }
                finally
                {
                    // Hold the thread before it finishes unwinding.
                    unwind.Task.Wait();
                }
            },
            () => "stack overflow",
            1 << 20));
        try
        {
            Assert.IsTrue(run.Wait(TimeSpan.FromMinutes(1)), "Run waited for the work's thread to unwind.");
            Assert.AreEqual("stack overflow", run.Result);
        }
        finally
        {
            unwind.SetResult();
        }
    }

    /// <summary>
    /// Verifies that work that finishes returns its own result on a thread with the requested stack.
    /// </summary>
    [TestMethod]
    public void RunReturnsTheWorkResult()
    {
        string result = GoDeepStack.Run(
            () => Thread.CurrentThread.IsBackground ? "background" : "foreground",
            () => "stack overflow",
            1 << 20);

        Assert.AreEqual("background", result);
    }

    /// <summary>
    /// Verifies that an exception from the work reaches the caller unchanged.
    /// </summary>
    [TestMethod]
    public void RunRethrowsTheWorkException()
    {
        InvalidDataException exception = Assert.ThrowsExactly<InvalidDataException>(
            () => GoDeepStack.Run<string>(() => throw new InvalidDataException("bad"), () => "stack overflow", 1 << 20));

        Assert.AreEqual("bad", exception.Message);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void RecurseUntilExhausted()
    {
        if (!RuntimeHelpers.TryEnsureSufficientExecutionStack())
        {
            GoDeepStack.ReportExhausted();
            throw new InsufficientExecutionStackException();
        }

        RecurseUntilExhausted();
    }
}
