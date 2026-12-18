using System.Threading;
using System.Threading.Tasks;

namespace WinIPC.Internal;

internal static class TaskHelpers
{
    /// <summary>Waits for <paramref name="task"/> but stops waiting (throwing <see cref="System.OperationCanceledException"/>) when the token fires.</summary>
    public static async Task<T> WaitWithCancellationAsync<T>(this Task<T> task, CancellationToken cancellationToken)
    {
        if (!cancellationToken.CanBeCanceled || task.IsCompleted)
        {
            return await task.ConfigureAwait(false);
        }

        var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using (cancellationToken.Register(static state => ((TaskCompletionSource<bool>)state!).TrySetResult(true), cancelled))
        {
            if (await Task.WhenAny(task, cancelled.Task).ConfigureAwait(false) != task)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }

        return await task.ConfigureAwait(false);
    }
}
