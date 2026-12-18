using System;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC.Internal;

/// <summary>Runs user handlers on the thread pool or on a configured synchronization context.</summary>
internal static class HandlerInvoker
{
    public static Task<T> Run<T>(SynchronizationContext? context, Func<Task<T>> handler)
    {
        if (context is null)
        {
            return Task.Run(handler);
        }

        var completion = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        context.Post(
            _ =>
            {
                Task<T> task;
                try
                {
                    task = handler();
                }
#pragma warning disable CA1031 // The exception is handed to the caller.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    completion.TrySetException(ex);
                    return;
                }

                task.ContinueWith(
                    t =>
                    {
                        if (t.IsFaulted)
                        {
                            completion.TrySetException(t.Exception!.InnerExceptions);
                        }
                        else if (t.IsCanceled)
                        {
                            completion.TrySetCanceled();
                        }
                        else
                        {
                            completion.TrySetResult(t.Result);
                        }
                    },
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            },
            null);
        return completion.Task;
    }
}
