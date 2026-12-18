using System;

namespace WinIPC;

/// <summary>The outcome of an operation without a value, such as an acknowledged command.</summary>
public readonly struct IpcResult
{
    /// <summary>Creates a result.</summary>
    public IpcResult(IpcStatus status, int errorCode = IpcErrorCodes.None, string? errorMessage = null)
    {
        Status = status;
        ErrorCode = errorCode;
        ErrorMessage = errorMessage ?? string.Empty;
    }

    /// <summary>A successful result.</summary>
    public static IpcResult Success => new IpcResult(IpcStatus.Success);

    /// <summary>The outcome.</summary>
    public IpcStatus Status { get; }

    /// <summary>Whether <see cref="Status"/> is <see cref="IpcStatus.Success"/>.</summary>
    public bool IsSuccess => Status == IpcStatus.Success;

    /// <summary>The error code when <see cref="Status"/> is <see cref="IpcStatus.Error"/>.</summary>
    public int ErrorCode { get; }

    /// <summary>A description of the failure, or an empty string.</summary>
    public string ErrorMessage { get; }

    /// <summary>Throws <see cref="IpcRequestFailedException"/> unless the result is a success.</summary>
    public void ThrowIfFailed()
    {
        if (!IsSuccess)
        {
            throw new IpcRequestFailedException(Status, ErrorCode, IpcResultText.Describe(Status, ErrorCode, ErrorMessage));
        }
    }

    /// <inheritdoc />
    public override string ToString() => IsSuccess ? "Success" : IpcResultText.Describe(Status, ErrorCode, ErrorMessage);
}

/// <summary>The outcome of a request, with the response value on success.</summary>
/// <typeparam name="T">The response type.</typeparam>
public readonly struct IpcResult<T>
{
    private readonly T _value;

    private IpcResult(IpcStatus status, T value, int errorCode, string? errorMessage)
    {
        Status = status;
        _value = value;
        ErrorCode = errorCode;
        ErrorMessage = errorMessage ?? string.Empty;
    }

    /// <summary>Creates a successful result.</summary>
    public static IpcResult<T> Success(T value) => new IpcResult<T>(IpcStatus.Success, value, IpcErrorCodes.None, null);

    /// <summary>Creates a failed result.</summary>
    public static IpcResult<T> Failure(IpcStatus status, int errorCode = IpcErrorCodes.None, string? errorMessage = null)
    {
        if (status == IpcStatus.Success)
        {
            throw new ArgumentException("A failure can't have status Success.", nameof(status));
        }

        return new IpcResult<T>(status, default!, errorCode, errorMessage);
    }

    /// <summary>The outcome.</summary>
    public IpcStatus Status { get; }

    /// <summary>Whether <see cref="Status"/> is <see cref="IpcStatus.Success"/>.</summary>
    public bool IsSuccess => Status == IpcStatus.Success;

    /// <summary>The response value. Throws if the request failed.</summary>
    public T Value => IsSuccess ? _value : throw new InvalidOperationException("The request failed: " + ToString());

    /// <summary>The error code when <see cref="Status"/> is <see cref="IpcStatus.Error"/>.</summary>
    public int ErrorCode { get; }

    /// <summary>A description of the failure, or an empty string.</summary>
    public string ErrorMessage { get; }

    /// <summary>Returns the value, or throws <see cref="IpcRequestFailedException"/> if the request failed.</summary>
    public T GetValueOrThrow()
    {
        if (!IsSuccess)
        {
            throw new IpcRequestFailedException(Status, ErrorCode, IpcResultText.Describe(Status, ErrorCode, ErrorMessage));
        }

        return _value;
    }

    /// <inheritdoc />
    public override string ToString() => IsSuccess ? "Success" : IpcResultText.Describe(Status, ErrorCode, ErrorMessage);
}

internal static class IpcResultText
{
    public static string Describe(IpcStatus status, int errorCode, string message)
    {
        string text = status == IpcStatus.Error ? $"Error {errorCode}" : status.ToString();
        return string.IsNullOrEmpty(message) ? text : text + ": " + message;
    }
}
