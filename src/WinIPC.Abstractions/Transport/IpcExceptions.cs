using System;

namespace WinIPC;

/// <summary>Base class for errors raised by WinIPC.</summary>
public class IpcException : Exception
{
    /// <summary>Creates an exception.</summary>
    public IpcException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IpcException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public IpcException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Another process already listens on the endpoint, so the host can't start. This can mean the name was taken on purpose.</summary>
public class IpcEndpointInUseException : IpcException
{
    /// <summary>Creates an exception.</summary>
    public IpcEndpointInUseException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IpcEndpointInUseException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public IpcEndpointInUseException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The transport failed, for example because a Windows API call returned an error.</summary>
public class IpcTransportException : IpcException
{
    /// <summary>Creates an exception.</summary>
    public IpcTransportException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IpcTransportException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public IpcTransportException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The handshake failed or the peer rejected the connection.</summary>
public class IpcHandshakeException : IpcException
{
    /// <summary>Creates an exception.</summary>
    public IpcHandshakeException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IpcHandshakeException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public IpcHandshakeException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Thrown by a request handler to return a specific error code and message to the caller.
/// Any other exception from a handler is reported as <see cref="IpcErrorCodes.HandlerFailed"/>.
/// </summary>
public class IpcHandlerException : IpcException
{
    /// <summary>Creates an exception with an error code and a message that is sent to the caller.</summary>
    public IpcHandlerException(int errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    /// <summary>Creates an exception.</summary>
    public IpcHandlerException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IpcHandlerException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public IpcHandlerException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>The error code sent to the caller.</summary>
    public int ErrorCode { get; }
}

/// <summary>A request did not succeed. Thrown by <see cref="IpcResult{T}.GetValueOrThrow"/>.</summary>
public class IpcRequestFailedException : IpcException
{
    /// <summary>Creates an exception for a failed request.</summary>
    public IpcRequestFailedException(IpcStatus status, int errorCode, string message)
        : base(message)
    {
        Status = status;
        ErrorCode = errorCode;
    }

    /// <summary>Creates an exception.</summary>
    public IpcRequestFailedException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IpcRequestFailedException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public IpcRequestFailedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Why the request failed.</summary>
    public IpcStatus Status { get; }

    /// <summary>The error code, when <see cref="Status"/> is <see cref="IpcStatus.Error"/>.</summary>
    public int ErrorCode { get; }
}

/// <summary>
/// The two sides use different security settings (handshake mode or message integrity). WinIPC never falls back to the
/// weaker setting; align the settings on both sides.
/// </summary>
public class IpcSecurityMismatchException : IpcHandshakeException
{
    /// <summary>Creates the exception.</summary>
    public IpcSecurityMismatchException()
    {
    }

    /// <summary>Creates the exception with a message.</summary>
    public IpcSecurityMismatchException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with a message and the exception that caused it.</summary>
    public IpcSecurityMismatchException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>No registered app could take an action: none is registered, or none was running and trusted (<c>IpcActionRouter</c>).</summary>
public class IpcRoutingException : IpcException
{
    /// <summary>Creates an exception.</summary>
    public IpcRoutingException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IpcRoutingException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public IpcRoutingException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
