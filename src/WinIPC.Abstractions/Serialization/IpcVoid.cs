using System;

namespace WinIPC;

/// <summary>An empty message, for requests that need no payload or no response value.</summary>
public readonly struct IpcVoid : IEquatable<IpcVoid>
{
    /// <summary>The only value.</summary>
    public static IpcVoid Value => default;

    /// <inheritdoc />
    public bool Equals(IpcVoid other) => true;

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is IpcVoid;

    /// <inheritdoc />
    public override int GetHashCode() => 0;

    /// <summary>Always true.</summary>
    public static bool operator ==(IpcVoid left, IpcVoid right) => true;

    /// <summary>Always false.</summary>
    public static bool operator !=(IpcVoid left, IpcVoid right) => false;
}
