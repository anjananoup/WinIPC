using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace WinIPC.Windows;

/// <summary>
/// Action registrations in the Windows registry, under <c>Software\WinIPC\Actions</c> of <c>HKEY_CURRENT_USER</c>
/// (<see cref="CurrentUser"/>) or <c>HKEY_LOCAL_MACHINE</c> (<see cref="Machine"/>). <see cref="All"/> reads both.
/// </summary>
/// <remarks>
/// <para><b>Who can write:</b> <see cref="CurrentUser"/> by every process of the user at medium integrity or above (not
/// low-integrity or AppContainer processes); <see cref="Machine"/> by administrators only, as the registry's default
/// permissions allow. Every user can read <see cref="Machine"/>. AppContainer (packaged, sandboxed) apps usually can't
/// read either; give them an explicit endpoint instead.</para>
/// <para><b>Recommendation:</b> register machine-wide from your installer for services and privileged actions, and filter
/// the router to <see cref="IpcActionScope.Machine"/> entries for those (<see cref="IpcActionRouterOptions.Filter"/>).
/// Per-user entries are fine for desktop apps, together with <c>TrustHosts</c> rules on the client.</para>
/// <para>Keys are named by SHA-256 of the action and endpoint, because registry key names are case-insensitive and
/// can't hold every character an action name may. The names themselves are stored as values. Both 32-bit and 64-bit
/// processes see the same entries. Entries that don't parse are skipped.</para>
/// </remarks>
public sealed class WindowsActionRegistry : IIpcActionRegistry
{
    /// <summary>The registry path under the hive.</summary>
    public const string DefaultPath = @"Software\WinIPC\Actions";

    private const int MaxEntriesPerAction = 256;
    private const int MaxEndpointLength = 256;
    private static readonly IntPtr HkeyCurrentUser = new(unchecked((int)0x80000001));
    private static readonly IntPtr HkeyLocalMachine = new(unchecked((int)0x80000002));

    private readonly IntPtr _hive;
    private readonly string _path;
    private readonly IpcActionScope _scope;
    private readonly WindowsActionRegistry[]? _sources;

    private WindowsActionRegistry(IpcActionScope scope, string path)
    {
        _scope = scope;
        _hive = scope == IpcActionScope.Machine ? HkeyLocalMachine : HkeyCurrentUser;
        _path = path;
    }

    private WindowsActionRegistry(params WindowsActionRegistry[] sources)
    {
        _sources = sources;
        _path = DefaultPath;
    }

    /// <summary>The current user's registrations (<c>HKEY_CURRENT_USER</c>).</summary>
    public static WindowsActionRegistry CurrentUser { get; } = new(IpcActionScope.CurrentUser, DefaultPath);

    /// <summary>The machine's registrations (<c>HKEY_LOCAL_MACHINE</c>); registering needs administrator rights.</summary>
    public static WindowsActionRegistry Machine { get; } = new(IpcActionScope.Machine, DefaultPath);

    /// <summary>
    /// Both: <see cref="Find"/> returns machine and per-user entries, each with its <see cref="IpcActionRegistration.Scope"/>.
    /// Read-only: register through <see cref="CurrentUser"/> or <see cref="Machine"/>.
    /// </summary>
    public static WindowsActionRegistry All { get; } = new(Machine, CurrentUser);

    /// <summary>A registry under another path of the current user's hive, for tests.</summary>
    internal static WindowsActionRegistry ForTests(string path) => new(IpcActionScope.CurrentUser, path);

    /// <inheritdoc />
    /// <exception cref="UnauthorizedAccessException">No write access (for example, <see cref="Machine"/> without administrator rights).</exception>
    public void Register(IpcActionRegistration registration)
    {
        if (registration is null)
        {
            throw new ArgumentNullException(nameof(registration));
        }

        ThrowIfReadOnly();
        registration.Validate();
        if (registration.Endpoint.Length > MaxEndpointLength)
        {
            throw new ArgumentException($"The endpoint is longer than {MaxEndpointLength} characters.", nameof(registration));
        }

        IntPtr actionKey = Create(_hive, _path + "\\" + Hash(registration.Action));
        try
        {
            SetString(actionKey, "Action", registration.Action);
            string entryName = Hash(registration.Endpoint);
            Check(RegDeleteTreeW(actionKey, entryName), allowMissing: true); // a fresh entry, without old properties
            IntPtr entry = Create(actionKey, entryName);
            try
            {
                SetString(entry, "Endpoint", registration.Endpoint);
                if (registration.AppName is not null)
                {
                    SetString(entry, "AppName", registration.AppName);
                }

                SetValue(entry, "Priority", RegDword, BitConverter.GetBytes(registration.Priority));
                if (registration.Activation is { } activation)
                {
                    SetValue(entry, "ActivationKind", RegDword, BitConverter.GetBytes((int)activation.Kind));
                    SetString(entry, "ActivationTarget", activation.Target);
                    if (activation.Arguments is not null)
                    {
                        SetString(entry, "ActivationArguments", activation.Arguments);
                    }
                }
                SetValue(entry, "Registered", RegQword, BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()));
                if (registration.Properties.Count > 0)
                {
                    IntPtr properties = Create(entry, "Properties");
                    try
                    {
                        foreach (KeyValuePair<string, string> property in registration.Properties)
                        {
                            SetString(properties, property.Key, property.Value);
                        }
                    }
                    finally
                    {
                        RegCloseKey(properties);
                    }
                }
            }
            finally
            {
                RegCloseKey(entry);
            }
        }
        finally
        {
            RegCloseKey(actionKey);
        }
    }

    /// <inheritdoc />
    public bool Unregister(string action, string endpoint)
    {
        ThrowIfReadOnly();
        if (string.IsNullOrEmpty(action) || string.IsNullOrEmpty(endpoint))
        {
            return false;
        }

        IntPtr actionKey = Open(_hive, _path + "\\" + Hash(action), KeyRead | KeyWrite | Delete);
        if (actionKey == IntPtr.Zero)
        {
            return false;
        }

        bool removed;
        try
        {
            removed = Check(RegDeleteTreeW(actionKey, Hash(endpoint)), allowMissing: true);
            if (SubKeyNames(actionKey).Count > 0)
            {
                return removed;
            }
        }
        finally
        {
            RegCloseKey(actionKey);
        }

        // The last entry went: remove the action's key too.
        IntPtr parent = Open(_hive, _path, KeyRead | KeyWrite | Delete);
        if (parent != IntPtr.Zero)
        {
            try
            {
                Check(RegDeleteTreeW(parent, Hash(action)), allowMissing: true);
            }
            finally
            {
                RegCloseKey(parent);
            }
        }

        return removed;
    }

    /// <inheritdoc />
    public IReadOnlyList<IpcActionRegistration> Find(string action)
    {
        if (string.IsNullOrEmpty(action))
        {
            return Array.Empty<IpcActionRegistration>();
        }

        if (_sources is not null)
        {
            return _sources.SelectMany(s => s.Find(action)).ToList();
        }

        ThrowIfNotWindows();
        var result = new List<IpcActionRegistration>();
        IntPtr actionKey = Open(_hive, _path + "\\" + Hash(action), KeyRead);
        if (actionKey == IntPtr.Zero)
        {
            return result;
        }

        try
        {
            // The key name is a hash; the stored name must match, or the key belongs to something else.
            if (!string.Equals(GetString(actionKey, "Action"), action, StringComparison.Ordinal))
            {
                return result;
            }

            foreach (string name in SubKeyNames(actionKey).Take(MaxEntriesPerAction))
            {
                IpcActionRegistration? entry = ReadEntry(actionKey, name, action);
                if (entry is not null)
                {
                    result.Add(entry);
                }
            }
        }
        finally
        {
            RegCloseKey(actionKey);
        }

        return result;
    }

    /// <inheritdoc />
    public override string ToString() => _sources is null ? $"{(_scope == IpcActionScope.Machine ? "HKLM" : "HKCU")}\\{_path}" : "HKLM + HKCU\\" + _path;

    private IpcActionRegistration? ReadEntry(IntPtr actionKey, string name, string action)
    {
        IntPtr entry = Open(actionKey, name, KeyRead);
        if (entry == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            string? endpoint = GetString(entry, "Endpoint");
            if (string.IsNullOrWhiteSpace(endpoint) || endpoint!.Length > MaxEndpointLength || !string.Equals(Hash(endpoint), name, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            byte[]? priority = GetValue(entry, "Priority", RegDword);
            byte[]? registered = GetValue(entry, "Registered", RegQword);
            var registration = new IpcActionRegistration(action, endpoint)
            {
                AppName = Truncate(GetString(entry, "AppName"), 256),
                Priority = priority is { Length: 4 } ? BitConverter.ToInt32(priority, 0) : 0,
                Scope = _scope,
                RegisteredAt = registered is { Length: 8 } && BitConverter.ToInt64(registered, 0) is long fileTime && fileTime >= 0 && fileTime < DateTime.MaxValue.ToFileTimeUtc()
                    ? new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime))
                    : DateTimeOffset.MinValue,
            };
            registration.Activation = ReadActivation(entry);
            IntPtr properties = Open(entry, "Properties", KeyRead);
            if (properties != IntPtr.Zero)
            {
                try
                {
                    foreach (KeyValuePair<string, string> property in StringValues(properties).Take(32))
                    {
                        registration.Properties[property.Key] = property.Value;
                    }
                }
                finally
                {
                    RegCloseKey(properties);
                }
            }

            return registration;
        }
        finally
        {
            RegCloseKey(entry);
        }
    }

    /// <summary>The entry's activation; null when it has none or it doesn't parse (the entry is still usable while the app runs).</summary>
    private static IpcActivation? ReadActivation(IntPtr entry)
    {
        byte[]? kind = GetValue(entry, "ActivationKind", RegDword);
        if (kind is not { Length: 4 })
        {
            return null;
        }

        try
        {
            return IpcActivation.From((IpcActivationKind)BitConverter.ToInt32(kind, 0), GetString(entry, "ActivationTarget"), GetString(entry, "ActivationArguments"));
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private void ThrowIfReadOnly()
    {
        if (_sources is not null)
        {
            throw new InvalidOperationException("WindowsActionRegistry.All only reads; register through CurrentUser or Machine.");
        }

        ThrowIfNotWindows();
    }

    private static void ThrowIfNotWindows()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("WindowsActionRegistry needs Windows.");
        }
    }

    private static string Hash(string text)
    {
        byte[] hash = HandshakeHash(Encoding.UTF8.GetBytes(text));
        var builder = new StringBuilder(64);
        foreach (byte b in hash)
        {
            builder.Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
        }

        return builder.ToString();
    }

    private static byte[] HandshakeHash(byte[] data) => WinIPC.Protocol.HandshakeCrypto.Hash(data);

    private static string? Truncate(string? text, int length) => text is null || text.Length <= length ? text : text.Substring(0, length);

    // ------------------------------------------------------------------ registry helpers

    private IntPtr Create(IntPtr parent, string path)
    {
        int error = RegCreateKeyExW(parent, path, 0, IntPtr.Zero, 0, KeyRead | KeyWrite | Delete | KeyWow64_64, IntPtr.Zero, out IntPtr key, out _);
        if (error == ErrorAccessDenied)
        {
            throw new UnauthorizedAccessException($"No write access to {ToString()}{(_scope == IpcActionScope.Machine ? "; registering machine-wide needs administrator rights" : string.Empty)}.");
        }

        Check(error, allowMissing: false);
        return key;
    }

    /// <summary>Opens a key, or returns zero if it doesn't exist or can't be read.</summary>
    private static IntPtr Open(IntPtr parent, string path, int access)
    {
        int error = RegOpenKeyExW(parent, path, 0, access | KeyWow64_64, out IntPtr key);
        if (error is ErrorFileNotFound or ErrorAccessDenied)
        {
            return IntPtr.Zero;
        }

        Check(error, allowMissing: false);
        return key;
    }

    /// <summary>Throws for an error; returns false for "not found" when allowed, true for success.</summary>
    private static bool Check(int error, bool allowMissing)
    {
        if (error == 0)
        {
            return true;
        }

        if (allowMissing && error == ErrorFileNotFound)
        {
            return false;
        }

        if (error == ErrorAccessDenied)
        {
            throw new UnauthorizedAccessException("Access to the action registry was denied.");
        }

        throw new IpcTransportException($"A registry call failed with Windows error {error}.");
    }

    private static void SetString(IntPtr key, string name, string value)
    {
        byte[] data = Encoding.Unicode.GetBytes(value + "\0");
        SetValue(key, name, RegSz, data);
    }

    private static void SetValue(IntPtr key, string name, int type, byte[] data)
        => Check(RegSetValueExW(key, name, 0, type, data, data.Length), allowMissing: false);

    private static string? GetString(IntPtr key, string name)
    {
        byte[]? data = GetValue(key, name, RegSz);
        if (data is null)
        {
            return null;
        }

        string text = Encoding.Unicode.GetString(data, 0, data.Length & ~1);
        int end = text.IndexOf('\0');
        return end >= 0 ? text.Substring(0, end) : text;
    }

    /// <summary>A value's bytes if it exists, has <paramref name="type"/> and is at most 4 KB; otherwise null.</summary>
    private static byte[]? GetValue(IntPtr key, string name, int type)
    {
        int size = 0;
        int error = RegQueryValueExW(key, name, IntPtr.Zero, out int actualType, null, ref size);
        if (error != 0 || actualType != type || size < 0 || size > 4096)
        {
            return null;
        }

        byte[] data = new byte[size];
        error = RegQueryValueExW(key, name, IntPtr.Zero, out actualType, data, ref size);
        if (error != 0 || actualType != type || size > data.Length)
        {
            return null;
        }

        if (size < data.Length)
        {
            Array.Resize(ref data, size);
        }

        return data;
    }

    private static List<string> SubKeyNames(IntPtr key)
    {
        var names = new List<string>();
        byte[] buffer = new byte[2 * 256];
        for (int index = 0; names.Count <= MaxEntriesPerAction; index++)
        {
            int length = 256;
            int error = RegEnumKeyExW(key, index, buffer, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (error == ErrorNoMoreItems)
            {
                break;
            }

            if (error == ErrorMoreData)
            {
                continue; // longer than any name WinIPC writes
            }

            Check(error, allowMissing: false);
            names.Add(Encoding.Unicode.GetString(buffer, 0, 2 * length));
        }

        return names;
    }

    private static List<KeyValuePair<string, string>> StringValues(IntPtr key)
    {
        var values = new List<KeyValuePair<string, string>>();
        byte[] nameBuffer = new byte[2 * 128];
        for (int index = 0; values.Count < 32 && index < 1024; index++)
        {
            int nameLength = 128;
            int size = 0;
            int error = RegEnumValueW(key, index, nameBuffer, ref nameLength, IntPtr.Zero, IntPtr.Zero, null, ref size);
            if (error == ErrorNoMoreItems)
            {
                break;
            }

            if (error != 0 || nameLength == 0 || nameLength > 64)
            {
                continue;
            }

            string name = Encoding.Unicode.GetString(nameBuffer, 0, 2 * nameLength);
            string? value = GetString(key, name);
            if (value is not null && value.Length <= 1024)
            {
                values.Add(new KeyValuePair<string, string>(name, value));
            }
        }

        return values;
    }

    // ------------------------------------------------------------------ advapi32

    private const string Advapi32 = "advapi32.dll";
    private const int KeyRead = 0x20019;
    private const int KeyWrite = 0x20006;
    private const int Delete = 0x10000;
    private const int KeyWow64_64 = 0x0100;
    private const int RegSz = 1;
    private const int RegDword = 4;
    private const int RegQword = 11;
    private const int ErrorFileNotFound = 2;
    private const int ErrorAccessDenied = 5;
    private const int ErrorMoreData = 234;
    private const int ErrorNoMoreItems = 259;

    [DllImport(Advapi32, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegCreateKeyExW(IntPtr hKey, string subKey, int reserved, IntPtr lpClass, int options, int samDesired, IntPtr securityAttributes, out IntPtr result, out int disposition);

    [DllImport(Advapi32, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegOpenKeyExW(IntPtr hKey, string subKey, int options, int samDesired, out IntPtr result);

    [DllImport(Advapi32, EntryPoint = "RegCloseKey", ExactSpelling = true)]
    private static extern int NativeRegCloseKey(IntPtr hKey);

    /// <summary>Closes a key; nothing useful can be done if that fails.</summary>
    private static void RegCloseKey(IntPtr hKey) => _ = NativeRegCloseKey(hKey);

    [DllImport(Advapi32, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegSetValueExW(IntPtr hKey, string valueName, int reserved, int type, byte[] data, int size);

    [DllImport(Advapi32, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegQueryValueExW(IntPtr hKey, string valueName, IntPtr reserved, out int type, byte[]? data, ref int size);

    [DllImport(Advapi32, ExactSpelling = true)]
    private static extern int RegEnumKeyExW(IntPtr hKey, int index, byte[] name, ref int nameLength, IntPtr reserved, IntPtr lpClass, IntPtr classLength, IntPtr lastWriteTime);

    [DllImport(Advapi32, ExactSpelling = true)]
    private static extern int RegEnumValueW(IntPtr hKey, int index, byte[] name, ref int nameLength, IntPtr reserved, IntPtr type, byte[]? data, ref int size);

    [DllImport(Advapi32, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegDeleteTreeW(IntPtr hKey, string? subKey);
}
