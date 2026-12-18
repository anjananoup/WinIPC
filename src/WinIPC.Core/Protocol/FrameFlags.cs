using System;

namespace WinIPC.Protocol;

/// <summary>Frame flags. Values are part of the wire protocol.</summary>
[Flags]
internal enum FrameFlags : ushort
{
    None = 0,
    AckRequired = 1 << 0,
    Final = 1 << 1,
    Compressed = 1 << 2, // reserved
    Encrypted = 1 << 3,  // reserved

    Known = AckRequired | Final,
}
