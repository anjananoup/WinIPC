using System;
using System.IO;
using System.Text;

namespace WinIPC.Streams;

/// <summary>Turns a file name sent by a peer into a safe single file name.</summary>
internal static class FileNames
{
    private const int MaxLength = 200;
    private const string Fallback = "file";

    private static readonly string[] Reserved =
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM\u00B9", "COM\u00B2", "COM\u00B3",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT\u00B9", "LPT\u00B2", "LPT\u00B3",
    };

    /// <summary>
    /// Keeps only the last path segment, removes drive letters, alternate data streams, invalid characters, trailing dots
    /// and spaces, and renames reserved device names. Never returns an empty name, "." or "..".
    /// </summary>
    public static string Sanitize(string? raw)
    {
        string name = raw ?? string.Empty;

        // Last segment only: folder parts never come from the sender.
        int slash = Math.Max(name.LastIndexOf('/'), name.LastIndexOf('\\'));
        if (slash >= 0)
        {
            name = name.Substring(slash + 1);
        }

        // "C:name" → "name"; "name:stream" → "name".
        if (name.Length >= 2 && name[1] == ':' && char.IsLetter(name[0]))
        {
            name = name.Substring(2);
        }

        int colon = name.IndexOf(':');
        if (colon >= 0)
        {
            name = name.Substring(0, colon);
        }

        var builder = new StringBuilder(name.Length);
        foreach (char c in name)
        {
            if (c < 32 || c == 127 || c is '<' or '>' or '"' or '|' or '?' or '*')
            {
                builder.Append('_');
            }
            else
            {
                builder.Append(c);
            }
        }

        name = builder.ToString().Trim().TrimEnd('.', ' ');
        if (name.Length == 0 || name == "." || name == "..")
        {
            return Fallback;
        }

        string stem = name;
        int dot = name.IndexOf('.');
        if (dot >= 0)
        {
            stem = name.Substring(0, dot);
        }

        foreach (string reserved in Reserved)
        {
            if (string.Equals(stem.TrimEnd(' '), reserved, StringComparison.OrdinalIgnoreCase))
            {
                name = "_" + name;
                break;
            }
        }

        if (name.Length > MaxLength)
        {
            string extension = Path.GetExtension(name);
            if (extension.Length > 20)
            {
                extension = string.Empty;
            }

            int keep = MaxLength - extension.Length;
            if (char.IsHighSurrogate(name[keep - 1]))
            {
                keep--; // don't cut a character in half
            }

            name = name.Substring(0, keep).TrimEnd('.', ' ') + extension;
        }

        return name;
    }

    /// <summary>"report.pdf" → "report (1).pdf", "report (2).pdf", ... until a free name is found.</summary>
    public static string NextFreeName(string path)
    {
        if (!File.Exists(path))
        {
            return path;
        }

        string folder = Path.GetDirectoryName(path) ?? string.Empty;
        string stem = Path.GetFileNameWithoutExtension(path);
        string extension = Path.GetExtension(path);
        for (int i = 1; i < 10_000; i++)
        {
            string candidate = Path.Combine(folder, $"{stem} ({i}){extension}");
            if (!File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new IOException($"No free file name next to '{path}'.");
    }
}
