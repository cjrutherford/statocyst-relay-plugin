using System.Text;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Creates secret files and their directory with owner-only permissions from the first byte (no chmod-after race).</summary>
internal static class SecretFile
{
    private const UnixFileMode FileMode600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode DirMode700 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    /// <summary>Creates <paramref name="dir"/> (0700 on Unix) and tightens it if it already exists.</summary>
    /// <param name="dir">Directory.</param>
    public static void EnsureDirectory(string dir)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(dir);
            return;
        }

        Directory.CreateDirectory(dir, DirMode700);
        File.SetUnixFileMode(dir, DirMode700);
    }

    /// <summary>Atomically writes a new secret file, created 0600. Fails if the file already exists.</summary>
    /// <param name="path">Target path.</param>
    /// <param name="text">Contents.</param>
    public static void CreateNew(string path, string text)
    {
        var opts = new FileStreamOptions { Mode = System.IO.FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            opts.UnixCreateMode = FileMode600;
        }

        using (var fs = new FileStream(path, opts))
        {
            fs.Write(Encoding.UTF8.GetBytes(text));
        }
    }

    /// <summary>Tightens an existing secret file to 0600 (e.g. one written by an older version).</summary>
    /// <param name="path">File.</param>
    public static void Tighten(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, FileMode600);
        }
    }
}
