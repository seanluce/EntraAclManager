using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Text.Json;

namespace EntraAcl.Core;

/// <summary>
/// Reads and writes the DACL of a file or folder (local or UNC) as the current Windows user.
/// Writes are guarded: optimistic concurrency, a local SDDL backup before every write, and a read-back check.
/// Only the Access (DACL) section is ever read or written; owner, group and SACL are untouched.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AclStore
{
    private readonly string _backupDir;

    public AclStore(string backupDir)
    {
        _backupDir = backupDir;
        Directory.CreateDirectory(backupDir);
    }

    public static string NormalizePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new AclEditException("Path is required.");
        if (path.IndexOf('\0') >= 0) throw new AclEditException("Invalid path.");
        var full = Path.GetFullPath(path.Trim());
        var isUnc = full.StartsWith(@"\\", StringComparison.Ordinal) && !full.StartsWith(@"\\?\", StringComparison.Ordinal);
        var isDrive = full.Length >= 3 && char.IsLetter(full[0]) && full[1] == ':' && full[2] == '\\';
        if (!isUnc && !isDrive) throw new AclEditException("Use a UNC path (\\\\server\\share\\folder) or a drive path.");
        return full;
    }

    private static FileSystemInfo GetItem(string path)
    {
        if (Directory.Exists(path)) return new DirectoryInfo(path);
        if (File.Exists(path)) return new FileInfo(path);
        throw new AclEditException($"Cannot find '{path}'. Check the path and that the share is reachable (use the server FQDN).");
    }

    public static bool IsContainer(string path) => Directory.Exists(path);

    public string ReadSddl(string path)
    {
        var item = GetItem(NormalizePath(path));
        var sec = item is DirectoryInfo d
            ? FileSystemAclExtensions.GetAccessControl(d, AccessControlSections.Access)
            : (FileSystemSecurity)FileSystemAclExtensions.GetAccessControl((FileInfo)item, AccessControlSections.Access);
        return sec.GetSecurityDescriptorSddlForm(AccessControlSections.Access);
    }

    /// <summary>Read-only owner display (translated when Windows can; raw SID otherwise).</summary>
    public string? ReadOwner(string path)
    {
        var item = GetItem(NormalizePath(path));
        FileSystemSecurity sec = item is DirectoryInfo d
            ? FileSystemAclExtensions.GetAccessControl(d, AccessControlSections.Owner)
            : FileSystemAclExtensions.GetAccessControl((FileInfo)item, AccessControlSections.Owner);
        var sid = sec.GetOwner(typeof(System.Security.Principal.SecurityIdentifier));
        if (sid is null) return null;
        try { return sid.Translate(typeof(System.Security.Principal.NTAccount)).Value; }
        catch { return sid.Value; }
    }

    /// <summary>
    /// Writes <paramref name="newSddl"/> only if the current DACL still equals <paramref name="expectedBeforeSddl"/>.
    /// Returns warnings (for example when the read-back differs).
    /// </summary>
    public IReadOnlyList<string> Write(string path, string expectedBeforeSddl, string newSddl)
    {
        var full = NormalizePath(path);
        var item = GetItem(full);
        var current = ReadSddl(full);
        if (!string.Equals(current, expectedBeforeSddl, StringComparison.Ordinal))
            throw new AclConflictException("The permissions on this folder changed since you loaded them. Reload and review before applying.");

        // Validate before touching the file system.
        _ = DaclEditor.Parse(newSddl);
        Backup(full, current);

        if (item is DirectoryInfo d)
        {
            var sec = FileSystemAclExtensions.GetAccessControl(d, AccessControlSections.Access);
            sec.SetSecurityDescriptorSddlForm(newSddl, AccessControlSections.Access);
            FileSystemAclExtensions.SetAccessControl(d, sec);
        }
        else
        {
            var f = (FileInfo)item;
            var sec = FileSystemAclExtensions.GetAccessControl(f, AccessControlSections.Access);
            sec.SetSecurityDescriptorSddlForm(newSddl, AccessControlSections.Access);
            FileSystemAclExtensions.SetAccessControl(f, sec);
        }

        var warnings = new List<string>();
        var after = ReadSddl(full);
        var want = ExplicitAces(newSddl);
        var got = ExplicitAces(after);
        if (!want.SequenceEqual(got))
            warnings.Add("The ACL was written, but the explicit entries read back differ from what was requested. Review them before relying on this change.");
        return warnings;
    }

    private static List<string> ExplicitAces(string sddl) =>
        DaclEditor.Parse(sddl).Where(a => !a.IsInherited).Select(a => a.AceSddl).ToList();

    private void Backup(string path, string sddl)
    {
        var stamp = DateTime.UtcNow.ToString("yyyyMMddTHHmmssfff");
        var id = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(path)))[..8];
        var file = Path.Combine(_backupDir, $"{stamp}-{id}.json");
        File.WriteAllText(file, JsonSerializer.Serialize(new { path, utc = DateTime.UtcNow, sddl }));
    }
}
