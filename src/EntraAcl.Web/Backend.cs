using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Text.Json;
using EntraAcl.Core;

namespace EntraAcl.Web;

public sealed record ChildDto(string Name, string Path, bool IsDirectory);

public sealed record AceDto(
    int Index, string? Sid, string? Type, string RawType, string Mask, string RightsText, string AppliesTo,
    bool IsInherited, bool IsSpecial, bool IsEntraCloudSid, BasicRights Basic, string AceSddl);

public sealed record AclDto(string Path, string Name, bool IsContainer, string? Owner, bool IsProtected, string Sddl, IReadOnlyList<AceDto> Aces, string? ReadScript = null);

/// <summary>One requested change. Rows are referenced by their ACE SDDL, re-resolved against the current DACL on the server.</summary>
public sealed record ChangeRequest(
    string Path,
    string ExpectedSddl,
    string Kind,                 // add | edit | remove | removeAll | inheritance
    string? Sid = null,
    string? Type = null,         // Allow | Deny
    string[]? Rights = null,     // FullControl, Modify, ReadAndExecute, Read, Write
    string? CustomMask = null,   // hex, overrides Rights (for special permissions)
    string? AppliesTo = null,
    string? OldAce = null,       // AceSddl of the row being edited/removed
    bool? Protect = null,
    bool? KeepInherited = null,
    bool DryRun = true,
    bool AcknowledgeWarnings = false);

public sealed record ChangeResult(
    bool Changed, bool Applied, string? Reason, IReadOnlyList<string> Warnings, bool RequiresAcknowledgement,
    IReadOnlyList<string> Added, IReadOnlyList<string> Removed, AclDto? Acl, string? Script = null);

public interface IAclBackend
{
    IReadOnlyList<ChildDto> Children(string path);
    AclDto GetAcl(string path);
    ChangeResult Change(ChangeRequest request, string user);
    IReadOnlyList<AuditRecord> Audit(int limit);
}

internal static class Describe
{
    public static string Ace(AceInfo a, IReadOnlyDictionary<string, string>? names = null)
    {
        var who = a.Sid is null ? "(unknown)" : names is not null && names.TryGetValue(a.Sid, out var n) ? $"{n} ({a.Sid})" : a.Sid;
        return $"{a.Type?.ToString() ?? a.RawType} {a.RightsText} ({a.AppliesTo}) - {who}";
    }

    public static AceDto Dto(AceInfo a) => new(
        a.Index, a.Sid, a.Type?.ToString(), a.RawType, $"0x{a.Mask:X8}", a.RightsText, a.AppliesTo,
        a.IsInherited, a.IsSpecial, a.IsEntraCloudSid, a.Basic, a.AceSddl);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsBackend(AclStore store, string auditLog, AuditSink sink) : IAclBackend
{
    public IReadOnlyList<ChildDto> Children(string path)
    {
        var full = AclStore.NormalizePath(path);
        if (!Directory.Exists(full)) throw new AclEditException($"'{full}' is not a folder or is not reachable (use the server FQDN).");
        var opts = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.System, RecurseSubdirectories = false };
        return new DirectoryInfo(full).EnumerateFileSystemInfos("*", opts)
            .OrderByDescending(i => i is DirectoryInfo).ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase)
            .Take(2000)
            .Select(i => new ChildDto(i.Name, i.FullName, i is DirectoryInfo))
            .ToList();
    }

    public AclDto GetAcl(string path)
    {
        var full = AclStore.NormalizePath(path);
        var isContainer = AclStore.IsContainer(full);
        var sddl = store.ReadSddl(full);
        string? owner = null;
        try { owner = store.ReadOwner(full); } catch { /* owner is display-only */ }
        var name = Path.GetFileName(full.TrimEnd('\\')) is { Length: > 0 } n ? n : full;
        return new AclDto(full, name, isContainer, owner, DaclEditor.IsProtected(sddl), sddl,
            DaclEditor.Parse(sddl, isContainer).Select(Describe.Dto).ToList(), ManualCommands.Read(full, isContainer));
    }

    public ChangeResult Change(ChangeRequest req, string user)
    {
        var full = AclStore.NormalizePath(req.Path);
        var isContainer = AclStore.IsContainer(full);
        var current = store.ReadSddl(full);
        if (!string.Equals(current, req.ExpectedSddl, StringComparison.Ordinal))
            throw new AclConflictException("The permissions on this folder changed since you loaded them. Reload and review before applying.");

        var rows = DaclEditor.Parse(current, isContainer);
        EditResult result = req.Kind switch
        {
            "add" => DaclEditor.Add(current, SidOf(req.Sid), MaskOf(req), TypeOf(req), AppliesOf(req), replace: false, isContainer),
            "edit" => Edit(current, rows, req, isContainer),
            "remove" => Remove(current, rows, req, isContainer),
            "removeAll" => DaclEditor.RemoveExplicit(current, Need(req.Sid, "SID"), null, isContainer),
            "inheritance" => DaclEditor.SetInheritance(current, req.Protect ?? throw new AclEditException("Protect is required."), req.KeepInherited ?? true, isContainer),
            _ => throw new AclEditException($"Unknown change kind '{req.Kind}'."),
        };

        if (!result.Changed)
            return new ChangeResult(false, false, result.Reason ?? "Nothing to change.", [], false, [], [], null);

        var warnings = Safeguards.Check(current, result.Sddl, isContainer).ToList();
        var after = DaclEditor.Parse(result.Sddl, isContainer).Where(a => !a.IsInherited).ToList();
        var before = rows.Where(a => !a.IsInherited).ToList();
        var added = after.Where(a => before.All(b => b.AceSddl != a.AceSddl)).Select(a => Describe.Ace(a)).ToList();
        var removed = before.Where(b => after.All(a => a.AceSddl != b.AceSddl)).Select(a => Describe.Ace(a)).ToList();

        var script = ManualCommands.Write(full, isContainer, current, result.Sddl);
        if (req.DryRun)
            return new ChangeResult(true, false, null, warnings, warnings.Count > 0, added, removed, null, script);
        if (warnings.Count > 0 && !req.AcknowledgeWarnings)
            return new ChangeResult(true, false, "Acknowledge the warnings to apply this change.", warnings, true, added, removed, null, script);

        warnings.AddRange(store.Write(full, current, result.Sddl));
        Audit(user, full, req, added, removed, current, result.Sddl);
        return new ChangeResult(true, true, null, warnings, false, added, removed, GetAcl(full), script);
    }

    private static EditResult Edit(string current, IReadOnlyList<AceInfo> rows, ChangeRequest req, bool isContainer)
    {
        var row = FindRow(rows, req);
        var removed = DaclEditor.RemoveSpecific(current, row.Sid!, row.Type!.Value, row.Mask, row.Inheritance, row.Propagation, isContainer);
        if (!removed.Changed) return removed;
        var sid = req.Sid ?? row.Sid!;
        var mask = req.Rights is null && req.CustomMask is null ? row.Mask : MaskOf(req);
        var type = req.Type is null ? row.Type!.Value : TypeOf(req);
        var added = req.AppliesTo is null
            ? DaclEditor.Add(removed.Sddl, sid, mask, type, row.Inheritance, row.Propagation, false, isContainer)
            : DaclEditor.Add(removed.Sddl, sid, mask, type, AppliesOf(req), false, isContainer);
        return added with { Changed = added.Sddl != current };
    }

    private static EditResult Remove(string current, IReadOnlyList<AceInfo> rows, ChangeRequest req, bool isContainer)
    {
        var row = FindRow(rows, req);
        return DaclEditor.RemoveSpecific(current, row.Sid!, row.Type!.Value, row.Mask, row.Inheritance, row.Propagation, isContainer);
    }

    private static AceInfo FindRow(IReadOnlyList<AceInfo> rows, ChangeRequest req)
    {
        var row = rows.FirstOrDefault(a => a.AceSddl == req.OldAce && a.Sid is not null && a.Type is not null);
        if (row is null) throw new AclEditException("That entry is no longer in the ACL. Reload and retry.");
        if (row.IsInherited) throw new AclEditException("That entry is inherited from a parent folder. Change it on the parent.");
        return row;
    }

    /// <summary>Accepts a SID, or a name Windows can translate (CREATOR OWNER, Everyone, BUILTIN\\Administrators, DOMAIN\\user).</summary>
    private static string SidOf(string? input)
    {
        var text = Need(input, "SID").Trim();
        if (text.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)) return text;
        return LocalSidNames.ToSid(text)
            ?? throw new AclEditException($"'{text}' is not a SID and Windows can't resolve it as an account name. Use a SID like S-1-3-0, a built-in name such as CREATOR OWNER, or pick an Entra user or group with the picker.");
    }

    private static string Need(string? v, string what) => string.IsNullOrWhiteSpace(v) ? throw new AclEditException($"{what} is required.") : v;

    private static AccessType TypeOf(ChangeRequest r) =>
        Enum.TryParse<AccessType>(r.Type, true, out var t) ? t : throw new AclEditException("Type must be Allow or Deny.");

    private static AppliesTo AppliesOf(ChangeRequest r) =>
        r.AppliesTo is null ? Core.AppliesTo.ThisFolderSubfoldersAndFiles
        : Enum.TryParse<AppliesTo>(r.AppliesTo, false, out var a) && Enum.IsDefined(a) ? a
        : throw new AclEditException($"Unknown applies-to value '{r.AppliesTo}'.");

    private static uint MaskOf(ChangeRequest r)
    {
        var type = TypeOf(r);
        uint rights;
        if (!string.IsNullOrWhiteSpace(r.CustomMask))
        {
            var text = r.CustomMask.Trim();
            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) text = text[2..];
            if (!uint.TryParse(text, System.Globalization.NumberStyles.HexNumber, null, out rights))
                throw new AclEditException("Custom mask must be hex, like 0x1301BF.");
        }
        else
        {
            rights = 0;
            foreach (var name in r.Rights ?? [])
                rights |= name switch
                {
                    "FullControl" => AccessMasks.FullControl,
                    "Modify" => AccessMasks.Modify,
                    "ReadAndExecute" => AccessMasks.ReadAndExecute,
                    "Read" => AccessMasks.Read,
                    "Write" => AccessMasks.Write,
                    _ => throw new AclEditException($"Unknown right '{name}'."),
                };
        }
        return AccessMasks.ForWrite(rights & ~AccessMasks.Synchronize, type);
    }

    public IReadOnlyList<AuditRecord> Audit(int limit) => AuditLogReader.Read(auditLog, limit);

    private void Audit(string user, string path, ChangeRequest req, IReadOnlyList<string> added, IReadOnlyList<string> removed, string before, string after)
    {
        try
        {
            var line = JsonSerializer.Serialize(new { utc = DateTime.UtcNow, user, path, kind = req.Kind, sid = req.Sid, added, removed });
            File.AppendAllText(auditLog, line + Environment.NewLine);
        }
        catch { /* never fail a change because the audit file is unwritable; the backup already exists */ }

        try
        {
            // Column names match the custom table in the README (EntraAclAudit_CL).
            sink.Enqueue(JsonSerializer.Serialize(new
            {
                TimeGenerated = DateTime.UtcNow,
                Computer = Environment.MachineName,
                WindowsUser = user,
                Path = path,
                Kind = req.Kind,
                Sid = req.Sid,
                Added = added,
                Removed = removed,
                BeforeSddl = before,
                AfterSddl = after,
            }));
        }
        catch { /* off-box logging is best effort */ }
    }
}

/// <summary>Read-only sample data so the UI can be developed and demoed on any OS (no file system, no writes).</summary>
public sealed class DemoBackend : IAclBackend
{
    private const string Group = "S-1-12-1-1111111111-2222222222-3333333333-4000000000";
    private const string User = "S-1-12-1-1000000001-2000000002-3000000003-4000000004";
    private const string Sddl =
        "D:PAI(A;OICIIO;FA;;;CO)(A;OICI;0x1301bf;;;" + Group + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;" + User + ")(A;OICIIO;0x1200a9;;;BU)(A;;0x1200a9;;;BU)";

    private static readonly string[] Folders = ["Finance", "Engineering", "HR", "Shared", "Projects"];

    public IReadOnlyList<ChildDto> Children(string path)
    {
        var p = path.TrimEnd('\\');
        if (p.Split('\\', StringSplitOptions.RemoveEmptyEntries).Length > 4) return [];
        return Folders.Select(f => new ChildDto(f, $"{p}\\{f}", true)).Append(new ChildDto("readme.txt", $"{p}\\readme.txt", false)).ToList();
    }

    public AclDto GetAcl(string path)
    {
        var isContainer = !path.EndsWith(".txt", StringComparison.OrdinalIgnoreCase);
        var aces = new[]
        {
            Fake(0, "S-1-3-0", "Allow", AccessMasks.FullControl, "SubfoldersAndFilesOnly"),
            Fake(1, Group, "Allow", AccessMasks.Modify, "ThisFolderSubfoldersAndFiles"),
            Fake(2, "S-1-5-18", "Allow", AccessMasks.FullControl, "ThisFolderSubfoldersAndFiles"),
            Fake(3, "S-1-5-32-544", "Allow", AccessMasks.FullControl, "ThisFolderSubfoldersAndFiles"),
            Fake(4, User, "Allow", AccessMasks.ReadAndExecute, "ThisFolderSubfoldersAndFiles"),
            Fake(5, "S-1-5-32-545", "Allow", AccessMasks.ReadAndExecute | 0x10000, "ThisFolderOnly"),
            Fake(6, "S-1-5-32-545", "Deny", 0x2, "FilesOnly"),
        };
        var name = path.TrimEnd('\\').Split('\\').Last();
        return new AclDto(path, name, isContainer, "NT AUTHORITY\\SYSTEM", true, Sddl, aces, ManualCommands.Read(path, isContainer));
    }

    private static AceDto Fake(int i, string sid, string type, uint mask, string applies) => new(
        i, sid, type, type == "Allow" ? "AccessAllowed" : "AccessDenied", $"0x{mask:X8}", AccessMasks.RightsText(mask), applies,
        false, AccessMasks.IsSpecial(mask), DaclEditor.IsEntraCloudSid(sid), AccessMasks.Basic(mask), $"demo-{i}");

    public IReadOnlyList<AuditRecord> Audit(int limit) =>
    [
        new(DateTime.UtcNow.AddMinutes(-5), "demo-admin", @"\\demo-server.example.com\share\Finance", "add", Group,
            ["Allow Modify (ThisFolderSubfoldersAndFiles) - " + Group], [], 1, 0),
        new(DateTime.UtcNow.AddHours(-3), "demo-admin", @"\\demo-server.example.com\share\HR", "remove", Group,
            [], ["Allow Read (ThisFolderOnly) - " + Group], 0, 1),
    ];

    public ChangeResult Change(ChangeRequest request, string user) =>
        throw new AclEditException("Demo mode is read-only. Run on Windows without --demo to change permissions.");
}
