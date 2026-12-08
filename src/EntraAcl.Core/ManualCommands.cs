using System.Text;

namespace EntraAcl.Core;

/// <summary>
/// PowerShell that does by hand exactly what the app does, so a customer can review it and run it themselves.
/// It uses the same .NET calls as AclStore (only the DACL, the "Access" section, is read or written), signed in as whoever
/// runs it. The app computes the new SDDL; these scripts apply it, guarded by the same "has it changed?" check and a backup.
/// </summary>
public static class ManualCommands
{
    /// <summary>PowerShell single-quoted string literal: nothing inside is expanded, only ' needs doubling.</summary>
    public static string Quote(string value)
    {
        if (value.IndexOfAny(['\r', '\n', '\0']) >= 0) throw new AclEditException("Value contains characters that cannot be put in a script.");
        return "'" + value.Replace("'", "''") + "'";
    }

    private static string ItemType(bool isContainer) => isContainer ? "System.IO.DirectoryInfo" : "System.IO.FileInfo";

    // PowerShell 7 (.NET) reaches the ACL through extension methods; Windows PowerShell 5.1 (.NET Framework) through instance methods.
    private const string DaclHelpers =
        "$core = $PSVersionTable.PSEdition -eq 'Core'\n" +
        "function Get-Dacl { if ($core) { [System.IO.FileSystemAclExtensions]::GetAccessControl($item, 'Access') } else { $item.GetAccessControl('Access') } }\n" +
        "function Set-Dacl($acl) { if ($core) { [System.IO.FileSystemAclExtensions]::SetAccessControl($item, $acl) } else { $item.SetAccessControl($acl) } }";

    /// <summary>Read the current DACL as SDDL (what the app shows in the table).</summary>
    public static string Read(string path, bool isContainer) => string.Join('\n',
        "# Read the current DACL (SDDL) of the selected item",
        $"$path = {Quote(path)}",
        $"$item = [{ItemType(isContainer)}]::new($path)",
        DaclHelpers,
        "(Get-Dacl).GetSecurityDescriptorSddlForm('Access')");

    /// <summary>
    /// Apply a reviewed change. Stops if the DACL is no longer what was reviewed, saves a backup, writes, then prints the result.
    /// </summary>
    public static string Write(string path, bool isContainer, string expectedBeforeSddl, string newSddl)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Apply the reviewed change to the DACL (owner, group and audit settings are not touched).");
        sb.AppendLine("# Run in Windows PowerShell 5.1 or PowerShell 7, signed in as an account that can change permissions on the item.");
        sb.AppendLine($"$path     = {Quote(path)}");
        sb.AppendLine($"$expected = {Quote(expectedBeforeSddl)}   # DACL when the change was reviewed");
        sb.AppendLine($"$new      = {Quote(newSddl)}   # DACL after the change");
        sb.AppendLine($"$item = [{ItemType(isContainer)}]::new($path)");
        sb.AppendLine(DaclHelpers);
        sb.AppendLine("$acl  = Get-Dacl");
        sb.AppendLine("$current = $acl.GetSecurityDescriptorSddlForm('Access')");
        sb.AppendLine("if ($current -cne $expected) { throw 'The permissions changed since they were reviewed. Nothing was written.' }");
        sb.AppendLine("$backup = Join-Path $env:TEMP ('acl-backup-' + (Get-Date -Format yyyyMMddTHHmmss) + '.sddl')");
        sb.AppendLine("Set-Content -LiteralPath $backup -Value $current   # to undo: set $new to this file's contents and run again");
        sb.AppendLine("$acl.SetSecurityDescriptorSddlForm($new, 'Access')");
        sb.AppendLine("Set-Dacl $acl");
        sb.Append("(Get-Dacl).GetSecurityDescriptorSddlForm('Access')   # verify");
        return sb.ToString().Replace("\r\n", "\n");
    }
}
