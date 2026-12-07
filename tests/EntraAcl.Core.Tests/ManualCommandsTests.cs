using System.Diagnostics;
using System.Security.AccessControl;

namespace EntraAcl.Core.Tests;

public class ManualCommandsTests
{
    private const string Sid = "S-1-12-1-1111111111-2222222222-3333333333-4000000000";

    [Fact]
    public void Quote_doubles_apostrophes_and_rejects_line_breaks()
    {
        Assert.Equal("'O''Brien'", ManualCommands.Quote("O'Brien"));
        Assert.Equal("'$(calc) `n'", ManualCommands.Quote("$(calc) `n"));   // nothing is expanded inside single quotes
        Assert.Throws<AclEditException>(() => ManualCommands.Quote("a\nb"));
    }

    [Fact]
    public void Write_script_carries_path_expected_and_new_sddl_and_uses_the_right_item_type()
    {
        var folder = ManualCommands.Write(@"\\srv\share\it's", true, "D:PAI(A;;FA;;;BA)", "D:PAI(A;;FA;;;BA)(A;;FR;;;WD)");
        Assert.Contains(@"$path     = '\\srv\share\it''s'", folder);
        Assert.Contains("$expected = 'D:PAI(A;;FA;;;BA)'", folder);
        Assert.Contains("$new      = 'D:PAI(A;;FA;;;BA)(A;;FR;;;WD)'", folder);
        Assert.Contains("[System.IO.DirectoryInfo]::new($path)", folder);
        Assert.Contains("-cne $expected", folder);
        Assert.Contains("SetSecurityDescriptorSddlForm($new, 'Access')", folder);
        Assert.DoesNotContain("\r", folder);
        Assert.Contains("[System.IO.FileInfo]::new($path)", ManualCommands.Write(@"C:\f.txt", false, "D:", "D:"));
    }

    [Fact]
    public void Read_script_targets_the_path() =>
        Assert.Contains("GetAccessControl($item, 'Access').GetSecurityDescriptorSddlForm('Access')", ManualCommands.Read(@"\\srv\share", true));

    private static string? Find(string exe) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator)
            .Select(d => Path.Combine(d, exe)).FirstOrDefault(File.Exists);

    private static (int Code, string Out) RunScript(string shell, string script)
    {
        var file = Path.Combine(Path.GetTempPath(), "eacl-" + Guid.NewGuid().ToString("N") + ".ps1");
        File.WriteAllText(file, script);
        try
        {
            var psi = new ProcessStartInfo(shell, $"-NoProfile -ExecutionPolicy Bypass -File \"{file}\"")
                { RedirectStandardOutput = true, RedirectStandardError = true };
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, o);
        }
        finally { File.Delete(file); }
    }

    [WindowsTheory]
    [InlineData("powershell.exe")]
    [InlineData("pwsh.exe")]
    public void Generated_script_really_changes_the_dacl_and_refuses_when_it_changed(string shell)
    {
        var exe = Find(shell);
        if (exe is null) return;   // that shell is not installed on this machine

        var dir = Directory.CreateTempSubdirectory("eacl-manual-it's").FullName;
        try
        {
            var di = new DirectoryInfo(dir);
            string Sddl() => FileSystemAclExtensions.GetAccessControl(di, AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
            var before = Sddl();
            var mask = AccessMasks.ForWrite(AccessMasks.Read & ~AccessMasks.Synchronize, AccessType.Allow);
            var change = DaclEditor.Add(before, Sid, mask, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
            Assert.True(change.Changed);
            var script = ManualCommands.Write(dir, true, before, change.Sddl);

            var (code, output) = RunScript(exe, script);
            Assert.True(code == 0, $"{shell} failed: {output}");
            Assert.Contains(DaclEditor.Parse(Sddl()), a => a.Sid == Sid && !a.IsInherited);

            // Same script again: the DACL is no longer what was reviewed, so it must refuse and write nothing.
            var afterFirst = Sddl();
            var (code2, output2) = RunScript(exe, script);
            Assert.NotEqual(0, code2);
            Assert.Contains("changed since", output2);
            Assert.Equal(afterFirst, Sddl());

            // And the read script returns the live SDDL.
            var (code3, output3) = RunScript(exe, ManualCommands.Read(dir, true));
            Assert.Equal(0, code3);
            Assert.Contains(Sid, output3);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
