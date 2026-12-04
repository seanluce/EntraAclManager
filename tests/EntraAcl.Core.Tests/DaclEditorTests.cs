using System.Security.AccessControl;
using EntraAcl.Core;

namespace EntraAcl.Core.Tests;

public class DaclEditorTests
{
    // Typical share-folder DACL: Administrators, SYSTEM, and an inherit-only CREATOR OWNER.
    private const string Base = "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIIO;FA;;;CO)";
    private const string Group = "S-1-12-1-1111111111-2222222222-3333333333-4000000000";
    private const string User = "S-1-12-1-1000000001-2000000002-3000000003-4000000004";

    private static uint ModifyAllow => AccessMasks.ForWrite(AccessMasks.Modify & ~AccessMasks.Synchronize, AccessType.Allow);

    private static IReadOnlyList<AceInfo> Explicit(string sddl, string sid, bool isContainer = true) =>
        DaclEditor.Parse(sddl, isContainer).Where(a => a.Sid == sid && !a.IsInherited).ToList();

    private static uint ReadAllow => AccessMasks.ForWrite(AccessMasks.Read & ~AccessMasks.Synchronize, AccessType.Allow);

    [WindowsFact]
    public void Add_group_modify_writes_expected_explicit_ace()
    {
        var r = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        Assert.True(r.Changed);
        var ace = Assert.Single(Explicit(r.Sddl, Group));
        Assert.Equal(AccessMasks.Modify, ace.Mask);
        Assert.Equal(AccessType.Allow, ace.Type);
        Assert.Equal("ThisFolderSubfoldersAndFiles", ace.AppliesTo);
        Assert.True(ace.Basic.Modify);
        Assert.False(ace.Basic.FullControl);
        Assert.True(ace.IsEntraCloudSid);
        Assert.Contains($";;;{Group})", r.Sddl);
    }

    [WindowsFact]
    public void Add_preserves_existing_aces()
    {
        var before = DaclEditor.Parse(Base).Select(a => a.AceSddl).ToList();
        var r = DaclEditor.Add(Base, User, AccessMasks.ForWrite(AccessMasks.Read, AccessType.Allow), AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var after = DaclEditor.Parse(r.Sddl).Select(a => a.AceSddl).ToList();
        foreach (var ace in before) Assert.Contains(ace, after);
        Assert.Equal(before.Count + 1, after.Count);
    }

    [WindowsFact]
    public void Add_is_idempotent()
    {
        var first = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var second = DaclEditor.Add(first.Sddl, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        Assert.False(second.Changed);
        Assert.Equal(first.Sddl, second.Sddl);
    }

    [WindowsFact]
    public void Add_subset_of_existing_rights_is_a_no_op()
    {
        var first = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var read = DaclEditor.Add(first.Sddl, Group, AccessMasks.ForWrite(AccessMasks.Read, AccessType.Allow), AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        Assert.False(read.Changed);
    }

    [WindowsFact]
    public void Add_merges_rights_into_same_scope_ace()
    {
        var a = DaclEditor.Add(Base, Group, AccessMasks.ForWrite(AccessMasks.Read, AccessType.Allow), AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var b = DaclEditor.Add(a.Sddl, Group, AccessMasks.ForWrite(AccessMasks.Write, AccessType.Allow), AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var ace = Assert.Single(Explicit(b.Sddl, Group));
        Assert.True(ace.Basic.Read);
        Assert.True(ace.Basic.Write);
    }

    [WindowsFact]
    public void Add_with_different_scope_creates_separate_row()
    {
        var a = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var b = DaclEditor.Add(a.Sddl, Group, ReadAllow, AccessType.Allow, AppliesTo.ThisFolderOnly);
        Assert.Equal(2, Explicit(b.Sddl, Group).Count);
    }

    [WindowsFact]
    public void Overlapping_scopes_with_the_same_rights_are_merged_into_the_broader_entry()
    {
        var a = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var b = DaclEditor.Add(a.Sddl, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderOnly);
        var ace = Assert.Single(Explicit(b.Sddl, Group));
        Assert.Equal("ThisFolderSubfoldersAndFiles", ace.AppliesTo);
    }

    [WindowsFact]
    public void Replace_swaps_the_explicit_aces_of_the_same_type()
    {
        var a = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var b = DaclEditor.Add(a.Sddl, Group, AccessMasks.ForWrite(AccessMasks.Read, AccessType.Allow), AccessType.Allow,
            AppliesTo.ThisFolderSubfoldersAndFiles, replace: true);
        var ace = Assert.Single(Explicit(b.Sddl, Group));
        Assert.True(ace.Basic.Read);
        Assert.False(ace.Basic.Modify);
    }

    [WindowsFact]
    public void Deny_entries_sort_before_allow_entries()
    {
        var a = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var b = DaclEditor.Add(a.Sddl, User, AccessMasks.ForWrite(AccessMasks.Write & ~AccessMasks.Synchronize, AccessType.Deny),
            AccessType.Deny, AppliesTo.ThisFolderSubfoldersAndFiles);
        var aces = DaclEditor.Parse(b.Sddl);
        var denyIndex = aces.First(x => x.Type == AccessType.Deny).Index;
        var firstAllow = aces.First(x => x.Type == AccessType.Allow).Index;
        Assert.True(denyIndex < firstAllow);
    }

    [Fact]
    public void Deny_mask_drops_synchronize_unless_full_control()
    {
        Assert.Equal(AccessMasks.Write & ~AccessMasks.Synchronize, AccessMasks.ForWrite(AccessMasks.Write, AccessType.Deny));
        Assert.Equal(AccessMasks.FullControl, AccessMasks.ForWrite(AccessMasks.FullControl, AccessType.Deny));
        Assert.Equal(AccessMasks.Modify, AccessMasks.ForWrite(0x301BFu, AccessType.Allow));
    }

    [WindowsFact]
    public void RemoveExplicit_removes_all_explicit_aces_for_sid_and_counts_inherited()
    {
        var withInherited = "D:AI(A;OICI;FA;;;BA)(A;ID;0x1301bf;;;" + Group + ")";
        var a = DaclEditor.Add(withInherited, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderOnly);
        var b = DaclEditor.Add(a.Sddl, Group, ReadAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var r = DaclEditor.RemoveExplicit(b.Sddl, Group);
        Assert.Equal(2, r.Removed);
        Assert.Equal(1, r.InheritedRemaining);
        Assert.Empty(Explicit(r.Sddl, Group));
        Assert.Contains(DaclEditor.Parse(r.Sddl), x => x.Sid == Group && x.IsInherited);
    }

    [WindowsFact]
    public void RemoveExplicit_by_type_leaves_the_other_type()
    {
        var a = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var b = DaclEditor.Add(a.Sddl, Group, AccessMasks.ForWrite(AccessMasks.Write & ~AccessMasks.Synchronize, AccessType.Deny),
            AccessType.Deny, AppliesTo.ThisFolderSubfoldersAndFiles);
        var r = DaclEditor.RemoveExplicit(b.Sddl, Group, AccessType.Deny);
        var left = Assert.Single(Explicit(r.Sddl, Group));
        Assert.Equal(AccessType.Allow, left.Type);
    }

    [WindowsFact]
    public void RemoveSpecific_removes_only_the_matching_row()
    {
        var a = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderOnly);
        var b = DaclEditor.Add(a.Sddl, Group, ReadAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        var rows = Explicit(b.Sddl, Group);
        Assert.Equal(2, rows.Count);
        var target = rows.Single(x => x.AppliesTo == "ThisFolderOnly");
        var r = DaclEditor.RemoveSpecific(b.Sddl, Group, AccessType.Allow, target.Mask, target.Inheritance, target.Propagation);
        Assert.True(r.Changed);
        var left = Assert.Single(Explicit(r.Sddl, Group));
        Assert.Equal("ThisFolderSubfoldersAndFiles", left.AppliesTo);
    }

    [WindowsFact]
    public void RemoveSpecific_reports_stale_row_instead_of_guessing()
    {
        var r = DaclEditor.RemoveSpecific(Base, Group, AccessType.Allow, AccessMasks.Modify,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None);
        Assert.False(r.Changed);
        Assert.Contains("Reload", r.Reason);
    }

    [WindowsFact]
    public void RemoveSpecific_refuses_inherited_rows()
    {
        var sddl = "D:AI(A;OICI;FA;;;BA)(A;OICIID;0x1301bf;;;" + Group + ")";
        var r = DaclEditor.RemoveSpecific(sddl, Group, AccessType.Allow, AccessMasks.Modify,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None);
        Assert.False(r.Changed);
        Assert.Contains("inherited", r.Reason);
    }

    [WindowsTheory]
    [InlineData("not-a-sid")]
    [InlineData("S-1-12-1-abc")]
    [InlineData("")]
    [InlineData("S-1-12-1-1-2-3-4'; DROP")]
    public void Invalid_sids_are_rejected(string sid)
    {
        Assert.Throws<AclEditException>(() => DaclEditor.Add(Base, sid, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderOnly));
    }

    [WindowsFact]
    public void Out_of_range_sid_components_are_rejected_not_silently_changed()
    {
        // 4444444444 > UInt32.MaxValue: Windows would otherwise wrap it to a different SID.
        Assert.Throws<AclEditException>(() => DaclEditor.Add(Base, "S-1-12-1-1-2-3-4444444444", ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderOnly));
    }

    [WindowsFact]
    public void Zero_mask_and_orphan_propagation_are_rejected()
    {
        Assert.Throws<AclEditException>(() => AccessMasks.ForWrite(0u, AccessType.Allow));
        Assert.Throws<AclEditException>(() => DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow,
            InheritanceFlags.None, PropagationFlags.InheritOnly));
    }

    [WindowsFact]
    public void Garbage_sddl_is_rejected()
    {
        Assert.Throws<AclEditException>(() => DaclEditor.Add("garbage", Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderOnly));
        Assert.Throws<AclEditException>(() => DaclEditor.Parse("garbage"));
    }

    [WindowsFact]
    public void Non_canonical_dacl_is_refused()
    {
        var bad = "D:(A;;FA;;;BA)(D;;FA;;;" + Group + ")";
        Assert.Throws<AclEditException>(() => DaclEditor.Add(bad, User, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderOnly));
    }

    [WindowsFact]
    public void Protection_flag_is_detected_and_untouched_by_add()
    {
        Assert.True(DaclEditor.IsProtected(Base));
        Assert.False(DaclEditor.IsProtected("D:AI(A;OICI;FA;;;BA)"));
        var r = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        Assert.True(DaclEditor.IsProtected(r.Sddl));
    }

    [WindowsFact]
    public void Files_ignore_inheritance_scope()
    {
        var r = DaclEditor.Add("D:PAI(A;;FA;;;BA)", Group, ModifyAllow, AccessType.Allow, AppliesTo.FilesOnly, isContainer: false);
        var ace = Assert.Single(Explicit(r.Sddl, Group, isContainer: false));
        Assert.Equal(InheritanceFlags.None, ace.Inheritance);
        Assert.Equal("ThisObjectOnly", ace.AppliesTo);
    }

    [Theory]
    [InlineData(0x1F01FFu, true, true, true, true, true, false)]
    [InlineData(0x1301BFu, false, true, true, true, true, false)]
    [InlineData(0x1200A9u, false, false, true, true, false, false)]
    [InlineData(0x120089u, false, false, false, true, false, false)]
    [InlineData(0x100116u, false, false, false, false, true, false)]
    [InlineData(0x00010000u | 0x120089u, false, false, false, true, false, true)]   // Read + Delete = special
    [InlineData(0x10000000u, true, true, true, true, true, false)]                   // GenericAll expands to full control
    public void Basic_matrix_and_special_flag(uint mask, bool full, bool modify, bool rx, bool read, bool write, bool special)
    {
        var b = AccessMasks.Basic(mask);
        Assert.Equal((full, modify, rx, read, write), (b.FullControl, b.Modify, b.ReadAndExecute, b.Read, b.Write));
        Assert.Equal(special, AccessMasks.IsSpecial(mask));
    }

    [WindowsFact]
    public void Parse_reports_rows_in_order_with_inheritance_text()
    {
        var rows = DaclEditor.Parse(Base);
        Assert.Equal(3, rows.Count);
        Assert.Equal("ThisFolderSubfoldersAndFiles", rows[0].AppliesTo);
        Assert.Equal("SubfoldersAndFilesOnly", rows[2].AppliesTo);
        Assert.All(rows, r => Assert.False(r.IsInherited));
        Assert.Equal("FullControl", rows[0].RightsText);
    }

    [WindowsFact]
    public void Safeguards_warn_when_last_full_control_entry_is_removed()
    {
        var onlyAdmin = "D:PAI(A;OICI;FA;;;" + Group + ")(A;OICI;0x1301bf;;;" + User + ")";
        var r = DaclEditor.RemoveExplicit(onlyAdmin, Group);
        var warnings = Safeguards.Check(onlyAdmin, r.Sddl);
        Assert.Contains(warnings, w => w.Contains("Full Control"));
    }

    [WindowsFact]
    public void Safeguards_are_quiet_for_a_normal_add()
    {
        var r = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, AppliesTo.ThisFolderSubfoldersAndFiles);
        Assert.Empty(Safeguards.Check(Base, r.Sddl));
    }

    [WindowsFact]
    public void Safeguards_flag_inheritance_changes()
    {
        var warnings = Safeguards.Check("D:AI(A;OICI;FA;;;BA)", "D:PAI(A;OICI;FA;;;BA)");
        Assert.Contains(warnings, w => w.Contains("DISABLES"));
    }

    [WindowsFact]
    public void SetInheritance_toggles_protection_and_can_drop_or_keep_inherited_entries()
    {
        var inheritedSddl = "D:AI(A;OICI;FA;;;BA)(A;OICIID;0x1301bf;;;" + Group + ")";
        var keep = DaclEditor.SetInheritance(inheritedSddl, protect: true, keepInherited: true);
        Assert.True(keep.Changed);
        Assert.True(DaclEditor.IsProtected(keep.Sddl));
        Assert.Single(Explicit(keep.Sddl, Group));            // inherited entry became explicit

        var drop = DaclEditor.SetInheritance(inheritedSddl, protect: true, keepInherited: false);
        Assert.Empty(DaclEditor.Parse(drop.Sddl).Where(a => a.Sid == Group));

        var again = DaclEditor.SetInheritance(drop.Sddl, protect: true, keepInherited: false);
        Assert.False(again.Changed);
    }

    [WindowsTheory]
    [InlineData(AppliesTo.ThisFolderOnly, AppliesTo.ThisFolderSubfoldersAndFiles)]
    [InlineData(AppliesTo.ThisFolderSubfoldersAndFiles, AppliesTo.ThisFolderOnly)]
    [InlineData(AppliesTo.ThisFolderOnly, AppliesTo.SubfoldersAndFilesOnly)]
    [InlineData(AppliesTo.ThisFolderOnly, AppliesTo.FilesOnly)]
    public void Different_rights_at_different_scopes_stay_separate_and_never_widen(AppliesTo first, AppliesTo second)
    {
        var a = DaclEditor.Add(Base, Group, ModifyAllow, AccessType.Allow, first);
        var b = DaclEditor.Add(a.Sddl, Group, ReadAllow, AccessType.Allow, second);
        var rows = Explicit(b.Sddl, Group);
        Assert.Equal(2, rows.Count);
        Assert.Contains(rows, r => r.Mask == AccessMasks.Modify && r.AppliesTo == first.ToString());
        Assert.Contains(rows, r => r.Mask == AccessMasks.Read && r.AppliesTo == second.ToString());
    }

    [WindowsTheory]
    [InlineData("S-1-3-0", "CREATOR OWNER")]
    [InlineData("S-1-5-18", "NT AUTHORITY\\SYSTEM")]
    [InlineData("S-1-5-32-544", "BUILTIN\\Administrators")]
    [InlineData("S-1-1-0", "Everyone")]
    public void Builtin_sids_resolve_to_names_through_windows(string sid, string expected)
    {
        Assert.Equal(expected, LocalSidNames.Translate(sid));
    }

    [WindowsFact]
    public void Entra_cloud_sids_do_not_translate_locally()
    {
        Assert.Null(LocalSidNames.Translate(Group));
    }

    [WindowsTheory]
    [InlineData("CREATOR OWNER", "S-1-3-0")]
    [InlineData("Everyone", "S-1-1-0")]
    [InlineData("BUILTIN\\Administrators", "S-1-5-32-544")]
    [InlineData("NT AUTHORITY\\SYSTEM", "S-1-5-18")]
    public void Builtin_names_resolve_to_sids(string name, string expected)
    {
        Assert.Equal(expected, LocalSidNames.ToSid(name));
    }

    [WindowsFact]
    public void Unknown_names_do_not_resolve_to_a_sid()
    {
        Assert.Null(LocalSidNames.ToSid("Definitely Not An Account 12345"));
    }
}
