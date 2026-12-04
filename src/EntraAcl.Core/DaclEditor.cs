using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace EntraAcl.Core;

/// <summary>
/// Pure DACL logic over SDDL strings: parse, add, remove. No file system access and no SID-to-name
/// translation, so it behaves the same everywhere and never needs Windows to resolve a cloud SID.
/// Mirrors the EntraCloudAcl PowerShell module's approach (CommonSecurityDescriptor, canonical order).
/// </summary>
public static partial class DaclEditor
{
    private static readonly Dictionary<AppliesTo, (InheritanceFlags Inh, PropagationFlags Prop)> AppliesMap = new()
    {
        [AppliesTo.ThisFolderSubfoldersAndFiles] = (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None),
        [AppliesTo.ThisFolderAndSubfolders] = (InheritanceFlags.ContainerInherit, PropagationFlags.None),
        [AppliesTo.ThisFolderAndFiles] = (InheritanceFlags.ObjectInherit, PropagationFlags.None),
        [AppliesTo.ThisFolderOnly] = (InheritanceFlags.None, PropagationFlags.None),
        [AppliesTo.SubfoldersAndFilesOnly] = (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly),
        [AppliesTo.SubfoldersOnly] = (InheritanceFlags.ContainerInherit, PropagationFlags.InheritOnly),
        [AppliesTo.FilesOnly] = (InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly),
    };

    [GeneratedRegex(@"^S-1-\d+(-\d+)+$")]
    private static partial Regex SidFormat();

    [GeneratedRegex(@"^S-1-12-1-\d+-\d+-\d+-\d+$")]
    private static partial Regex CloudSidFormat();

    public static bool IsEntraCloudSid(string? sid) => sid is not null && CloudSidFormat().IsMatch(sid);

    public static (InheritanceFlags Inheritance, PropagationFlags Propagation) Flags(AppliesTo appliesTo) => AppliesMap[appliesTo];

    public static SecurityIdentifier ParseSid(string sid)
    {
        if (string.IsNullOrWhiteSpace(sid) || !SidFormat().IsMatch(sid.Trim()))
            throw new AclEditException($"'{sid}' is not a valid SID string. Expected a value like S-1-12-1-<n>-<n>-<n>-<n>.");
        var text = sid.Trim().ToUpperInvariant();
        SecurityIdentifier parsed;
        try { parsed = new SecurityIdentifier(text); }
        catch (Exception ex) { throw new AclEditException($"'{sid}' is not a valid SID: {ex.Message}"); }
        // Windows can silently wrap an out-of-range sub-authority (> 4294967295) into a different SID.
        // Never write a SID other than the one that was typed.
        if (!string.Equals(parsed.Value, text, StringComparison.Ordinal))
            throw new AclEditException($"'{sid}' is not a valid SID (a component is out of range; each part after S-1-12-1 must be 0 to 4294967295).");
        return parsed;
    }

    public static string AppliesToName(InheritanceFlags inh, PropagationFlags prop, bool isContainer = true)
    {
        if (!isContainer) return "ThisObjectOnly";
        var io = prop.HasFlag(PropagationFlags.InheritOnly);
        var np = prop.HasFlag(PropagationFlags.NoPropagateInherit);
        var name = inh switch
        {
            InheritanceFlags.None => "ThisFolderOnly",
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit => io ? "SubfoldersAndFilesOnly" : "ThisFolderSubfoldersAndFiles",
            InheritanceFlags.ContainerInherit => io ? "SubfoldersOnly" : "ThisFolderAndSubfolders",
            InheritanceFlags.ObjectInherit => io ? "FilesOnly" : "ThisFolderAndFiles",
            _ => inh.ToString(),
        };
        return np ? name + " (NoPropagate)" : name;
    }

    private static (InheritanceFlags, PropagationFlags) FromAceFlags(AceFlags flags)
    {
        var f = (int)flags;
        var inh = InheritanceFlags.None;
        var prop = PropagationFlags.None;
        if ((f & (int)AceFlags.ObjectInherit) != 0) inh |= InheritanceFlags.ObjectInherit;
        if ((f & (int)AceFlags.ContainerInherit) != 0) inh |= InheritanceFlags.ContainerInherit;
        if ((f & (int)AceFlags.InheritOnly) != 0) prop |= PropagationFlags.InheritOnly;
        if ((f & (int)AceFlags.NoPropagateInherit) != 0) prop |= PropagationFlags.NoPropagateInherit;
        return (inh, prop);
    }

    private static string AceSddl(GenericAce ace)
    {
        var raw = new RawAcl(GenericAcl.AclRevision, 1);
        raw.InsertAce(0, ace.Copy());
        var sd = new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent, null, null, null, raw);
        var s = sd.GetSddlForm(AccessControlSections.Access);
        return s.StartsWith("D:", StringComparison.Ordinal) ? s[2..] : s;
    }

    /// <summary>Parses a DACL into ACE rows. Uses RawSecurityDescriptor so nothing is reordered or dropped.</summary>
    public static IReadOnlyList<AceInfo> Parse(string sddl, bool isContainer = true)
    {
        RawSecurityDescriptor sd;
        try { sd = new RawSecurityDescriptor(sddl); }
        catch (Exception ex) { throw new AclEditException($"The SDDL string is not valid: {ex.Message}"); }
        var result = new List<AceInfo>();
        if (sd.DiscretionaryAcl is null) return result;
        var index = 0;
        foreach (GenericAce ace in sd.DiscretionaryAcl)
        {
            string? sid = null;
            uint mask = 0;
            if (ace is KnownAce known)
            {
                sid = known.SecurityIdentifier.Value;
                mask = unchecked((uint)known.AccessMask);
            }
            AccessType? type = ace.AceType switch
            {
                System.Security.AccessControl.AceType.AccessAllowed => AccessType.Allow,
                System.Security.AccessControl.AceType.AccessDenied => AccessType.Deny,
                _ => null,
            };
            var (inh, prop) = FromAceFlags(ace.AceFlags);
            result.Add(new AceInfo(
                index++, sid, type, ace.AceType.ToString(), mask, inh, prop,
                (((int)ace.AceFlags) & (int)AceFlags.Inherited) != 0,
                AppliesToName(inh, prop, isContainer),
                AccessMasks.RightsText(mask),
                AccessMasks.Basic(mask),
                AccessMasks.IsSpecial(mask),
                IsEntraCloudSid(sid),
                AceSddl(ace)));
        }
        return result;
    }

    /// <summary>True if the DACL has the protected flag (D:P...), i.e. inheritance from the parent is off.</summary>
    public static bool IsProtected(string sddl) => Regex.IsMatch(sddl, "D:[A-Z]*P");

    private static (CommonSecurityDescriptor Sd, DiscretionaryAcl Dacl) Load(string sddl, bool isContainer)
    {
        CommonSecurityDescriptor sd;
        try { sd = new CommonSecurityDescriptor(isContainer, false, sddl); }
        catch (Exception ex) { throw new AclEditException($"The SDDL string is not valid: {ex.Message}"); }
        var dacl = sd.DiscretionaryAcl
            ?? throw new AclEditException("The item has a NULL DACL (everyone has full access). Set a DACL first; this tool will not convert a NULL DACL.");
        if (!dacl.IsCanonical)
            throw new AclEditException("The existing DACL is not in canonical order, so it can't be modified safely. Reorder it first (File Explorer's Security dialog offers to), then retry.");
        return (sd, dacl);
    }

    private static int Flags(InheritanceFlags inh, PropagationFlags prop)
    {
        var want = (int)AceFlags.None;
        if (inh.HasFlag(InheritanceFlags.ObjectInherit)) want |= (int)AceFlags.ObjectInherit;
        if (inh.HasFlag(InheritanceFlags.ContainerInherit)) want |= (int)AceFlags.ContainerInherit;
        if (prop.HasFlag(PropagationFlags.InheritOnly)) want |= (int)AceFlags.InheritOnly;
        if (prop.HasFlag(PropagationFlags.NoPropagateInherit)) want |= (int)AceFlags.NoPropagateInherit;
        return want;
    }

    /// <summary>Adds an ACE. Rights are merged into an existing identical-scope ACE unless <paramref name="replace"/>.</summary>
    public static EditResult Add(string sddl, string sid, uint accessMask, AccessType type, AppliesTo appliesTo,
        bool replace = false, bool isContainer = true)
    {
        var (inh, prop) = isContainer ? AppliesMap[appliesTo] : (InheritanceFlags.None, PropagationFlags.None);
        return Add(sddl, sid, accessMask, type, inh, prop, replace, isContainer);
    }

    public static EditResult Add(string sddl, string sid, uint accessMask, AccessType type,
        InheritanceFlags inh, PropagationFlags prop, bool replace = false, bool isContainer = true)
    {
        var sidObj = ParseSid(sid);
        if (accessMask == 0) throw new AclEditException("Rights resolve to an empty access mask.");
        if (inh == InheritanceFlags.None && prop != PropagationFlags.None)
            throw new AclEditException("Propagation flags have no effect without ContainerInherit and/or ObjectInherit.");
        var (sd, dacl) = Load(sddl, isContainer);
        var act = type == AccessType.Allow ? AccessControlType.Allow : AccessControlType.Deny;
        var qual = type == AccessType.Allow ? AceQualifier.AccessAllowed : AceQualifier.AccessDenied;
        var want = Flags(inh, prop);
        var mask = unchecked((int)accessMask);

        var explicitSame = dacl.OfType<CommonAce>()
            .Where(a => !a.IsInherited && a.AceQualifier == qual && a.SecurityIdentifier == sidObj)
            .ToList();

        if (!replace)
        {
            foreach (var a in explicitSame)
            {
                var flags = (int)a.AceFlags & ~(int)AceFlags.Inherited;
                if (flags == want && (a.AccessMask & mask) == mask)
                    return new EditResult(sddl, false, "An explicit ACE with these rights and inheritance already exists.");
            }
        }
        else
        {
            foreach (var a in explicitSame)
            {
                var (ai, ap) = FromAceFlags(a.AceFlags);
                dacl.RemoveAccessSpecific(act, sidObj, a.AccessMask, ai, ap);
            }
        }
        dacl.AddAccess(act, sidObj, mask, inh, prop);
        var updated = sd.GetSddlForm(AccessControlSections.Access);
        return new EditResult(updated, updated != sddl);
    }

    /// <summary>Removes every explicit ACE for the SID (optionally only Allow or only Deny).</summary>
    public static EditResult RemoveExplicit(string sddl, string sid, AccessType? type = null, bool isContainer = true)
    {
        var sidObj = ParseSid(sid);
        var (sd, dacl) = Load(sddl, isContainer);
        int removed = 0, inherited = 0;
        for (var i = dacl.Count - 1; i >= 0; i--)
        {
            if (dacl[i] is not CommonAce a || a.SecurityIdentifier != sidObj) continue;
            var isAllow = a.AceQualifier == AceQualifier.AccessAllowed;
            var isDeny = a.AceQualifier == AceQualifier.AccessDenied;
            if (!isAllow && !isDeny) continue;
            if (type == AccessType.Allow && !isAllow) continue;
            if (type == AccessType.Deny && !isDeny) continue;
            if (a.IsInherited) { inherited++; continue; }
            var (ai, ap) = FromAceFlags(a.AceFlags);
            dacl.RemoveAccessSpecific(isAllow ? AccessControlType.Allow : AccessControlType.Deny, sidObj, a.AccessMask, ai, ap);
            removed++;
        }
        var updated = removed > 0 ? sd.GetSddlForm(AccessControlSections.Access) : sddl;
        return new EditResult(updated, removed > 0, null, removed, inherited);
    }

    /// <summary>Removes exactly one explicit ACE row (SID, type, mask and inheritance all match) - the trash icon in the UI.</summary>
    public static EditResult RemoveSpecific(string sddl, string sid, AccessType type, uint accessMask,
        InheritanceFlags inh, PropagationFlags prop, bool isContainer = true)
    {
        var sidObj = ParseSid(sid);
        var (sd, dacl) = Load(sddl, isContainer);
        var qual = type == AccessType.Allow ? AceQualifier.AccessAllowed : AceQualifier.AccessDenied;
        var want = Flags(inh, prop);
        var mask = unchecked((int)accessMask);
        var match = dacl.OfType<CommonAce>().FirstOrDefault(a =>
            !a.IsInherited && a.AceQualifier == qual && a.SecurityIdentifier == sidObj &&
            a.AccessMask == mask && ((int)a.AceFlags & ~(int)AceFlags.Inherited) == want);
        if (match is null)
        {
            var inheritedMatch = dacl.OfType<CommonAce>().Any(a => a.IsInherited && a.SecurityIdentifier == sidObj);
            return new EditResult(sddl, false, inheritedMatch
                ? "That entry is inherited from a parent folder. Remove it on the parent."
                : "No matching explicit entry found; the ACL may have changed. Reload and retry.");
        }
        dacl.RemoveAccessSpecific(type == AccessType.Allow ? AccessControlType.Allow : AccessControlType.Deny, sidObj, mask, inh, prop);
        return new EditResult(sd.GetSddlForm(AccessControlSections.Access), true, null, 1);
    }

    /// <summary>
    /// Turns inheritance from the parent off (<paramref name="protect"/> = true) or on. When turning it off,
    /// <paramref name="keepInherited"/> chooses between converting inherited entries to explicit ones or dropping them.
    /// Windows recalculates inherited entries from the parent when the DACL is written, so re-read afterwards.
    /// </summary>
    public static EditResult SetInheritance(string sddl, bool protect, bool keepInherited, bool isContainer = true)
    {
        _ = Load(sddl, isContainer);   // validates: parseable, not NULL, canonical
        if (IsProtected(sddl) == protect)
            return new EditResult(sddl, false, protect ? "Inheritance is already disabled." : "Inheritance is already enabled.");

        var raw = new RawSecurityDescriptor(sddl);
        var src = raw.DiscretionaryAcl!;
        var aces = new List<GenericAce>();
        foreach (GenericAce original in src)
        {
            var inherited = ((int)original.AceFlags & (int)AceFlags.Inherited) != 0;
            if (protect && inherited)
            {
                if (!keepInherited) continue;                       // drop inherited entries
                var copy = original.Copy();                         // keep them, as explicit entries
                copy.AceFlags = (AceFlags)((int)copy.AceFlags & ~(int)AceFlags.Inherited);
                aces.Add(copy);
            }
            else aces.Add(original);
        }
        // Converting inherited entries to explicit ones can leave a Deny after an Allow. Restore canonical
        // order (all Deny before all Allow, stable) when only plain Allow/Deny entries are present.
        if (protect && keepInherited &&
            aces.All(a => a.AceType is System.Security.AccessControl.AceType.AccessAllowed or System.Security.AccessControl.AceType.AccessDenied))
        {
            aces = aces.Select((a, idx) => (a, idx))
                .OrderBy(t => t.a.AceType == System.Security.AccessControl.AceType.AccessDenied ? 0 : 1)
                .ThenBy(t => t.idx)
                .Select(t => t.a).ToList();
        }
        var acl = new RawAcl(src.Revision, aces.Count);
        for (var k = 0; k < aces.Count; k++) acl.InsertAce(k, aces[k]);
        var flags = protect
            ? raw.ControlFlags | ControlFlags.DiscretionaryAclProtected
            : raw.ControlFlags & ~ControlFlags.DiscretionaryAclProtected;
        var rebuilt = new RawSecurityDescriptor(flags, null, null, null, acl);
        var updated = rebuilt.GetSddlForm(AccessControlSections.Access);
        return new EditResult(updated, updated != sddl);
    }
}
