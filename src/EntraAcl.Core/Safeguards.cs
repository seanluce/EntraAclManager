using System.Security.AccessControl;

namespace EntraAcl.Core;

public static class Safeguards
{
    /// <summary>
    /// Warnings to show before applying a change. A non-empty list does not block the change by itself;
    /// the UI should show them and require explicit confirmation.
    /// </summary>
    public static IReadOnlyList<string> Check(string beforeSddl, string afterSddl, bool isContainer = true)
    {
        var warnings = new List<string>();
        if (DaclEditor.IsProtected(beforeSddl) != DaclEditor.IsProtected(afterSddl))
            warnings.Add(DaclEditor.IsProtected(afterSddl)
                ? "This change DISABLES inheritance from the parent folder."
                : "This change ENABLES inheritance from the parent folder.");

        if (CountEffectiveFullControl(beforeSddl, isContainer) > 0 && CountEffectiveFullControl(afterSddl, isContainer) == 0)
            warnings.Add("After this change no Allow entry grants Full Control on this folder. You or other admins may lose the ability to change permissions here.");
        return warnings;
    }

    private static int CountEffectiveFullControl(string sddl, bool isContainer) =>
        DaclEditor.Parse(sddl, isContainer).Count(a =>
            a.Type == AccessType.Allow &&
            !a.Propagation.HasFlag(PropagationFlags.InheritOnly) &&
            a.Basic.FullControl);
}
