using System.Security.AccessControl;

namespace EntraAcl.Core;

/// <summary>Access-mask constants and the rules for turning rights into ACE masks.</summary>
public static class AccessMasks
{
    public const uint Synchronize = 0x00100000;
    public const uint FullControl = 0x001F01FF;
    public const uint Modify = 0x001301BF;
    public const uint ReadAndExecute = 0x001200A9;
    public const uint Read = 0x00120089;
    public const uint Write = 0x00100116;

    public const uint GenericRead = 0x80000000;
    public const uint GenericWrite = 0x40000000;
    public const uint GenericExecute = 0x20000000;
    public const uint GenericAll = 0x10000000;
    private const uint GenericBits = GenericRead | GenericWrite | GenericExecute | GenericAll;

    private static readonly (string Name, uint Mask)[] Named =
    [
        ("FullControl", FullControl),
        ("Modify", Modify),
        ("ReadAndExecute", ReadAndExecute),
        ("Read", Read),
        ("Write", Write),
    ];

    /// <summary>
    /// Mask to write for a rights value. Same rule as FileSystemAccessRule and icacls:
    /// Allow adds SYNCHRONIZE; Deny drops it unless the mask is FullControl.
    /// </summary>
    public static uint ForWrite(uint rights, AccessType type)
    {
        if (rights == 0) throw new AclEditException("Rights resolve to an empty access mask.");
        if (type == AccessType.Allow) return rights | Synchronize;
        return (rights & FullControl) == FullControl ? rights : rights & ~Synchronize;
    }

    public static uint ForWrite(FileSystemRights rights, AccessType type) => ForWrite(unchecked((uint)(int)rights), type);

    /// <summary>Expands generic bits (common on inherit-only CREATOR OWNER ACEs) to file rights.</summary>
    public static uint ExpandGeneric(uint mask)
    {
        var m = mask & ~GenericBits;
        if ((mask & GenericAll) != 0) m |= FullControl;
        if ((mask & GenericRead) != 0) m |= Read;
        if ((mask & GenericWrite) != 0) m |= Write;
        if ((mask & GenericExecute) != 0) m |= 0x001200A0;
        return m;
    }

    public static BasicRights Basic(uint mask)
    {
        var m = ExpandGeneric(mask) & ~Synchronize;
        bool Has(uint set) => (m & (set & ~Synchronize)) == (set & ~Synchronize);
        return new BasicRights(Has(FullControl), Has(Modify), Has(ReadAndExecute), Has(Read), Has(Write));
    }

    /// <summary>True when the five basic columns can't fully describe the mask (extra rights present).</summary>
    public static bool IsSpecial(uint mask)
    {
        var m = ExpandGeneric(mask) & ~Synchronize;
        uint explained = 0;
        foreach (var (_, set) in Named)
        {
            var s = set & ~Synchronize;
            if ((m & s) == s) explained |= s;
        }
        return explained != m;
    }

    public static string RightsText(uint mask)
    {
        var names = new List<string>();
        var m = mask;
        foreach (var (label, bit) in new[] { ("GenericRead", GenericRead), ("GenericWrite", GenericWrite), ("GenericExecute", GenericExecute), ("GenericAll", GenericAll) })
        {
            if ((m & bit) != 0) { names.Add(label); m &= ~bit; }
        }
        if (m != 0)
        {
            var withSync = m | Synchronize;
            string? text = null;
            foreach (var (name, set) in Named)
            {
                if (withSync == (set | Synchronize)) { text = name; break; }
            }
            if (text is null)
            {
                var parts = ((FileSystemRights)(int)m).ToString().Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList();
                if (parts.Count > 1) parts.RemoveAll(p => p == "Synchronize");
                text = string.Join(", ", parts);
            }
            names.Insert(0, text);
        }
        return string.Join(", ", names);
    }
}
