using System.Runtime.Versioning;
using System.Security.Principal;

namespace EntraAcl.Core;

/// <summary>Names for SIDs that Windows itself can translate (CREATOR OWNER, SYSTEM, BUILTIN groups, domain accounts).</summary>
public static class LocalSidNames
{
    [SupportedOSPlatform("windows")]
    public static string? Translate(string sid)
    {
        try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
        catch { return null; }   // not translatable here (for example an Entra cloud SID)
    }
}
