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

    /// <summary>Windows account name (CREATOR OWNER, Everyone, BUILTIN\\Administrators, DOMAIN\\user) to SID string, or null.</summary>
    [SupportedOSPlatform("windows")]
    public static string? ToSid(string name)
    {
        try { return new NTAccount(name.Trim()).Translate(typeof(SecurityIdentifier)).Value; }
        catch { return null; }   // unknown here (Entra display names are not Windows accounts)
    }
}
