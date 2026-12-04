namespace EntraAcl.Core.Tests;

/// <summary>
/// System.Security.AccessControl's SecurityIdentifier and CommonSecurityDescriptor only work on Windows,
/// so tests that exercise the DACL engine are skipped elsewhere (they run in CI on windows-latest).
/// </summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows()) Skip = "Requires Windows (System.Security.AccessControl).";
    }
}

public sealed class WindowsTheoryAttribute : TheoryAttribute
{
    public WindowsTheoryAttribute()
    {
        if (!OperatingSystem.IsWindows()) Skip = "Requires Windows (System.Security.AccessControl).";
    }
}
