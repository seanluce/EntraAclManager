using System.Security.AccessControl;

namespace EntraAcl.Core;

public enum AccessType { Allow, Deny }

/// <summary>The File Explorer "Applies to" choices.</summary>
public enum AppliesTo
{
    ThisFolderSubfoldersAndFiles,
    ThisFolderAndSubfolders,
    ThisFolderAndFiles,
    ThisFolderOnly,
    SubfoldersAndFilesOnly,
    SubfoldersOnly,
    FilesOnly,
}

/// <summary>Which of the five basic permission sets an ACE fully grants (or denies).</summary>
public sealed record BasicRights(bool FullControl, bool Modify, bool ReadAndExecute, bool Read, bool Write);

public sealed record AceInfo(
    int Index,
    string? Sid,
    AccessType? Type,
    string RawType,
    uint Mask,
    InheritanceFlags Inheritance,
    PropagationFlags Propagation,
    bool IsInherited,
    string AppliesTo,
    string RightsText,
    BasicRights Basic,
    bool IsSpecial,
    bool IsEntraCloudSid,
    string AceSddl);

public sealed record EditResult(
    string Sddl,
    bool Changed,
    string? Reason = null,
    int Removed = 0,
    int InheritedRemaining = 0);

public sealed class AclEditException(string message) : Exception(message);

public sealed class AclConflictException(string message) : Exception(message);
