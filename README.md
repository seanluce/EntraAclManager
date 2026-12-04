# Entra ACL Manager

*Manage NTFS permissions for Microsoft Entra cloud-only users and groups on Azure NetApp Files SMB volumes.*

A local web app for browsing a UNC file tree and editing NTFS permissions for Microsoft Entra cloud-only
users and groups, the same way as the EntraCloudAcl PowerShell module: the SID is written straight into the
DACL, so Windows never has to translate it to a name.

## Run (Windows, Entra-joined, signed in as the admin)

    dotnet run --project src/EntraAcl.Web

Or run the published `EntraAclManager.exe`. Open the link printed in the console (it contains a one-time launch token). Connect to shares by FQDN.
`--demo` starts read-only sample data on any OS (the real engine needs Windows).

## How it stays safe
- Runs as the signed-in user, so it can never do more than File Explorer or icacls could.
- Listens on 127.0.0.1 only; Host header check; HttpOnly SameSite=Strict session cookie from the launch link;
  writes need same-origin JSON plus a custom header; strict CSP, no CORS.
- Every change is previewed (diff + warnings) before it is written; the server recomputes the change itself.
- The write is rejected if the DACL changed since it was loaded; the previous SDDL is saved under
  `%LOCALAPPDATA%\EntraAclManager\backups`; the DACL is re-read after the write; changes are logged to `audit.log`.
- Only the DACL is read/written. Owner (display only), group and SACL are never changed.

## Optional name lookup / group picker
Pick one (or neither; without either, use **Add Security ID** with raw SIDs). All lookups are read-only Graph GETs.

| Mode | Config | Notes |
|---|---|---|
| Azure CLI | `Graph:UseAzureCli = true` | Uses whoever ran `az login`. No app registration. The CLI's token is broader than needed (first-party app), the UI shows which account is in use, and the app launches the `az` executable. Needs the Azure CLI installed. |
| Own app registration | `Graph:ClientId = <id>` | Public client, redirect `http://localhost`, delegated Group.Read.All + User.Read.All. Interactive sign-in; least privilege; no `az` executable. Preferred for locked-down environments. |

If both are set, Azure CLI mode wins. Set values in `appsettings.json` or with `--Graph:UseAzureCli=true` on the command line.

## Volume dropdown (Azure NetApp Files)
With Azure sign-in configured (Azure CLI mode or an app registration), the header lists your SMB volumes as UNC paths
(`\\<smbServerFqdn>\<creationToken>`), read-only through Azure Resource Graph. The signed-in account needs Reader on the
subscriptions with your NetApp accounts. App-registration mode additionally needs the Azure Service Management
`user_impersonation` delegated permission; Azure CLI mode works as is.

**Which volumes are Entra Kerberos?** A volume qualifies when its NetApp account has `properties.entraIdConfig`.
That property exists only in preview API versions (`2026-10-15-preview` checked) and Resource Graph does not return it,
so the app reads accounts directly from ARM using `Arm:ApiVersion`. If Microsoft retires or renames the preview, the list
reports it and volumes show as unclassified; use `Arm:Filter` = `tag` (set `Arm:TagName`/`Arm:TagValue`) or `all`.
The "all SMB" checkbox shows volumes that do not match.

## Status
Core engine tests need Windows (`dotnet test`; CI runs on windows-latest). Not yet verified on a real
ANF / Entra Kerberos volume. Graph lookups are untested against a tenant.

## Disclaimer
Independent community project. Not affiliated with, endorsed by, or supported by Microsoft or NetApp. Azure NetApp Files is referenced only to describe what the tool works with.
