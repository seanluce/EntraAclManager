# Entra ACL Manager

*Manage NTFS permissions for Microsoft Entra users and groups (Entra-only or hybrid) on Azure NetApp Files SMB volumes.*

> **Disclaimer:** Independent community project. Not affiliated with, endorsed by, or supported by Microsoft or NetApp. Azure NetApp Files is referenced only to describe what the tool works with.

A local web app for browsing a UNC file tree and editing NTFS permissions on folders and files for Microsoft Entra
users and groups, whether Entra-only or hybrid. This helps most when Windows can't look an Entra identity up by name, for example when the
admin's PC has no line of sight to a domain controller. The SID is written straight into the DACL, so Windows never has to translate it to a name.

## Screenshots
Demo data only.

![Manage access](docs/screenshots/01-manage-access.png)
![Add Entra user/group](docs/screenshots/02-add-entra-user-group.png)
![Add security ID](docs/screenshots/03-add-security-id.png)
![Run the commands manually](docs/screenshots/04-run-commands-manually.png)

## Run (Windows, Entra-joined, signed in as the admin)

    dotnet run --project src/EntraAcl.Web

Or run the published `EntraAclManager.exe`. Open the link printed in the console (it contains a one-time launch token). Connect to shares by FQDN.
`--demo` starts read-only sample data on any OS (the real engine needs Windows).

**Several copies at once** (for example two users on the same machine): each copy starts at port 5187 and takes the next free port if that one is busy (5188, 5189, …), printing the port it chose. Use the link each copy prints. `--Port=N` forces a specific port and exits with a clear message if it is taken. Each copy keeps its own sign-in cookie, so two copies in one browser don't interfere.

## How it stays safe
- Runs as the signed-in user, so it can never do more than File Explorer or icacls could.
- Listens on 127.0.0.1 only; Host header check; HttpOnly SameSite=Strict session cookie from the launch link;
  writes need same-origin JSON plus a custom header; strict CSP, no CORS.
- Every change is previewed (diff + warnings) before it is written; the server recomputes the change itself.
- The write is rejected if the DACL changed since it was loaded; the previous SDDL is saved under
  `%LOCALAPPDATA%\EntraAclManager\backups`; the DACL is re-read after the write; changes are logged to `audit.log`.
- Only the DACL is read/written. Owner (display only), group and SACL are never changed.

## Azure sign-in for name lookups and the volume list
Optional: without any sign-in, everything except names, the picker and the volume list still works (use **Add Security ID**).
All lookups are read-only. The app tries, in order:

1. **Azure CLI (default, `Graph:UseAzureCli = true`)**: whoever ran `az login`. No app registration. The CLI token is broader
   than needed (first-party app), the header shows which account is in use, and the app launches the `az` executable.
2. **Fallback: your own app registration (`Graph:ClientId`)**, only if the CLI isn't signed in or isn't installed. Public client,
   redirect `http://localhost`, delegated Group.Read.All + User.Read.All (and Azure Service Management `user_impersonation` for
   the volume list). Interactive browser sign-in; least privilege; no `az` executable.

Set `Graph:UseAzureCli = false` to use only the app registration. Background checks never open a browser; the sign-in prompt
appears only when a lookup actually needs it.

## Volume dropdown (Azure NetApp Files)
With Azure sign-in configured (Azure CLI mode or an app registration), the header lists your SMB volumes as UNC paths
(`\\<smbServerFqdn>\<creationToken>`), read-only through Azure Resource Graph. The signed-in account needs Reader on the
subscriptions with your NetApp accounts. App-registration mode additionally needs the Azure Service Management
`user_impersonation` delegated permission; Azure CLI mode works as is.

**Which volumes are Entra Kerberos?** A volume qualifies when its NetApp account has `properties.entraIdConfig`.
That property exists only in preview API versions (`2026-10-15-preview` checked) and Resource Graph does not return it,
so the app reads accounts directly from ARM using `Arm:ApiVersion`. If Microsoft retires or renames the preview, the list
reports it and volumes show as unclassified; use `Arm:Filter` = `tag` (set `Arm:TagName`/`Arm:TagValue`) or `all`.
To list every SMB volume regardless of Entra settings, set `Arm:Filter` to `all`.

## Optional: audit trail in Azure Monitor Logs

Every applied change is always written to `%LOCALAPPDATA%\EntraAclManager\audit.log`. If you also want a central copy, the app can ship each change to a Log Analytics workspace through the Logs Ingestion API. It is off unless all three `Audit:LogAnalytics` settings are filled in.

How it behaves: each record is queued in `audit-pending.jsonl` first, uploaded in the background, and retried (on the next change and every 5 minutes) until Azure accepts it. An upload problem never blocks or fails an ACL change; the header shows an "Audit upload pending" badge while records are waiting. Records Azure rejects as malformed (HTTP 400) are moved to `audit-rejected.jsonl`. Uploads use the Azure CLI sign-in (`az login`); the browser fallback is not used for audit, so nothing pops up during a change. Each record holds the time, computer, Windows user, path, change kind, SID, added/removed entries, and the before/after SDDL. No tokens or credentials are included.

This is an accountability record, not enforcement: an administrator with local rights could run a modified build. The storage side remains the authoritative source of who accessed what.

One-time setup (Azure CLI; replace the placeholders). These steps were exercised end to end against a real workspace; new data takes a few minutes to appear in queries.

```bash
az monitor log-analytics workspace table create -g <rg> --workspace-name <workspace> -n EntraAclAudit_CL \
  --columns TimeGenerated=datetime Computer=string WindowsUser=string Path=string Kind=string Sid=string \
            Added=dynamic Removed=dynamic BeforeSddl=string AfterSddl=string
az monitor data-collection endpoint create -g <rg> -n entraacl-dce -l <region> --public-network-access Enabled
az monitor data-collection endpoint show -g <rg> -n entraacl-dce --query logsIngestion.endpoint -o tsv   # -> Endpoint setting
```

Save this as `dcr.json` (fill in the three IDs: `az monitor log-analytics workspace show ... --query id`, and the endpoint's `id`), then create the rule and let each admin who runs the app send to it:

```json
{
  "location": "<region>",
  "properties": {
    "dataCollectionEndpointId": "<dce-resource-id>",
    "streamDeclarations": { "Custom-EntraAclAudit_CL": { "columns": [
      {"name":"TimeGenerated","type":"datetime"},{"name":"Computer","type":"string"},{"name":"WindowsUser","type":"string"},
      {"name":"Path","type":"string"},{"name":"Kind","type":"string"},{"name":"Sid","type":"string"},
      {"name":"Added","type":"dynamic"},{"name":"Removed","type":"dynamic"},{"name":"BeforeSddl","type":"string"},{"name":"AfterSddl","type":"string"} ] } },
    "destinations": { "logAnalytics": [ { "workspaceResourceId": "<workspace-resource-id>", "name": "law" } ] },
    "dataFlows": [ { "streams": ["Custom-EntraAclAudit_CL"], "destinations": ["law"], "transformKql": "source", "outputStream": "Custom-EntraAclAudit_CL" } ]
  }
}
```

```bash
az monitor data-collection rule create -g <rg> -n entraacl-dcr --rule-file dcr.json
az monitor data-collection rule show -g <rg> -n entraacl-dcr --query immutableId -o tsv            # -> DcrImmutableId setting
az role assignment create --assignee-object-id <user-or-group-object-id> --assignee-principal-type User \
  --role "Monitoring Metrics Publisher" --scope <dcr-resource-id>
```

Then set (in `appsettings.json` or as `--Audit:LogAnalytics:Endpoint=...` arguments):

| Setting | Value |
|---|---|
| `Audit:LogAnalytics:Endpoint` | the data collection endpoint's **logs ingestion** URI (`https://...ingest.monitor.azure.com`) |
| `Audit:LogAnalytics:DcrImmutableId` | the rule's immutable ID (`dcr-...`) |
| `Audit:LogAnalytics:Stream` | `Custom-EntraAclAudit_CL` |

Query it with KQL, for example `EntraAclAudit_CL | where TimeGenerated > ago(7d) | project TimeGenerated, WindowsUser, Kind, Path, Added, Removed`. Role assignments can take several minutes to take effect.

## Status
Preview release. The core engine has an automated test suite that runs on Windows in CI (`dotnet test`), and the
maintainer has tested the app against Azure NetApp Files volumes with Entra Kerberos.

## Optional logo
Put `logo.svg` or `logo.png` in the `wwwroot` folder (next to the exe) and it appears in the header. No logo ships with the
project and the file is git-ignored; check the owner's brand rules before using a company or product mark.
