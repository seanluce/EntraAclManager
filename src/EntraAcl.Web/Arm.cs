using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using EntraAcl.Core;

namespace EntraAcl.Web;

public sealed record VolumeDto(string Name, string Unc, string Subscription, string ResourceGroup, string Location, bool? EntraKerberos, string Basis);

public sealed record VolumesResult(string Filter, string Note, int TotalSmb, IReadOnlyList<VolumeDto> Volumes);

/// <summary>
/// Lists Azure NetApp Files SMB volumes (read-only) and builds their UNC paths.
///
/// A volume is an Entra Kerberos volume when its NetApp account has properties.entraIdConfig. That property only
/// exists in preview API versions (2026-10-15-preview checked) and Azure Resource Graph does not return it, so volumes
/// come from Resource Graph and accounts are read per subscription from ARM with Arm:ApiVersion.
/// Arm:Filter: auto (default, entraIdConfig) | tag (Arm:TagName/Arm:TagValue on volume or account) | all.
/// </summary>
public sealed class ArmService(DirectoryService auth, IConfiguration config)
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };

    private const string Query = """
        resources
        | where type =~ 'microsoft.netapp/netappaccounts/capacitypools/volumes'
        | where tostring(properties.protocolTypes) contains 'CIFS'
        | extend acct = tostring(split(tolower(id), '/capacitypools/')[0])
        | project id, name, subscriptionId, resourceGroup, location, acct,
                  token = tostring(properties.creationToken),
                  fqdn = tostring(properties.mountTargets[0].smbServerFqdn),
                  vtags = tags
        | order by name asc
        """;

    public string Filter => (config["Arm:Filter"] ?? "auto").ToLowerInvariant();

    public async Task<VolumesResult> VolumesAsync(bool includeAll, CancellationToken ct)
    {
        if (!auth.GraphEnabled)
            throw new AclEditException("Volume listing needs an Azure sign-in. Set Graph:UseAzureCli=true (run 'az login') or Graph:ClientId.");
        var token = await auth.TokenAsync("https://management.azure.com/.default", ct);

        var rows = new List<JsonElement>();
        string? skip = null;
        do
        {
            var options = new Dictionary<string, object> { ["resultFormat"] = "objectArray", ["$top"] = 1000 };
            if (skip is not null) options["$skipToken"] = skip;
            using var req = new HttpRequestMessage(HttpMethod.Post,
                "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01")
            {
                Content = new StringContent(JsonSerializer.Serialize(new { query = Query, options }), Encoding.UTF8, "application/json"),
            };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var resp = await Http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
                throw new AclEditException(resp.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden
                    ? "Azure Resource Manager refused the request. The signed-in account needs at least Reader on the subscription(s) with your NetApp accounts."
                    : $"Azure Resource Graph returned {(int)resp.StatusCode}.");
            using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
            foreach (var r in doc.RootElement.GetProperty("data").EnumerateArray()) rows.Add(r.Clone());
            skip = doc.RootElement.TryGetProperty("$skipToken", out var st) && st.ValueKind == JsonValueKind.String ? st.GetString() : null;
        } while (skip is not null && rows.Count < 10000);

        var filter = Filter;
        var tagName = config["Arm:TagName"];
        var tagValue = config["Arm:TagValue"];
        var warnings = new List<string>();
        var accounts = filter == "all" ? new Dictionary<string, AccountInfo>() : await AccountsAsync(rows, token, warnings, ct);

        var all = new List<VolumeDto>();
        foreach (var r in rows)
        {
            var fqdn = Str(r, "fqdn");
            var share = Str(r, "token");
            if (fqdn.Length == 0 || share.Length == 0) continue;     // still provisioning: no SMB server yet
            accounts.TryGetValue(Str(r, "acct"), out var acct);

            bool? entra; string basis;
            switch (filter)
            {
                case "tag":
                    entra = HasTag(r, "vtags", tagName, tagValue) || (acct is not null && HasTag(acct.Tags, tagName, tagValue));
                    basis = $"tag {tagName}={tagValue}";
                    break;
                case "all":
                    entra = null; basis = "not filtered";
                    break;
                default:
                    entra = acct is null ? null : acct.HasEntraConfig;
                    basis = acct is null ? "account not readable" : acct.HasEntraConfig ? "account has entraIdConfig" : "account has no entraIdConfig";
                    break;
            }
            all.Add(new VolumeDto(Str(r, "name"), $@"\\{fqdn}\{share}", Str(r, "subscriptionId"), Str(r, "resourceGroup"),
                Str(r, "location"), entra, basis));
        }

        var shown = includeAll || filter == "all" ? all : all.Where(v => v.EntraKerberos == true).ToList();
        var note = filter switch
        {
            "tag" => $"Showing SMB volumes tagged {tagName}={tagValue}.",
            "all" => "Showing all SMB volumes (Arm:Filter=all).",
            _ => "Showing SMB volumes in NetApp accounts with entraIdConfig.",
        } + (warnings.Count > 0 ? " " + string.Join(" ", warnings) : "");
        return new VolumesResult(filter, note, all.Count, shown);
    }

    private sealed record AccountInfo(bool HasEntraConfig, JsonElement Tags);

    /// <summary>Reads NetApp accounts of each subscription from ARM (preview API) to see entraIdConfig and tags.</summary>
    private async Task<Dictionary<string, AccountInfo>> AccountsAsync(List<JsonElement> volumeRows, string token, List<string> warnings, CancellationToken ct)
    {
        var apiVersion = config["Arm:ApiVersion"] ?? "2026-10-15-preview";
        var result = new Dictionary<string, AccountInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var sub in volumeRows.Select(r => Str(r, "subscriptionId")).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            string? url = $"https://management.azure.com/subscriptions/{Uri.EscapeDataString(sub)}/providers/Microsoft.NetApp/netAppAccounts?api-version={apiVersion}";
            while (url is not null)
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var resp = await Http.SendAsync(req, ct);
                if (!resp.IsSuccessStatusCode)
                {
                    warnings.Add($"Could not read NetApp accounts in one subscription ({(int)resp.StatusCode}); its volumes can't be classified.");
                    break;
                }
                using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
                foreach (var a in doc.RootElement.GetProperty("value").EnumerateArray())
                {
                    var id = Str(a, "id").ToLowerInvariant();
                    var has = a.TryGetProperty("properties", out var p) && p.TryGetProperty("entraIdConfig", out var c) && c.ValueKind == JsonValueKind.Object;
                    var tags = a.TryGetProperty("tags", out var t) ? t.Clone() : default;
                    result[id] = new AccountInfo(has, tags);
                }
                url = doc.RootElement.TryGetProperty("nextLink", out var nl) && nl.ValueKind == JsonValueKind.String ? nl.GetString() : null;
            }
        }
        return result;
    }

    private static bool HasTag(JsonElement tags, string? name, string? value)
    {
        if (string.IsNullOrWhiteSpace(name) || tags.ValueKind != JsonValueKind.Object) return false;
        foreach (var t in tags.EnumerateObject())
            if (string.Equals(t.Name, name, StringComparison.OrdinalIgnoreCase) &&
                (string.IsNullOrEmpty(value) || string.Equals(t.Value.GetString(), value, StringComparison.OrdinalIgnoreCase)))
                return true;
        return false;
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static bool HasTag(JsonElement e, string bag, string? name, string? value) =>
        e.TryGetProperty(bag, out var tags) && HasTag(tags, name, value);
}
