using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Principal;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using EntraAcl.Core;

namespace EntraAcl.Web;

public sealed record DirectoryItem(string Kind, string DisplayName, string? UserPrincipalName, string Sid, string Id);

/// <summary>
/// Optional name lookups. Local/well-known SIDs resolve through Windows. Entra cloud SIDs, the group/user picker
/// and the ARM volume list need an Azure sign-in, chosen in this order:
///   1. Azure CLI (default; Graph:UseAzureCli, whoever ran 'az login'), then, if it is not signed in or not installed,
///   2. the app registration (Graph:ClientId) with interactive browser sign-in, if configured.
/// With neither available the lookups report how to enable one and everything else keeps working.
/// Everything here is read-only (GET) and the token never leaves this process.
/// </summary>
public sealed class DirectoryService
{
    private static readonly string[] Scopes = ["https://graph.microsoft.com/.default"];
    private readonly string? _clientId;
    private readonly string _tenant;
    private readonly bool _useAzureCli;
    private readonly HttpClient _http = new() { BaseAddress = new Uri("https://graph.microsoft.com/v1.0/"), Timeout = TimeSpan.FromSeconds(30) };
    private readonly ConcurrentDictionary<string, string?> _names = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _interactiveLock = new(1, 1);
    private TokenCredential? _cli;
    private TokenCredential? _interactive;
    private DateTime _cliRetryAfter = DateTime.MinValue;

    public DirectoryService(IConfiguration config)
    {
        _clientId = config["Graph:ClientId"];
        _tenant = config["Graph:TenantId"] ?? "organizations";
        _useAzureCli = config.GetValue("Graph:UseAzureCli", true);   // Azure CLI is the default
    }

    private bool HasApp => !string.IsNullOrWhiteSpace(_clientId);

    public bool GraphEnabled => _useAzureCli || HasApp;

    /// <summary>"azcli" (Azure CLI first), "app" (own app registration only), or "off".</summary>
    public string Mode => _useAzureCli ? "azcli" : HasApp ? "app" : "off";

    /// <summary>True when Azure CLI is tried first and the app registration is the fallback.</summary>
    public bool HasFallback => _useAzureCli && HasApp;

    /// <summary>Which sign-in produced the last token: "azcli" or "app".</summary>
    public string? LastSource { get; private set; }

    // AzureCliCredential runs `az account get-access-token`; it never prompts and uses whichever account `az login` has.
    private TokenCredential Cli => _cli ??= new AzureCliCredential(
        new AzureCliCredentialOptions { TenantId = _tenant == "organizations" ? null : _tenant });

    private TokenCredential Interactive => _interactive ??= new InteractiveBrowserCredential(new InteractiveBrowserCredentialOptions
    {
        ClientId = _clientId,
        TenantId = _tenant,
        RedirectUri = new Uri("http://localhost"),
    });

    /// <summary>
    /// Token for a resource scope (Graph or Azure Resource Manager). Tries Azure CLI first; if it is unavailable and an app
    /// registration is configured, falls back to interactive sign-in. <paramref name="allowInteractive"/> = false keeps
    /// background probes from opening a browser window.
    /// </summary>
    public async Task<string> TokenAsync(string scope, CancellationToken ct, bool allowInteractive = true)
    {
        var request = new TokenRequestContext([scope]);
        if (_useAzureCli && DateTime.UtcNow >= _cliRetryAfter)
        {
            try
            {
                var token = (await Cli.GetTokenAsync(request, ct)).Token;
                LastSource = "azcli";
                return token;
            }
            catch (Exception ex) when (ex is CredentialUnavailableException or AuthenticationFailedException)
            {
                _cliRetryAfter = DateTime.UtcNow.AddSeconds(15);   // do not re-run 'az' on every request; retry shortly after 'az login'
            }
        }

        if (HasApp && allowInteractive)
        {
            await _interactiveLock.WaitAsync(ct);                  // one browser sign-in at a time
            try
            {
                var token = (await Interactive.GetTokenAsync(request, ct)).Token;
                LastSource = "app";
                return token;
            }
            catch (Exception ex) when (ex is CredentialUnavailableException or AuthenticationFailedException)
            {
                throw new AclEditException("Microsoft sign-in failed or was cancelled. Retry.");
            }
            finally { _interactiveLock.Release(); }
        }

        throw new AclEditException(_useAzureCli
            ? HasApp
                ? "Azure CLI isn't signed in (or isn't installed). Run 'az login', or retry to sign in with the app registration."
                : "Azure CLI isn't signed in (or isn't installed). Run 'az login' in a terminal, then retry (or set Graph:ClientId to use interactive sign-in)."
            : "Azure sign-in isn't available. Set Graph:UseAzureCli=true (and run 'az login') or Graph:ClientId.");
    }

    private async Task<HttpRequestMessage> RequestAsync(string relative, CancellationToken ct)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, relative);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(Scopes[0], ct));
        return req;
    }

    private async Task<JsonElement?> GetAsync(string relative, CancellationToken ct)
    {
        using var req = await RequestAsync(relative, ct);
        using var resp = await _http.SendAsync(req, ct);
        if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        if (!resp.IsSuccessStatusCode)
            throw new AclEditException($"Microsoft Graph returned {(int)resp.StatusCode}. Required delegated permissions: Group.Read.All and User.Read.All (or Directory.Read.All).");
        return (await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct)).RootElement.Clone();
    }

    /// <summary>The account lookups run as (UPN), so the user can see whose access is in use. Never opens a browser.</summary>
    public async Task<(string? Account, string? Source)> AccountAsync(CancellationToken ct)
    {
        if (!GraphEnabled) return (null, null);
        var token = await TokenAsync(Scopes[0], ct, allowInteractive: false);
        using var req = new HttpRequestMessage(HttpMethod.Get, "me?$select=userPrincipalName,displayName");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) throw new AclEditException($"Microsoft Graph returned {(int)resp.StatusCode} for the signed-in account.");
        using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var upn = doc.RootElement.TryGetProperty("userPrincipalName", out var u) ? u.GetString() : null;
        return (upn, LastSource);
    }

    private static string Lit(string v) => Uri.EscapeDataString(v.Replace("'", "''"));

    public async Task<IReadOnlyList<DirectoryItem>> SearchAsync(string query, CancellationToken ct)
    {
        if (!GraphEnabled) throw new AclEditException("Name lookup isn't configured. Set Graph:ClientId, or use Add Security ID.");
        query = query.Trim();
        if (query.Length < 2) return [];
        var q = Lit(query);
        var items = new List<DirectoryItem>();
        var groups = await GetAsync($"groups?$filter=startswith(displayName,'{q}')&$select=id,displayName,securityIdentifier&$top=10", ct);
        foreach (var g in groups?.GetProperty("value").EnumerateArray() ?? default)
            if (g.TryGetProperty("securityIdentifier", out var s) && s.GetString() is { } sid)
                items.Add(new("Group", g.GetProperty("displayName").GetString() ?? sid, null, sid, g.GetProperty("id").GetString() ?? ""));
        var users = await GetAsync($"users?$filter=startswith(displayName,'{q}') or startswith(userPrincipalName,'{q}')&$select=id,displayName,userPrincipalName,securityIdentifier&$top=10", ct);
        foreach (var u in users?.GetProperty("value").EnumerateArray() ?? default)
            if (u.TryGetProperty("securityIdentifier", out var s) && s.GetString() is { } sid)
                items.Add(new("User", u.GetProperty("displayName").GetString() ?? sid,
                    u.TryGetProperty("userPrincipalName", out var upn) ? upn.GetString() : null, sid, u.GetProperty("id").GetString() ?? ""));
        return items;
    }

    /// <summary>
    /// Display names for SIDs. Windows-translatable SIDs (CREATOR OWNER, SYSTEM, BUILTIN\\...) always resolve locally.
    /// A Graph failure for cloud SIDs never discards the names already found; it is reported in <c>Error</c>.
    /// </summary>
    public async Task<(Dictionary<string, string> Names, string? Error)> NamesAsync(IEnumerable<string> sids, CancellationToken ct)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? error = null;
        var graphFailed = false;
        foreach (var sid in sids.Distinct(StringComparer.OrdinalIgnoreCase).Take(200))
        {
            try { DaclEditor.ParseSid(sid); } catch { continue; }
            if (_names.TryGetValue(sid, out var cached)) { if (cached is not null) result[sid] = cached; continue; }
            string? name = null;
            if (!DaclEditor.IsEntraCloudSid(sid)) name = Local(sid);
            else if (GraphEnabled && !graphFailed)
            {
                try { name = await GraphNameAsync(sid, ct); }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex)
                {
                    graphFailed = true;                    // stop retrying Graph in this call; keep what we have
                    error ??= ex is AclEditException ? ex.Message : "Microsoft Graph lookup failed: " + ex.Message;
                    continue;                              // failures are not cached, so a retry can succeed
                }
            }
            _names[sid] = name;
            if (name is not null) result[sid] = name;
        }
        return (result, error);
    }

    private static string? Local(string sid) => OperatingSystem.IsWindows() ? LocalSidNames.Translate(sid) : null;

    // Entra cloud SIDs (S-1-12-1-a-b-c-d) carry the object ID as four little-endian UInt32 values.
    // The result is only trusted after Graph's securityIdentifier matches exactly.
    private async Task<string?> GraphNameAsync(string sid, CancellationToken ct)
    {
        var parts = sid.Split('-')[4..8].Select(uint.Parse).ToArray();
        var bytes = parts.SelectMany(BitConverter.GetBytes).ToArray();
        if (!BitConverter.IsLittleEndian) return null;
        var oid = new Guid(bytes);
        foreach (var kind in new[] { "groups", "users" })
        {
            var o = await GetAsync($"{kind}/{oid}?$select=id,displayName,userPrincipalName,securityIdentifier", ct);
            if (o is { } e && e.TryGetProperty("securityIdentifier", out var s) &&
                string.Equals(s.GetString(), sid, StringComparison.OrdinalIgnoreCase))
            {
                var name = e.GetProperty("displayName").GetString();
                return e.TryGetProperty("userPrincipalName", out var upn) && upn.GetString() is { } u ? $"{name} <{u}>" : name;
            }
        }
        return null;
    }
}
