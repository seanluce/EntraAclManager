using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using EntraAcl.Core;
using EntraAcl.Web;

// .NET's command-line parser lets a bare "--switch" swallow the next argument as its value, so bare switches
// are rewritten to "--switch=true" first. That makes "--no-browser --Graph:UseAzureCli=true" behave as expected.
args = args.Select(a => a is "--demo" or "--no-browser" ? a + "=true" : a).ToArray();
var dataDirPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "EntraAclManager");
var builder = WebApplication.CreateBuilder(args);
var demo = builder.Configuration.GetValue<bool>("demo") || builder.Configuration.GetValue<bool>("Demo");
var noBrowser = builder.Configuration.GetValue<bool>("no-browser");
var explicitDemo = demo;
// Port: an explicit --Port=N is honoured exactly (and fails clearly if busy). Otherwise start at 5187 and take the next
// free port, so a second copy (for example another user on the same machine) just works.
static bool PortFree(int p)
{
    try { var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, p); l.Start(); l.Stop(); return true; }
    catch (System.Net.Sockets.SocketException) { return false; }
}
const int DefaultPort = 5187;
var configuredPort = builder.Configuration.GetValue("Port", 0);
int port;
if (configuredPort > 0)
{
    port = configuredPort;
    if (!PortFree(port)) { Console.Error.WriteLine($"Port {port} is already in use. Stop the other copy, or leave out --Port to pick a free port automatically."); return 1; }
}
else
{
    port = Enumerable.Range(DefaultPort, 21).FirstOrDefault(PortFree);
    if (port == 0) { Console.Error.WriteLine($"No free port between {DefaultPort} and {DefaultPort + 20}. Use --Port=N to choose one."); return 1; }
    if (port != DefaultPort) Console.WriteLine($"Port {DefaultPort} is in use (another copy is probably running); using {port}.");
}
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");   // loopback only, never a network interface
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));
builder.Services.AddSingleton<DirectoryService>();
builder.Services.AddSingleton<ArmService>();
builder.Services.AddSingleton(sp =>
{
    // Optional off-box audit copy to Azure Monitor Logs (Logs Ingestion API). Off unless all three values are set.
    var cfg = sp.GetRequiredService<IConfiguration>().GetSection("Audit:LogAnalytics");
    var opts = new LogAnalyticsOptions(cfg["Endpoint"] ?? "", cfg["DcrImmutableId"] ?? "", cfg["Stream"] ?? "");
    var dir = sp.GetRequiredService<DirectoryService>();
    return new AuditSink(dataDirPath, opts, new HttpClient { Timeout = TimeSpan.FromSeconds(30) },
        ct => dir.TokenAsync(LogAnalyticsOptions.TokenScope, ct, allowInteractive: false));
});

var dataDir = dataDirPath;
Directory.CreateDirectory(dataDir);

if (demo || !OperatingSystem.IsWindows())
{
    if (!demo) { Console.Error.WriteLine("Not running on Windows: starting in read-only demo mode."); demo = true; }
    builder.Services.AddSingleton<IAclBackend, DemoBackend>();
}
else
{
    builder.Services.AddSingleton<IAclBackend>(sp =>
        new WindowsBackend(new AclStore(Path.Combine(dataDir, "backups")), Path.Combine(dataDir, "audit.log"), sp.GetRequiredService<AuditSink>()));
}

var app = builder.Build();
var auditSink = app.Services.GetRequiredService<AuditSink>();
if (!demo) auditSink.Start();

// ---- Local-only protections --------------------------------------------------------------------------------
// The server edits permissions as the signed-in user, so it must not be drivable by other web pages or hosts.
var launchToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
var sessionToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
var allowedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { $"127.0.0.1:{port}", $"localhost:{port}" };
// The port is part of the name: browsers share cookies across ports on the same host, so two copies would otherwise overwrite each other's session.
var CookieName = $"eacl_session_{port}";

app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
    h["X-Content-Type-Options"] = "nosniff";
    h["X-Frame-Options"] = "DENY";
    h["Referrer-Policy"] = "no-referrer";
    h["Cache-Control"] = "no-store";

    // 1. DNS-rebinding defence: only our own loopback host names.
    if (!allowedHosts.Contains(ctx.Request.Host.Value ?? "")) { ctx.Response.StatusCode = 421; return; }

    // 2. One-time launch link exchanges the token for an HttpOnly, SameSite=Strict session cookie.
    if (ctx.Request.Path == "/" && ctx.Request.Query.TryGetValue("t", out var t) &&
        CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(t.ToString()), System.Text.Encoding.UTF8.GetBytes(launchToken)))
    {
        ctx.Response.Cookies.Append(CookieName, sessionToken, new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/" });
        ctx.Response.Redirect("/");
        return;
    }
    var cookie = ctx.Request.Cookies[CookieName] ?? "";
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(cookie), System.Text.Encoding.UTF8.GetBytes(sessionToken)))
    {
        ctx.Response.StatusCode = 401;
        await ctx.Response.WriteAsync("Open the launch link printed in the console window.");
        return;
    }

    // 3. State-changing requests must be same-origin JSON with our custom header (not sendable cross-site without CORS).
    if (!HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method))
    {
        var origin = ctx.Request.Headers.Origin.ToString();
        var ok = ctx.Request.Headers["X-Requested-With"] == "EntraAclManager"
                 && (ctx.Request.ContentType ?? "").StartsWith("application/json", StringComparison.OrdinalIgnoreCase)
                 && (origin.Length == 0 || allowedHosts.Contains(origin.Replace("http://", "")));
        if (!ok) { ctx.Response.StatusCode = 403; return; }
    }
    await next();
});

app.Use(async (ctx, next) =>
{
    try { await next(); }
    catch (AclEditException ex) { await Fail(ctx, 400, ex.Message); }
    catch (AclConflictException ex) { await Fail(ctx, 409, ex.Message); }
    catch (UnauthorizedAccessException) { await Fail(ctx, 403, "Access denied. Your account needs 'Change permissions' (or Full Control) on this item, and must be connected to the share as that account."); }
    catch (IOException ex) { await Fail(ctx, 502, $"I/O error. Is the share reachable and the session authenticated? {ex.Message}"); }
    catch (OperationCanceledException) { }
    catch (Exception ex)
    {
        app.Logger.LogError(ex, "Unhandled error");
        await Fail(ctx, 500, "Unexpected error. See the console for details.");
    }
});

static Task Fail(HttpContext ctx, int status, string message)
{
    if (ctx.Response.HasStarted) return Task.CompletedTask;
    ctx.Response.StatusCode = status;
    return ctx.Response.WriteAsJsonAsync(new { error = message });
}

// ---- API ---------------------------------------------------------------------------------------------------
var api = app.MapGroup("/api");
api.MapGet("/info", (DirectoryService dir) => new { demo, graph = dir.GraphEnabled, graphMode = dir.Mode, fallback = dir.HasFallback, user = Environment.UserName, auditRemote = auditSink.Enabled, auditError = auditSink.LastError, auditPending = auditSink.PendingCount() });
api.MapGet("/directory/account", async (DirectoryService dir, CancellationToken ct) =>
{
    var (account, source) = await dir.AccountAsync(ct);
    return new { account, source };
});
api.MapGet("/children", (string path, IAclBackend b) => b.Children(path));
// The person has read and accepted the start-up notice. Recorded like any other change: local audit.log, plus Azure Monitor if configured.
api.MapPost("/notice", () =>
{
    if (demo) return Results.Ok(new { ok = true });
    var now = DateTime.UtcNow;
    try { File.AppendAllText(Path.Combine(dataDir, "audit.log"), JsonSerializer.Serialize(new { utc = now, user = Environment.UserName, kind = "notice-acknowledged", added = Array.Empty<string>(), removed = Array.Empty<string>() }) + Environment.NewLine); } catch { /* best effort */ }
    try { auditSink.Enqueue(JsonSerializer.Serialize(new { TimeGenerated = now, Computer = Environment.MachineName, WindowsUser = Environment.UserName, Kind = "notice-acknowledged", Added = Array.Empty<string>(), Removed = Array.Empty<string>() })); } catch { /* best effort */ }
    return Results.Ok(new { ok = true });
});
api.MapGet("/audit", (IAclBackend b, int? limit) => new { records = b.Audit(limit ?? 200), remote = auditSink.Enabled, pending = auditSink.PendingCount(), error = auditSink.LastError });
api.MapGet("/acl", (string path, IAclBackend b) => b.GetAcl(path));
api.MapPost("/change", (ChangeRequest req, IAclBackend b) => b.Change(req, Environment.UserName));
api.MapPost("/names", async (NamesRequest req, DirectoryService dir, CancellationToken ct) =>
{
    var (names, error) = await dir.NamesAsync(req.Sids ?? [], ct);
    return new { names, error };
});
api.MapGet("/volumes", async (bool? all, ArmService arm, CancellationToken ct) =>
{
    if (explicitDemo)
    {
        var sample = new[]
        {
            new VolumeDto("acct1/pool1/finance", @"\\anf-1234.contoso.com\finance", "00000000-0000-0000-0000-000000000000", "rg-demo", "eastus", true, "account has entraIdConfig"),
            new VolumeDto("acct1/pool1/engineering", @"\\anf-1234.contoso.com\engineering", "00000000-0000-0000-0000-000000000000", "rg-demo", "eastus", true, "account has entraIdConfig"),
            new VolumeDto("acct2/pool1/legacy", @"\\anf-5678.contoso.com\legacy", "00000000-0000-0000-0000-000000000000", "rg-demo", "westus2", false, "account has no entraIdConfig"),
        };
        var shown = all == true ? sample : sample.Where(v => v.EntraKerberos == true).ToArray();
        return new VolumesResult("auto", "DEMO data. The real list shows SMB volumes in accounts with entraIdConfig.", sample.Length, shown);
    }
    return await arm.VolumesAsync(all == true, ct);
});
api.MapGet("/directory/search", async (string q, DirectoryService dir, CancellationToken ct) => await dir.SearchAsync(q, ct));

app.UseDefaultFiles();
app.UseStaticFiles();

var url = $"http://127.0.0.1:{port}/?t={launchToken}";
app.Lifetime.ApplicationStarted.Register(() =>
{
    Console.WriteLine();
    Console.WriteLine(demo ? "Entra ACL Manager (DEMO MODE, read-only sample data)" : "Entra ACL Manager");
    Console.WriteLine($"Open: {url}");
    Console.WriteLine($"Data (backups, audit log): {dataDir}");
    Console.WriteLine(auditSink.Enabled ? "Audit: also shipping to Azure Monitor Logs (queue: audit-pending.jsonl)." : "Audit: local file only (Audit:LogAnalytics not configured).");
    if (!noBrowser && OperatingSystem.IsWindows())
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { /* user can paste the link */ }
});
app.Run();
return 0;

public sealed record NamesRequest(string[]? Sids);
