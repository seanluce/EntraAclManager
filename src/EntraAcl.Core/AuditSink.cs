using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace EntraAcl.Core;

/// <summary>Azure Monitor Logs Ingestion API target: data collection endpoint URI, DCR immutable ID and stream name.</summary>
public sealed record LogAnalyticsOptions(string Endpoint, string DcrImmutableId, string Stream)
{
    public const string TokenScope = "https://monitor.azure.com/.default";

    public bool IsComplete => !string.IsNullOrWhiteSpace(Endpoint) && !string.IsNullOrWhiteSpace(DcrImmutableId) && !string.IsNullOrWhiteSpace(Stream);

    public Uri IngestUri()
    {
        if (!Uri.TryCreate(Endpoint.Trim(), UriKind.Absolute, out var e) || e.Scheme != Uri.UriSchemeHttps)
            throw new AclEditException("Audit:LogAnalytics:Endpoint must be the https:// logs ingestion URI of the data collection endpoint.");
        return new Uri(e, $"/dataCollectionRules/{Uri.EscapeDataString(DcrImmutableId.Trim())}/streams/{Uri.EscapeDataString(Stream.Trim())}?api-version=2023-01-01");
    }
}

/// <summary>
/// Optional off-box copy of the audit trail. Each record is appended to a local pending file first, then shipped in the
/// background; a failed upload leaves the records queued and is retried (next change, or the periodic timer).
/// It never throws into the caller and never blocks an ACL change. The local audit.log is written separately and always.
/// </summary>
public sealed class AuditSink : IDisposable
{
    private const int BatchSize = 200;
    private readonly string _pending;
    private readonly string _rejected;
    private readonly LogAnalyticsOptions? _options;
    private readonly HttpClient _http;
    private readonly Func<CancellationToken, Task<string>> _token;
    private readonly object _fileLock = new();
    private readonly SemaphoreSlim _flushLock = new(1, 1);
    private Timer? _timer;

    public AuditSink(string dataDir, LogAnalyticsOptions? options, HttpClient http, Func<CancellationToken, Task<string>> token)
    {
        _pending = Path.Combine(dataDir, "audit-pending.jsonl");
        _rejected = Path.Combine(dataDir, "audit-rejected.jsonl");
        _options = options is { IsComplete: true } ? options : null;
        _http = http;
        _token = token;
    }

    public bool Enabled => _options is not null;

    /// <summary>Last upload problem, or null when the most recent attempt succeeded. Shown in the UI and the console.</summary>
    public string? LastError { get; private set; }

    public int PendingCount()
    {
        lock (_fileLock) return File.Exists(_pending) ? File.ReadLines(_pending).Count(l => l.Length > 0) : 0;
    }

    /// <summary>Retry anything left over from a previous run, then every few minutes while records remain.</summary>
    public void Start()
    {
        if (!Enabled) return;
        _timer = new Timer(_ => { if (PendingCount() > 0) _ = FlushAsync(CancellationToken.None); }, null, TimeSpan.Zero, TimeSpan.FromMinutes(5));
    }

    /// <param name="jsonRecord">One JSON object (single line) containing a TimeGenerated field.</param>
    public void Enqueue(string jsonRecord, bool flushNow = true)
    {
        if (!Enabled) return;
        try
        {
            lock (_fileLock) File.AppendAllText(_pending, jsonRecord.ReplaceLineEndings(" ") + Environment.NewLine);
            if (flushNow) _ = FlushAsync(CancellationToken.None);
        }
        catch (Exception ex) { LastError = ex.Message; }
    }

    public async Task FlushAsync(CancellationToken ct)
    {
        if (_options is null) return;
        if (!await _flushLock.WaitAsync(0, ct)) return;   // another flush is already running
        try
        {
            string? parked = null;
            while (true)
            {
                string[] batch;
                lock (_fileLock)
                    batch = File.Exists(_pending) ? File.ReadLines(_pending).Where(l => l.Length > 0).Take(BatchSize).ToArray() : [];
                if (batch.Length == 0) { LastError = parked; return; }

                using var req = new HttpRequestMessage(HttpMethod.Post, _options.IngestUri())
                {
                    Content = new StringContent("[" + string.Join(",", batch) + "]", Encoding.UTF8, "application/json"),
                };
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await _token(ct));
                using var resp = await _http.SendAsync(req, ct);

                if (resp.IsSuccessStatusCode) { Drop(batch.Length, rejected: false); continue; }
                var body = await resp.Content.ReadAsStringAsync(ct);
                // InvalidStream/InvalidDataCollectionRule are setup mistakes, not bad records: keep the queue so a corrected setting can drain it.
                if (resp.StatusCode == HttpStatusCode.BadRequest && !body.Contains("InvalidStream", StringComparison.OrdinalIgnoreCase))
                {
                    // The service will never accept these (schema mismatch, malformed JSON). Park them so they cannot block the queue.
                    Drop(batch.Length, rejected: true);
                    parked = $"Log Analytics rejected {batch.Length} audit record(s) (400): {Trim(body)}. Saved to audit-rejected.jsonl.";
                    LastError = parked;
                    continue;
                }
                LastError = $"Log Analytics returned {(int)resp.StatusCode}: {Trim(body)}";
                return;   // 401/403/404/429/5xx: keep the records and retry later
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { LastError = ex.Message; }
        finally { _flushLock.Release(); }
    }

    private void Drop(int count, bool rejected)
    {
        lock (_fileLock)
        {
            var all = File.ReadAllLines(_pending).Where(l => l.Length > 0).ToList();
            if (rejected) File.AppendAllLines(_rejected, all.Take(count));
            File.WriteAllLines(_pending, all.Skip(count));
        }
    }

    private static string Trim(string s) => s.Length > 300 ? s[..300] + "…" : s;

    public void Dispose() { _timer?.Dispose(); _flushLock.Dispose(); }
}
