using System.Text.Json;

namespace EntraAcl.Core;

/// <summary>One line of the local audit.log. Older lines stored only counts of added/removed entries; newer ones store the entries.</summary>
public sealed record AuditRecord(
    DateTime Utc, string? User, string? Path, string? Kind, string? Sid,
    IReadOnlyList<string> Added, IReadOnlyList<string> Removed, int AddedCount, int RemovedCount);

public static class AuditLogReader
{
    /// <summary>Newest first. Unparseable lines are skipped; a missing file is an empty log.</summary>
    public static IReadOnlyList<AuditRecord> Read(string file, int limit = 500)
    {
        if (!File.Exists(file)) return [];
        var lines = new List<string>();
        using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        using (var sr = new StreamReader(fs))
            for (string? l; (l = sr.ReadLine()) is not null;) if (l.Length > 0) lines.Add(l);

        var result = new List<AuditRecord>();
        foreach (var line in Enumerable.Reverse(lines))
        {
            if (result.Count >= Math.Clamp(limit, 1, 5000)) break;
            try
            {
                using var doc = JsonDocument.Parse(line);
                var r = doc.RootElement;
                if (r.ValueKind != JsonValueKind.Object) continue;
                var (added, addedN) = Entries(r, "added");
                var (removed, removedN) = Entries(r, "removed");
                result.Add(new AuditRecord(
                    r.TryGetProperty("utc", out var u) && u.TryGetDateTime(out var t) ? t.ToUniversalTime() : default,
                    Str(r, "user"), Str(r, "path"), Str(r, "kind"), Str(r, "sid"), added, removed, addedN, removedN));
            }
            catch (JsonException) { /* skip a damaged line */ }
        }
        return result;
    }

    private static string? Str(JsonElement r, string name) =>
        r.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static (IReadOnlyList<string>, int) Entries(JsonElement r, string name)
    {
        if (!r.TryGetProperty(name, out var v)) return ([], 0);
        if (v.ValueKind == JsonValueKind.Number) return ([], v.TryGetInt32(out var n) ? n : 0);
        if (v.ValueKind != JsonValueKind.Array) return ([], 0);
        var list = v.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToList();
        return (list, list.Count);
    }
}
