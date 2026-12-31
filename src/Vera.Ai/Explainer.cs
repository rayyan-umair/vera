using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Vera.Core;

namespace Vera.Ai;

/// <summary>
/// Replaces account names, IDs, host names and paths with stable placeholders before anything leaves the machine,
/// and restores them in the answer. The same value always gets the same placeholder within one redactor.
/// </summary>
public sealed class Redactor
{
    private readonly Dictionary<string, string> _fwd = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _back = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _n = new();
    private readonly List<(string value, string kind)> _known = new();
    private readonly List<Func<string, bool>> _isPath = new();

    public Redactor Know(string value, string kind)
    {
        if (!string.IsNullOrWhiteSpace(value) && value.Length > 1) _known.Add((value, kind));
        return this;
    }

    public static Redactor For(ScanData d) => new Redactor().Add(d);

    /// <summary>Everything one scan can name: its host, domain, accounts, groups and paths.</summary>
    public Redactor Add(ScanData d)
    {
        var r = this;
        _isPath.Add(p => d.Get(p) is not null);
        r.Know(d.Host.Name, "HOST");
        if (d.Host.Domain is { } dom) r.Know(dom, "DOMAIN");
        foreach (var p in d.Principals.Where(p => p.Kind != PrincipalKind.WellKnown && !(p.Uid is < 1000 and not 0)))
        {
            var kind = p.Kind == PrincipalKind.Group ? "GROUP" : "USER";
            r.Know(p.Name, kind);
            if (p.Name.LastIndexOf('\\') is >= 0 and var cut) r.Know(p.Name[(cut + 1)..], kind);   // "John" as well as "SERVER\John"
            r.Know(p.Id, "ID");
        }
        return r;
    }

    private string Token(string value, string kind)
    {
        if (_fwd.TryGetValue(value, out var t)) return t;
        _n[kind] = _n.GetValueOrDefault(kind) + 1;
        t = $"[{kind}_{_n[kind]}]";
        _fwd[value] = t; _back[t] = value;
        return t;
    }

    private static readonly Regex Paths = new(@"(?<![\w])(?:[A-Za-z]:\\|\\\\|/)(?:[^\s""'<>|:*?,;)]+)", RegexOptions.Compiled);
    private static readonly Regex Sids = new(@"S-1-5-21-\d+-\d+-\d+-\d+", RegexOptions.Compiled);
    private static readonly Regex Fingerprints = new(@"SHA256:[A-Za-z0-9+/]{20,}", RegexOptions.Compiled);
    private static readonly Regex Ips = new(@"\b\d{1,3}(?:\.\d{1,3}){3}\b", RegexOptions.Compiled);

    public string Redact(string text)
    {
        var s = RedactPaths(text);
        s = Sids.Replace(s, m => Token(m.Value, "SID"));
        s = Fingerprints.Replace(s, m => Token(m.Value, "KEY"));
        s = Ips.Replace(s, m => Token(m.Value, "IP"));
        foreach (var (value, kind) in _known.OrderByDescending(k => k.value.Length))
            s = Regex.Replace(s, $@"(?<![\w\[]){Regex.Escape(value)}(?![\w\]])", _ => Token(value, kind));
        return s;
    }

    /// <summary>
    /// A path may contain spaces, commas or brackets, and text alone does not show where it ends. The longest stretch that
    /// is a real path in the scan is taken; without one, everything up to the first separator.
    /// </summary>
    private string RedactPaths(string text)
    {
        var sb = new StringBuilder();
        var at = 0;
        while (at < text.Length && Paths.Match(text, at) is { Success: true } m)
        {
            var end = m.Index + m.Length;
            var line = text.IndexOf('\n', m.Index) is >= 0 and var nl ? nl : text.Length;
            for (var e = Math.Min(line, m.Index + 4096); e > end; e--)
                if ((e == text.Length || !char.IsLetterOrDigit(text[e])) && _isPath.Any(f => f(text[m.Index..e]))) { end = e; break; }
            sb.Append(text, at, m.Index - at).Append(Token(text[m.Index..end], "PATH"));
            at = end;
        }
        return sb.Append(text, at, text.Length - at).ToString();
    }

    /// <summary>Redacts every name and value of the evidence itself, before it is written as JSON and backslashes are doubled.</summary>
    public JsonNode? Redact(JsonNode? node) => node switch
    {
        JsonObject o => new JsonObject(o.Select(kv => KeyValuePair.Create(Redact(kv.Key), Redact(kv.Value))).DistinctBy(kv => kv.Key)),
        JsonArray a => new JsonArray(a.Select(Redact).ToArray()),
        JsonValue v when v.TryGetValue<string>(out var s) => JsonValue.Create(Redact(s)),
        _ => node?.DeepClone()
    };

    public string Restore(string text) => Regex.Replace(text, @"\[[A-Z]+_\d+\]", m => _back.GetValueOrDefault(m.Value, m.Value));
}

public sealed class AiOptions
{
    public bool Enabled { get; set; }
    /// <summary>
    /// anthropic (Messages API), openai (Chat Completions), azure-openai (a deployment in Azure OpenAI) or
    /// openai-compatible (a local or gateway server: Ollama, LM Studio, llama.cpp, vLLM, LiteLLM).
    /// </summary>
    public string Provider { get; set; } = "anthropic";
    public string Endpoint { get; set; } = "https://api.anthropic.com/v1/messages";
    public string Model { get; set; } = "claude-sonnet-5-5";
    /// <summary>Environment variable holding the key. Used when no key is in the secret store.</summary>
    public string? ApiKeyEnv { get; set; } = "VERA_AI_KEY";
    /// <summary>Name of the secret-store entry holding the key (set by the setup wizard).</summary>
    public string? ApiKeySecret { get; set; }
    public int MaxTokens { get; set; } = 700;
    public int TimeoutSeconds { get; set; } = 60;
    /// <summary>What the assistant may be asked to do: explain, summary, timeline.</summary>
    public List<string> Uses { get; set; } = new() { "explain", "summary", "timeline" };

    /// <summary>The resolved key; never serialised.</summary>
    [System.Text.Json.Serialization.JsonIgnore] public string? ApiKey { get; set; }

    public string? ResolveKey() => !string.IsNullOrEmpty(ApiKey) ? ApiKey : ApiKeyEnv is { Length: > 0 } e ? Environment.GetEnvironmentVariable(e) : null;
    public bool NeedsKey => Provider is "anthropic" or "openai" or "azure-openai";

    public static IReadOnlyDictionary<string, (string endpoint, string model)> Defaults { get; } = new Dictionary<string, (string, string)>
    {
        ["anthropic"] = ("https://api.anthropic.com/v1/messages", "claude-sonnet-5-5"),
        ["openai"] = ("https://api.openai.com/v1/chat/completions", ""),
        ["azure-openai"] = ("https://YOUR-RESOURCE.openai.azure.com/openai/deployments/YOUR-DEPLOYMENT/chat/completions?api-version=2024-10-21", ""),
        ["openai-compatible"] = ("http://localhost:11434/v1/chat/completions", "")
    };
}

/// <summary>
/// Explains findings, Discovery results and timelines in plain English from structured, redacted evidence.
/// It never calculates permissions and cannot change findings or ratings. Every answer is labelled AI-generated.
/// </summary>
public sealed class Explainer(AiOptions options, HttpClient? http = null)
{
    private readonly HttpClient _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(options.TimeoutSeconds) };

    public const string Label = "AI-generated explanation. Check it against the evidence; VERA's rating and status are unaffected.";

    private const string System =
        "You explain access-control audit evidence to auditors and data owners. Use only the evidence given. " +
        "Do not invent permissions, accounts or paths. Placeholders like [USER_1] or [PATH_2] stand for real values: keep them exactly. " +
        "Never change or second-guess the rating; explain it. Answer in short plain paragraphs.";

    public async Task<string> ExplainAsync(string task, object evidence, Redactor redactor, CancellationToken ct = default)
    {
        if (!options.Enabled) throw new InvalidOperationException("The AI layer is off. Turn it on in setup (vera setup); VERA works fully without it.");
        var payload = redactor.Redact(JsonSerializer.SerializeToNode(evidence, Json.Pretty))?.ToJsonString(Json.Pretty);
        var prompt = $"{task}\n\nEvidence (JSON):\n{payload}";
        var text = await CompleteAsync(System, prompt, options.MaxTokens, ct);
        return redactor.Restore(text.Trim()) + "\n\n— " + Label;
    }

    /// <summary>One provider call. The only place a request is built, so the wizard's test uses exactly the production path.</summary>
    public async Task<string> CompleteAsync(string system, string prompt, int maxTokens, CancellationToken ct = default)
    {
        var key = options.ResolveKey();
        if (options.NeedsKey && string.IsNullOrEmpty(key))
            throw new InvalidOperationException($"No API key: enter one in setup, or set {options.ApiKeyEnv ?? "VERA_AI_KEY"}.");
        using var req = new HttpRequestMessage(HttpMethod.Post, options.Endpoint);
        if (options.Provider == "anthropic")
        {
            req.Headers.Add("x-api-key", key);
            req.Headers.Add("anthropic-version", "2023-06-01");
            req.Content = new StringContent(JsonSerializer.Serialize(new { model = options.Model, max_tokens = maxTokens, system, messages = new[] { new { role = "user", content = prompt } } }), Encoding.UTF8, "application/json");
        }
        else
        {
            if (options.Provider == "azure-openai") req.Headers.Add("api-key", key);
            else if (!string.IsNullOrEmpty(key)) req.Headers.Add("Authorization", "Bearer " + key);
            // Azure picks the model from the deployment in the URL; the others need it in the body
            object body = options.Provider == "azure-openai" && string.IsNullOrWhiteSpace(options.Model)
                ? new { max_tokens = maxTokens, messages = new object[] { new { role = "system", content = system }, new { role = "user", content = prompt } } }
                : new { model = options.Model, max_tokens = maxTokens, messages = new object[] { new { role = "system", content = system }, new { role = "user", content = prompt } } };
            req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        }
        using var res = await _http.SendAsync(req, ct);
        var raw = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode) throw new HttpRequestException(ProviderError((int)res.StatusCode, raw), null, res.StatusCode);
        var j = JsonNode.Parse(raw)!;
        return options.Provider == "anthropic"
            ? string.Concat(j["content"]!.AsArray().Where(c => c?["type"]?.GetValue<string>() == "text").Select(c => c!["text"]!.GetValue<string>()))
            : j["choices"]![0]!["message"]!["content"]!.GetValue<string>();
    }

    /// <summary>A tiny request that proves endpoint, key and model work together. Sends no evidence.</summary>
    public async Task<(string reply, long ms)> PingAsync(CancellationToken ct = default)
    {
        var sw = global::System.Diagnostics.Stopwatch.StartNew();
        var reply = await CompleteAsync("You are a connectivity check.", "Reply with the single word OK.", 16, ct);
        return (reply.Trim(), sw.ElapsedMilliseconds);
    }

    private static string ProviderError(int code, string body)
    {
        string? msg = null;
        try { var j = JsonNode.Parse(body); msg = j?["error"]?["message"]?.GetValue<string>() ?? j?["error"]?.GetValue<string>(); } catch (Exception) { }
        var hint = code switch
        {
            401 => "the API key was rejected",
            403 => "the key is not allowed to use this model or endpoint",
            404 => "the endpoint, deployment or model was not found",
            429 => "rate limit or quota reached",
            >= 500 => "the provider reported an error on its side",
            _ => "the request was refused"
        };
        return $"HTTP {code}: {hint}{(msg is null ? "" : " · " + msg)}";
    }

    public static string ExplainFindingTask => "Explain this finding in plain English for the data owner: what is exposed, to whom, why the rating is what it is, and what the fix changes.";
    public static string WhyChainTask => "Answer the question using only the stored why-chain: how does this account get this right?";
    public static string SummaryTask => "Draft a five-sentence executive summary of these findings for a non-technical reader.";
    public static string TimelineTask => "Summarise what happened, in time order, and point out any gap where logs are missing.";
}
