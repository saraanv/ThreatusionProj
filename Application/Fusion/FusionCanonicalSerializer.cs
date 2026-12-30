using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Reflection;

[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("ThreatusionProj.Tests")]

namespace ThreatusionProj.Application.Fusion;

internal static class FusionCanonicalSerializer
{
    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private const string Timestamp = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";
    private static readonly JsonSerializerOptions Options = new()
    {
        TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { RequireFields } },
        PropertyNameCaseInsensitive = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = 32,
        Converters =
        {
            new TextValue<string>(Check, Check),
            new TextValue<decimal>(x => x.ToString("0.############################", Invariant),
                s => decimal.Parse(s, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, Invariant)),
            new TextValue<DateTimeOffset>(x => x.Offset == TimeSpan.Zero
                ? x.ToString(Timestamp, Invariant) : throw new JsonException("UTC required."),
                s => DateTimeOffset.ParseExact(s, Timestamp, Invariant, DateTimeStyles.AssumeUniversal)),
            new TextValue<DateOnly>(x => x.ToString("yyyy-MM-dd", Invariant),
                s => DateOnly.ParseExact(s, "yyyy-MM-dd", Invariant)),
            new TextValue<TimeSpan>(x => x.ToString("c", Invariant), s => TimeSpan.ParseExact(s, "c", Invariant)),
            new JsonStringEnumConverter(allowIntegerValues: false)
        }
    };

    private static void RequireFields(JsonTypeInfo type)
    {
        if (type.Type == typeof(double) || type.Type == typeof(float) || type.Type == typeof(Half))
            throw new NotSupportedException("Floating point is outside the fusion contract.");
        if (type.Kind != JsonTypeInfoKind.Object || type.Type.Namespace != typeof(FusionRequest).Namespace)
            return;
        var context = new NullabilityInfoContext();
        foreach (var property in type.Properties)
        {
            if (property.PropertyType.IsValueType || property.AttributeProvider is not PropertyInfo info ||
                context.Create(info).ReadState != NullabilityState.NotNull || property.Get is not { } get) continue;
            property.Get = instance => get(instance) ?? throw new JsonException("Null required field " + info.Name);
        }
    }

    private sealed class TextValue<T>(Func<T, string> format, Func<string, T> parse) : JsonConverter<T>
    {
        public override T Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            var text = reader.GetString() ?? throw new JsonException();
            var value = parse(text);
            if (format(value) != text) throw new JsonException("Noncanonical scalar.");
            return value;
        }

        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
        {
            writer.WriteStringValue(format(value));
        }
    }

    private static string Check(string value)
    {
        if (value.Contains('\0')) throw new JsonException("NUL cannot be persisted.");
        Utf8.GetByteCount(value);
        return value;
    }

    internal static string Hash(string domain, string document)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(Utf8.GetBytes("ThreatFusion/" + domain + "/v1\0"));
        var buffer = new byte[8192];
        var encoder = Utf8.GetEncoder();
        var remaining = document.AsSpan();
        do
        {
            encoder.Convert(remaining, buffer, true, out int used, out int written, out bool done);
            hash.AppendData(buffer.AsSpan(0, written));
            remaining = remaining[used..];
            if (done) break;
        } while (true);
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    internal static string Encode<T>(T value)
    {
        using var doc = JsonSerializer.SerializeToDocument(value, Options);
        return Canonical(doc.RootElement);
    }

    // Comparing against the closed typed shape also catches omitted nullable fields,
    // constructor normalization and conflicting computed properties.
    internal static T Read<T>(string json)
    {
        return Read<T>(json, out _);
    }

    internal static T Read<T>(string json, out string canonical)
    {
        using var doc = JsonDocument.Parse(Check(json), new JsonDocumentOptions { MaxDepth = 32 });
        canonical = Canonical(doc.RootElement);
        var value = JsonSerializer.Deserialize<T>(canonical, Options) ?? throw new JsonException();
        if (Encode(value) != canonical) throw new JsonException("Unexpected frozen document shape.");
        return value;
    }

    private static string Canonical(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) throw new JsonException("Object required.");
        var writer = new StringBuilder();
        Write(writer, root);
        return writer.ToString();
    }

    // Keep escaping independent of the runtime's evolving Unicode block lists.
    private static void Quote(StringBuilder writer, string text)
    {
        writer.Append('"');
        foreach (char c in Check(text))
        {
            switch (c)
            {
                case '"': writer.Append("\\\""); break;
                case '\\': writer.Append("\\\\"); break;
                case '\n': writer.Append("\\n"); break;
                case '\r': writer.Append("\\r"); break;
                case '\t': writer.Append("\\t"); break;
                case '\b': writer.Append("\\b"); break;
                case '\f': writer.Append("\\f"); break;
                case < ' ': writer.Append("\\u").Append(((int)c).ToString("X4", Invariant)); break;
                default: writer.Append(c); break;
            }
        }
        writer.Append('"');
    }

    private static void Write(StringBuilder writer, JsonElement node)
    {
        switch (node.ValueKind)
        {
            case JsonValueKind.Object:
                writer.Append('{');
                string? last = null;
                foreach (var p in node.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    if (last == p.Name) throw new JsonException("Duplicate property.");
                    if (last != null) writer.Append(',');
                    Quote(writer, last = p.Name);
                    writer.Append(':');
                    Write(writer, p.Value);
                }
                writer.Append('}');
                break;
            case JsonValueKind.Array:
                writer.Append('[');
                bool first = true;
                foreach (var item in node.EnumerateArray())
                {
                    if (!first) writer.Append(',');
                    first = false;
                    Write(writer, item);
                }
                writer.Append(']');
                break;
            case JsonValueKind.Number:
                // Only integral JSON numbers exist in v1. Never round through floating point.
                var number = node.GetRawText().AsSpan();
                int dot = number.IndexOf('.');
                if (dot >= 0 && !number[(dot + 1)..].ContainsAnyExcept('0')) number = number[..dot];
                writer.Append(long.Parse(number, NumberStyles.AllowLeadingSign, Invariant).ToString(Invariant));
                break;
            case JsonValueKind.String:
                Quote(writer, node.GetString()!);
                break;
            default:
                writer.Append(node.ValueKind switch
                {
                    JsonValueKind.True => "true",
                    JsonValueKind.False => "false",
                    JsonValueKind.Null => "null",
                    _ => throw new JsonException()
                });
                break;
        }
    }
}
