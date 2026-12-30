namespace ThreatusionProj.Application.Fusion;

/// <summary>Validates a frozen comparison without reading or rehashing the source payload.</summary>
public static class EvidenceIntegrityPersistence
{
    public static string Validate(string? original, string? computed, Integrity status)
    {
        if (computed != null && !IsDigest(computed))
            throw new ArgumentException("Invalid computed SHA-256 digest.", nameof(computed));

        if (original != null)
        {
            // PostgreSQL text cannot store NUL or unpaired surrogate code units.
            if (original.Contains('\0')) throw new ArgumentException("NUL in original hash.", nameof(original));
            new System.Text.UTF8Encoding(false, true).GetByteCount(original);
        }

        return status switch
        {
            Integrity.Valid when computed != null && original == computed => "valid",
            Integrity.Mismatch when computed != null && IsDigest(original) && original != computed => "mismatch",
            Integrity.Missing when original is null or "" => "missing",
            Integrity.Malformed when !string.IsNullOrEmpty(original) && !IsDigest(original) => "malformed",
            _ => throw new ArgumentException("Inconsistent evidence integrity fields.", nameof(status))
        };
    }

    private static bool IsDigest(string? value)
    {
        return value is { Length: 64 } && value.All(char.IsAsciiHexDigitUpper);
    }
}
