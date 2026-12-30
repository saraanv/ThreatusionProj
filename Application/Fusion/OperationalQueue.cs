namespace ThreatusionProj.Application.Fusion;

public static class OperationalQueue
{
    public static int Compare(FusionScoringResult left, FusionScoringResult right)
    {
        // PriorityTier is declared in queue order. Never compare rounded display values.
        var tier = left.Tier.CompareTo(right.Tier);
        if (tier != 0) return tier;
        var a = left.Operational;
        var b = right.Operational;
        var points = Nullable.Compare(b.Numerator * a.Denominator, a.Numerator * b.Denominator);
        if (points != 0) return points;
        return string.CompareOrdinal(left.Features.Request.CveId, right.Features.Request.CveId);
    }
}
