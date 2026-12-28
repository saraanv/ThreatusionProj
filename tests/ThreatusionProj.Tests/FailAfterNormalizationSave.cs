using Microsoft.EntityFrameworkCore.Diagnostics;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Tests;

internal sealed class FailAfterNormalizationSave : SaveChangesInterceptor
{
    public bool Triggered { get; private set; }

    public override ValueTask<int> SavedChangesAsync(SaveChangesCompletedEventData eventData, int result,
        CancellationToken cancellationToken = default)
    {
        if (eventData.Context!.ChangeTracker.Entries<VulnerabilityCvssMetric>().Any())
        {
            Triggered = true;
            throw new InvalidOperationException("Simulated failure before commit.");
        }
        return base.SavedChangesAsync(eventData, result, cancellationToken);
    }
}
