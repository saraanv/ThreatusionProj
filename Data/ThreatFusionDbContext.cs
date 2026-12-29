using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Data;

public class ThreatFusionDbContext : DbContext
{
    public ThreatFusionDbContext(
        DbContextOptions<ThreatFusionDbContext> options)
        : base(options)
    {
    }

    public DbSet<Vulnerability> Vulnerabilities => Set<Vulnerability>();

    public DbSet<ThreatSource> ThreatSources => Set<ThreatSource>();

    public DbSet<SourceRecord> SourceRecords => Set<SourceRecord>();
    public DbSet<CisaKevEntry> CisaKevEntries => Set<CisaKevEntry>();
    public DbSet<IngestionRun> IngestionRuns => Set<IngestionRun>();

    public DbSet<VulnerabilityCvssMetric> VulnerabilityCvssMetrics => Set<VulnerabilityCvssMetric>();
    public DbSet<VulnerabilityWeakness> VulnerabilityWeaknesses => Set<VulnerabilityWeakness>();
    public DbSet<VulnerabilityReference> VulnerabilityReferences => Set<VulnerabilityReference>();
    public DbSet<VulnerabilityReferenceTag> VulnerabilityReferenceTags => Set<VulnerabilityReferenceTag>();
    public DbSet<VulnerabilityConfiguration> VulnerabilityConfigurations => Set<VulnerabilityConfiguration>();
    public DbSet<VulnerabilityConfigurationNode> VulnerabilityConfigurationNodes => Set<VulnerabilityConfigurationNode>();
    public DbSet<VulnerabilityCpeMatch> VulnerabilityCpeMatches => Set<VulnerabilityCpeMatch>();
    public DbSet<VulnerabilityAffectedProduct> VulnerabilityAffectedProducts => Set<VulnerabilityAffectedProduct>();
    public DbSet<VulnerabilityAffectedVersion> VulnerabilityAffectedVersions => Set<VulnerabilityAffectedVersion>();
    public DbSet<VulnerabilityAffectedVersionChange> VulnerabilityAffectedVersionChanges => Set<VulnerabilityAffectedVersionChange>();
    public DbSet<VulnerabilitySnapshotMetadata> VulnerabilitySnapshotMetadata => Set<VulnerabilitySnapshotMetadata>();
    public DbSet<VulnerabilityCveTag> VulnerabilityCveTags => Set<VulnerabilityCveTag>();
    public DbSet<VulnerabilitySsvcAssessment> VulnerabilitySsvcAssessments => Set<VulnerabilitySsvcAssessment>();
    public DbSet<VulnerabilityEpssScore> VulnerabilityEpssScores => Set<VulnerabilityEpssScore>();
    public DbSet<FusionAssessment> FusionAssessments => Set<FusionAssessment>();
    public DbSet<FusionAssessmentEvidence> FusionAssessmentEvidence => Set<FusionAssessmentEvidence>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(ThreatFusionDbContext).Assembly);

        modelBuilder.Entity<Vulnerability>(entity =>
        {
            entity.HasKey(v => v.Id);

            entity.HasIndex(v => v.CveId)
                .IsUnique();

            entity.Property(v => v.CveId)
                .HasMaxLength(50)
                .IsRequired();

            entity.Property(v => v.Status)
                .HasMaxLength(100);

            entity.Property(v => v.CvssSeverity)
                .HasMaxLength(20);

            entity.Property(v => v.RegDate)
                .HasColumnType("date");

            entity.Property(v => v.RegTime)
                .HasColumnType("time");
            entity.Property(v => v.Published)
                .HasColumnType("timestamp with time zone");
            entity.Property(v => v.DeletedAt)
                .HasColumnType("timestamp with time zone");
        });


        modelBuilder.Entity<ThreatSource>(entity =>
        {
            entity.HasKey(x => x.Id);

            entity.Property(x => x.Code)
                .HasMaxLength(30)
                .IsRequired();

            entity.HasIndex(x => x.Code)
                .IsUnique();

            entity.Property(x => x.Name)
                .HasMaxLength(100)
                .IsRequired();

            entity.Property(x => x.BaseUrl)
                .HasMaxLength(500);

            entity.Property(x => x.CreatedAtUtc)
                .HasColumnType("timestamp with time zone");
        });

        
        modelBuilder.Entity<SourceRecord>(entity =>
        {
            entity.HasKey(x => x.Id);

            entity.Property(x => x.ExternalRecordId)
                .HasMaxLength(150)
                .IsRequired();

            entity.Property(x => x.RetrievedAtUtc)
                .HasColumnType("timestamp with time zone")
                .IsRequired();

            entity.Property(x => x.PayloadJson)
                .HasColumnType("text")
                .IsRequired();

            entity.Property(x => x.PayloadHash)
                .HasColumnType("char(64)")
                .IsRequired();

            entity.HasOne(x => x.ThreatSource)
                .WithMany()
                .HasForeignKey(x => x.ThreatSourceId)
                .OnDelete(DeleteBehavior.Restrict);

            entity.HasOne(x => x.Vulnerability)
                .WithMany()
                .HasForeignKey(x => x.VulnerabilityId)
                .OnDelete(DeleteBehavior.Restrict);

            entity.HasIndex(x => new
            {
                x.ThreatSourceId,
                x.ExternalRecordId,
                x.PayloadHash
            }).IsUnique();

            entity.HasIndex(x => new
            {
                x.VulnerabilityId,
                x.RetrievedAtUtc
            });
        });

        modelBuilder.Entity<CisaKevEntry>(entity =>
        {
            entity.Property(x => x.DateAdded).HasColumnType("date");
            entity.Property(x => x.DueDate).HasColumnType("date");
            entity.Property(x => x.RetrievedAtUtc).HasColumnType("timestamp with time zone");
        });

        modelBuilder.Entity<IngestionRun>(entity =>
        {
            entity.HasKey(x => x.Id);
            entity.HasOne(x => x.ThreatSource)
                .WithMany()
                .HasForeignKey(x => x.ThreatSourceId)
                .OnDelete(DeleteBehavior.Restrict);
            entity.Property(x => x.StartedAtUtc).HasColumnType("timestamp with time zone").IsRequired();
            entity.Property(x => x.CompletedAtUtc).HasColumnType("timestamp with time zone");
            entity.Property(x => x.Status).HasConversion<string>().HasMaxLength(20).IsRequired();
            entity.Property(x => x.SanitizedErrorMessage).HasMaxLength(500);
            entity.HasIndex(x => new { x.ThreatSourceId, x.StartedAtUtc });
        });
    }
}
