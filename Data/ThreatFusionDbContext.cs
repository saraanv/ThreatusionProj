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

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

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
                .HasColumnType("datetimeoffset");
        });

        
        modelBuilder.Entity<SourceRecord>(entity =>
        {
            entity.HasKey(x => x.Id);

            entity.Property(x => x.ExternalRecordId)
                .HasMaxLength(150)
                .IsRequired();

            entity.Property(x => x.RetrievedAtUtc)
                .HasColumnType("datetimeoffset")
                .IsRequired();

            entity.Property(x => x.PayloadJson)
                .HasColumnType("nvarchar(max)")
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
    }
}