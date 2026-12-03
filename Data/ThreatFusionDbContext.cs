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
    }
}