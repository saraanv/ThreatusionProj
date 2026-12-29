using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Data.Configurations;

public class FusionAssessmentConfiguration : IEntityTypeConfiguration<FusionAssessment>
{
    public void Configure(EntityTypeBuilder<FusionAssessment> builder)
    {
        builder.ToTable("FusionAssessments", table =>
        {
            table.HasCheckConstraint("CK_FusionAssessments_CveId",
                "\"CveId\" COLLATE \"C\" ~ '^CVE-[0-9]{4}-[0-9]{4,}$'");
            table.HasCheckConstraint("CK_FusionAssessments_Time",
                "\"AsOfUtc\" <= \"GeneratedAtUtc\"");
            table.HasCheckConstraint("CK_FusionAssessments_Mode",
                "\"Mode\" IN ('observed', 'reconstruction')");
            table.HasCheckConstraint("CK_FusionAssessments_PolicyVersion",
                "\"PolicyVersion\" ~ '[^[:space:]]'");
            table.HasCheckConstraint("CK_FusionAssessments_EngineVersion",
                "\"EngineVersion\" ~ '[^[:space:]]'");
            table.HasCheckConstraint("CK_FusionAssessments_Tier",
                "\"Tier\" IN ('urgent', 'standard', 'insufficient')");
            table.HasCheckConstraint("CK_FusionAssessments_Quality",
                "\"Quality\" IN ('supported', 'review', 'insufficient')");
            table.HasCheckConstraint("CK_FusionAssessments_Score",
                "\"Score\" IS NULL OR \"Score\" BETWEEN 0 AND 100");
            table.HasCheckConstraint("CK_FusionAssessments_TierScore",
                "\"Tier\" = 'urgent' OR (\"Tier\" = 'standard' AND \"Score\" IS NOT NULL) OR (\"Tier\" = 'insufficient' AND \"Score\" IS NULL)");
            table.HasCheckConstraint("CK_FusionAssessments_PolicyHash",
                "\"PolicyHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
            table.HasCheckConstraint("CK_FusionAssessments_Policy",
                "jsonb_typeof(\"Policy\") = 'object'");
            table.HasCheckConstraint("CK_FusionAssessments_Fingerprint",
                "\"Fingerprint\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
            table.HasCheckConstraint("CK_FusionAssessments_ResultHash",
                "\"ResultHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
            table.HasCheckConstraint("CK_FusionAssessments_Decision",
                "jsonb_typeof(\"Decision\") = 'object'");
        });

        builder.HasKey(x => x.Id).HasName("PK_FusionAssessments");

        builder.Property(x => x.Id).HasColumnType("bigint").UseIdentityByDefaultColumn().IsRequired();
        builder.Property(x => x.CveId).HasMaxLength(50).IsRequired();
        builder.Property(x => x.AsOfUtc).HasColumnType("timestamp with time zone").IsRequired();
        builder.Property(x => x.GeneratedAtUtc).HasColumnType("timestamp with time zone").IsRequired();
        builder.Property(x => x.Mode).HasMaxLength(16).IsRequired();
        builder.Property(x => x.PolicyVersion).HasMaxLength(100).IsRequired();
        builder.Property(x => x.EngineVersion).HasMaxLength(100).IsRequired();
        builder.Property(x => x.PolicyHash).HasMaxLength(64).HasColumnType("char(64)").IsRequired();
        builder.Property(x => x.Policy).HasColumnType("jsonb").IsRequired();
        builder.Property(x => x.Fingerprint).HasMaxLength(64).HasColumnType("char(64)").IsRequired();
        builder.Property(x => x.ResultHash).HasMaxLength(64).HasColumnType("char(64)").IsRequired();
        builder.Property(x => x.Tier).HasMaxLength(16).IsRequired();
        builder.Property(x => x.Score).HasPrecision(5, 2).IsRequired(false);
        builder.Property(x => x.Quality).HasMaxLength(16).IsRequired();
        builder.Property(x => x.Decision).HasColumnType("jsonb").IsRequired();

        builder.HasIndex(x => x.Fingerprint)
            .IsUnique()
            .HasDatabaseName("IX_FusionAssessments_Fingerprint");

        builder.HasIndex(x => new { x.CveId, x.Mode, x.PolicyVersion, x.AsOfUtc, x.GeneratedAtUtc, x.Id })
            .IsDescending(false, false, false, true, true, true)
            .HasDatabaseName("IX_FusionAssessments_History");
    }
}
