using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Data.Configurations;

public class FusionAssessmentEvidenceConfiguration : IEntityTypeConfiguration<FusionAssessmentEvidence>
{
    public void Configure(EntityTypeBuilder<FusionAssessmentEvidence> builder)
    {
        builder.ToTable("FusionAssessmentEvidence", table =>
        {
            table.HasCheckConstraint("CK_FusionAssessmentEvidence_SourceCode",
                "\"SourceCode\" ~ '[^[:space:]]'");
            table.HasCheckConstraint("CK_FusionAssessmentEvidence_ExternalRecordId",
                "\"ExternalRecordId\" ~ '[^[:space:]]'");
            table.HasCheckConstraint("CK_FusionAssessmentEvidence_Disposition",
                "\"Disposition\" IN ('selected', 'alternate', 'excluded', 'disputed')");
            table.HasCheckConstraint("CK_FusionAssessmentEvidence_EffectiveTime",
                "\"EffectiveAtUtc\" IS NULL OR \"EffectiveDate\" IS NULL");
            table.HasCheckConstraint("CK_FusionAssessmentEvidence_PayloadHash",
                "\"PayloadHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
            table.HasCheckConstraint("CK_FusionAssessmentEvidence_Observation",
                "jsonb_typeof(\"Observation\") = 'object'");
        });

        builder.HasKey(x => new { x.AssessmentId, x.SourceRecordId }).HasName("PK_FusionAssessmentEvidence");

        builder.Property(x => x.AssessmentId).HasColumnType("bigint").ValueGeneratedNever().IsRequired();
        builder.Property(x => x.SourceRecordId).HasColumnType("bigint").ValueGeneratedNever().IsRequired();
        builder.Property(x => x.SourceCode).HasMaxLength(30).IsRequired();
        builder.Property(x => x.ExternalRecordId).HasMaxLength(150).IsRequired();
        builder.Property(x => x.PayloadHash).HasMaxLength(64).HasColumnType("char(64)").IsRequired();
        builder.Property(x => x.RetrievedAtUtc).HasColumnType("timestamp with time zone").IsRequired();
        builder.Property(x => x.EffectiveAtUtc).HasColumnType("timestamp with time zone").IsRequired(false);
        builder.Property(x => x.EffectiveDate).HasColumnType("date").IsRequired(false);
        builder.Property(x => x.Disposition).HasMaxLength(16).IsRequired();
        builder.Property(x => x.Observation).HasColumnType("jsonb").IsRequired();

        builder.HasOne(x => x.Assessment)
            .WithMany(x => x.Evidence)
            .HasForeignKey(x => x.AssessmentId)
            .HasConstraintName("FK_FusionAssessmentEvidence_FusionAssessments_AssessmentId")
            .OnDelete(DeleteBehavior.Restrict)
            .IsRequired();

        builder.HasOne(x => x.SourceRecord)
            .WithMany()
            .HasForeignKey(x => x.SourceRecordId)
            .HasConstraintName("FK_FusionAssessmentEvidence_SourceRecords_SourceRecordId")
            .OnDelete(DeleteBehavior.Restrict)
            .IsRequired();

        builder.HasIndex(x => new { x.SourceRecordId, x.AssessmentId })
            .HasDatabaseName("IX_FusionAssessmentEvidence_SourceRecordId_AssessmentId");
    }
}
