using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ThreatusionProj.Migrations.PostgreSql
{
    /// <inheritdoc />
    public partial class AmendFusionEvidenceIntegrity : Migration
    {
        private static void RequireEmptyEvidence(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                LOCK TABLE "FusionAssessmentEvidence" IN ACCESS EXCLUSIVE MODE;
                DO $integrity_guard$
                BEGIN
                    IF row_security_active('"FusionAssessmentEvidence"'::regclass) THEN
                        RAISE EXCEPTION 'Cannot verify FusionAssessmentEvidence emptiness with active row security.';
                    END IF;
                    IF EXISTS (SELECT 1 FROM "FusionAssessmentEvidence") THEN
                        RAISE EXCEPTION 'AmendFusionEvidenceIntegrity requires an empty FusionAssessmentEvidence table in both directions. Preserve all rows and request historical-data review.';
                    END IF;
                END;
                $integrity_guard$;
                """, suppressTransaction: false);
        }

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            RequireEmptyEvidence(migrationBuilder);

            migrationBuilder.DropCheckConstraint(
                name: "CK_FusionAssessmentEvidence_PayloadHash",
                table: "FusionAssessmentEvidence");

            migrationBuilder.RenameColumn(
                name: "PayloadHash",
                table: "FusionAssessmentEvidence",
                newName: "OriginalPayloadHash");

            migrationBuilder.AlterColumn<string>(
                name: "OriginalPayloadHash",
                table: "FusionAssessmentEvidence",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "char(64)",
                oldMaxLength: 64);

            migrationBuilder.AddColumn<string>(
                name: "ComputedPayloadHash",
                table: "FusionAssessmentEvidence",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "IntegrityStatus",
                table: "FusionAssessmentEvidence",
                type: "character varying(16)",
                maxLength: 16,
                nullable: false);

            migrationBuilder.AddCheckConstraint(
                name: "CK_FusionAssessmentEvidence_ComputedPayloadHash",
                table: "FusionAssessmentEvidence",
                sql: "\"ComputedPayloadHash\" IS NULL OR \"ComputedPayloadHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");

            migrationBuilder.AddCheckConstraint(
                name: "CK_FusionAssessmentEvidence_IntegrityConsistency",
                table: "FusionAssessmentEvidence",
                sql: "CASE \"IntegrityStatus\" COLLATE \"C\"\n    WHEN 'missing' THEN \"OriginalPayloadHash\" IS NULL OR \"OriginalPayloadHash\" COLLATE \"C\" = ''\n    WHEN 'malformed' THEN \"OriginalPayloadHash\" IS NOT NULL AND \"OriginalPayloadHash\" COLLATE \"C\" <> '' AND \"OriginalPayloadHash\" COLLATE \"C\" !~ '^[0-9A-F]{64}$'\n    WHEN 'valid' THEN \"OriginalPayloadHash\" IS NOT NULL AND \"ComputedPayloadHash\" IS NOT NULL AND \"OriginalPayloadHash\" COLLATE \"C\" = \"ComputedPayloadHash\"\n    WHEN 'mismatch' THEN \"OriginalPayloadHash\" IS NOT NULL AND \"OriginalPayloadHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$' AND \"ComputedPayloadHash\" IS NOT NULL AND \"OriginalPayloadHash\" COLLATE \"C\" <> \"ComputedPayloadHash\"\n    ELSE FALSE\nEND");

            migrationBuilder.AddCheckConstraint(
                name: "CK_FusionAssessmentEvidence_IntegrityStatus",
                table: "FusionAssessmentEvidence",
                sql: "\"IntegrityStatus\" COLLATE \"C\" IN ('valid', 'missing', 'malformed', 'mismatch')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            RequireEmptyEvidence(migrationBuilder);

            migrationBuilder.DropCheckConstraint(
                name: "CK_FusionAssessmentEvidence_ComputedPayloadHash",
                table: "FusionAssessmentEvidence");

            migrationBuilder.DropCheckConstraint(
                name: "CK_FusionAssessmentEvidence_IntegrityConsistency",
                table: "FusionAssessmentEvidence");

            migrationBuilder.DropCheckConstraint(
                name: "CK_FusionAssessmentEvidence_IntegrityStatus",
                table: "FusionAssessmentEvidence");

            migrationBuilder.DropColumn(
                name: "ComputedPayloadHash",
                table: "FusionAssessmentEvidence");

            migrationBuilder.DropColumn(
                name: "IntegrityStatus",
                table: "FusionAssessmentEvidence");

            migrationBuilder.AlterColumn<string>(
                name: "OriginalPayloadHash",
                table: "FusionAssessmentEvidence",
                type: "char(64)",
                maxLength: 64,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);

            migrationBuilder.RenameColumn(
                name: "OriginalPayloadHash",
                table: "FusionAssessmentEvidence",
                newName: "PayloadHash");

            migrationBuilder.AddCheckConstraint(
                name: "CK_FusionAssessmentEvidence_PayloadHash",
                table: "FusionAssessmentEvidence",
                sql: "\"PayloadHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
        }
    }
}
