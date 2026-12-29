using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace ThreatusionProj.Migrations.PostgreSql
{
    /// <inheritdoc />
    public partial class AddFusionPersistence : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "FusionAssessments",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    CveId = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    AsOfUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    GeneratedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    Mode = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    PolicyVersion = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    EngineVersion = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    PolicyHash = table.Column<string>(type: "char(64)", maxLength: 64, nullable: false),
                    Policy = table.Column<string>(type: "jsonb", nullable: false),
                    Fingerprint = table.Column<string>(type: "char(64)", maxLength: 64, nullable: false),
                    ResultHash = table.Column<string>(type: "char(64)", maxLength: 64, nullable: false),
                    Tier = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Score = table.Column<decimal>(type: "numeric(5,2)", precision: 5, scale: 2, nullable: true),
                    Quality = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Decision = table.Column<string>(type: "jsonb", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_FusionAssessments", x => x.Id);
                    table.CheckConstraint("CK_FusionAssessments_CveId", "\"CveId\" COLLATE \"C\" ~ '^CVE-[0-9]{4}-[0-9]{4,}$'");
                    table.CheckConstraint("CK_FusionAssessments_Decision", "jsonb_typeof(\"Decision\") = 'object'");
                    table.CheckConstraint("CK_FusionAssessments_EngineVersion", "\"EngineVersion\" ~ '[^[:space:]]'");
                    table.CheckConstraint("CK_FusionAssessments_Fingerprint", "\"Fingerprint\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
                    table.CheckConstraint("CK_FusionAssessments_Mode", "\"Mode\" IN ('observed', 'reconstruction')");
                    table.CheckConstraint("CK_FusionAssessments_Policy", "jsonb_typeof(\"Policy\") = 'object'");
                    table.CheckConstraint("CK_FusionAssessments_PolicyHash", "\"PolicyHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
                    table.CheckConstraint("CK_FusionAssessments_PolicyVersion", "\"PolicyVersion\" ~ '[^[:space:]]'");
                    table.CheckConstraint("CK_FusionAssessments_Quality", "\"Quality\" IN ('supported', 'review', 'insufficient')");
                    table.CheckConstraint("CK_FusionAssessments_ResultHash", "\"ResultHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
                    table.CheckConstraint("CK_FusionAssessments_Score", "\"Score\" IS NULL OR \"Score\" BETWEEN 0 AND 100");
                    table.CheckConstraint("CK_FusionAssessments_Tier", "\"Tier\" IN ('urgent', 'standard', 'insufficient')");
                    table.CheckConstraint("CK_FusionAssessments_TierScore", "\"Tier\" = 'urgent' OR (\"Tier\" = 'standard' AND \"Score\" IS NOT NULL) OR (\"Tier\" = 'insufficient' AND \"Score\" IS NULL)");
                    table.CheckConstraint("CK_FusionAssessments_Time", "\"AsOfUtc\" <= \"GeneratedAtUtc\"");
                });

            migrationBuilder.CreateTable(
                name: "FusionAssessmentEvidence",
                columns: table => new
                {
                    AssessmentId = table.Column<long>(type: "bigint", nullable: false),
                    SourceRecordId = table.Column<long>(type: "bigint", nullable: false),
                    SourceCode = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    ExternalRecordId = table.Column<string>(type: "character varying(150)", maxLength: 150, nullable: false),
                    PayloadHash = table.Column<string>(type: "char(64)", maxLength: 64, nullable: false),
                    RetrievedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    EffectiveAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    EffectiveDate = table.Column<DateOnly>(type: "date", nullable: true),
                    Disposition = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Observation = table.Column<string>(type: "jsonb", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_FusionAssessmentEvidence", x => new { x.AssessmentId, x.SourceRecordId });
                    table.CheckConstraint("CK_FusionAssessmentEvidence_Disposition", "\"Disposition\" IN ('selected', 'alternate', 'excluded', 'disputed')");
                    table.CheckConstraint("CK_FusionAssessmentEvidence_EffectiveTime", "\"EffectiveAtUtc\" IS NULL OR \"EffectiveDate\" IS NULL");
                    table.CheckConstraint("CK_FusionAssessmentEvidence_ExternalRecordId", "\"ExternalRecordId\" ~ '[^[:space:]]'");
                    table.CheckConstraint("CK_FusionAssessmentEvidence_Observation", "jsonb_typeof(\"Observation\") = 'object'");
                    table.CheckConstraint("CK_FusionAssessmentEvidence_PayloadHash", "\"PayloadHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'");
                    table.CheckConstraint("CK_FusionAssessmentEvidence_SourceCode", "\"SourceCode\" ~ '[^[:space:]]'");
                    table.ForeignKey(
                        name: "FK_FusionAssessmentEvidence_FusionAssessments_AssessmentId",
                        column: x => x.AssessmentId,
                        principalTable: "FusionAssessments",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_FusionAssessmentEvidence_SourceRecords_SourceRecordId",
                        column: x => x.SourceRecordId,
                        principalTable: "SourceRecords",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_FusionAssessmentEvidence_SourceRecordId_AssessmentId",
                table: "FusionAssessmentEvidence",
                columns: new[] { "SourceRecordId", "AssessmentId" });

            migrationBuilder.CreateIndex(
                name: "IX_FusionAssessments_Fingerprint",
                table: "FusionAssessments",
                column: "Fingerprint",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_FusionAssessments_History",
                table: "FusionAssessments",
                columns: new[] { "CveId", "Mode", "PolicyVersion", "AsOfUtc", "GeneratedAtUtc", "Id" },
                descending: new[] { false, false, false, true, true, true });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "FusionAssessmentEvidence");

            migrationBuilder.DropTable(
                name: "FusionAssessments");
        }
    }
}
