using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace ThreatusionProj.Migrations.PostgreSql
{
    /// <inheritdoc />
    public partial class AddEpssIntegration : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "VulnerabilityEpssScores",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    SourceRecordId = table.Column<long>(type: "bigint", nullable: false),
                    CveId = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    ScoreDate = table.Column<DateOnly>(type: "date", nullable: false),
                    EpssScore = table.Column<decimal>(type: "numeric(12,10)", precision: 12, scale: 10, nullable: false),
                    Percentile = table.Column<decimal>(type: "numeric(12,10)", precision: 12, scale: 10, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_VulnerabilityEpssScores", x => x.Id);
                    table.CheckConstraint("CK_VulnerabilityEpssScores_EpssScore", "\"EpssScore\" BETWEEN 0 AND 1");
                    table.CheckConstraint("CK_VulnerabilityEpssScores_Percentile", "\"Percentile\" BETWEEN 0 AND 1");
                    table.ForeignKey(
                        name: "FK_VulnerabilityEpssScores_SourceRecords_SourceRecordId",
                        column: x => x.SourceRecordId,
                        principalTable: "SourceRecords",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_VulnerabilityEpssScores_CveId_ScoreDate",
                table: "VulnerabilityEpssScores",
                columns: new[] { "CveId", "ScoreDate" });

            migrationBuilder.CreateIndex(
                name: "IX_VulnerabilityEpssScores_EpssScore",
                table: "VulnerabilityEpssScores",
                column: "EpssScore");

            migrationBuilder.CreateIndex(
                name: "IX_VulnerabilityEpssScores_Percentile",
                table: "VulnerabilityEpssScores",
                column: "Percentile");

            migrationBuilder.CreateIndex(
                name: "IX_VulnerabilityEpssScores_ScoreDate",
                table: "VulnerabilityEpssScores",
                column: "ScoreDate");

            migrationBuilder.CreateIndex(
                name: "IX_VulnerabilityEpssScores_SourceRecordId",
                table: "VulnerabilityEpssScores",
                column: "SourceRecordId",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "VulnerabilityEpssScores");
        }
    }
}
