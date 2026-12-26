using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace ThreatusionProj.Migrations.PostgreSql
{
    /// <inheritdoc />
    public partial class InitialPostgreSql : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ThreatSources",
                columns: table => new
                {
                    Id = table.Column<int>(type: "integer", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    Code = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    Name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    BaseUrl = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    IsEnabled = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ThreatSources", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "Vulnerabilities",
                columns: table => new
                {
                    Id = table.Column<int>(type: "integer", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    CveId = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    Published = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    Status = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    Description = table.Column<string>(type: "text", nullable: true),
                    CvssScore = table.Column<double>(type: "double precision", nullable: true),
                    CvssSeverity = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: true),
                    ReferenceCount = table.Column<int>(type: "integer", nullable: false),
                    RegDate = table.Column<DateTime>(type: "date", nullable: false),
                    RegTime = table.Column<TimeSpan>(type: "time", nullable: false),
                    IsDeleted = table.Column<bool>(type: "boolean", nullable: false),
                    DeletedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Vulnerabilities", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "IngestionRuns",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    ThreatSourceId = table.Column<int>(type: "integer", nullable: false),
                    StartedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    CompletedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Status = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    FetchedCount = table.Column<int>(type: "integer", nullable: false),
                    AddedCount = table.Column<int>(type: "integer", nullable: false),
                    UpdatedCount = table.Column<int>(type: "integer", nullable: false),
                    SkippedCount = table.Column<int>(type: "integer", nullable: false),
                    EvidenceAddedCount = table.Column<int>(type: "integer", nullable: false),
                    MatchedCount = table.Column<int>(type: "integer", nullable: false),
                    SanitizedErrorMessage = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_IngestionRuns", x => x.Id);
                    table.ForeignKey(
                        name: "FK_IngestionRuns_ThreatSources_ThreatSourceId",
                        column: x => x.ThreatSourceId,
                        principalTable: "ThreatSources",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "CisaKevEntries",
                columns: table => new
                {
                    Id = table.Column<int>(type: "integer", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    CveId = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    VulnerabilityId = table.Column<int>(type: "integer", nullable: true),
                    VendorProject = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                    Product = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    VulnerabilityName = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: false),
                    DateAdded = table.Column<DateOnly>(type: "date", nullable: false),
                    ShortDescription = table.Column<string>(type: "text", nullable: false),
                    RequiredAction = table.Column<string>(type: "text", nullable: false),
                    DueDate = table.Column<DateOnly>(type: "date", nullable: false),
                    KnownRansomwareCampaignUse = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    Cwes = table.Column<string>(type: "text", nullable: false),
                    Notes = table.Column<string>(type: "text", nullable: false),
                    CatalogVersion = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    RetrievedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CisaKevEntries", x => x.Id);
                    table.ForeignKey(
                        name: "FK_CisaKevEntries_Vulnerabilities_VulnerabilityId",
                        column: x => x.VulnerabilityId,
                        principalTable: "Vulnerabilities",
                        principalColumn: "Id");
                });

            migrationBuilder.CreateTable(
                name: "SourceRecords",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    ThreatSourceId = table.Column<int>(type: "integer", nullable: false),
                    VulnerabilityId = table.Column<int>(type: "integer", nullable: true),
                    ExternalRecordId = table.Column<string>(type: "character varying(150)", maxLength: 150, nullable: false),
                    RetrievedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    PayloadJson = table.Column<string>(type: "text", nullable: false),
                    PayloadHash = table.Column<string>(type: "char(64)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SourceRecords", x => x.Id);
                    table.ForeignKey(
                        name: "FK_SourceRecords_ThreatSources_ThreatSourceId",
                        column: x => x.ThreatSourceId,
                        principalTable: "ThreatSources",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_SourceRecords_Vulnerabilities_VulnerabilityId",
                        column: x => x.VulnerabilityId,
                        principalTable: "Vulnerabilities",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_CisaKevEntries_CveId",
                table: "CisaKevEntries",
                column: "CveId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_CisaKevEntries_VulnerabilityId",
                table: "CisaKevEntries",
                column: "VulnerabilityId");

            migrationBuilder.CreateIndex(
                name: "IX_IngestionRuns_ThreatSourceId_StartedAtUtc",
                table: "IngestionRuns",
                columns: new[] { "ThreatSourceId", "StartedAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_SourceRecords_ThreatSourceId_ExternalRecordId_PayloadHash",
                table: "SourceRecords",
                columns: new[] { "ThreatSourceId", "ExternalRecordId", "PayloadHash" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_SourceRecords_VulnerabilityId_RetrievedAtUtc",
                table: "SourceRecords",
                columns: new[] { "VulnerabilityId", "RetrievedAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_ThreatSources_Code",
                table: "ThreatSources",
                column: "Code",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilities_CveId",
                table: "Vulnerabilities",
                column: "CveId",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "CisaKevEntries");

            migrationBuilder.DropTable(
                name: "IngestionRuns");

            migrationBuilder.DropTable(
                name: "SourceRecords");

            migrationBuilder.DropTable(
                name: "ThreatSources");

            migrationBuilder.DropTable(
                name: "Vulnerabilities");
        }
    }
}
