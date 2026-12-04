using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ThreatusionProj.Migrations
{
    /// <inheritdoc />
    public partial class AddThreatSourcesAndSourceRecords : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ThreatSources",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(30)", maxLength: 30, nullable: false),
                    Name = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: false),
                    BaseUrl = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    IsEnabled = table.Column<bool>(type: "bit", nullable: false),
                    CreatedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ThreatSources", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SourceRecords",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    ThreatSourceId = table.Column<int>(type: "int", nullable: false),
                    VulnerabilityId = table.Column<int>(type: "int", nullable: false),
                    ExternalRecordId = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    RetrievedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    PayloadJson = table.Column<string>(type: "nvarchar(max)", nullable: false),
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
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "SourceRecords");

            migrationBuilder.DropTable(
                name: "ThreatSources");
        }
    }
}
