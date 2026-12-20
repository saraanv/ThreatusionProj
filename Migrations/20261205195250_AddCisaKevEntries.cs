using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ThreatusionProj.Migrations
{
    /// <inheritdoc />
    public partial class AddCisaKevEntries : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "CisaKevEntries",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    CveId = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    VulnerabilityId = table.Column<int>(type: "int", nullable: true),
                    VendorProject = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: false),
                    Product = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: false),
                    VulnerabilityName = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: false),
                    DateAdded = table.Column<DateOnly>(type: "date", nullable: false),
                    ShortDescription = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    RequiredAction = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    DueDate = table.Column<DateOnly>(type: "date", nullable: false),
                    KnownRansomwareCampaignUse = table.Column<string>(type: "nvarchar(30)", maxLength: 30, nullable: false),
                    Cwes = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Notes = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    CatalogVersion = table.Column<string>(type: "nvarchar(30)", maxLength: 30, nullable: false),
                    RetrievedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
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

            migrationBuilder.CreateIndex(
                name: "IX_CisaKevEntries_CveId",
                table: "CisaKevEntries",
                column: "CveId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_CisaKevEntries_VulnerabilityId",
                table: "CisaKevEntries",
                column: "VulnerabilityId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "CisaKevEntries");
        }
    }
}
