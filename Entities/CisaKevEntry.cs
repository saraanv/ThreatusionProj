using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using Microsoft.EntityFrameworkCore;

namespace ThreatusionProj.Entities;

[Index(nameof(CveId), IsUnique = true)]
public class CisaKevEntry
{
    public int Id { get; set; }

    [MaxLength(50)]
    public string CveId { get; set; } = string.Empty;

    public int? VulnerabilityId { get; set; }

    [ForeignKey(nameof(VulnerabilityId))]
    public Vulnerability? Vulnerability { get; set; }

    [MaxLength(300)]
    public string VendorProject { get; set; } = string.Empty;

    [MaxLength(500)]
    public string Product { get; set; } = string.Empty;

    [MaxLength(1000)]
    public string VulnerabilityName { get; set; } = string.Empty;

    public DateOnly DateAdded { get; set; }

    public string ShortDescription { get; set; } = string.Empty;

    public string RequiredAction { get; set; } = string.Empty;

    public DateOnly DueDate { get; set; }

    [MaxLength(30)]
    public string KnownRansomwareCampaignUse { get; set; } = "Unknown";

    public string Cwes { get; set; } = string.Empty;

    public string Notes { get; set; } = string.Empty;

    [MaxLength(30)]
    public string CatalogVersion { get; set; } = string.Empty;

    public DateTimeOffset RetrievedAtUtc { get; set; }
}