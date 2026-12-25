using MediatR;
using ThreatusionProj.Application.DTOs.CisaKev;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Features.CisaKev.Commands;

public class ImportCisaKevCommandHandler : IRequestHandler<ImportCisaKevCommand, CisaImportResultDto>
{
    private readonly ICisaKevClient _client;
    private readonly ICisaKevRepository _repository;
    private readonly IUnitOfWork _unitOfWork;

    public ImportCisaKevCommandHandler(ICisaKevClient client, ICisaKevRepository repository,
        IUnitOfWork unitOfWork)
    {
        _client = client;
        _repository = repository;
        _unitOfWork = unitOfWork;
    }

    public async Task<CisaImportResultDto> Handle(ImportCisaKevCommand request, CancellationToken cancellationToken)
    {
        var feed = await _client.GetFeedAsync(cancellationToken);
        var ids = feed.Records.Select(x => x.CveId).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var entries = await _repository.GetTrackedByCveIdsAsync(ids, cancellationToken);
        var vulnerabilityIds = await _repository.GetVulnerabilityIdsAsync(ids, cancellationToken);
        var result = new CisaImportResultDto { Message = "CISA KEV import completed.",
            CatalogVersion = feed.CatalogVersion, Fetched = feed.Records.Count };

        foreach (var record in feed.Records)
        {
            if (!entries.TryGetValue(record.CveId, out var entry))
            {
                entry = new CisaKevEntry { CveId = record.CveId };
                _repository.Add(entry);
                entries.Add(record.CveId, entry);
                result.Added++;
            }
            else result.Updated++;

            entry.VendorProject = record.VendorProject;
            entry.Product = record.Product;
            entry.VulnerabilityName = record.VulnerabilityName;
            entry.DateAdded = record.DateAdded;
            entry.ShortDescription = record.ShortDescription;
            entry.RequiredAction = record.RequiredAction;
            entry.DueDate = record.DueDate;
            entry.KnownRansomwareCampaignUse = record.KnownRansomwareCampaignUse;
            entry.Cwes = record.Cwes;
            entry.Notes = record.Notes;
            entry.CatalogVersion = feed.CatalogVersion;
            entry.RetrievedAtUtc = DateTimeOffset.UtcNow;
            entry.VulnerabilityId = vulnerabilityIds.TryGetValue(record.CveId, out var id) ? id : null;
            if (entry.VulnerabilityId.HasValue) result.MatchedWithNvd++;
        }

        await _unitOfWork.SaveChangesAsync(cancellationToken);
        return result;
    }
}
