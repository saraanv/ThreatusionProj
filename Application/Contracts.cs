using ThreatusionProj.Models;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Application;

public interface ICommand<TResult> { }
public interface IQuery<TResult> { }
public interface ICommandHandler<in TCommand, TResult> where TCommand : ICommand<TResult>
{
    Task<TResult> Handle(TCommand command, CancellationToken cancellationToken);
}
public interface IQueryHandler<in TQuery, TResult> where TQuery : IQuery<TResult>
{
    Task<TResult> Handle(TQuery query, CancellationToken cancellationToken);
}

public sealed record ImportNvdCommand(DateOnly StartDate, DateOnly EndDate, int ResultsPerPage) : ICommand<NvdImportResultDto>;
public sealed record ImportCisaKevCommand : ICommand<CisaImportResultDto>;
public sealed record GetNvdCvesQuery(DateOnly StartDate, DateOnly EndDate, int ResultsPerPage) : IQuery<IReadOnlyList<CveDto>>;
public sealed record GetNvdConfigurationQuery : IQuery<NvdConfigurationDto>;
public sealed record GetVulnerabilityQuery(string CveId) : IQuery<VulnerabilityDto?>;
public sealed record ListVulnerabilitiesQuery(int Page, int PageSize) : IQuery<PagedVulnerabilitiesDto>;

public sealed record CveDto(string? Id, string? Published, string? Status, string? Description,
    IReadOnlyList<string> References, int ReferenceCount, double? CvssScore, string? CvssSeverity);
public sealed record VulnerabilityDto(string CveId, DateTime Published, string? Status, string? Description,
    double? CvssScore, string? CvssSeverity, int ReferenceCount, bool IsKnownExploited);
public sealed record PagedVulnerabilitiesDto(IReadOnlyList<VulnerabilityDto> Items, int Page, int PageSize, int TotalCount);
public sealed record NvdImportResultDto(string Message, int Fetched, int Saved, int Updated, int Skipped);
public sealed record CisaImportResultDto(string Message, string CatalogVersion, int Fetched, int Added, int Updated, int MatchedWithNvd);
public sealed record NvdConfigurationDto(string Environment, bool ApiKeyLoaded);

public interface IVulnerabilityRepository
{
    Task<VulnerabilityDto?> GetByCveIdAsync(string cveId, CancellationToken cancellationToken);
    Task<PagedVulnerabilitiesDto> ListAsync(int page, int pageSize, CancellationToken cancellationToken);
    Task<Dictionary<string, Vulnerability>> GetTrackedByCveIdsAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken);
}
public interface INvdImportRepository
{
    Task<NvdImportResultDto> ImportAsync(IReadOnlyList<CveDetails> cves, CancellationToken cancellationToken);
}
public interface ICisaKevRepository
{
    Task<CisaImportResultDto> ImportAsync(string catalogVersion, IReadOnlyList<CisaKevRecord> records, CancellationToken cancellationToken);
}
public sealed record CisaKevRecord(string CveId, string VendorProject, string Product, string VulnerabilityName,
    DateOnly DateAdded, string ShortDescription, string RequiredAction, DateOnly DueDate,
    string KnownRansomwareCampaignUse, string Cwes, string Notes);
