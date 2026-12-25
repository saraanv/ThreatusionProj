using ThreatusionProj.Services;

namespace ThreatusionProj.Application;

public sealed class ImportNvdHandler(INvdClient client, INvdImportRepository repository)
    : ICommandHandler<ImportNvdCommand, NvdImportResultDto>
{
    public async Task<NvdImportResultDto> Handle(ImportNvdCommand command, CancellationToken cancellationToken)
    {
        var cves = await client.GetCveDetailsAsync(command.StartDate, command.EndDate, command.ResultsPerPage, cancellationToken);
        return await repository.ImportAsync(cves, cancellationToken);
    }
}

public sealed class ImportCisaKevHandler(ICisaKevClient client, ICisaKevRepository repository)
    : ICommandHandler<ImportCisaKevCommand, CisaImportResultDto>
{
    public async Task<CisaImportResultDto> Handle(ImportCisaKevCommand command, CancellationToken cancellationToken)
    {
        var feed = await client.GetFeedAsync(cancellationToken);
        return await repository.ImportAsync(feed.CatalogVersion, feed.Records, cancellationToken);
    }
}

public sealed class GetNvdCvesHandler(INvdClient client) : IQueryHandler<GetNvdCvesQuery, IReadOnlyList<CveDto>>
{
    public async Task<IReadOnlyList<CveDto>> Handle(GetNvdCvesQuery query, CancellationToken cancellationToken) =>
        (await client.GetCveDetailsAsync(query.StartDate, query.EndDate, query.ResultsPerPage, cancellationToken))
        .Select(x => new CveDto(x.Id, x.Published, x.Status, x.Description,
            x.References, x.ReferenceCount, x.CvssScore, x.CvssSeverity)).ToList();
}

public sealed class GetNvdConfigurationHandler(IConfiguration configuration, IHostEnvironment environment)
    : IQueryHandler<GetNvdConfigurationQuery, NvdConfigurationDto>
{
    public Task<NvdConfigurationDto> Handle(GetNvdConfigurationQuery query, CancellationToken cancellationToken) =>
        Task.FromResult(new NvdConfigurationDto(environment.EnvironmentName,
            !string.IsNullOrWhiteSpace(configuration["Nvd:ApiKey"]) ||
            !string.IsNullOrWhiteSpace(configuration["NVD_API_KEY"])));
}

public sealed class GetVulnerabilityHandler(IVulnerabilityRepository repository)
    : IQueryHandler<GetVulnerabilityQuery, VulnerabilityDto?>
{
    public Task<VulnerabilityDto?> Handle(GetVulnerabilityQuery query, CancellationToken cancellationToken) =>
        repository.GetByCveIdAsync(query.CveId, cancellationToken);
}

public sealed class ListVulnerabilitiesHandler(IVulnerabilityRepository repository)
    : IQueryHandler<ListVulnerabilitiesQuery, PagedVulnerabilitiesDto>
{
    public Task<PagedVulnerabilitiesDto> Handle(ListVulnerabilitiesQuery query, CancellationToken cancellationToken) =>
        repository.ListAsync(query.Page, query.PageSize, cancellationToken);
}

public static class ApplicationRegistration
{
    public static IServiceCollection AddApplication(this IServiceCollection services)
    {
        services.AddScoped<ICommandHandler<ImportNvdCommand, NvdImportResultDto>, ImportNvdHandler>();
        services.AddScoped<ICommandHandler<ImportCisaKevCommand, CisaImportResultDto>, ImportCisaKevHandler>();
        services.AddScoped<IQueryHandler<GetNvdCvesQuery, IReadOnlyList<CveDto>>, GetNvdCvesHandler>();
        services.AddScoped<IQueryHandler<GetNvdConfigurationQuery, NvdConfigurationDto>, GetNvdConfigurationHandler>();
        services.AddScoped<IQueryHandler<GetVulnerabilityQuery, VulnerabilityDto?>, GetVulnerabilityHandler>();
        services.AddScoped<IQueryHandler<ListVulnerabilitiesQuery, PagedVulnerabilitiesDto>, ListVulnerabilitiesHandler>();
        return services;
    }
}
