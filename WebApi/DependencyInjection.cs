namespace ThreatusionProj.WebApi;

public static class DependencyInjection
{
    public static IServiceCollection AddWebApi(this IServiceCollection services)
    {
        services.AddControllers();
        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(options =>
        {
            options.OperationFilter<NormalizationOperationFilter>();
            options.OperationFilter<NormalizedReadOperationFilter>();
            options.OperationFilter<EpssReadOperationFilter>();
            options.OperationFilter<NvdSelectionOperationFilter>();
        });
        services.AddExceptionHandler<ApiExceptionHandler>();
        services.AddProblemDetails();
        return services;
    }
}
