using MediatR;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Normalization;

namespace ThreatusionProj.Application.Features.Normalization.Commands;

public sealed class NormalizeEvidenceCommandHandler : IRequestHandler<NormalizeEvidenceCommand, NormalizationResultDto?>
{
    private readonly ISourceRecordRepository _records;
    private readonly INormalizationService _service;

    private readonly ILogger<NormalizeEvidenceCommandHandler>? _logger;

    public NormalizeEvidenceCommandHandler(ISourceRecordRepository records, INormalizationService service,
        ILogger<NormalizeEvidenceCommandHandler>? logger = null)
    {
        _logger = logger;
        _records = records;
        _service = service;
    }

    public async Task<NormalizationResultDto?> Handle(NormalizeEvidenceCommand request, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(request.SourceRecordId);
        using var timing = new NormalizationTiming(_logger, request.SourceRecordId, "lookup");
        var record = await _records.GetAsync(request.SourceRecordId, cancellationToken);
        timing.Next("normalize");
        return record == null ? null : await _service.NormalizeAsync(record, cancellationToken);
    }
}
