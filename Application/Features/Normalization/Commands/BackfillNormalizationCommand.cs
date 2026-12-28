using MediatR;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Normalization;

namespace ThreatusionProj.Application.Features.Normalization.Commands;

public sealed record BackfillNormalizationCommand(string? SourceCode = null, long AfterSourceRecordId = 0,
    int Limit = 1) : IRequest<BackfillResultDto>;
