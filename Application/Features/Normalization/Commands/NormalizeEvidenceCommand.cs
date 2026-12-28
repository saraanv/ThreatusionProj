using MediatR;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Normalization;

namespace ThreatusionProj.Application.Features.Normalization.Commands;

public sealed record NormalizeEvidenceCommand(long SourceRecordId) : IRequest<NormalizationResultDto?>;
