using MediatR;
using ThreatusionProj.Application.DTOs.Epss;

namespace ThreatusionProj.Application.Features.Epss.Commands;

public record ImportEpssCommand(string CveId, string? ScoreDate) : IRequest<EpssImportResultDto>;
