using MediatR;
using ThreatusionProj.Application.DTOs.CisaKev;

namespace ThreatusionProj.Application.Features.CisaKev.Commands;

public class ImportCisaKevCommand : IRequest<CisaImportResultDto>
{
    public int Limit { get; set; } = 1;
}
