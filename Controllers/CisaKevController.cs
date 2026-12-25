using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/cisa-kev")]
public sealed class CisaKevController(ICommandHandler<ImportCisaKevCommand, CisaImportResultDto> handler) : ControllerBase
{
    [HttpPost("import")]
    public async Task<ActionResult<CisaImportResultDto>> Import(CancellationToken cancellationToken) =>
        Ok(await handler.Handle(new ImportCisaKevCommand(), cancellationToken));
}
