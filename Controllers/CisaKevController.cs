using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Features.CisaKev.Commands;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/cisa-kev")]
public class CisaKevController : ControllerBase
{
    private readonly ISender _sender;

    public CisaKevController(ISender sender)
    {
        _sender = sender;
    }

    [HttpPost("import")]
    public async Task<IActionResult> Import(CancellationToken cancellationToken)
    {
        var command = new ImportCisaKevCommand();
        var result = await _sender.Send(command, cancellationToken);
        return Ok(result);
    }
}
