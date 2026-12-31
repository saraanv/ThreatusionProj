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

    /// <summary>
    /// دریافت و ذخیره آسیب‌پذیری‌هایی که شواهدی از بهره‌برداری واقعی آن‌ها وجود دارد و در کاتالوگ CISA KEV ثبت شده‌اند.
    /// </summary>
    /// <param name="limit"></param>
    /// <param name="cancellationToken"></param>
    /// <returns></returns>
    [HttpPost("import")]
    public async Task<IActionResult> Import([FromQuery] int limit = 1,
        CancellationToken cancellationToken = default)
    {
        if (limit < 1 || limit > 200)
            return BadRequest(new { error = "limit must be between 1 and 200." });
        var command = new ImportCisaKevCommand { Limit = limit };
        var result = await _sender.Send(command, cancellationToken);
        return Ok(result);
    }
}
