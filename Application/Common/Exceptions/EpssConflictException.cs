namespace ThreatusionProj.Application.Common.Exceptions;

public sealed class EpssConflictException : Exception
{
    public EpssConflictException(bool disabled = false)
        : base(disabled ? "EPSS provider disabled." : "EPSS evidence integrity conflict.")
    {
    }
}
