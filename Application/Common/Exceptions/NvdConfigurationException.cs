namespace ThreatusionProj.Application.Common.Exceptions;

public class NvdConfigurationException : InvalidOperationException
{
    public NvdConfigurationException(string message) : base(message)
    {
    }
}
