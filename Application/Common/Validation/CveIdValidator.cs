using System.Text.RegularExpressions;

namespace ThreatusionProj.Application.Common.Validation;

public static class CveIdValidator
{
    public static bool IsValid(string id)
    {
        return id.Length <= 50 && Regex.IsMatch(id, @"\ACVE-[0-9]{4}-[0-9]{4,}\z");
    }
}
