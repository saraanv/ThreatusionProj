namespace ThreatusionProj.Entities;

public abstract class BaseEntity
{
    public int Id { get; set; }

    public DateTime RegDate { get; set; }

    public TimeSpan RegTime { get; set; }

    public bool IsDeleted { get; set; } = false;

    public DateTime? DeletedAt { get; set; }
}