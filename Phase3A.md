# ThreatFusion Phase 3A

## Existing structure

The .NET 8 Web project uses MediatR commands and queries, DI, repositories and UnitOfWork. The CISA import handler and ingestion paths remain intact. NvdResponse carries JsonElement CVE objects and extension data. NvdCveRecord retains RawJson. SourceRecordRepository checks evidence keys and exposes latest and unmatched records.

The initial PostgreSQL migration and inline context mappings cover five entities. Legacy SQL Server migrations are excluded from compilation. Vulnerability inherits BaseEntity (integer key, registration date/time and soft deletion) and holds a unique CveId and summary score, severity and reference count. CisaKevEntry has a unique CveId and optional vulnerability. ThreatSource has a unique code and many IngestionRuns and SourceRecords. SourceRecord stores PayloadJson as text and PayloadHash as char(64). Its unique (ThreatSourceId, ExternalRecordId, PayloadHash) key collapses identical payloads even if retrieved again. Its (VulnerabilityId, RetrievedAtUtc) index supports history. Neither the existing summary nor raw evidence changes.

## Identity and history

Each new Id is a generated bigint primary key, following SourceRecord's standalone entity convention. Each other Id is an FK to the named navigation's Id except ParentNodeId, which participates in the composite FK below. Each child has one required owner. Use SourceRecord.VulnerabilityId (int?) for all normalized rows via the owner chain. This avoids inconsistent duplicate links and allows normalization before matching. Existing reconciliation can associate the snapshot later. No fabricated CVEs. Provider identity comes from ThreatSource. Contributor stores the original assessment or reference source when present. Missing attribution remains null.

For future replay use the exact absolute JSON Pointer of the occurrence, including array positions and metric family, as EvidencePath. Uniqueness is scoped to the immediate owner. Resolve parents by their stable keys before children. Duplicate values at distinct locations are separate observations. Conflicts survive even for one contributor. A future loader should reuse keys on replay and insert independent rows for each new snapshot. Select latest per provider and external ID using RetrievedAtUtc then Id descending, considering LastModifiedUtc separately for source chronology. Repeated identical retrievals cannot be reconstructed. These are design conventions, with no loader or selection code added.

```mermaid
erDiagram
    ThreatSource ||--o{ SourceRecord : supplies
    ThreatSource ||--o{ IngestionRun : tracks
    Vulnerability o|--o{ SourceRecord : links
    Vulnerability o|--o{ CisaKevEntry : links
    SourceRecord ||--o{ VulnerabilityCvssMetric : contains
    SourceRecord ||--o{ VulnerabilityWeakness : contains
    SourceRecord ||--o{ VulnerabilityReference : contains
    VulnerabilityReference ||--o{ VulnerabilityReferenceTag : contains
    SourceRecord ||--o{ VulnerabilityConfiguration : contains
    VulnerabilityConfiguration ||--o{ VulnerabilityConfigurationNode : contains
    VulnerabilityConfigurationNode o|--o{ VulnerabilityConfigurationNode : groups
    VulnerabilityConfigurationNode ||--o{ VulnerabilityCpeMatch : contains
    SourceRecord ||--o{ VulnerabilityAffectedProduct : contains
    VulnerabilityAffectedProduct ||--o{ VulnerabilityAffectedVersion : contains
    VulnerabilityAffectedVersion ||--o{ VulnerabilityAffectedVersionChange : contains
    SourceRecord ||--o| VulnerabilitySnapshotMetadata : contains
    SourceRecord ||--o{ VulnerabilityCveTag : contains
    SourceRecord ||--o{ VulnerabilitySsvcAssessment : contains
```

## New property inventory

Each line gives property and CLR type. ? means nullable. Entity types denote dependent-to-principal navigations. PostgreSQL uses bigint for long, boolean for bool, numeric(4,2) for decimal, and timestamp with time zone for DateTimeOffset (write UTC). Strings use text except SupplementalMetrics (jsonb), stored computed UrlDigest (text), and the following varchar limits.

CvssMetric — Contributor:300, Version:16, MetricType:50, BaseSeverity:30, AttackVector:50, AttackComplexity:50, PrivilegesRequired:50, UserInteraction:50, Scope:50, ConfidentialityImpact:50, IntegrityImpact:50, AvailabilityImpact:50, AccessVector:50, AccessComplexity:50, Authentication:50, AttackRequirements:50, VulnerableSystemConfidentialityImpact:50, VulnerableSystemIntegrityImpact:50, VulnerableSystemAvailabilityImpact:50, SubsequentSystemConfidentialityImpact:50, SubsequentSystemIntegrityImpact:50, SubsequentSystemAvailabilityImpact:50

Weakness — Contributor:300, MetricType:50, Language:50, CweId:32

Reference — Contributor:300

ReferenceTag — Tag:200

Configuration — Operator:10

ConfigurationNode — Operator:10

CpeMatch — MatchCriteriaId:100, Part:20, Vendor:500, Product:500

AffectedProduct — Contributor:300, Vendor:500, Product:500, DefaultStatus:50

AffectedVersion — VersionType:100, Status:50

AffectedVersionChange — Status:50

CveTag — Contributor:300, Tag:200

SsvcAssessment — Contributor:300, AssessmentVersion:50, Role:100, Exploitation:100, Automatable:100, TechnicalImpact:100

EvidencePath has a 512-character limit wherever present.

### VulnerabilityCvssMetric

One assessment per source occurrence across 2.0, 3.0, 3.1 and 4.0.

```
Id long
SourceRecordId long
SourceRecord SourceRecord
EvidencePath string
Contributor string?
Version string?
MetricType string?
VectorString string?
BaseScore decimal?
BaseSeverity string?
ExploitabilityScore decimal?
ImpactScore decimal?
AttackVector string?
AttackComplexity string?
PrivilegesRequired string?
UserInteraction string?
Scope string?
ConfidentialityImpact string?
IntegrityImpact string?
AvailabilityImpact string?
AccessVector string?
AccessComplexity string?
Authentication string?
AttackRequirements string?
VulnerableSystemConfidentialityImpact string?
VulnerableSystemIntegrityImpact string?
VulnerableSystemAvailabilityImpact string?
SubsequentSystemConfidentialityImpact string?
SubsequentSystemIntegrityImpact string?
SubsequentSystemAvailabilityImpact string?
SupplementalMetrics string?
```

### VulnerabilityWeakness

One original localized weakness description and optional canonical CWE identifier.

```
Id long
SourceRecordId long
SourceRecord SourceRecord
EvidencePath string
Contributor string?
MetricType string?
Language string?
OriginalValue string
CweId string?
```

### VulnerabilityReference

Original URL per contributor.

```
Id long
SourceRecordId long
SourceRecord SourceRecord
Url string
Contributor string?
UrlDigest string
```

### VulnerabilityReferenceTag

One searchable tag on a reference.

```
Id long
ReferenceId long
Reference VulnerabilityReference
Tag string
```

### VulnerabilityConfiguration

Outer applicability group.

```
Id long
SourceRecordId long
SourceRecord SourceRecord
EvidencePath string
Operator string?
Negate bool?
```

### VulnerabilityConfigurationNode

Recursive logical group within one configuration.

```
Id long
ConfigurationId long
Configuration VulnerabilityConfiguration
EvidencePath string
ParentNodeId long?
Operator string?
Negate bool?
ParentNode VulnerabilityConfigurationNode?
```

### VulnerabilityCpeMatch

A criterion with independent bounds and optional parsed attributes.

```
Id long
ConfigurationNodeId long
ConfigurationNode VulnerabilityConfigurationNode
EvidencePath string
Criteria string
MatchCriteriaId string?
Vulnerable bool?
VersionStartIncluding string?
VersionStartExcluding string?
VersionEndIncluding string?
VersionEndExcluding string?
Part string?
Vendor string?
Product string?
Version string?
Update string?
Edition string?
Language string?
TargetSoftware string?
TargetHardware string?
SoftwareEdition string?
Other string?
```

### VulnerabilityAffectedProduct

One contributor’s product declaration.

```
Id long
SourceRecordId long
SourceRecord SourceRecord
EvidencePath string
Contributor string?
Vendor string?
Product string?
PackageName string?
CollectionUrl string?
DefaultStatus string?
```

### VulnerabilityAffectedVersion

One version or range declaration.

```
Id long
AffectedProductId long
AffectedProduct VulnerabilityAffectedProduct
EvidencePath string
Version string?
VersionType string?
LessThan string?
LessThanOrEqual string?
Status string?
```

### VulnerabilityAffectedVersionChange

Status transition within a version declaration.

```
Id long
AffectedVersionId long
AffectedVersion VulnerabilityAffectedVersion
EvidencePath string
AtVersion string?
Status string?
```

### VulnerabilitySnapshotMetadata

Optional source modification time.

```
Id long
SourceRecordId long
SourceRecord SourceRecord
LastModifiedUtc DateTimeOffset?
```

### VulnerabilityCveTag

One attributed CVE tag.

```
Id long
SourceRecordId long
SourceRecord SourceRecord
EvidencePath string
Contributor string?
Tag string
```

### VulnerabilitySsvcAssessment

One attributed SSVC decision.

```
Id long
SourceRecordId long
SourceRecord SourceRecord
EvidencePath string
Contributor string?
AssessmentVersion string?
AssessedAtUtc DateTimeOffset?
Role string?
Exploitation string?
Automatable string?
TechnicalImpact string?
```

## Constraints and query indexes

All new FKs use Restrict. Existing CisaKevEntry → Vulnerability retains ClientSetNull. All other existing FKs use Restrict. No cascade. ConfigurationNode has an alternate key (ConfigurationId, Id), a nullable self-reference (ConfigurationId, ParentNodeId) to that pair and a matching lookup index. Null parent identifies a root. Cycle detection remains future validation work.

Every EvidencePath entity has a unique (owner FK, EvidencePath) index. SnapshotMetadata has unique SourceRecordId. ReferenceTag has unique (ReferenceId, Tag) and a Tag index, allowing exact searches and union of repeated tags without array scans. Reference uses stored md5("Url") to bound index size for long original URLs. Two partial unique indexes cover (SourceRecordId, UrlDigest) where Contributor IS NULL and (SourceRecordId, UrlDigest, Contributor) where Contributor IS NOT NULL. Preserve exact URLs and compare full text before merging tags. A digest collision could block a distinct URL and should raise an error. This digest serves indexing only. Missing and empty contributor values are distinct.

Additional nonunique indexes by entity follow. Parenthesized pairs are composite.

- CvssMetric — (Version, BaseScore), BaseScore, BaseSeverity, AttackVector, AccessVector, Contributor
- Weakness — CweId, Contributor
- Reference and SsvcAssessment — Contributor each
- CveTag — Tag
- CpeMatch and AffectedProduct — (Vendor, Product), Product each
- AffectedProduct — Contributor

The existing CVE and source indexes support joins. Reassess selectivity and index costs with representative data before adding more. Check unusually long multibyte index entries against PostgreSQL index size limits before ingestion.

## Interpretation and limitations

A single sparse metric table supports cross-version filtering without subtype joins. Keep unavailable scores and dimensions null, including v2-only access fields and v4-only system impacts on other versions. Reserve SupplementalMetrics for optional v4 JSON. No zero defaults. Version, status, operator and metric vocabulary remain open strings. Future validation must check ranges, version applicability, required source fields and JSON shape.

Retain NVD-CWE-noinfo and NVD-CWE-Other in OriginalValue with null CweId. Preserve leaf criteria including escapes, grouping, negation and false vulnerability flags. False can constrain applicability without identifying a vulnerable product. No inference from product spelling, range syntax or absent status. Explicit unknown is distinct from null. Version changes retain source order through numeric array positions in paths. No matching or evaluation is implemented.

SnapshotMetadata avoids changing SourceRecord for NVD lastModified. CVE tags and SSVC have concrete filtering and comparison uses. Defer contributor identity resolution, other provider-specific extensions and normalization revision tracking until their rules are defined. Raw JSON retains unmodeled content. Restrict protects referenced parents but does not enforce append-only access or prevent direct edits to leaves. Path limits and source vocabulary need sample validation.

## Files and verification

Created project files include this report (Phase3A.md) and the following source files.

- Entities/VulnerabilityCvssMetric.cs
- Data/Configurations/VulnerabilityCvssMetricConfiguration.cs
- Entities/VulnerabilityWeakness.cs
- Data/Configurations/VulnerabilityWeaknessConfiguration.cs
- Entities/VulnerabilityReference.cs
- Data/Configurations/VulnerabilityReferenceConfiguration.cs
- Entities/VulnerabilityReferenceTag.cs
- Data/Configurations/VulnerabilityReferenceTagConfiguration.cs
- Entities/VulnerabilityConfiguration.cs
- Data/Configurations/VulnerabilityConfigurationConfiguration.cs
- Entities/VulnerabilityConfigurationNode.cs
- Data/Configurations/VulnerabilityConfigurationNodeConfiguration.cs
- Entities/VulnerabilityCpeMatch.cs
- Data/Configurations/VulnerabilityCpeMatchConfiguration.cs
- Entities/VulnerabilityAffectedProduct.cs
- Data/Configurations/VulnerabilityAffectedProductConfiguration.cs
- Entities/VulnerabilityAffectedVersion.cs
- Data/Configurations/VulnerabilityAffectedVersionConfiguration.cs
- Entities/VulnerabilityAffectedVersionChange.cs
- Data/Configurations/VulnerabilityAffectedVersionChangeConfiguration.cs
- Entities/VulnerabilitySnapshotMetadata.cs
- Data/Configurations/VulnerabilitySnapshotMetadataConfiguration.cs
- Entities/VulnerabilityCveTag.cs
- Data/Configurations/VulnerabilityCveTagConfiguration.cs
- Entities/VulnerabilitySsvcAssessment.cs
- Data/Configurations/VulnerabilitySsvcAssessmentConfiguration.cs

Modified only Data/ThreatFusionDbContext.cs for DbSets and configuration discovery. No files deleted. Local verification artifacts reside under bin/phase3a and obj/phase3acheck.

The .NET 8 build with --no-restore -p:DebugType=None -p:OutputPath=bin/phase3a/ succeeded with zero warnings and errors. The standalone checker in obj/phase3acheck loaded Npgsql's design-time and relational models offline, reporting 18 tables. All properties resolved store types, no shadow properties appeared, and all FKs had dependent navigations. Reviewed printed delete behaviors, index columns, uniqueness and both null filters against the design above. Pre/post C# file hashes matched across Application, Controllers, Infrastructure, Services, WebApi and Migrations. No endpoint runtime tests were run.

A future migration should add 13 tables, their identity keys, 14 foreign keys, the node alternate key, stored digest and indexes. Expect no existing table changes. Review generated identifiers, provider SQL, digest expression, index sizes and snapshot drift before deployment. No migration was generated or applied. No live connection, database writes, SQL execution tests or runtime persistence verification occurred.
