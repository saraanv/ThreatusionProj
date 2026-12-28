using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Npgsql;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Normalization;

internal static class SnapshotReader
{
    // One result set per type. Each join walks only toward a single owner.
    internal static readonly (Type Entity, string Sql)[] Queries =
    [
        (typeof(VulnerabilityCvssMetric),
            """SELECT t0.* FROM "VulnerabilityCvssMetrics" t0 WHERE t0."SourceRecordId" = $1"""),
        (typeof(VulnerabilityWeakness),
            """SELECT t0.* FROM "VulnerabilityWeaknesses" t0 WHERE t0."SourceRecordId" = $1"""),
        (typeof(VulnerabilityReference),
            """SELECT t0.* FROM "VulnerabilityReferences" t0 WHERE t0."SourceRecordId" = $1"""),
        (typeof(VulnerabilityReferenceTag),
            """SELECT t0.* FROM "VulnerabilityReferenceTags" t0 JOIN "VulnerabilityReferences" t1 ON t1."Id" = t0."ReferenceId" WHERE t1."SourceRecordId" = $1"""),
        (typeof(VulnerabilityConfiguration),
            """SELECT t0.* FROM "VulnerabilityConfigurations" t0 WHERE t0."SourceRecordId" = $1"""),
        (typeof(VulnerabilityConfigurationNode),
            """SELECT t0.* FROM "VulnerabilityConfigurationNodes" t0 JOIN "VulnerabilityConfigurations" t1 ON t1."Id" = t0."ConfigurationId" WHERE t1."SourceRecordId" = $1"""),
        (typeof(VulnerabilityCpeMatch),
            """SELECT t0.* FROM "VulnerabilityCpeMatches" t0 JOIN "VulnerabilityConfigurationNodes" t1 ON t1."Id" = t0."ConfigurationNodeId" JOIN "VulnerabilityConfigurations" t2 ON t2."Id" = t1."ConfigurationId" WHERE t2."SourceRecordId" = $1"""),
        (typeof(VulnerabilityAffectedProduct),
            """SELECT t0.* FROM "VulnerabilityAffectedProducts" t0 WHERE t0."SourceRecordId" = $1"""),
        (typeof(VulnerabilityAffectedVersion),
            """SELECT t0.* FROM "VulnerabilityAffectedVersions" t0 JOIN "VulnerabilityAffectedProducts" t1 ON t1."Id" = t0."AffectedProductId" WHERE t1."SourceRecordId" = $1"""),
        (typeof(VulnerabilityAffectedVersionChange),
            """SELECT t0.* FROM "VulnerabilityAffectedVersionChanges" t0 JOIN "VulnerabilityAffectedVersions" t1 ON t1."Id" = t0."AffectedVersionId" JOIN "VulnerabilityAffectedProducts" t2 ON t2."Id" = t1."AffectedProductId" WHERE t2."SourceRecordId" = $1"""),
        (typeof(VulnerabilitySnapshotMetadata),
            """SELECT t0.* FROM "VulnerabilitySnapshotMetadata" t0 WHERE t0."SourceRecordId" = $1"""),
        (typeof(VulnerabilityCveTag),
            """SELECT t0.* FROM "VulnerabilityCveTags" t0 WHERE t0."SourceRecordId" = $1"""),
        (typeof(VulnerabilitySsvcAssessment),
            """SELECT t0.* FROM "VulnerabilitySsvcAssessments" t0 WHERE t0."SourceRecordId" = $1"""),
    ];

    internal static async Task<List<object>> LoadAsync(ThreatFusionDbContext db, long id, CancellationToken token)
    {
        var connection = (NpgsqlConnection)db.Database.GetDbConnection();
        var transaction = (NpgsqlTransaction)db.Database.CurrentTransaction!.GetDbTransaction();
        await using var batch = CreateBatch(connection, transaction, id);
        batch.Timeout = db.Database.GetCommandTimeout() ?? connection.CommandTimeout;
        await using var reader = await batch.ExecuteReaderAsync(token);
        return await MaterializeAsync(db, reader, token);
    }

    internal static NpgsqlBatch CreateBatch(NpgsqlConnection connection, NpgsqlTransaction? transaction, long id)
    {
        var batch = new NpgsqlBatch(connection, transaction);
        foreach (var query in Queries)
        {
            var command = new NpgsqlBatchCommand(query.Sql);
            command.Parameters.Add(new NpgsqlParameter<long> { TypedValue = id });
            batch.BatchCommands.Add(command);
        }

        return batch;
    }

    internal static async Task<List<object>> MaterializeAsync(ThreatFusionDbContext db, DbDataReader reader,
        CancellationToken token)
    {
        var rows = new List<object>();
        for (var index = 0; index < Queries.Length; index++)
        {
            if (index > 0 && !await reader.NextResultAsync(token))
                throw new InvalidOperationException("Incomplete snapshot results.");
            var type = Queries[index].Entity;
            var columns = db.Model.FindEntityType(type)!.GetProperties()
                .Select(p => (Property: p.PropertyInfo!, Ordinal: reader.GetOrdinal(p.GetColumnName()),
                    Required: !p.IsNullable)).ToArray();
            while (await reader.ReadAsync(token))
            {
                token.ThrowIfCancellationRequested();
                var row = Activator.CreateInstance(type)!;
                foreach (var column in columns)
                {
                    if (reader.IsDBNull(column.Ordinal))
                    {
                        if (column.Required) throw new InvalidOperationException("Missing required snapshot value.");
                        continue;
                    }
                    // Npgsql defaults timestamptz to DateTime. The model uses DateTimeOffset.
                    object value = column.Property.PropertyType == typeof(DateTimeOffset?)
                        ? reader.GetFieldValue<DateTimeOffset>(column.Ordinal)
                        : reader.GetValue(column.Ordinal);
                    column.Property.SetValue(row, value);
                }
                rows.Add(row);
            }
        }
        if (await reader.NextResultAsync(token)) throw new InvalidOperationException("Unexpected snapshot results.");
        // Restore child and recursive parent navigations for the existing signature comparison.
        db.AttachRange(rows);
        return rows;
    }
}
