using Npgsql;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

/// <summary>Collects health and statistics from a PostgreSQL server.</summary>
public class PostgresService(ILogger<PostgresService> log)
{
    public async Task<PostgresSnapshot> CollectAsync(string host, int port, PostgresSettings s, CancellationToken ct)
    {
        var snap = new PostgresSnapshot();
        var csb = new NpgsqlConnectionStringBuilder
        {
            Host = host, Port = port, Username = s.Username, Password = s.Password,
            Database = string.IsNullOrWhiteSpace(s.Database) ? "postgres" : s.Database,
            SslMode = s.UseSsl ? SslMode.Require : SslMode.Prefer, Timeout = 5, CommandTimeout = 10,
            Pooling = false, ApplicationName = "SNMP-Mapper"
        };
        try
        {
            await using var conn = new NpgsqlConnection(csb.ConnectionString);
            await conn.OpenAsync(ct);

            async Task<T?> Scalar<T>(string sql)
            {
                await using var cmd = new NpgsqlCommand(sql, conn);
                var v = await cmd.ExecuteScalarAsync(ct);
                return v is null or DBNull ? default : (T)Convert.ChangeType(v, typeof(T));
            }

            snap.Version = await Scalar<string>("select version()");
            snap.InRecovery = await Scalar<bool>("select pg_is_in_recovery()");
            var uptime = await Scalar<double>("select extract(epoch from now() - pg_postmaster_start_time())");
            snap.Uptime = TimeSpan.FromSeconds(uptime);
            snap.MaxConnections = await Scalar<int>("select setting::int from pg_settings where name = 'max_connections'");
            snap.SharedBuffersBytes = await Scalar<long>("select setting::bigint * 8192 from pg_settings where name = 'shared_buffers'");
            snap.Connections = await Scalar<int>("select count(*) from pg_stat_activity");
            snap.ActiveQueries = await Scalar<int>("select count(*) from pg_stat_activity where state = 'active' and pid <> pg_backend_pid()");
            snap.LongestQuerySeconds = await Scalar<double>("select coalesce(max(extract(epoch from now() - query_start)), 0) from pg_stat_activity where state = 'active' and pid <> pg_backend_pid()");

            await using (var cmd = new NpgsqlCommand(
                "select sum(xact_commit), sum(xact_rollback), sum(deadlocks), sum(blks_hit), sum(blks_read) from pg_stat_database", conn))
            await using (var r = await cmd.ExecuteReaderAsync(ct))
            {
                if (await r.ReadAsync(ct))
                {
                    snap.Commits = r.IsDBNull(0) ? 0 : Convert.ToInt64(r.GetValue(0));
                    snap.Rollbacks = r.IsDBNull(1) ? 0 : Convert.ToInt64(r.GetValue(1));
                    snap.Deadlocks = r.IsDBNull(2) ? 0 : Convert.ToInt64(r.GetValue(2));
                    double hit = r.IsDBNull(3) ? 0 : Convert.ToDouble(r.GetValue(3)), read = r.IsDBNull(4) ? 0 : Convert.ToDouble(r.GetValue(4));
                    snap.CacheHitPercent = hit + read > 0 ? hit * 100 / (hit + read) : null;
                }
            }

            await using (var cmd = new NpgsqlCommand(
                "select d.datname, pg_database_size(d.datname), (select count(*) from pg_stat_activity a where a.datname = d.datname) " +
                "from pg_database d where not d.datistemplate order by 2 desc", conn))
            await using (var r = await cmd.ExecuteReaderAsync(ct))
            {
                while (await r.ReadAsync(ct))
                    snap.Databases.Add((r.GetString(0), r.GetInt64(1), Convert.ToInt32(r.GetValue(2))));
            }
            snap.TotalSizeBytes = snap.Databases.Sum(d => d.SizeBytes);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            snap.Error = ex.Message;
            log.LogDebug(ex, "PostgreSQL collection from {Host}:{Port} failed", host, port);
        }
        return snap;
    }
}
