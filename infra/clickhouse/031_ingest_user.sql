-- infra/clickhouse/031_ingest_user.sql
--
-- Least-privilege identity for Vector: insert into the three tables its sinks
-- write, and nothing else. The SELECT on (host, source) is needed because
-- host_log_senders_mv reads those columns on every insert into host_log_lines.
--
-- Requires INGEST_PW. Where the user already exists its password is unchanged.

CREATE USER IF NOT EXISTS ssdf_ingest IDENTIFIED WITH sha256_password BY '${INGEST_PW}';

GRANT INSERT ON ssdf.events TO ssdf_ingest;
GRANT INSERT ON ssdf.host_logs TO ssdf_ingest;
GRANT INSERT ON ssdf.host_log_lines TO ssdf_ingest;
GRANT SELECT(host, source) ON ssdf.host_log_lines TO ssdf_ingest;
