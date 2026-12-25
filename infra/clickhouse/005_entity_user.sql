-- infra/clickhouse/005_entity_user.sql
-- Least-privilege writer for the M6 entity service. Run as CH admin.
-- ClickHouse does NOT expand {name:Type} params inside CREATE USER ... BY '...',
-- so inject the password before applying (never commit the real value):
--   : "${CH_ENTITY_PASSWORD:?}" "${CH_RO_PASSWORD:?}" && \
--   ENTITY_PW="$CH_ENTITY_PASSWORD" RO_PW="$CH_RO_PASSWORD" envsubst < 005_entity_user.sql \
--     | clickhouse-client --host <ct104> --multiquery
CREATE USER IF NOT EXISTS ssdf_entity IDENTIFIED WITH sha256_password BY '${ENTITY_PW}';
GRANT INSERT, SELECT ON ssdf.entities TO ssdf_entity;
GRANT INSERT, SELECT ON ssdf.entity_edges TO ssdf_entity;
GRANT SELECT ON ssdf.events TO ssdf_entity;
GRANT SELECT ON ssdf.graph_nodes TO ssdf_entity;
-- M6a-fix (segment-scoped identity): the resolver reads ARP bindings from
-- topo_observations, and reconcile_assets prunes stale ip_only twins via
-- ALTER TABLE ... DELETE (mutations) on the entity tables.
GRANT SELECT ON ssdf.topo_observations TO ssdf_entity;
GRANT ALTER DELETE ON ssdf.entities TO ssdf_entity;
GRANT ALTER DELETE ON ssdf.entity_edges TO ssdf_entity;
-- 018 is the canonical definition of ssdf_ro; a fresh cluster needs it to exist here.
CREATE USER IF NOT EXISTS ssdf_ro IDENTIFIED WITH sha256_password BY '${RO_PW}';
GRANT SELECT ON ssdf.entities TO ssdf_ro;
GRANT SELECT ON ssdf.entity_edges TO ssdf_ro;
