-- Issue #105: segmentation shape stays sovereign. Redefines the two 008 views
-- without segment/site nodes and segment-layer edges. Needs 008 applied first
-- (definer user and key table). No placeholders.

CREATE OR REPLACE VIEW ssdf_public.graph_nodes
    DEFINER = ssdf_view_definer SQL SECURITY DEFINER
    AS WITH (SELECT (hi, lo) FROM ssdf.view_pseudonym_key LIMIT 1) AS k
    SELECT
        hex(sipHash128Keyed(k, node_id)) AS node_id,
        tenant_id,
        kind,
        first_seen,
        last_seen
    FROM ssdf.graph_nodes
    WHERE graph_nodes.kind NOT IN ('segment', 'site');

CREATE OR REPLACE VIEW ssdf_public.graph_edges
    DEFINER = ssdf_view_definer SQL SECURITY DEFINER
    AS WITH (SELECT (hi, lo) FROM ssdf.view_pseudonym_key LIMIT 1) AS k
    SELECT
        hex(sipHash128Keyed(k, edge_id)) AS edge_id,
        tenant_id,
        hex(sipHash128Keyed(k, src_id)) AS src_id,
        hex(sipHash128Keyed(k, dst_id)) AS dst_id,
        edge_type,
        layer,
        first_seen,
        last_seen,
        confidence
    FROM ssdf.graph_edges
    WHERE graph_edges.layer != 'segment';
