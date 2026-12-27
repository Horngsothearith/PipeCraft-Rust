-- Run once as the owner of the PRIVATE DESTINATION database (PostgreSQL 14+).
-- This schema is separate from the scheduler ledger. Do not give the worker
-- ownership, UPDATE on this schema, DELETE, DDL, or permission to change the
-- installation ID. Keyed publication requires column-specific UPDATE on the
-- separate target table only. See DATABASE.md.
-- A collision with an existing schema deliberately aborts the installation.
BEGIN;

CREATE SCHEMA pipecraft;
REVOKE ALL ON SCHEMA pipecraft FROM PUBLIC;

CREATE TABLE pipecraft.installation (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    installation_id uuid NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO pipecraft.installation DEFAULT VALUES;

CREATE TABLE pipecraft.receipts (
    run_id text NOT NULL CHECK (length(run_id) BETWEEN 1 AND 64),
    output_id text NOT NULL CHECK (length(output_id) BETWEEN 1 AND 256),
    release_sha256 text NOT NULL CHECK (release_sha256 ~ '^[0-9a-f]{64}$'),
    output_sha256 text NOT NULL CHECK (output_sha256 ~ '^[0-9a-f]{64}$'),
    row_count bigint NOT NULL CHECK (row_count BETWEEN 0 AND 100000),
    binding text NOT NULL CHECK (length(binding) BETWEEN 1 AND 64),
    committed_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (run_id, output_id)
);

-- Each run processes one bounded slice. One marker retains that exact slice
-- even if independent runs finish out of order.
CREATE TABLE pipecraft.progress (
    run_id text NOT NULL,
    output_id text NOT NULL,
    snapshot_sha256 text NOT NULL CHECK (snapshot_sha256 ~ '^[0-9a-f]{64}$'),
    source_rows bigint NOT NULL CHECK (source_rows >= 0),
    PRIMARY KEY (run_id, output_id),
    FOREIGN KEY (run_id, output_id) REFERENCES pipecraft.receipts (run_id, output_id)
);

-- Require both halves at COMMIT, even if an application omits the marker.
ALTER TABLE pipecraft.receipts ADD CONSTRAINT marker_required
    FOREIGN KEY (run_id, output_id) REFERENCES pipecraft.progress (run_id, output_id)
    DEFERRABLE INITIALLY DEFERRED;
REVOKE ALL ON ALL TABLES IN SCHEMA pipecraft FROM PUBLIC;
COMMIT;
