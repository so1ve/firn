DROP INDEX IF EXISTS idx_blobs_unreferenced;

CREATE INDEX IF NOT EXISTS idx_blobs_unreferenced
    ON blobs(owner_id, (ghcr_version_id IS NULL), id DESC)
    WHERE ref_count = 0 AND gc_blocked = 0;

CREATE TABLE IF NOT EXISTS gc_package_cursors (
    owner_id        TEXT NOT NULL,
    ghcr_package    TEXT NOT NULL,
    next_offset     INTEGER NOT NULL DEFAULT 0,
    scan_started_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (owner_id, ghcr_package)
);
