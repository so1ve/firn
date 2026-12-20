DROP INDEX IF EXISTS idx_store_paths_scope_accessed;

CREATE INDEX IF NOT EXISTS idx_store_paths_scope_accessed
    ON store_paths(scope, last_accessed_at DESC, id DESC);

ALTER TABLE cache_stats ADD COLUMN commit_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cache_stats ADD COLUMN blobs_epoch INTEGER NOT NULL DEFAULT 0;

CREATE TRIGGER IF NOT EXISTS trg_store_paths_insert_epoch
AFTER INSERT ON store_paths
BEGIN
    UPDATE cache_stats SET commit_epoch = commit_epoch + 1 WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_store_paths_update_refs_epoch
AFTER UPDATE OF references_json ON store_paths
WHEN OLD.references_json != NEW.references_json
BEGIN
    UPDATE cache_stats SET commit_epoch = commit_epoch + 1 WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_blobs_insert_epoch
AFTER INSERT ON blobs
BEGIN
    UPDATE cache_stats SET blobs_epoch = blobs_epoch + 1 WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_blobs_update_manifest_epoch
AFTER UPDATE OF manifest_digest ON blobs
WHEN OLD.manifest_digest != NEW.manifest_digest
BEGIN
    UPDATE cache_stats SET blobs_epoch = blobs_epoch + 1 WHERE id = 1;
END;
