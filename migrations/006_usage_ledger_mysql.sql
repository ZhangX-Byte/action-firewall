-- Sums of the limits of a tool, one row per principal and window (v0.5).
-- Idempotent and safe to execute repeatedly on MySQL 8.4. Additive: a v0.4.x
-- binary keeps working on the result, but neither settles nor releases amounts.
-- Does not alter migrations 002 to 005.

-- limit_name '#submissions' marks rows without sums, which only make submissions
-- with counters wait for each other. Their spec is empty and window_start is 1970.
-- The collation of principal does not ignore trailing spaces. Every key column
-- compares by bytes, so rows are locked in the order that the program sorts them.
-- ix_usage_window is for the removal of old windows.
CREATE TABLE IF NOT EXISTS usage_ledger (
    tenant_id    VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    tool_name    VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    limit_name   VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    spec         VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    principal    VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    window_start DATETIME(6) NOT NULL,
    reserved     BIGINT NOT NULL DEFAULT 0,
    settled      BIGINT NOT NULL DEFAULT 0,
    updated_at   DATETIME(6) NOT NULL,

    PRIMARY KEY (tenant_id, tool_name, limit_name, spec, principal, window_start),
    KEY ix_usage_window (window_start),
    CONSTRAINT chk_usage_not_negative CHECK (reserved >= 0 AND settled >= 0)
) ENGINE = InnoDB;
