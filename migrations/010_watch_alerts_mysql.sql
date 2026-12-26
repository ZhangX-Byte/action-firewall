-- Watch rules governance, alerts, per-channel deliveries and per-user read state (v1.3).
-- Idempotent and safe to execute repeatedly on MySQL 8.0+ / 8.4.
-- Strictly additive: does not alter migrations 002 to 009, and v1.2.x processes keep
-- working on the migrated database during rolling upgrades and rollbacks.

-- 1. Tenant-scoped online Watch releases. Each row is immutable once activated except
-- for its state moving from ACTIVE to RETIRED.
CREATE TABLE IF NOT EXISTS watch_releases (
    tenant_id      VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    tool_name      VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    release_id     VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    state          VARCHAR(16)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    watches_text   MEDIUMTEXT   CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    watch_version  VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    base_version   VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    report         MEDIUMTEXT   CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    report_hash    CHAR(64)     CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    author         VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    reason         VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    created_at     DATETIME(6)  NOT NULL,
    activated_at   DATETIME(6)  NOT NULL,
    updated_at     DATETIME(6)  NOT NULL,
    active_slot    VARCHAR(16)  CHARACTER SET ascii COLLATE ascii_bin
        GENERATED ALWAYS AS (CASE WHEN state = 'ACTIVE' THEN state END) VIRTUAL,

    PRIMARY KEY (tenant_id, tool_name, release_id),
    UNIQUE KEY uq_watch_release_active (tenant_id, tool_name, active_slot),
    KEY ix_watch_releases_scope_time (tenant_id, tool_name, created_at),
    CONSTRAINT chk_watch_release_state CHECK (state IN ('ACTIVE', 'RETIRED')),
    CONSTRAINT chk_watch_release_reason CHECK (reason <> '')
) ENGINE = InnoDB;

-- 2. Active Watch pointer per (tenant_id, tool_name). release_id NULL means revert to
-- the deployed watches.yaml file (plus any platform mandatory rules).
CREATE TABLE IF NOT EXISTS watch_heads (
    tenant_id     VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    tool_name     VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    seq           BIGINT UNSIGNED NOT NULL DEFAULT 0,
    release_id    VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    watch_version VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    updated_at    DATETIME(6)  NOT NULL,

    PRIMARY KEY (tenant_id, tool_name),
    CONSTRAINT fk_watch_head_release FOREIGN KEY (tenant_id, tool_name, release_id)
        REFERENCES watch_releases (tenant_id, tool_name, release_id),
    CONSTRAINT chk_watch_head_seq CHECK (seq > 0 OR release_id IS NULL)
) ENGINE = InnoDB;

-- 3. Immutable audit trail of tenant Watch activations and file rollbacks.
CREATE TABLE IF NOT EXISTS watch_activations (
    tenant_id     VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    tool_name     VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    seq           BIGINT UNSIGNED NOT NULL,
    release_id    VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    watch_version VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    activated_by  VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    reason        VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    activated_at  DATETIME(6)  NOT NULL,

    PRIMARY KEY (tenant_id, tool_name, seq),
    CONSTRAINT fk_watch_activation_release FOREIGN KEY (tenant_id, tool_name, release_id)
        REFERENCES watch_releases (tenant_id, tool_name, release_id),
    CONSTRAINT chk_watch_activation CHECK (seq > 0 AND reason <> '')
) ENGINE = InnoDB;

-- 4. Materialized Watch alerts. Deliberately carries NO foreign key back to
-- action_intents so alert materialization never acquires shared locks on hot intent rows.
CREATE TABLE IF NOT EXISTS action_alerts (
    tenant_id         VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    alert_id          VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action_id         VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    tool_name         VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    actor_id          VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    target_type       VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    target_id         VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    watch_id          VARCHAR(64)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    watch_name        VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    watch_version     VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    severity          VARCHAR(16)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    stage             VARCHAR(16)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    matched_fields    JSON         NOT NULL,
    decision_at_alert VARCHAR(16)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    state_at_alert    VARCHAR(32)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    shadow_mode       BOOLEAN      NOT NULL DEFAULT FALSE,
    notify_status     VARCHAR(16)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at        DATETIME(6)  NOT NULL,
    updated_at        DATETIME(6)  NOT NULL,
    notified_at       DATETIME(6)  NULL,

    PRIMARY KEY (tenant_id, alert_id),
    UNIQUE KEY uq_action_watch_stage (tenant_id, action_id, watch_id, stage),
    KEY ix_alerts_tenant_time (tenant_id, created_at, alert_id),
    KEY ix_alerts_tenant_sev_time (tenant_id, severity, created_at, alert_id),
    KEY ix_alerts_tenant_status_time (tenant_id, notify_status, created_at, alert_id),
    KEY ix_alerts_action (tenant_id, action_id),
    CONSTRAINT chk_alert_severity CHECK (severity IN ('info', 'warning', 'high', 'critical')),
    CONSTRAINT chk_alert_stage CHECK (stage IN ('submitted')),
    CONSTRAINT chk_alert_notify_status CHECK (
        notify_status IN ('NONE', 'PENDING', 'NOTIFIED', 'PARTIAL', 'FAILED', 'SUPPRESSED', 'PREVIEW')
    )
) ENGINE = InnoDB;

-- 5. Durable per-channel delivery records. Preserved permanently even after delivered
-- outbox_events rows are purged by retention.
CREATE TABLE IF NOT EXISTS alert_deliveries (
    tenant_id       VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    alert_id        VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action_id       VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    channel_id      VARCHAR(64)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    include_summary BOOLEAN      NOT NULL DEFAULT FALSE,
    outbox_event_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    status          VARCHAR(16)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    attempts        INT UNSIGNED NOT NULL DEFAULT 0,
    last_error      VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    created_at      DATETIME(6)  NOT NULL,
    updated_at      DATETIME(6)  NOT NULL,
    delivered_at    DATETIME(6)  NULL,
    dead_at         DATETIME(6)  NULL,

    PRIMARY KEY (tenant_id, alert_id, channel_id),
    KEY ix_alert_deliveries_outbox (outbox_event_id),
    CONSTRAINT fk_delivery_alert FOREIGN KEY (tenant_id, alert_id)
        REFERENCES action_alerts (tenant_id, alert_id),
    CONSTRAINT chk_alert_delivery_status CHECK (
        status IN ('PENDING', 'NOTIFIED', 'FAILED', 'SUPPRESSED', 'PREVIEW')
    )
) ENGINE = InnoDB;

-- 6. Per-approver read markers, isolated strictly by (tenant_id, approver_id, alert_id).
CREATE TABLE IF NOT EXISTS alert_reads (
    tenant_id   VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    approver_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    alert_id    VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    read_at     DATETIME(6)  NOT NULL,

    PRIMARY KEY (tenant_id, approver_id, alert_id),
    KEY ix_alert_reads_user_time (tenant_id, approver_id, read_at)
) ENGINE = InnoDB;
