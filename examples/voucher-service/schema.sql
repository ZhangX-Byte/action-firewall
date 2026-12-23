CREATE TABLE IF NOT EXISTS customers (
  tenant_id VARCHAR(128) NOT NULL,
  id        VARCHAR(128) NOT NULL,
  version   BIGINT       NOT NULL DEFAULT 1,
  active    BOOLEAN      NOT NULL,
  problems  JSON         NOT NULL,
  PRIMARY KEY (tenant_id, id)
) DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_bin;

CREATE TABLE IF NOT EXISTS vouchers (
  id          BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id   VARCHAR(128) NOT NULL,
  customer_id VARCHAR(128) NOT NULL,
  amount      INT          NOT NULL,
  reason      VARCHAR(64)  NOT NULL,
  action_id   VARCHAR(128) NOT NULL,
  created_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_bin;

-- The memory of executions (sdk.Record). Never delete a row: it keeps an action from
-- being applied a second time.
CREATE TABLE IF NOT EXISTS executions (
  tenant_id       VARCHAR(128) NOT NULL,
  idempotency_key VARCHAR(128) NOT NULL,
  attempt_id      VARCHAR(128) NOT NULL,
  action_id       VARCHAR(128) NOT NULL,
  action_hash     VARCHAR(128) NOT NULL,
  expires_at      DATETIME(6)  NOT NULL,
  state           VARCHAR(16)  NOT NULL,
  reason          VARCHAR(200) NOT NULL DEFAULT '',
  detail          JSON         NULL,
  PRIMARY KEY (tenant_id, idempotency_key)
) DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_bin;
