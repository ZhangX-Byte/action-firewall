-- Tenant-owned scenario metadata and immutable local gate contracts.
CREATE TABLE IF NOT EXISTS console_catalog (
  tenant_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
  kind VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  item_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  payload JSON NOT NULL,
  PRIMARY KEY(tenant_id,kind,item_id),
  UNIQUE KEY uq_catalog_item(kind,item_id)
) ENGINE=InnoDB;
