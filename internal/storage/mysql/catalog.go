package mysql

import (
	"context"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

func (s *Store) CatalogEntries(ctx context.Context, tenant, kind string) ([]ports.CatalogEntry, error) {
	q := "SELECT tenant_id,kind,item_id,revision,payload FROM console_catalog WHERE kind=?"
	args := []any{kind}
	if tenant != "" {
		q += " AND tenant_id=?"
		args = append(args, tenant)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY item_id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ports.CatalogEntry
	for rows.Next() {
		var e ports.CatalogEntry
		if err := rows.Scan(&e.Tenant, &e.Kind, &e.ID, &e.Revision, &e.Payload); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
func (t tx) PutCatalog(ctx context.Context, e ports.CatalogEntry) error {
	if e.Revision == 1 {
		_, err := t.ExecContext(ctx, "INSERT INTO console_catalog (tenant_id,kind,item_id,revision,payload) VALUES (?,?,?,1,?)", e.Tenant, e.Kind, e.ID, e.Payload)
		if _, dup := duplicateKey(err); dup {
			return ports.ErrConflict
		}
		return err
	}
	res, err := t.ExecContext(ctx, "UPDATE console_catalog SET payload=?,revision=revision+1 WHERE tenant_id=? AND kind=? AND item_id=? AND revision=?", e.Payload, e.Tenant, e.Kind, e.ID, e.Revision-1)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return ports.ErrConflict
	}
	return err
}
