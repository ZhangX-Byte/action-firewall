package memory

import (
	"cmp"
	"context"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"slices"
)

func (s *Store) CatalogEntries(_ context.Context, tenant, kind string) ([]ports.CatalogEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ports.CatalogEntry
	for _, e := range s.catalog {
		if e.Kind == kind && (tenant == "" || tenant == e.Tenant) {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b ports.CatalogEntry) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}
func (t *tx) PutCatalog(_ context.Context, e ports.CatalogEntry) error {
	k := e.Kind + ":" + e.ID
	old := t.catalog[k]
	if old.Revision+1 != e.Revision || old.Revision > 0 && e.Tenant != old.Tenant {
		return ports.ErrConflict
	}
	put(t, t.catalog, k, e)
	return nil
}
