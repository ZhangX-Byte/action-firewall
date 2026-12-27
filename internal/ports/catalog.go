package ports

import (
	"context"
	"github.com/ZhangX-Byte/action-firewall/internal/audit"
)

// CatalogEntry is a revisioned snapshot. Empty tenant is reserved for the
// worker's internal discovery of gate contracts across deployments.
type CatalogEntry struct {
	Tenant, Kind, ID, Payload string
	Revision                  uint64
}
type Catalog interface {
	CatalogEntries(context.Context, string, string) ([]CatalogEntry, error)
	SaveCatalog(context.Context, CatalogEntry, audit.Event) error
}
