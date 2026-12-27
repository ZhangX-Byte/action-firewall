package lifecycle

import (
	"context"
	"encoding/json"
	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

func (a Actions) SaveCatalog(ctx context.Context, e ports.CatalogEntry, ev audit.Event) error {
	if e.Tenant == "" || e.Tenant != ev.TenantID || e.ID == "" || e.Revision == 0 || !json.Valid([]byte(e.Payload)) || (e.Kind != "scenario" && e.Kind != "gate") {
		return invalid("invalid catalog entry")
	}
	if err := checkEvent(ev); err != nil {
		return err
	}
	return a.DB.InPolicyTx(ctx, func(tx Tx) error {
		if err := tx.PutCatalog(ctx, e); err != nil {
			return err
		}
		return appendEvents(ctx, tx, []audit.Event{ev})
	})
}
