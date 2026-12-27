package bundle

import (
	"fmt"
	"slices"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

// Everyone in a list of Access stands for all tenants or all callers.
const Everyone = "*"

// Access says who may use a tool. The zero value permits nobody.
type Access struct {
	Tenants []string `yaml:"tenants"`
	Callers []string `yaml:"callers"`
}

// SingleTenant identifies policies that can safely refer to people by local ID.
func (a Access) SingleTenant() bool {
	return len(a.Tenants) == 1 && a.Tenants[0] != Everyone && envelope.ValidIdentifier(a.Tenants[0])
}

// Permits decides for one caller of a tenant: the agent id if there is an agent,
// otherwise the actor id. Whoever has no name is refused.
func (a Access) Permits(tenant, caller string) bool {
	return listed(a.Tenants, tenant) && listed(a.Callers, caller)
}

// PermitsTenant tells whether anybody in the tenant could use the tool.
func (a Access) PermitsTenant(tenant string) bool { return listed(a.Tenants, tenant) }

func listed(list []string, id string) bool {
	return id != "" && (slices.Contains(list, id) || slices.Contains(list, Everyone))
}

// checkList finds entries that would permit nobody or more than they seem to.
func checkList(list []string) error {
	if len(list) == 0 {
		return fmt.Errorf("must name somebody, or %q for everyone", Everyone)
	}
	if len(list) == 1 && list[0] == Everyone {
		return nil
	}
	for _, id := range list {
		if id == Everyone {
			return fmt.Errorf("%q has to stand alone", Everyone)
		}
		if !envelope.ValidIdentifier(id) {
			return fmt.Errorf("%q is not an identifier", id)
		}
	}
	return nil
}
