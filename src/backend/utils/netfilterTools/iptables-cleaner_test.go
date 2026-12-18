//go:build testing

package netfilterTools

import (
	"testing"

	"magitrickle/utils/iptables"
)

// Клин-мусор после kill -9: прыжок в цепочку хука живёт внутри общей
// MT_OUTPUT, а не только на builtin. Однотомная чистка с X-ами в порядке
// обхода map сыпалась недетерминированно (-X занятой цепочки валил
// restaura и демон умирал на старте, прод-Кинетик 18.12.2026). Двухфазная
// чистка обязана проходить при любом порядке map.
func TestCleanIPTablesFlushesAllOwnedChainsBeforeDelete(t *testing.T) {
	for i := 0; i < 25; i++ {
		nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}
		fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
		nh.IPTables4 = ipt
		fake.SetInitialRules("mangle", "OUTPUT", [][]string{{"-j", "MT_OUTPUT"}})
		fake.SetInitialRules("mangle", "MT_OUTPUT", [][]string{{"-j", "MT_hook"}})
		fake.SetInitialRules("mangle", "MT_hook", [][]string{{"-m", "mark", "--mark", "1", "-j", "RETURN"}})
		if err := nh.CleanIPTables(); err != nil {
			t.Fatalf("iteration %d: clean failed: %v", i, err)
		}
		if fake.ChainExists("mangle", "MT_OUTPUT") || fake.ChainExists("mangle", "MT_hook") {
			t.Fatalf("iteration %d: owned chains survived cleanup", i)
		}
		if len(fake.GetRules("mangle", "OUTPUT")) != 0 {
			t.Fatalf("iteration %d: builtin OUTPUT jump survived cleanup", i)
		}
	}
}
