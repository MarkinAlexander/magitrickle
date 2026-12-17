//go:build linux

package netfilterTools

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// conntrackCleanupErr - чистка conntrack через netlink - гигиена, а не
// условие: на ядрах без nf_conntrack_netlink (ndm Кинетика, стоковый
// OpenWrt) дамп отвечает EINVAL мгновенно. Ошибкой её считать нельзя:
// выключение группы держит порт listener'а в closing, пока cleanup не
// успех, и повторное включение ловит address already in use (прод-
// Кинетик 19.12.2026). Флаки умрут таймаутами сами (старт-комментарий).
func conntrackCleanupErr(err error) error {
	if errors.Is(err, unix.EINVAL) {
		return nil
	}
	return err
}

type relayConntrackFilter struct {
	mark     uint32
	prefixes []netip.Prefix
}

type relayStartupConntrackFilter struct {
	minimumGroupMark uint32
}

func (f relayStartupConntrackFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if flow == nil || flow.Mark&relayConntrackProofFlag == 0 || flow.Forward.Protocol != uint8(unix.IPPROTO_TCP) {
		return false
	}
	mark := flow.Mark &^ relayConntrackProofFlag
	return mark >= f.minimumGroupMark && mark < 0x7ffffffe
}

func (f relayConntrackFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if flow == nil || flow.Mark&relayConntrackProofFlag == 0 ||
		flow.Mark&^relayConntrackProofFlag != f.mark ||
		flow.Forward.Protocol != uint8(unix.IPPROTO_TCP) {
		return false
	}
	dst, ok := netip.AddrFromSlice(flow.Forward.DstIP)
	if !ok {
		return false
	}
	dst = dst.Unmap()
	for _, prefix := range f.prefixes {
		if prefix.Contains(dst) {
			return true
		}
	}
	return false
}

// DeleteOverrideConntrack removes only relay-proven TCP flows classified by
// this group's mark and override destinations. Call after sessions drain,
// before releasing the listener port or policy mark.
func (r *IPSetToLink) DeleteOverrideConntrack() error {
	r.locker.Lock()
	defer r.locker.Unlock()
	if !r.overrideActive() || r.mark == 0 {
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(r.overrideCIDRs))
	for _, raw := range r.overrideCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("invalid override conntrack prefix %q: %w", raw, err)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	if len(prefixes) == 0 {
		return nil
	}
	if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, relayConntrackFilter{mark: r.mark, prefixes: prefixes}); err != nil {
		return fmt.Errorf("failed to delete override conntrack entries for mark %d: %w", r.mark, conntrackCleanupErr(err))
	}
	return nil
}

// DeleteRelayConntrack removes TCP flows tagged by MT's relay bit and mark
// range before stale firewall hooks are cleaned at startup.
func (nh *Helper) DeleteRelayConntrack(minimumGroupMark uint32) error {
	if nh == nil || nh.IPTables4 == nil {
		return nil
	}
	if minimumGroupMark >= 0x7ffffffe {
		return fmt.Errorf("invalid minimum relay group mark %d", minimumGroupMark)
	}
	filter := relayStartupConntrackFilter{minimumGroupMark: minimumGroupMark}
	if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, filter); err != nil {
		return fmt.Errorf("failed to delete stale relay conntrack entries: %w", conntrackCleanupErr(err))
	}
	return nil
}
