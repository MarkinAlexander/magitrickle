//go:build !linux

package netfilterTools

import "errors"

func (r *IPSetToLink) DeleteOverrideConntrack() error {
	return errors.New("override conntrack cleanup requires Linux")
}

func (nh *Helper) DeleteRelayConntrack(uint32) error {
	return nil
}
