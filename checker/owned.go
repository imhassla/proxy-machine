package checker

import (
	"fmt"

	"proxymachine/pkg/checkservice"
)

// UseOwnedService must be called before Start or concurrent validation. The
// descriptor is pinned and there is no external validation/canary fallback.
func (cm *CheckManager) UseOwnedService(descriptor, caFile string) error {
	c, err := checkservice.NewClient(descriptor, caFile, cm.cfg.Timeout)
	if err != nil {
		return err
	}
	cm.owned = c
	return nil
}

// UseOwnedPlaintext arms the signed plaintext honeypot/anonymity gate by pinning an http://
// descriptor of the SAME owned service (same signing key). Must be called after
// UseOwnedService. With it armed, every candidate is additionally probed over plaintext HTTP
// through the proxy against the signed service: a response that is not a validly-signed fresh
// Observation = the proxy tampered with plaintext = honeypot (quarantined).
func (cm *CheckManager) UseOwnedPlaintext(descriptor string) error {
	if cm.owned == nil {
		return fmt.Errorf("UseOwnedPlaintext requires an owned service (call UseOwnedService first)")
	}
	return cm.owned.SetPlaintextDescriptor(descriptor)
}

func (cm *CheckManager) ValidationMode() string {
	if cm != nil && cm.owned != nil {
		return "owned"
	}
	return "public"
}
