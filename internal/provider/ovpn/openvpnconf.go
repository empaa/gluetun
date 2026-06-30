package ovpn

import (
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
)

// OpenVPNConfig is unused: OVPN.com is registered as WireGuard-only, so settings
// validation rejects OpenVPN for this provider and this is never called.
func (p *Provider) OpenVPNConfig(_ models.Connection, _ settings.OpenVPN, _ bool) (lines []string) {
	return nil
}
