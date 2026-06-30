package settings

// Note: The brief showed p.validate(vpn.Wireguard, false) with two args, but the real
// v3.41.1 Provider.validate takes (vpnType, FilterChoicesGetter, Warner). This test uses
// the correct three-arg signature with a minimal inline stub for FilterChoicesGetter.

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/require"
)

type nopFilterChoicesGetter struct{}

func (nopFilterChoicesGetter) GetFilterChoices(_ string) models.FilterChoices {
	return models.FilterChoices{}
}

func Test_Provider_ovpn_wireguard_valid(t *testing.T) {
	t.Parallel()
	p := Provider{Name: providers.Ovpn}
	p.setDefaults()                       // initialises all nil bool-pointers, sets default VPN type
	p.ServerSelection.VPN = vpn.Wireguard // override to the type under test
	err := p.validate(vpn.Wireguard, nopFilterChoicesGetter{}, nil)
	require.NoError(t, err)
}
