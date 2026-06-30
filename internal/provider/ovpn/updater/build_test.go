package updater

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_cityFromHostname(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "newyork", cityFromHostname("vpn71.prd.newyork.ovpn.com"))
	assert.Equal(t, "sundsvall", cityFromHostname("vpn84.prd.sundsvall.ovpn.com"))
	assert.Equal(t, "", cityFromHostname("garbage"))
}

func Test_buildServers(t *testing.T) {
	t.Parallel()
	entries := []serverEntry{{
		Hostname: "vpn84.prd.sundsvall.ovpn.com",
		City:     "Sundsvall",
		Country:  "Sweden",
		WgPubKey: "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MDEyMzQ1Ng==",
		IPs:      []netip.Addr{netip.MustParseAddr("1.2.3.4")},
	}}
	servers, err := buildServers(entries)
	require.NoError(t, err)
	require.Len(t, servers, 1)
	s := servers[0]
	assert.Equal(t, vpn.Wireguard, s.VPN)
	assert.Equal(t, "vpn84.prd.sundsvall.ovpn.com", s.Hostname)
	assert.Equal(t, "Sweden", s.Country)
	assert.Equal(t, "Sundsvall", s.City)
	assert.Equal(t, "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MDEyMzQ1Ng==", s.WgPubKey)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("1.2.3.4")}, s.IPs)
	assert.False(t, s.TCP)
	assert.False(t, s.UDP)
}
