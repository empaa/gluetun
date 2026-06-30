package updater

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_parseKeys(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("testdata/keys_sample.json")
	require.NoError(t, err)

	peers, err := parseKeys(data)
	require.NoError(t, err)
	require.Len(t, peers, 2)

	// Sort by host for stable assertions.
	if peers[0].host > peers[1].host {
		peers[0], peers[1] = peers[1], peers[0]
	}
	// malmo sorts before vienna alphabetically.
	assert.Equal(t, "vpn01.prd.malmo.ovpn.com", peers[0].host)
	assert.Equal(t, uint16(9929), peers[0].port)
	assert.Equal(t, "e8Lkh1zZYbHmljDMMmvErVpvfRnrB4bWrHCvQmDvUDE=", peers[0].wgPubKey)
	assert.Equal(t, "vpn44.prd.vienna.ovpn.com", peers[1].host)
	assert.Equal(t, uint16(9929), peers[1].port)
	assert.Equal(t, "X/9VAN4UImquYNAAh6WGzMhKPJMF1OSVp2aL2JGoml0=", peers[1].wgPubKey)
}

func Test_parseDatacenters(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("testdata/datacenters_sample.json")
	require.NoError(t, err)

	locs, err := parseDatacenters(data)
	require.NoError(t, err)

	loc, ok := locs["vpn01.prd.malmo.ovpn.com"]
	require.True(t, ok, "expected entry for vpn01.prd.malmo.ovpn.com")
	assert.Equal(t, "Sweden", loc.country)
	assert.Equal(t, "SE", loc.countryCode)
	assert.Equal(t, "Malmö", loc.city)
}
