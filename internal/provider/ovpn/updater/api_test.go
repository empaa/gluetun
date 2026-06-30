package updater

import (
	"archive/zip"
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildZip creates an in-memory store (uncompressed) zip from the given name→content map.
func buildZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		fh := &zip.FileHeader{Name: name, Method: zip.Store}
		fw, err := w.CreateHeader(fh)
		require.NoError(t, err)
		_, err = fw.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func Test_parseConfigZip(t *testing.T) {
	t.Parallel()

	malmo, err := os.ReadFile("testdata/malmo_vpn01.conf")
	require.NoError(t, err)
	vienna, err := os.ReadFile("testdata/vienna_vpn44.conf")
	require.NoError(t, err)

	zipBytes := buildZip(t, map[string][]byte{
		"malmo_vpn01.conf":  malmo,
		"vienna_vpn44.conf": vienna,
	})

	peers, err := parseConfigZip(zipBytes)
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
	assert.Equal(t, "r83LIc0Q2F8s3dY9x5y17Yz8wTADJc7giW1t5eSmoXc=", peers[1].wgPubKey)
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
