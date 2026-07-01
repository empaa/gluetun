package updater

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
)

// ErrTooFewServerCountries indicates too few built servers carry a non-empty Country — the
// signature of a degraded/empty OVPN datacenters response (servers still resolve and get
// wireguard public keys, but the country/city join yields nothing). Gating on it turns a
// would-be silent SERVER_COUNTRIES=0 tunnel-down into a loud update failure that preserves the
// prior good servers.json.
var ErrTooFewServerCountries = errors.New("too few servers with a country")

type serverEntry struct {
	Hostname string
	City     string
	Country  string
	WgPubKey string
	IPs      []netip.Addr
}

// cityFromHostname extracts the city slug from vpnNN.prd.<city>.ovpn.com; "" if no match.
func cityFromHostname(hostname string) string {
	parts := strings.Split(hostname, ".")
	if len(parts) < 5 || parts[len(parts)-2] != "ovpn" || parts[len(parts)-1] != "com" {
		return ""
	}
	return parts[len(parts)-3]
}

func buildServers(entries []serverEntry) (servers []models.Server, err error) {
	servers = make([]models.Server, 0, len(entries))
	for _, e := range entries {
		if e.WgPubKey == "" || len(e.IPs) == 0 {
			continue
		}
		servers = append(servers, models.Server{
			VPN:      vpn.Wireguard,
			Hostname: e.Hostname,
			City:     e.City,
			Country:  e.Country,
			WgPubKey: e.WgPubKey,
			IPs:      e.IPs,
		})
	}
	sort.Sort(models.SortableServers(servers))
	return servers, nil
}

// validateServerCountries fails when fewer than minServers carry a non-empty Country. A healthy
// datacenters response gives (almost) every server a country, so this only trips on a degraded
// upstream (200-but-empty/partial datacenters JSON); without it those country-less servers pass
// every other gate and get written, and SERVER_COUNTRIES then filters to zero servers.
func validateServerCountries(servers []models.Server, minServers int) error {
	withCountry := 0
	for i := range servers {
		if servers[i].Country != "" {
			withCountry++
		}
	}
	if withCountry < minServers {
		return fmt.Errorf("%w: %d of %d servers have a country (datacenters response likely degraded)",
			ErrTooFewServerCountries, withCountry, len(servers))
	}
	return nil
}
