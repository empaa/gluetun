package updater

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
)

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
