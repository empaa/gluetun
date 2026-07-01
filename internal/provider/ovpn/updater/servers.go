package updater

import (
	"context"
	"fmt"
	"time"

	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/updater/resolver"
)

func parallelResolverSettings(hosts []string) resolver.ParallelSettings {
	const (
		maxFailRatio    = 0.1
		maxDuration     = 20 * time.Second
		betweenDuration = time.Second
		maxNoNew        = 2
		maxFails        = 2
	)
	return resolver.ParallelSettings{
		Hosts:        hosts,
		MaxFailRatio: maxFailRatio,
		Repeat: resolver.RepeatSettings{
			MaxDuration:     maxDuration,
			BetweenDuration: betweenDuration,
			MaxNoNew:        maxNoNew,
			MaxFails:        maxFails,
			SortIPs:         true,
		},
	}
}

func (u *Updater) FetchServers(ctx context.Context, minServers int) (
	servers []models.Server, err error,
) {
	if u.cookieFile == "" {
		return nil, fmt.Errorf("%w: ovpn cookie file empty", common.ErrCredentialsMissing)
	}
	if u.publicKey == "" {
		return nil, fmt.Errorf("%w: ovpn public key empty", common.ErrCredentialsMissing)
	}
	c, err := newAPIClient(u.client, u.cookieFile)
	if err != nil {
		return nil, fmt.Errorf("api client: %w", err)
	}
	if err := c.prime(ctx); err != nil {
		return nil, fmt.Errorf("priming session: %w", err)
	}
	locs, err := c.fetchDatacenters(ctx)
	if err != nil {
		return nil, fmt.Errorf("datacenters: %w", err)
	}
	jsonBytes, err := c.fetchConfigJSON(ctx, u.publicKey)
	if err != nil {
		return nil, fmt.Errorf("generating configs: %w", err)
	}
	peers, err := parseKeys(jsonBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing configs: %w", err)
	}

	hosts := make([]string, len(peers))
	for i, p := range peers {
		hosts[i] = p.host
	}
	resolveSettings := parallelResolverSettings(hosts)
	hostToIPs, warnings, err := u.parallelResolver.Resolve(ctx, resolveSettings)
	for _, w := range warnings {
		u.warner.Warn(w)
	}
	if err != nil {
		return nil, fmt.Errorf("resolving hosts: %w", err)
	}

	entries := make([]serverEntry, 0, len(peers))
	for _, p := range peers {
		loc := locs[p.host]
		entries = append(entries, serverEntry{
			Hostname: p.host,
			City:     loc.city,
			Country:  loc.country,
			WgPubKey: p.wgPubKey,
			IPs:      hostToIPs[p.host],
		})
	}

	// Fix 3: minServers gate runs after buildServers, which drops zero-IP entries.
	servers, err = buildServers(entries)
	if err != nil {
		return nil, fmt.Errorf("building servers: %w", err)
	}
	if len(servers) < minServers {
		return nil, fmt.Errorf("%w: %d < %d", common.ErrNotEnoughServers, len(servers), minServers)
	}
	// Country-validation gate: a degraded datacenters response yields servers that resolve and
	// carry pubkeys but no country, which would otherwise pass every gate above and get written,
	// making SERVER_COUNTRIES match zero servers (silent tunnel-down). Fail loudly instead so
	// gluetun keeps the prior good servers.json.
	if err = validateServerCountries(servers, minServers); err != nil {
		return nil, err
	}
	return servers, nil
}
