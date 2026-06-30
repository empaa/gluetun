package ovpn

import (
	"math/rand" // match the import used in internal/provider/mullvad/provider.go
	"net/http"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/provider/ovpn/updater"
)

type Provider struct {
	storage    common.Storage
	randSource rand.Source
	common.Fetcher
}

func New(storage common.Storage, randSource rand.Source, client *http.Client,
	updaterWarner common.Warner, parallelResolver common.ParallelResolver,
	cookieFile, publicKey string,
) *Provider {
	return &Provider{
		storage:    storage,
		randSource: randSource,
		Fetcher:    updater.New(client, updaterWarner, parallelResolver, cookieFile, publicKey),
	}
}

func (p *Provider) Name() string {
	return providers.Ovpn
}
