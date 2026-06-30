package updater

import (
	"net/http"

	"github.com/qdm12/gluetun/internal/provider/common"
)

type Updater struct {
	client           *http.Client
	parallelResolver common.ParallelResolver
	warner           common.Warner
	cookieFile       string
	publicKey        string
}

func New(client *http.Client, warner common.Warner, parallelResolver common.ParallelResolver,
	cookieFile, publicKey string,
) *Updater {
	return &Updater{
		client:           client,
		parallelResolver: parallelResolver,
		warner:           warner,
		cookieFile:       cookieFile,
		publicKey:        publicKey,
	}
}
