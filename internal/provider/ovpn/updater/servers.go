package updater

import (
	"context"
	"fmt"

	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/common"
)

func (u *Updater) FetchServers(ctx context.Context, minServers int) (
	servers []models.Server, err error,
) {
	return nil, fmt.Errorf("%w: ovpn updater not yet implemented", common.ErrNotEnoughServers)
}
