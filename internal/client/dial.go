package client

import (
	"context"

	"paqet/internal/tnet"
)

func (c *Client) newStrm(ctx context.Context) (tnet.Strm, error) {
	return c.pool.open(ctx)
}
