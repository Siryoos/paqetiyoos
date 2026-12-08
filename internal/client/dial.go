package client

import (
	"context"

	"paqet/internal/tnet"
)

func (c *Client) newStrm(ctx context.Context) (tnet.Strm, error) {
	root := c.root
	if root == nil {
		root = context.Background()
	}
	return c.pool.open(ctx, root)
}
