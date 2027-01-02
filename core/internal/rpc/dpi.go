package rpc

import (
	"context"

	"RawlineCore/gen"
	"RawlineCore/internal/dpi"
	"RawlineCore/internal/invoker"
)

// Dpi writes only into the client's own folder, so it works with that user's rights.
func (s *server) Dpi(ctx context.Context, in *gen.DpiRequest) (*gen.DpiResponse, error) {
	var answer string
	if err := invoker.Do(func() error {
		answer = dpi.Call(ctx, dpi.Folder, in.GetJson())
		return nil
	}); err != nil {
		return nil, err
	}
	return &gen.DpiResponse{Json: To(answer)}, nil
}
