package mobile

import (
	"context"
	"path/filepath"

	"RawlineCore/internal/dpi"
)

// Dpi serves the screens of the DPI bypass: a request and an answer in JSON, described in internal/dpi/api.go.
// "update" goes to the network, the rest only reads.
func Dpi(request string) string {
	return dpi.Call(context.Background(), filepath.Join(sWorkingPath, dpi.Folder), request)
}
