package probe

import (
	"cmp"
	"sync"

	"github.com/sagernet/sing-box/option"
)

// The cache files test boxes have open. A second box on one file waits ten seconds for it and then fails to start.
var testCacheFiles sync.Map

// IsolateTestBox takes out of a profile's own full config what the running box or another test box can already hold: the
// API's port and the cache file. release frees the cache file again, once the box is closed.
func IsolateTestBox(options *option.Options, boxRunning bool) (release func()) {
	release = func() {}
	experimental := options.Experimental
	if experimental == nil {
		return release
	}
	// The API stays without its address: the core takes the Clash mode from it.
	if experimental.ClashAPI != nil {
		experimental.ClashAPI.ExternalController = ""
	}
	if experimental.V2RayAPI != nil {
		experimental.V2RayAPI.Listen = ""
	}
	if experimental.CacheFile == nil || !experimental.CacheFile.Enabled {
		return release
	}
	if !boxRunning {
		path := cmp.Or(experimental.CacheFile.Path, "cache.db")
		if _, open := testCacheFiles.LoadOrStore(path, true); !open {
			return func() { testCacheFiles.Delete(path) }
		}
	}
	experimental.CacheFile = nil
	return release
}
