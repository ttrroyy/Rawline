package probe

import (
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestIsolateTestBox(t *testing.T) {
	config := func() *option.Options {
		return &option.Options{Experimental: &option.ExperimentalOptions{
			ClashAPI:  &option.ClashAPIOptions{ExternalController: "127.0.0.1:9090", DefaultMode: "Rule"},
			CacheFile: &option.CacheFileOptions{Enabled: true},
		}}
	}
	first, second, beside := config(), config(), config()
	release := IsolateTestBox(first, false)
	IsolateTestBox(second, false)()
	IsolateTestBox(beside, true)()
	if first.Experimental.ClashAPI.ExternalController != "" || first.Experimental.ClashAPI.DefaultMode != "Rule" {
		t.Error("the API keeps its mode, not its port")
	}
	if first.Experimental.CacheFile == nil || second.Experimental.CacheFile != nil || beside.Experimental.CacheFile != nil {
		t.Error("only one test box, and none beside a running one, opens the cache file")
	}
	release()
	next := config()
	defer IsolateTestBox(next, false)()
	if next.Experimental.CacheFile == nil {
		t.Error("a closed test box frees the cache file")
	}
}
