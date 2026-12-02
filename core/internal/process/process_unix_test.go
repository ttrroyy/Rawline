//go:build unix

package process

import (
	"slices"
	"testing"
)

func TestDarwinExecGroupsPreservePrimary(t *testing.T) {
	groups := make([]uint32, 24)
	for i := range groups {
		groups[i] = uint32(200 + i)
	}
	primary := groups[len(groups)-1]
	got := darwinExecGroups(groups, primary)
	if len(got) != 16 || !slices.Contains(got, primary) || groups[15] != 215 {
		t.Fatalf("invalid macOS supplementary groups: %v", got)
	}
}
