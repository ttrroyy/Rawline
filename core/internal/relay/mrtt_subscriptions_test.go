package relay

import (
	"fmt"
	"strings"
	"testing"
)

func TestMRTTSharedSubscription(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var steps []string
		_, err := saveSubscription("sub", "token", "pin", []string{"a", "b"}, map[string][]string{"a": {"one"}, "b": {"two"}}, "test", "vk", 1, 1, func(node string, m map[string]any) (any, error) {
			op := m["op"].(string)
			steps = append(steps, node+op)
			if op == "save" {
				auth := m["admission"].(map[string]string)
				if auth["token"] != "token" || node == "b" && (auth["endpoint"] != "a" || auth["pin"] != "pin" || m["shared_expiry"] != float64(100)) {
					t.Fatal("admission")
				}
				return map[string]any{"subscriptions": []any{map[string]any{"id": "sub", "expires_at": float64(100)}}}, nil
			}
			if fail && op == "enable" && node == "b" {
				return nil, fmt.Errorf("offline")
			}
			return nil, nil
		})
		expected := "asave bsave aenable benable"
		if fail {
			expected += " bdelete adelete"
		}
		if (err != nil) != fail || strings.Join(steps, " ") != expected {
			t.Fatalf("%v %v", steps, err)
		}
	}
}
