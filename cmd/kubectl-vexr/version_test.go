package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	vcs := func(rev, modified string) []debug.BuildSetting {
		return []debug.BuildSetting{{Key: "vcs.revision", Value: rev}, {Key: "vcs.modified", Value: modified}}
	}
	tests := []struct {
		name                  string
		version, commit       string
		info                  *debug.BuildInfo
		wantVersion, wantComm string
	}{
		{"ldflags win", "0.1.1", "abc1234", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.4"}}, "0.1.1", "abc1234"},
		{"no build info", "dev", "unknown", nil, "dev", "unknown"},
		{"checkout", "dev", "unknown",
			&debug.BuildInfo{Main: debug.Module{Version: "v0.1.4-0.20261208132200-4fc2248a1b2c+dirty"}, Settings: vcs("4fc2248a1b2c3d4e5f60718293a4b5c6d7e8f901", "true")},
			"dev", "4fc2248a1b2c-dirty"},
		{"checkout clean", "dev", "unknown",
			&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: vcs("4fc2248a1b2c3d4e", "false")},
			"dev", "4fc2248a1b2c"},
		{"go install pseudo-version", "dev", "unknown",
			&debug.BuildInfo{Main: debug.Module{Version: "v0.1.4-0.20261208132200-4fc2248a1b2c"}},
			"v0.1.4-0.20261208132200-4fc2248a1b2c", "4fc2248a1b2c"},
		{"go install tag", "dev", "unknown", &debug.BuildInfo{Main: debug.Module{Version: "v0.2.0"}}, "v0.2.0", "unknown"},
		{"go run", "dev", "unknown", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "dev", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, c := resolveVersion(tt.version, tt.commit, tt.info)
			if v != tt.wantVersion || c != tt.wantComm {
				t.Errorf("got %s (%s), want %s (%s)", v, c, tt.wantVersion, tt.wantComm)
			}
		})
	}
}
