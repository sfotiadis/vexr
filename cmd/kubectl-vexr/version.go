package main

import (
	"runtime/debug"
	"strings"
)

// Set at build time via -ldflags "-X main.version=… -X main.commit=…" (release builds, make build).
var (
	version = "dev"
	commit  = "unknown"
)

func init() {
	info, _ := debug.ReadBuildInfo()
	version, commit = resolveVersion(version, commit, info)
}

// resolveVersion fills in what -ldflags did not set from the build information Go embeds:
//   - built in a checkout (go build, go install .): the revision, with "-dirty" for local changes.
//     The module version Go derives there comes from the nearest v… tag, which is the controller's,
//     so the version stays "dev".
//   - go install …/cmd/kubectl-vexr@<ref>: the module version, a pseudo-version for a plugin tag
//     or a branch (e.g. v0.1.4-0.20261208132200-4fc2248a1b2c), whose last part is the commit.
func resolveVersion(version, commit string, info *debug.BuildInfo) (v, c string) {
	if version != "dev" || info == nil {
		return version, commit
	}
	var revision string
	dirty := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if revision != "" {
		if len(revision) > 12 {
			revision = revision[:12]
		}
		if dirty {
			revision += "-dirty"
		}
		return version, revision
	}
	if mv := info.Main.Version; mv != "" && mv != "(devel)" {
		if i := strings.LastIndexByte(mv, '-'); i >= 0 && isHex(mv[i+1:]) && len(mv)-i-1 == 12 {
			commit = mv[i+1:]
		}
		return mv, commit
	}
	return version, commit
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return s != ""
}
