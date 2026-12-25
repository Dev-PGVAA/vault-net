package cages

import (
	"reflect"
	"testing"

	"vaultnet/internal/types"
)

func TestHarnessMappingAndBlankSandbox(t *testing.T) {
	cases := []struct {
		name string
		cage types.AGYCageConfig
		want []string
	}{
		{
			name: "legacy empty program defaults to agy",
			cage: types.AGYCageConfig{RuntimeMode: types.CageModeContainer},
			want: []string{"agy"},
		},
		{
			name: "claude template auto-includes claude",
			cage: types.AGYCageConfig{Program: "claude", RuntimeMode: types.CageModeContainer},
			want: []string{"claude"},
		},
		{
			name: "empty sandbox installs nothing by default",
			cage: types.AGYCageConfig{Program: "/bin/bash", RuntimeMode: types.CageModeContainer},
			want: nil,
		},
		{
			name: "empty sandbox installs only user-picked tools",
			cage: types.AGYCageConfig{
				Program:             "/bin/bash",
				PreinstallHarnesses: []string{"claude", "codex", "claude", "unknown"},
				RuntimeMode:         types.CageModeContainer,
			},
			want: []string{"claude", "codex"},
		},
		{
			name: "custom binary does not force agy",
			cage: types.AGYCageConfig{Program: "/usr/local/bin/my-tool", RuntimeMode: types.CageModeContainer},
			want: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RequiredContainerHarnesses(tc.cage)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("RequiredContainerHarnesses(%+v) = %v, want %v", tc.cage, got, tc.want)
			}
		})
	}

	if !IsBlankShellProgram("/bin/bash") || !IsBlankShellProgram("zsh") || IsBlankShellProgram("agy") {
		t.Fatal("IsBlankShellProgram classification mismatch")
	}
}
