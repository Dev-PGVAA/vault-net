package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"vaultnet/internal/cages"
	"vaultnet/internal/store"
	"vaultnet/internal/types"
)

func runLegacyCage(args []string) {
	switch {
	case len(args) >= 2 && args[0] == "--cage":
		runCage(append([]string{"--cage", args[1], "--"}, args[2:]...))
	case len(args) >= 1 && strings.HasPrefix(args[0], "--cage="):
		runCage(append([]string{args[0], "--"}, args[1:]...))
	default:
		runCage(nil)
	}
}

func runCage(args []string) {
	flags := flag.NewFlagSet("cage-run", flag.ExitOnError)
	id := flags.String("cage", "", "configured cage ID")
	dataDir := flags.String("data-dir", "", "VaultNet data directory")
	login := flags.Bool("login", false, "run cage login")
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if *id == "" {
		fmt.Fprintln(os.Stderr, "Usage: vaultnet cage-run --cage <id> -- [--login] [args...]")
		os.Exit(2)
	}

	extra := flags.Args()
	if len(extra) > 0 && extra[0] == "--login" {
		*login = true
		extra = extra[1:]
	}
	if err := execCage(*dataDir, *id, *login, extra); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execCage(dataDir, id string, login bool, extra []string) error {
	if dataDir == "" {
		var err error
		dataDir, err = store.DefaultDataDir()
		if err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, "state.json"))
	if err != nil {
		return fmt.Errorf("read VaultNet configuration: %w", err)
	}
	var state types.AppState
	if err := json.Unmarshal(raw, &state); err != nil {
		return fmt.Errorf("decode VaultNet configuration: %w", err)
	}
	for _, cage := range state.Cages {
		if cage.ID != id {
			continue
		}
		for _, vault := range state.Vaults {
			if vault.ID == cage.VaultID {
				cmd, err := cages.NewManager(dataDir).Command(context.Background(), cage, vault, login,
					isTerminal(os.Stdin) && isTerminal(os.Stdout), extra)
				if err != nil {
					return err
				}
				if cmd.Err != nil {
					return cmd.Err
				}
				if cmd.Env == nil {
					cmd.Env = os.Environ()
				}
				return syscall.Exec(cmd.Path, cmd.Args, cmd.Env)
			}
		}
		return fmt.Errorf("linked Safebox %q for cage %q not found", cage.VaultID, id)
	}
	return fmt.Errorf("cage %q not found", id)
}
