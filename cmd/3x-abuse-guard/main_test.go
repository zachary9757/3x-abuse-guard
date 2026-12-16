package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
)

func TestTestEventCLILeavesStateUntouched(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	statePath := filepath.Join(dir, "state.db")
	if err := os.WriteFile(path, []byte("policy:\n  mode: strict\nstate:\n  path: "+statePath+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	t.Setenv(cfg.Notify.TelegramBotTokenEnv, "")
	t.Setenv(cfg.Panel.TokenEnv, "")
	t.Setenv(cfg.Panel.UsernameEnv, "")
	for i := 0; i < 2; i++ {
		if err := run([]string{"guard", "test-event", "--config", path, "--ip", "198.51.100.4", "--email", "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("created production state")
	}
}
