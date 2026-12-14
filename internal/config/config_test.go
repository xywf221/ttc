package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDuration(t *testing.T) {
	var v struct {
		Timeout Duration `json:"timeout"`
	}
	if err := json.Unmarshal([]byte(`{"timeout":"5s"}`), &v); err != nil {
		t.Fatal(err)
	}
	if v.Timeout.Std() != 5*time.Second {
		t.Fatalf("timeout = %v", v.Timeout.Std())
	}
	if err := json.Unmarshal([]byte(`{"timeout":5}`), &v); err == nil {
		t.Fatal("numeric duration accepted")
	}
	if err := json.Unmarshal([]byte(`{"timeout":"soon"}`), &v); err == nil {
		t.Fatal("invalid duration accepted")
	}
}

func TestLoadStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"server":"x","typo":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var v struct {
		Server string `json:"server"`
	}
	if err := Load(path, &v); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestLoadTrailingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"server":"x"} {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var v struct {
		Server string `json:"server"`
	}
	if err := Load(path, &v); err == nil {
		t.Fatal("trailing data accepted")
	}
}
