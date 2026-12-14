package main

import (
	"log/slog"
	"sort"
	"time"

	"github.com/alecthomas/kong"

	"github.com/xywf221/ttc/internal/config"
	"github.com/xywf221/ttc/internal/logging"
	"github.com/xywf221/ttc/internal/server"
)

type cli struct {
	Config string `arg:"" type:"existingfile" help:"JSON config file"`
}

type fileConfig struct {
	Listen     string            `json:"listen"`
	Users      map[string]string `json:"users"`
	Password   string            `json:"password"`
	Cert       string            `json:"cert"`
	Key        string            `json:"key"`
	ServerName string            `json:"server_name"`
	MaskDomain string            `json:"mask_domain"`
	Fallback   string            `json:"fallback"`
	Timeout    config.Duration   `json:"timeout"`
	LogLevel   string            `json:"log_level"`
	LogFormat  string            `json:"log_format"`
}

func defaultFile() fileConfig {
	return fileConfig{
		Listen:     ":443",
		ServerName: "localhost",
		Timeout:    config.Duration(10 * time.Second),
		LogLevel:   "info",
		LogFormat:  "text",
	}
}

func main() {
	var c cli
	ctx := kong.Parse(&c,
		kong.Name("ttc-server"),
		kong.Description("TTC server. All options live in the JSON config file."),
	)
	ctx.FatalIfErrorf(run(c.Config))
}

func run(path string) error {
	f := defaultFile()
	if err := config.Load(path, &f); err != nil {
		return err
	}

	logger, err := logging.New(f.LogLevel, f.LogFormat)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	names := make([]string, 0, len(f.Users))
	for name := range f.Users {
		names = append(names, name)
	}
	sort.Strings(names)
	users := make([]server.User, 0, len(names))
	for _, name := range names {
		users = append(users, server.User{Name: name, Password: f.Users[name]})
	}

	s, err := server.New(server.Config{
		Listen:     f.Listen,
		Users:      users,
		Password:   f.Password,
		CertFile:   f.Cert,
		KeyFile:    f.Key,
		ServerName: f.ServerName,
		MaskDomain: f.MaskDomain,
		Fallback:   f.Fallback,
		Timeout:    f.Timeout.Std(),
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	count := len(users)
	if count == 0 && f.Password != "" {
		count = 1
	}
	logger.Info("server starting",
		"listen", f.Listen,
		"users", count,
		"mask_domain", f.MaskDomain,
		"fallback", f.Fallback,
	)
	logger.Info("certificate", "sha256", s.Fingerprint())

	return s.ListenAndServe()
}
