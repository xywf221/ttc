package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alecthomas/kong"

	"github.com/xywf221/ttc/internal/client"
	"github.com/xywf221/ttc/internal/config"
	"github.com/xywf221/ttc/internal/logging"
)

type cli struct {
	Config string `arg:"" type:"existingfile" help:"JSON config file"`
}

type fileConfig struct {
	Listen         string          `json:"listen"`
	Server         string          `json:"server"`
	User           string          `json:"user"`
	Password       string          `json:"password"`
	Mode           string          `json:"mode"`
	TLSMode        string          `json:"tls_mode"`
	MaskDomain     string          `json:"mask_domain"`
	ServerName     string          `json:"server_name"`
	Pin            string          `json:"pin"`
	Insecure       bool            `json:"insecure"`
	Timeout        config.Duration `json:"timeout"`
	SniffPorts     string          `json:"sniff_ports"`
	SniffTimeout   config.Duration `json:"sniff_timeout"`
	SniffCacheSize int             `json:"sniff_cache_size"`
	SniffCacheTTL  config.Duration `json:"sniff_cache_ttl"`
	LogLevel       string          `json:"log_level"`
	LogFormat      string          `json:"log_format"`
}

func defaultFile() fileConfig {
	return fileConfig{
		Listen:         "127.0.0.1:1080",
		User:           "default",
		Mode:           "auto",
		TLSMode:        "sni",
		Timeout:        config.Duration(10 * time.Second),
		SniffPorts:     "common",
		SniffTimeout:   config.Duration(500 * time.Millisecond),
		SniffCacheSize: 1024,
		SniffCacheTTL:  config.Duration(10 * time.Minute),
		LogLevel:       "info",
		LogFormat:      "text",
	}
}

func main() {
	var c cli
	ctx := kong.Parse(&c,
		kong.Name("ttc-client"),
		kong.Description("TTC local proxy. All options live in the JSON config file."),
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

	if (f.Mode == "auto" || f.Mode == "sni") && f.TLSMode == "sni" && f.MaskDomain == "" {
		logger.Warn("mask_domain is empty; using obfs instead of sni")
		f.TLSMode = "obfs"
	}
	if f.Listen == "" {
		return errors.New("ttc-client: listen address is required")
	}

	p, err := client.New(client.Config{
		Server:         f.Server,
		User:           f.User,
		Password:       f.Password,
		Mode:           f.Mode,
		TLSMode:        f.TLSMode,
		MaskDomain:     f.MaskDomain,
		ServerName:     f.ServerName,
		PinSHA256:      f.Pin,
		Insecure:       f.Insecure,
		Timeout:        f.Timeout.Std(),
		SniffPorts:     f.SniffPorts,
		SniffTimeout:   f.SniffTimeout.Std(),
		SniffCacheSize: f.SniffCacheSize,
		SniffCacheTTL:  f.SniffCacheTTL.Std(),
		Logger:         logger,
	})
	if err != nil {
		return err
	}

	logger.Info("client starting",
		"listen", f.Listen,
		"server", f.Server,
		"user", f.User,
		"mode", f.Mode,
		"tls_mode", f.TLSMode,
	)

	l, err := net.Listen("tcp", f.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	logger.Info("listening", "addr", l.Addr().String(), "protocols", "socks5,http")
	go func() {
		if err := p.Serve(l); err != nil {
			logger.Error("listener stopped", "err", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	logger.Info("shutting down")
	return nil
}
