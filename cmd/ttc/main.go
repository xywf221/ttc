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
	"github.com/xywf221/ttc/internal/server"
)

type cli struct {
	Client clientCmd `cmd:"" help:"Run the local SOCKS5/HTTP proxy client"`
	Server serverCmd `cmd:"" help:"Run the remote TTC relay server"`
}

type clientCmd struct {
	Config string `arg:"" type:"existingfile" help:"JSON config file (client)"`
}

func (c *clientCmd) Run() error { return runClient(c.Config) }

type serverCmd struct {
	Config string `arg:"" type:"existingfile" help:"JSON config file (server)"`
}

func (s *serverCmd) Run() error { return runServer(s.Config) }

func main() {
	ctx := kong.Parse(&cli{},
		kong.Name("ttc"),
		kong.Description("TTC proxy: TLS transport camouflage. All options live in the JSON config file."),
	)
	ctx.FatalIfErrorf(ctx.Run())
}

// ---- client ----

type clientFileConfig struct {
	Listen         string          `json:"listen"`
	Server         string          `json:"server"`
	Password       string          `json:"password"`
	Mode           string          `json:"mode"`
	TLSMode        string          `json:"tls_mode"`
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

func defaultClientFile() clientFileConfig {
	return clientFileConfig{
		Listen:         "127.0.0.1:1080",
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

func runClient(path string) error {
	f := defaultClientFile()
	if err := config.Load(path, &f); err != nil {
		return err
	}

	logger, err := logging.New(f.LogLevel, f.LogFormat)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	if (f.Mode == "auto" || f.Mode == "sni") && f.TLSMode == "sni" && f.ServerName == "" {
		logger.Warn("server_name is empty; using obfs instead of sni")
		f.TLSMode = "obfs"
	}
	if f.Listen == "" {
		return errors.New("ttc client: listen address is required")
	}

	p, err := client.New(client.Config{
		Server:         f.Server,
		Password:       f.Password,
		Mode:           f.Mode,
		TLSMode:        f.TLSMode,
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

// ---- server ----

type serverFileConfig struct {
	Listen     string          `json:"listen"`
	Password   string          `json:"password"`
	Cert       string          `json:"cert"`
	Key        string          `json:"key"`
	ServerName string          `json:"server_name"`
	Fallback   string          `json:"fallback"`
	Timeout    config.Duration `json:"timeout"`
	LogLevel   string          `json:"log_level"`
	LogFormat  string          `json:"log_format"`
}

func defaultServerFile() serverFileConfig {
	return serverFileConfig{
		Listen:     ":443",
		ServerName: "localhost",
		Timeout:    config.Duration(10 * time.Second),
		LogLevel:   "info",
		LogFormat:  "text",
	}
}

func runServer(path string) error {
	f := defaultServerFile()
	if err := config.Load(path, &f); err != nil {
		return err
	}

	logger, err := logging.New(f.LogLevel, f.LogFormat)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	s, err := server.New(server.Config{
		Listen:     f.Listen,
		Password:   f.Password,
		CertFile:   f.Cert,
		KeyFile:    f.Key,
		ServerName: f.ServerName,
		Fallback:   f.Fallback,
		Timeout:    f.Timeout.Std(),
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	logger.Info("server starting",
		"listen", f.Listen,
		"server_name", f.ServerName,
		"fallback", f.Fallback,
	)
	logger.Info("certificate", "sha256", s.Fingerprint())

	return s.ListenAndServe()
}
