package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/postfault"
	"github.com/jackc/pgx/v5/pgxpool"
)

const headReaderConfigVersion = "acp.g05-head-reader-config/v1"

var errHeadReaderConfig = errors.New("independent Head reader configuration or connection unavailable")

// This file belongs to the operator trust boundary. It is never sourced from
// a model, AgentD response, evidence bundle or CLI-supplied connection string.
type headReaderConfig struct {
	Schema   string `json:"schema"`
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	Database string `json:"database"`
	User     string `json:"user"`
	Password string `json:"password"`
	ServerCA string `json:"server_ca"`
}

func validHeadReaderHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validHeadReaderName(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func loadHeadReaderConfig(path string) (*pgxpool.Config, error) {
	raw, err := privateSecretInput(path)
	if err != nil || len(raw) > 8192 {
		return nil, errHeadReaderConfig
	}
	var input headReaderConfig
	if !postfault.StrictDecode(raw, &input) || input.Schema != headReaderConfigVersion ||
		!validHeadReaderHost(input.Host) || input.Port == 0 ||
		!validHeadReaderName(input.Database) || !validHeadReaderName(input.User) ||
		len(input.Password) == 0 || len(input.Password) > 4096 || strings.ContainsRune(input.Password, 0) ||
		!filepath.IsAbs(input.ServerCA) {
		return nil, errHeadReaderConfig
	}
	ca, err := privateBoundedInput(input.ServerCA)
	if err != nil {
		return nil, errHeadReaderConfig
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errHeadReaderConfig
	}
	// Parse a fully specified single-host connection only to construct pgx's
	// mandatory internal config. No connection is made during parsing. Install
	// explicit verification roots and TLS below, before returning the config.
	uri := url.URL{
		Scheme:   "postgresql",
		User:     url.UserPassword(input.User, input.Password),
		Host:     net.JoinHostPort(input.Host, strconv.Itoa(int(input.Port))),
		Path:     "/" + input.Database,
		RawQuery: "sslmode=disable&connect_timeout=5",
	}
	cfg, err := pgxpool.ParseConfig(uri.String())
	if err != nil || cfg.ConnConfig.Host != input.Host || cfg.ConnConfig.Port != input.Port ||
		cfg.ConnConfig.Database != input.Database || cfg.ConnConfig.User != input.User ||
		cfg.ConnConfig.Password != input.Password || len(cfg.ConnConfig.Fallbacks) != 0 {
		return nil, errHeadReaderConfig
	}
	cfg.ConnConfig.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: input.Host,
	}
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.ConnConfig.RuntimeParams = map[string]string{"search_path": "pg_catalog,public"}
	cfg.MaxConns = 1
	cfg.MinConns = 0
	return cfg, nil
}

func openHeadReaderPool(ctx context.Context, config *pgxpool.Config) (*pgxpool.Pool, error) {
	if config == nil || config.ConnConfig == nil || config.ConnConfig.TLSConfig == nil ||
		config.ConnConfig.TLSConfig.InsecureSkipVerify || config.ConnConfig.TLSConfig.RootCAs == nil ||
		config.ConnConfig.TLSConfig.ServerName != config.ConnConfig.Host ||
		config.ConnConfig.TLSConfig.MinVersion < tls.VersionTLS13 || len(config.ConnConfig.Fallbacks) != 0 {
		return nil, errHeadReaderConfig
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errHeadReaderConfig
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errHeadReaderConfig
	}
	return pool, nil
}
