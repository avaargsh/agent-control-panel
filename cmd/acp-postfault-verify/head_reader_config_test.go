package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPostfaultCLIIndependentReaderConfig(t *testing.T) {
	root := t.TempDir()
	caPath := filepath.Join(root, "acceptance-ca.pem")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-only-acceptance-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "reader.json")
	input := headReaderConfig{
		Schema: headReaderConfigVersion, Host: "acceptance.test", Port: 5433,
		Database: "g05_acceptance", User: "acceptance_reader",
		Password: "TEST-ONLY-SECRET", ServerCA: caPath,
	}
	write := func(v headReaderConfig, mode os.FileMode) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadHeadReaderConfig(""); !errors.Is(err, errHeadReaderConfig) {
		t.Fatal("missing reader configuration not denied")
	}
	write(input, 0600)
	cfg, err := loadHeadReaderConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	conn := cfg.ConnConfig
	if conn.Host != input.Host || conn.Port != input.Port || conn.Database != input.Database ||
		conn.User != input.User || conn.Password != input.Password ||
		conn.TLSConfig == nil || conn.TLSConfig.InsecureSkipVerify ||
		conn.TLSConfig.ServerName != input.Host || conn.TLSConfig.RootCAs == nil ||
		conn.TLSConfig.MinVersion != tls.VersionTLS13 || len(conn.Fallbacks) != 0 {
		t.Fatal("independent database transport is not pinned")
	}
	conn.TLSConfig = nil
	if pool, err := openHeadReaderPool(context.Background(), cfg); pool != nil || !errors.Is(err, errHeadReaderConfig) {
		t.Fatal("plaintext connection allowed")
	}
	for _, tc := range []struct {
		name string
		edit func(*headReaderConfig)
	}{
		{"foreign_schema", func(c *headReaderConfig) { c.Schema = "unknown" }},
		{"multiple_hosts", func(c *headReaderConfig) { c.Host = "acceptance.test,other.test" }},
		{"unix_socket", func(c *headReaderConfig) { c.Host = "/tmp" }},
		{"missing_port", func(c *headReaderConfig) { c.Port = 0 }},
		{"missing_password", func(c *headReaderConfig) { c.Password = "" }},
		{"missing_ca", func(c *headReaderConfig) { c.ServerCA = filepath.Join(root, "missing.pem") }},
		{"relative_ca", func(c *headReaderConfig) { c.ServerCA = "ca.pem" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := input
			tc.edit(&changed)
			write(changed, 0600)
			if _, err := loadHeadReaderConfig(path); !errors.Is(err, errHeadReaderConfig) ||
				strings.Contains(err.Error(), input.Password) {
				t.Fatal("invalid or secret-bearing reader configuration accepted")
			}
		})
	}
	write(input, 0644)
	if _, err := loadHeadReaderConfig(path); !errors.Is(err, errHeadReaderConfig) {
		t.Fatal("public credential file accepted")
	}
	write(input, 0600)
	link := filepath.Join(root, "linked.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadHeadReaderConfig(link); !errors.Is(err, errHeadReaderConfig) {
		t.Fatal("credential symlink accepted")
	}
	t.Log("ACP_G05_CLI_HEAD_READER_CONFIG_PASS: pinned TLS13 and CA, missing insecure or unsafe configuration denied")
}
