// Command acp-devctl initializes and probes the isolated Compose development stack.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

var devPassword = regexp.MustCompile(`^[a-f0-9]{64}$`)

func migrate(ctx context.Context, address, secretFile string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" || secretFile == "" {
		return errors.New("development database address and password file required")
	}
	file, err := os.Open(secretFile)
	if err != nil {
		return errors.New("development database password file unavailable")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 66))
	password := strings.TrimSuffix(string(raw), "\n")
	if err != nil || !devPassword.MatchString(password) {
		return errors.New("invalid development database password file; run deploy/dev/init.sh")
	}
	dsn := url.URL{Scheme: "postgres", User: url.UserPassword("acp_dev", password), Host: address, Path: "/acp_dev", RawQuery: "sslmode=disable"}
	config, err := pgxpool.ParseConfig(dsn.String())
	if err != nil {
		return errors.New("invalid development database configuration")
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return errors.New("development database unavailable")
	}
	defer pool.Close()
	return runpg.Migrate(ctx, pool)
}

func probe(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8080/readyz", nil)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16))
	if err != nil || resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ready" {
		return errors.New("operations service is not ready")
	}
	return nil
}

const usage = "usage: acp-devctl help | version [--json] | migrate | probe | accept PREPARED_GOAL BEARER_FILE | reconcile PREPARED_GOAL BEARER_FILE | admit-sre|accept-sre|reconcile-sre|start-sre|status-sre SRE_MANIFEST BEARER_FILE"

const help = `acp-devctl: ACP local development operator (no default dispatch)

Commands:
  help                            Show this help without credentials.
  version [--json]                Report build and source identity.
  migrate                         Initialize the isolated development database.
  probe                           Check the local Operations process.
  accept PREPARED_GOAL BEARER_FILE     Explicit authorized Goal acceptance.
  reconcile PREPARED_GOAL BEARER_FILE  Inspect an uncertain Goal outcome.
  admit-sre SRE_MANIFEST BEARER_FILE    Explicit local SRE admission.
  accept-sre SRE_MANIFEST BEARER_FILE   Explicit local SRE acceptance.
  reconcile-sre SRE_MANIFEST BEARER_FILE  Inspect an uncertain SRE acceptance.
  start-sre SRE_MANIFEST BEARER_FILE    Explicit start with separate start scope.
  status-sre SRE_MANIFEST BEARER_FILE   Read the authorized Run and known result.

UNKNOWN is not retry permission. Acceptance commands require independently
configured OAuth/catalog and Runtime mTLS. This CLI grants no credentials,
protected effects or production authorization.
`

type versionReport struct {
	SchemaVersion string `json:"schema_version"`
	Project       string `json:"project"`
	Command       string `json:"command"`
	Version       string `json:"version"`
	SourceSHA     string `json:"source_sha"`
	Modified      *bool  `json:"modified"`
	GoVersion     string `json:"go_version"`
}

var revisionSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

func versionInfo(info *debug.BuildInfo) versionReport {
	v := versionReport{SchemaVersion: "1.0", Project: "acp", Command: "acp-devctl", Version: "devel", SourceSHA: "unknown", GoVersion: "unknown"}
	if info == nil {
		return v
	}
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		v.Version = info.Main.Version
	}
	if info.GoVersion != "" {
		v.GoVersion = info.GoVersion
	}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			if revisionSHA.MatchString(setting.Value) {
				v.SourceSHA = setting.Value
			}
		case "vcs.modified":
			if setting.Value == "true" || setting.Value == "false" {
				modified := setting.Value == "true"
				v.Modified = &modified
			}
		}
	}
	return v
}

func run(args []string) error { return runWithOutput(args, os.Stdout) }

func runWithOutput(args []string, out io.Writer) error {
	if len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help" || args[0] == "-help") {
		_, err := fmt.Fprint(out, help)
		return err
	}
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		if len(args) != 1 && !(len(args) == 2 && args[0] == "version" && args[1] == "--json") {
			return errors.New(usage)
		}
		info, _ := debug.ReadBuildInfo()
		version := versionInfo(info)
		if len(args) == 2 {
			return json.NewEncoder(out).Encode(version)
		}
		modified := "unknown"
		if version.Modified != nil {
			modified = fmt.Sprint(*version.Modified)
		}
		_, err := fmt.Fprintf(out, "acp-devctl %s source=%s modified=%s go=%s\n", version.Version, version.SourceSHA, modified, version.GoVersion)
		return err
	}
	if len(args) > 0 && isAcceptanceCommand(args[0]) {
		return runAcceptance(args, os.Getenv, out)
	}
	if len(args) != 1 {
		return errors.New(usage)
	}
	switch args[0] {
	case "migrate":
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		return migrate(ctx, os.Getenv("ACP_DEV_PG_ADDRESS"), os.Getenv("ACP_DEV_PG_PASSWORD_FILE"))
	case "probe":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return probe(ctx)
	default:
		return errors.New(usage)
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "acp-devctl:", err)
		os.Exit(1)
	}
}
