package runtimeinspect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestLocalAuthorizedAcceptanceProcess exercises the actual local devctl
// executable with a disposable issuer, two fresh loopback databases, real
// Runtime API and mTLS; the fixture inserts an admitted synthetic Issue
// record, not a live public source or a completed business Run.
func TestLocalAuthorizedAcceptanceProcess(t *testing.T) {
	if os.Getenv("ACP_LOCAL_ACCEPT_E2E") != "1" {
		t.Skip("requires explicitly provisioned local Keycloak, PostgreSQL and exact binaries")
	}
	require := func(k string) string {
		t.Helper()
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("missing local acceptance fixture %s", k)
		}
		return v
	}
	acpDSN, runtimeDSN := require("ACP_LOCAL_ACCEPT_DB"), require("ACP_LOCAL_RUNTIME_DB")
	acpURL, err := url.Parse(acpDSN)
	if err != nil || acpURL.Hostname() != "127.0.0.1" || acpURL.Path != "/acp_dev" || acpURL.User.Username() != "acp_dev" {
		t.Fatal("requires disposable acp_dev loopback database")
	}
	rtURL, err := url.Parse(runtimeDSN)
	if err != nil || rtURL.Hostname() != "127.0.0.1" || rtURL.Path != "/runtime_dev" || rtURL.Host == "" {
		t.Fatal("requires separate disposable runtime_dev loopback database")
	}
	reference := os.Getenv("ACP_LOCAL_REFERENCE_E2E") == "1"
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	requireEmptyIssueRecoveryDatabase(t, ctx, acpDSN, "acp_dev")
	requireEmptyIssueRecoveryDatabase(t, ctx, runtimeDSN, "runtime_dev")
	pool, err := pgxpool.New(ctx, acpDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := runpg.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	repo := runpg.New(pool)
	issuer := require("ACP_REAL_IDP_ISSUER")
	if !strings.HasPrefix(issuer, "https://127.0.0.1:") || !strings.HasSuffix(issuer, "/realms/acp-ci") {
		t.Fatal("requires disposable numeric loopback issuer")
	}
	caPath := require("ACP_REAL_IDP_CA")
	caBytes, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	idpRoots := x509.NewCertPool()
	if !idpRoots.AppendCertsFromPEM(caBytes) {
		t.Fatal("invalid disposable issuer CA")
	}
	idpHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: idpRoots, MinVersion: tls.VersionTLS12,
	}}, Timeout: 10 * time.Second}
	defer idpHTTP.CloseIdleConnections()
	auth, err := admission.NewIntrospector(admission.IntrospectionConfig{
		Endpoint: issuer + "/protocol/openid-connect/token/introspect", Issuer: issuer,
		Audience: "acp-control-plane", ClientID: "acp-control-plane",
		ClientSecret: require("ACP_REAL_IDP_SECRET"), HTTPClient: idpHTTP,
	})
	if err != nil {
		t.Fatal(err)
	}
	mint := func(scope string) string {
		t.Helper()
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			issuer+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("acp-ci-runner", require("ACP_REAL_RUNNER_SECRET"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := idpHTTP.Do(req)
		if err != nil {
			t.Fatal("disposable issuer unavailable")
		}
		defer resp.Body.Close()
		var reply struct {
			AccessToken string `json:"access_token"`
		}
		if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&reply) != nil || reply.AccessToken == "" {
			t.Fatalf("disposable issuer mint refused HTTP %d", resp.StatusCode)
		}
		return reply.AccessToken
	}
	createToken := mint(admission.RunIntentCreateScope)
	id, err := auth.Authenticate(ctx, createToken)
	if err != nil {
		t.Fatal("real create-scope OAuth token rejected")
	}
	execSQL := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	execSQL("INSERT INTO admission_tenants VALUES ('tenant-dev',true)")
	execSQL("INSERT INTO admission_projects VALUES ('tenant-dev','project-dev',true,'policy-v1')")
	execSQL("INSERT INTO admission_principals VALUES ('tenant-dev',$1,$2,'principal-dev','subject-dev',true)", id.Issuer, id.Subject)
	execSQL("INSERT INTO admission_memberships VALUES ('tenant-dev','project-dev','principal-dev',$1,'RUNNER',true)", id.ClientID)
	execSQL("INSERT INTO admission_releases VALUES ('tenant-dev','project-dev','agent-dev','release-dev',$1,true)", "sha256:"+strings.Repeat("b", 64))
	execSQL("INSERT INTO admission_sessions VALUES ('tenant-dev','project-dev','session-dev','agent-dev','release-dev','principal-dev',true)")
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	seed := func(n int) (runintent.Intent, string) {
		t.Helper()
		manifest := issuegoal.Manifest{
			SchemaVersion:  issuegoal.ManifestVersion,
			Target:         issuegoal.Target{TenantID: "tenant-dev", ProjectID: "project-dev", AgentID: "agent-dev", ReleaseID: "release-dev", SessionID: "session-dev"},
			IdempotencyKey: fmt.Sprintf("local-accept-%d", n),
			IssueURL:       "https://github.com/example/repository/issues/1", IssueSnapshotDigest: "sha256:" + strings.Repeat("a", 64),
			TargetBranch: "main", ExperimentBaselineSHA: strings.Repeat("a", 40), IntegrationBaselineSHA: strings.Repeat("b", 40),
			AcceptanceRulesDigest: "sha256:" + strings.Repeat("c", 64), Budget: issuegoal.Budget{MaxTokens: 100, MaxRuntimeSeconds: 60, MaxSandboxSeconds: 60},
		}
		raw, _ := json.Marshal(manifest)
		p, err := issuegoal.Prepare(raw)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := json.Marshal(p)
		_, _, input, err := issuegoal.DecodePrepared(wire)
		if err != nil {
			t.Fatal(err)
		}
		// New token from the real issuer for each admitted fixture.
		identity, err := auth.Authenticate(ctx, mint(admission.RunIntentCreateScope))
		if err != nil {
			t.Fatal(err)
		}
		claims := runpg.CatalogClaims{Issuer: identity.Issuer, Subject: identity.Subject, ClientID: identity.ClientID, ExpiresAt: identity.ExpiresAt}
		i := runintent.Intent{
			ID: fmt.Sprintf("11111111-1111-4111-8111-%012d", n), TenantID: manifest.Target.TenantID,
			ProjectID: manifest.Target.ProjectID, AgentID: manifest.Target.AgentID, ReleaseID: manifest.Target.ReleaseID, SessionID: manifest.Target.SessionID,
			PrincipalID: "principal-dev", IdempotencyKey: manifest.IdempotencyKey, RequestDigest: p.RequestDigest, Version: 1, Status: runintent.Pending,
		}
		binding, err := repo.ResolveCatalogAuthorization(ctx, i, claims)
		if err != nil {
			t.Fatal(err)
		}
		i.PrincipalSnapshot = binding.Snapshot
		ev := runpg.Event{ID: fmt.Sprintf("22222222-2222-4222-8222-%012d", n), Producer: "agent-control-panel",
			Type: "agent.run-intent.created", SchemaVersion: 1, TenantID: i.TenantID, AggregateType: "run_intent", AggregateID: i.ID, AggregateVersion: 1,
			OccurredAt: time.Now().UTC(), CorrelationID: "local-acceptance-test", Payload: json.RawMessage(`{}`)}
		stored, created, err := repo.CreateWithCatalog(ctx, i, ev, input, claims)
		if err != nil || !created {
			t.Fatalf("synthetic fixture admission: %v", err)
		}
		return stored, write(fmt.Sprintf("prepared-%d.json", n), wire)
	}

	first, firstFile := seed(1)
	second, secondFile := seed(2)
	roots, serverCert, acpCert := testSPIFFECertificates(t)
	serverFile, keyFile := filepath.Join(dir, "runtime.pem"), filepath.Join(dir, "runtime.key")
	clientFile, clientKey := filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	writeProcessCertificate(t, serverFile, keyFile, serverCert)
	writeProcessCertificate(t, clientFile, clientKey, acpCert)
	runtimeCA := write("runtime-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[1]}))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	temporalAddress := ""
	var workerProcess *exec.Cmd
	stopWorker := func() {
		if workerProcess != nil {
			_ = workerProcess.Process.Kill()
			_ = workerProcess.Wait()
			workerProcess = nil
		}
	}
	defer stopWorker()
	temporalCLI := ""
	if reference {
		temporalCLI = require("ACP_LOCAL_TEMPORAL_BIN")
		listener, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		temporalAddress = listener.Addr().String()
		_ = listener.Close()
		_, port, e := net.SplitHostPort(temporalAddress)
		if e != nil {
			t.Fatal(e)
		}
		server := exec.CommandContext(ctx, temporalCLI, "server", "start-dev", "--ip", "127.0.0.1", "--port", port, "--namespace", "default", "--headless", "--log-level", "error", "--db-filename", filepath.Join(dir, "reference-temporal.db"))
		server.Env = goldenPathChildEnvironment()
		if e := server.Start(); e != nil {
			t.Fatal("actual Temporal CLI start failed")
		}
		defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
		temporalReady := false
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
			probeCtx, stop := context.WithTimeout(ctx, 2*time.Second)
			cmd := exec.CommandContext(probeCtx, temporalCLI, "operator", "namespace", "describe", "--namespace", "default", "--address", temporalAddress)
			cmd.Env = goldenPathChildEnvironment()
			e := cmd.Run()
			stop()
			if e == nil {
				temporalReady = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !temporalReady {
			t.Fatal("actual Temporal unavailable")
		}
	}
	runtime := exec.CommandContext(ctx, require("ACP_LOCAL_RUNTIME_API"))
	runtime.Env = append(goldenPathChildEnvironment(),
		"RUNTIME_DATABASE_URL="+runtimeDSN, "RUNTIME_TLS_CERT="+serverFile,
		"RUNTIME_TLS_KEY="+keyFile, "RUNTIME_CLIENT_CA="+runtimeCA,
		"RUNTIME_ACP_SPIFFE_ID=spiffe://example.org/acp", "RUNTIME_ACP_LISTEN_ADDR="+addr)
	if reference {
		runtime.Env = append(runtime.Env, "RUNTIME_DEV_REFERENCE_ENABLE=true", "RUNTIME_DEV_REFERENCE_TENANT=tenant-dev", "TEMPORAL_ADDRESS="+temporalAddress)
	}
	if err := runtime.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runtime.Process.Kill(); _ = runtime.Wait() }()
	origin := "https://" + addr
	client, err := NewClient(origin, "spiffe://example.org/runtime", roots, acpCert)
	if err != nil {
		t.Fatal(err)
	}
	ready := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		result, err := client.Inspect(ctx, InspectRequest{TenantID: first.TenantID, RunIntentID: first.ID, RequestDigest: first.RequestDigest})
		if err == nil && result.Status == AbsentUncertain {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("actual Runtime not ready")
	}
	startWorker := func() {
		t.Helper()
		workerProcess = exec.CommandContext(ctx, require("ACP_LOCAL_RUNTIME_WORKER"))
		workerProcess.Env = append(goldenPathChildEnvironment(), "RUNTIME_DEV_REFERENCE_ENABLE=true", "RUNTIME_DEV_REFERENCE_TENANT=tenant-dev", "DATABASE_URL="+runtimeDSN, "TEMPORAL_ADDRESS="+temporalAddress)
		if e := workerProcess.Start(); e != nil {
			t.Fatal("actual reference Worker start failed")
		}
		deadline := time.Now().Add(20 * time.Second)
		identity := []byte(fmt.Sprintf("%d@", workerProcess.Process.Pid))
		for {
			polling := true
			for _, kind := range []string{"workflow", "activity"} {
				probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				probe := exec.CommandContext(probeCtx, temporalCLI, "--address", temporalAddress, "--output", "json", "task-queue", "describe", "--task-queue", "runtime-accepted-decision-development-v1", "--task-queue-type", kind)
				out, err := probe.Output()
				cancel()
				polling = polling && err == nil && bytes.Contains(out, identity)
			}
			if polling {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("actual reference Worker did not poll both current queues")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if reference {
		startWorker()
	}
	runtimePool, err := pgxpool.New(ctx, runtimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer runtimePool.Close()
	upstream := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{acpCert},
	}}, Timeout: 10 * time.Second}
	defer upstream.CloseIdleConnections()
	// Actual TLS proxy deliberately discards the first confirmed acceptance
	// ACK, after the real Runtime database has committed it.
	var posts atomic.Int64
	var startPosts atomic.Int64
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "unexpected identity", http.StatusForbidden)
			return
		}
		req, e := http.NewRequestWithContext(r.Context(), r.Method, origin+r.URL.RequestURI(), r.Body)
		if e != nil {
			http.Error(w, "invalid", 400)
			return
		}
		req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		req.Header.Set("Accept", "application/json")
		resp, e := upstream.Do(req)
		if e != nil {
			http.Error(w, "upstream unavailable", 502)
			return
		}
		defer resp.Body.Close()
		drop := r.URL.Path == developmentAcceptPath && posts.Add(1) == 1 && (resp.StatusCode == 200 || resp.StatusCode == 201)
		if r.URL.Path == sreReferenceStartPath && startPosts.Add(1) == 1 && resp.StatusCode == 200 {
			drop = true
		}
		if drop {
			_, _ = io.Copy(io.Discard, resp.Body)
			conn, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				_ = conn.Close()
			}
			return
		}
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	proxy.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	proxy.StartTLS()
	defer proxy.Close()

	pwfile := require("ACP_LOCAL_ACCEPT_PASSWORD_FILE")
	secretfile := write("issuer-secret", []byte(require("ACP_REAL_IDP_SECRET")+"\n"))
	type receipt struct {
		RunIntentID   string `json:"run_intent_id"`
		Status        string `json:"status"`
		RunID         string `json:"run_id"`
		WorkflowID    string `json:"workflow_id"`
		ExecutionID   string `json:"execution_id"`
		RunStatus     string `json:"run_status"`
		RequestDigest string `json:"request_digest"`
	}
	call := func(op, file, token, runtimeOrigin string, success bool, want string) receipt {
		t.Helper()
		bearerPath := write(fmt.Sprintf("bearer-%d", time.Now().UnixNano()), []byte(token+"\n"))
		defer os.Remove(bearerPath)
		cmd := exec.CommandContext(ctx, require("ACP_LOCAL_DEVCTL"), op, file, bearerPath)
		cmd.Env = append(goldenPathChildEnvironment(),
			"ACP_DEV_ACCEPT_ENABLE=true", "ACP_DEV_PG_ADDRESS="+acpURL.Host, "ACP_DEV_PG_PASSWORD_FILE="+pwfile,
			"ACP_DEV_OAUTH_ISSUER="+issuer, "ACP_DEV_OAUTH_ENDPOINT="+issuer+"/protocol/openid-connect/token/introspect",
			"ACP_DEV_OAUTH_AUDIENCE=acp-control-plane", "ACP_DEV_OAUTH_CLIENT_ID=acp-control-plane",
			"ACP_DEV_OAUTH_CLIENT_SECRET_FILE="+secretfile, "ACP_DEV_OAUTH_CA_FILE="+caPath,
			"ACP_DEV_RUNTIME_ORIGIN="+runtimeOrigin, "ACP_DEV_RUNTIME_SPIFFE_ID=spiffe://example.org/runtime",
			"ACP_DEV_RUNTIME_CA_FILE="+runtimeCA, "ACP_DEV_RUNTIME_CLIENT_CERT_FILE="+clientFile, "ACP_DEV_RUNTIME_CLIENT_KEY_FILE="+clientKey)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, e := cmd.Output()
		if success != (e == nil) {
			t.Fatalf("unexpected local devctl exit for %s: %v (%s)", op, e, stderr.String())
		}
		var got receipt
		if want == "" {
			if len(out) != 0 {
				t.Fatal("unauthorized command disclosed receipt")
			}
			return got
		}
		if json.Unmarshal(out, &got) != nil || got.Status != want || got.RunIntentID == "" {
			t.Fatalf("unexpected authorized status %s", out)
		}
		return got
	}
	counts := func(want int) {
		t.Helper()
		var runs, starts int
		err := runtimePool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runs),(SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED')").Scan(&runs, &starts)
		if err != nil || runs != want || starts != want {
			t.Fatalf("Runtime counts %d %d want %d (%v)", runs, starts, want, err)
		}
	}
	verifyState := func(i runintent.Intent, status runintent.Status, n int) {
		t.Helper()
		current, e := repo.Get(ctx, i.TenantID, i.ID)
		var count int
		if e != nil || current.Status != status || pool.QueryRow(ctx, "SELECT count(*) FROM outbox_events WHERE aggregate_id=$1", i.ID).Scan(&count) != nil || count != n {
			t.Fatalf("unexpected ACP status/outbox %v %d (%v)", current.Status, count, e)
		}
	}
	both := admission.RunIntentCreateScope + " " + GoalDispatchScope
	call("accept", firstFile, mint(admission.RunIntentCreateScope), origin, false, "")
	call("accept", firstFile, mint(GoalDispatchScope), origin, false, "")
	verifyState(first, runintent.Pending, 1)
	counts(0)
	accepted := call("accept", firstFile, mint(both), origin, true, "ACCEPTED")
	if accepted.RunIntentID != first.ID || accepted.RunID == "" || accepted.WorkflowID != "agent-run/v1/"+accepted.RunID {
		t.Fatal("bad first acceptance binding")
	}
	if replay := call("accept", firstFile, mint(both), origin, true, "ACCEPTED"); replay != accepted {
		t.Fatal("accepted replay changed identity")
	}
	verifyState(first, runintent.Accepted, 3)
	counts(1)
	execSQL("UPDATE admission_memberships SET enabled=false WHERE client_id=$1", id.ClientID)
	call("accept", firstFile, mint(both), origin, false, "")
	call("accept", secondFile, mint(both), origin, false, "")
	verifyState(second, runintent.Pending, 1)
	counts(1)
	execSQL("UPDATE admission_memberships SET enabled=true WHERE client_id=$1", id.ClientID)
	lost := call("accept", secondFile, mint(both), proxy.URL, false, "UNKNOWN")
	if lost.RunIntentID != second.ID || lost.RunID != "" {
		t.Fatal("unknown output claims Runtime identity")
	}
	verifyState(second, runintent.Unknown, 3)
	counts(2)
	call("accept", secondFile, mint(both), proxy.URL, false, "UNKNOWN")
	if posts.Load() != 1 {
		t.Fatal("UNKNOWN reissued accept")
	}
	recovered := call("reconcile", secondFile, mint(both), proxy.URL, true, "ACCEPTED")
	if recovered.RunIntentID != second.ID || recovered.RunID == "" || recovered.RunID == accepted.RunID {
		t.Fatal("reconcile receipt identity invalid")
	}
	verifyState(second, runintent.Accepted, 5)
	counts(2)
	if posts.Load() != 1 {
		t.Fatal("reconcile issued another accept")
	}
	t.Log("ACP_LOCAL_AUTHORIZED_ACCEPTANCE_PASS: real issuer scope/ACL, installed command, mTLS Runtime acceptance, ACK-loss UNKNOWN, no reissue, explicit reconcile, exact outbox counts; synthetic admitted Issue, no Worker")
	if !reference {
		return
	}
	manifest := write("sre-manifest.json", []byte(`{"tenant_id":"tenant-dev","project_id":"project-dev","agent_id":"agent-dev","release_id":"release-dev","session_id":"session-dev","idempotency_key":"sre-reference-1","input":{"objective":"sre_incident_triage","service":"private-fixture-payments-marker","signal":"latency"}}`))
	full := both + " " + SREStartScope
	// A genuine typed SRE request now crosses the actual CLI admission,
	// persisted ACP grant and mTLS Runtime acceptance boundary.
	sr := call("admit-sre", manifest, mint(admission.RunIntentCreateScope), origin, true, "PENDING")
	if replay := call("admit-sre", manifest, mint(admission.RunIntentCreateScope), origin, true, "PENDING"); replay != sr {
		t.Fatal("typed admission replay changed identity")
	}
	call("accept-sre", manifest, mint(admission.RunIntentCreateScope), origin, false, "")
	acceptedSRE := call("accept-sre", manifest, mint(both), origin, true, "ACCEPTED")
	if acceptedSRE.RunIntentID != sr.RunIntentID || acceptedSRE.RunID == "" {
		t.Fatal("typed acceptance changed identity")
	}
	counts(3)
	// Issue input is rejected by independent Runtime typed parsing even
	// from the verified ACP workload; its start lease stays untouched.
	firstStored, e := repo.Get(ctx, first.TenantID, first.ID)
	if e != nil {
		t.Fatal(e)
	}
	issueRaw, e := repo.GetExecutionInput(ctx, firstStored.TenantID, firstStored.ID)
	if e != nil {
		t.Fatal(e)
	}
	if got, e := client.startSREReference(ctx, firstStored, issueRaw); e == nil || got != "" {
		t.Fatal("Runtime admitted wrong start type")
	}
	call("start-sre", manifest, mint(both), origin, false, "")
	var tries int
	if e := runtimePool.QueryRow(ctx, "SELECT attempts FROM runtime_outbox WHERE aggregate_id=$1::uuid", acceptedSRE.RunID).Scan(&tries); e != nil || tries != 0 {
		t.Fatal("missing start scope consumed lease")
	}
	execSQL("UPDATE admission_memberships SET enabled=false WHERE client_id=$1", id.ClientID)
	call("start-sre", manifest, mint(full), origin, false, "")
	execSQL("UPDATE admission_memberships SET enabled=true WHERE client_id=$1", id.ClientID)
	// Commit real Temporal start and durable outbox ACK, then drop the HTTP
	// response. An explicit retry must inspect exact history, not start again.
	unconfirmed := call("start-sre", manifest, mint(full), proxy.URL, false, "ACCEPTED")
	if unconfirmed.ExecutionID != "" || unconfirmed.RunID != acceptedSRE.RunID {
		t.Fatal("lost start ACK claimed success")
	}
	started := call("start-sre", manifest, mint(full), proxy.URL, true, "ACCEPTED")
	if started.RunID != acceptedSRE.RunID || started.WorkflowID != acceptedSRE.WorkflowID || started.ExecutionID == "" || startPosts.Load() != 2 {
		t.Fatal("start recovery changed canonical identity")
	}
	var phase, execution, attempt, turn string
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); {
		e := runtimePool.QueryRow(ctx, `SELECT phase,execution_id::text,attempt_id::text,turn_id::text FROM runtime_decision_checkpoints WHERE run_id=$1::uuid`, started.RunID).Scan(&phase, &execution, &attempt, &turn)
		if e == nil && phase == "WAITING_AUTHORITY" {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if phase != "WAITING_AUTHORITY" || execution != started.ExecutionID || attempt == "" || turn == "" {
		t.Fatal("reference-only checkpoint was not durably created")
	}
	status := call("status-sre", manifest, mint(both), origin, true, "ACCEPTED")
	if status.RunStatus != "RUNNING" || status.RunID != started.RunID {
		t.Fatal("authoritative lifecycle not RUNNING")
	}
	// Restart the real worker and explicitly re-read the same Run. A
	// checkpoint is not a completed business result or protected effect.
	stopWorker()
	startWorker()
	replay := call("start-sre", manifest, mint(full), origin, true, "ACCEPTED")
	if replay.ExecutionID != started.ExecutionID {
		t.Fatal("worker restart minted a second execution")
	}
	var starts, deliveries, checkpoints, attempts, turns, burned int
	if e := runtimePool.QueryRow(ctx, `SELECT
        (SELECT attempts FROM runtime_outbox WHERE aggregate_id=$1::uuid),
        (SELECT count(delivered_at) FROM runtime_outbox WHERE aggregate_id=$1::uuid),
        (SELECT count(*) FROM runtime_decision_checkpoints WHERE run_id=$1::uuid),
        (SELECT count(*) FROM runtime_run_attempts WHERE run_id=$1::uuid),
        (SELECT count(*) FROM runtime_decision_turns WHERE run_id=$1::uuid),
        (SELECT count(*) FROM runtime_outbox WHERE aggregate_id<>$1::uuid AND attempts<>0)`, started.RunID).Scan(&starts, &deliveries, &checkpoints, &attempts, &turns, &burned); e != nil || starts != 1 || deliveries != 1 || checkpoints != 1 || attempts != 1 || turns != 1 || burned != 0 {
		t.Fatalf("wrong start identity or duplicate outbox/checkpoint: %d/%d/%d/%d/%d/%d %v", starts, deliveries, checkpoints, attempts, turns, burned, e)
	}
	// Inspect actual Temporal history and decoded payloads, not just DB
	// state. No typed service text belongs in start/Activity history.
	show := exec.CommandContext(ctx, temporalCLI, "workflow", "show", "--address", temporalAddress, "--workflow-id", started.WorkflowID, "--run-id", started.ExecutionID, "--output", "json")
	show.Env = goldenPathChildEnvironment()
	history, e := show.Output()
	if e != nil {
		t.Fatal("actual Temporal history unavailable")
	}
	var historyJSON any
	if json.Unmarshal(history, &historyJSON) != nil {
		t.Fatal("invalid Temporal history")
	}
	sawRef := false
	var scan func(any)
	scan = func(value any) {
		switch x := value.(type) {
		case map[string]any:
			for k, v := range x {
				if k == "data" {
					if ss, ok := v.(string); ok {
						if decoded, e := base64.StdEncoding.DecodeString(ss); e == nil {
							if bytes.Contains(decoded, []byte("private-fixture-payments-marker")) {
								t.Fatal("raw task input leaked into Temporal payload")
							}
							if bytes.Contains(decoded, []byte(started.RunID)) {
								sawRef = true
							}
						}
					}
				}
				scan(v)
			}
		case []any:
			for _, v := range x {
				scan(v)
			}
		case string:
			if strings.Contains(x, "private-fixture-payments-marker") {
				t.Fatal("raw task input leaked into Temporal history")
			}
		}
	}
	scan(historyJSON)
	if !sawRef {
		t.Fatal("Temporal history did not expose independently checkable reference payload")
	}
	execSQL("UPDATE admission_memberships SET enabled=false WHERE client_id=$1", id.ClientID)
	call("status-sre", manifest, mint(both), origin, false, "")
	call("start-sre", manifest, mint(full), origin, false, "")
	t.Log("ACP_LOCAL_REFERENCE_SRE_PASS: actual typed admission/accept/start/status; separate start scope and current ACL; one Workflow after lost ACK and Worker restart; WAITING_AUTHORITY only, no raw task input in actual Temporal history")

}
