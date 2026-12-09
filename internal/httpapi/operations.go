package httpapi

import (
	"html/template"
	"net/http"
	"sync/atomic"
)

var operationsTemplate = template.Must(template.New("operations").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ACP Operations</title>
<style>
body{font:16px/1.6 system-ui,sans-serif;color:#182334;background:#f4f6f9;margin:0}main{max-width:760px;margin:3rem auto;padding:0 1rem}section{background:white;border:1px solid #dbe1e8;border-radius:12px;padding:1.25rem;margin:1rem 0}h1,h2{line-height:1.2}h2{font-size:1.1rem}a{color:#1859a0}dt{font-weight:600}dd{margin:0 0 .75rem}small{color:#536172}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef2f6;padding:.75rem;border-radius:6px}
</style></head>
<body><main><small>LOCAL DEVELOPMENT · READ ONLY</small><h1>ACP Operations</h1>
<section><h2>Service readiness</h2><p><strong>{{if .}}Ready{{else}}Not ready{{end}}</strong></p><p>Operations process only. Readiness does not certify database or Runtime health.</p><a href="/operations">Refresh status</a></section>
<section><h2>Connected capabilities</h2><dl><dt>Runtime / Gateway / MCP</dt><dd>Not connected</dd><dt>Task management</dt><dd>No task admission or execution</dd></dl></section>
<section><h2>Prepare a synthetic Goal offline</h2><p>Use the extracted offline preview archive on your host. The local Compose stack does not include these CLI files. From the extracted directory, run this command in your terminal:</p><pre><code>bin/acp-goal prepare --file docs/examples/issue-goal.example.json</code></pre><p>No credentials, database, or network required. This produces a proposal only; no admitted RunIntent or executed Run.</p><p>Admission, approval and execution require separately configured authorized services. This page cannot submit tasks.</p></section>
<section><h2>Service endpoints</h2><ul><li><a href="/livez">Liveness</a></li><li><a href="/readyz">Readiness</a></li><li><a href="/api/v1/meta">API metadata</a></li></ul></section>
<small>Agent Control Panel · API v1 · Development bootstrap</small></main></body></html>`))

func operationsPage(ready *atomic.Bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = operationsTemplate.Execute(w, ready.Load())
	}
}
