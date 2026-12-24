package httpapi

import (
	"html/template"
	"net/http"
	"sync/atomic"
)

// This is only the existing Operations bootstrap, not a task-management API.
// Theme choice is an allowlisted, request-local preference; no JS, cookies,
// storage, extra endpoints, or connection/authorization state is introduced.
type operationsView struct {
	Ready bool
	Theme string
}

var operationsTemplate = template.Must(template.New("operations").Parse(`<!doctype html>
<html lang="en" data-theme="{{.Theme}}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ACP Operations</title>
<style>
:root {
  color-scheme:light;
  --canvas:#F6F8FA;--surface:#FFFFFF;--surface-subtle:#EDF1F5;--border:#D9E2EC;
  --text:#172033;--muted-text:#536379;--accent:#1D4ED8;--accent-subtle:#E9F0FF;
  --accent-foreground:#FFFFFF;--control-border:#78889D;--success-text:#166534;
  --success-surface:#DCFCE7;--unknown-text:#536379;--unknown-surface:#EDF1F5;
  --warning-text:#92400E;--warning-surface:#FEF3C7;
}
:root[data-theme="dark"] {
  color-scheme:dark;
  --canvas:#0D1117;--surface:#161D27;--surface-subtle:#1C2633;--border:#344151;
  --text:#E6EDF3;--muted-text:#A8B5C5;--accent:#93C5FD;--accent-subtle:#23374F;
  --accent-foreground:#0D213A;--control-border:#71839A;--success-text:#86EFAC;
  --success-surface:#153621;--unknown-text:#A8B5C5;--unknown-surface:#1C2633;
  --warning-text:#FCD34D;--warning-surface:#3D3219;
}
@media(prefers-color-scheme:dark) {
  :root[data-theme="system"] {
    color-scheme:dark;
    --canvas:#0D1117;--surface:#161D27;--surface-subtle:#1C2633;--border:#344151;
    --text:#E6EDF3;--muted-text:#A8B5C5;--accent:#93C5FD;--accent-subtle:#23374F;
    --accent-foreground:#0D213A;--control-border:#71839A;--success-text:#86EFAC;
    --success-surface:#153621;--unknown-text:#A8B5C5;--unknown-surface:#1C2633;
    --warning-text:#FCD34D;--warning-surface:#3D3219;
  }
}
*{box-sizing:border-box}
body{margin:0;background:var(--canvas);color:var(--text);font:14px/1.55 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei","Noto Sans CJK SC",sans-serif}
a{color:var(--accent);text-decoration:underline;text-underline-offset:3px}
a:focus-visible{outline:2px solid var(--accent);outline-offset:3px;border-radius:4px}
.skip{position:absolute;left:16px;top:-80px;background:var(--surface);padding:8px;z-index:2}
.skip:focus{top:8px}
.shell{display:grid;grid-template-columns:240px minmax(0,1fr);min-height:100vh}
aside{background:var(--surface);border-right:1px solid var(--border);padding:24px 16px;display:flex;flex-direction:column;gap:24px}
.brand{display:flex;align-items:center;gap:12px;font-weight:700;line-height:1.3;font-size:15px}
.brand-mark{display:grid;place-items:center;height:40px;width:40px;flex:0 0 40px;border-radius:8px;background:var(--accent);color:var(--accent-foreground);font-size:18px}
.muted{color:var(--muted-text);font-size:13px;font-weight:400}
.nav-title{font-size:12px;color:var(--muted-text);font-weight:650;letter-spacing:.06em}
.nav{display:grid;gap:4px;margin-top:8px}
.nav a,.theme a,.action{display:flex;align-items:center;min-height:40px;border:1px solid transparent;border-radius:6px;font-weight:600;text-decoration:none;padding:8px 12px;overflow-wrap:anywhere}
.nav a{color:var(--text)}
.nav a[aria-current="page"],.theme a[aria-current="true"]{background:var(--accent-subtle);border-color:var(--accent);color:var(--accent)}
.nav a:hover,.theme a:hover,.action:hover{background:var(--surface-subtle)}
aside footer{margin-top:auto;padding:16px 0 0;border-top:1px solid var(--border)}
.workspace{min-width:0}
.topbar{min-height:60px;display:flex;gap:12px;align-items:center;justify-content:space-between;background:var(--surface);border-bottom:1px solid var(--border);padding:8px 24px;flex-wrap:wrap}
.breadcrumb{font-size:13px;color:var(--muted-text)}
.theme{display:flex;gap:4px;align-items:center;flex-wrap:wrap}
.theme a{min-height:36px;padding:4px 8px;border-color:var(--control-border);color:var(--text)}
main{max-width:1200px;padding:24px 32px 48px}
.notice{background:var(--warning-surface);color:var(--warning-text);border:1px solid var(--warning-text);padding:12px 16px;border-radius:8px;margin-bottom:24px;overflow-wrap:anywhere}
.kicker{color:var(--muted-text);font-size:12px;letter-spacing:.08em;text-transform:uppercase;font-weight:700}
h1{font-size:28px;line-height:1.2;margin:4px 0 8px}h2{font-size:18px;line-height:1.3;margin:0 0 8px}p{margin:0 0 12px}p:last-child{margin-bottom:0}
.head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.action{border-color:var(--control-border);background:var(--surface);color:var(--text)}
.panel{border:1px solid var(--border);border-radius:8px;background:var(--surface);margin:0 0 16px;overflow:hidden}
.panel-head{padding:16px 20px;border-bottom:1px solid var(--border)}
.panel-body{padding:16px 20px}
.status{display:inline-flex;align-items:center;gap:8px;padding:4px 10px;border-radius:6px;white-space:normal}
.status.ready{color:var(--success-text);background:var(--success-surface)}
.status.not-ready{color:var(--warning-text);background:var(--warning-surface)}
.status.unknown{color:var(--unknown-text);background:var(--unknown-surface)}
.dot{width:8px;height:8px;background:currentColor;border-radius:50%;flex:none}
.summary{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
dl{display:grid;grid-template-columns:minmax(140px,1fr) minmax(140px,2fr);gap:12px 16px;margin:0;align-items:start}
dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}
pre{background:var(--surface-subtle);border:1px solid var(--border);color:var(--text);padding:12px;overflow:auto;max-width:100%;border-radius:6px;font:13px/1.5 "JetBrains Mono",ui-monospace,Consolas,monospace}
.footer-note{font-size:12px;color:var(--muted-text)}
@media(max-width:768px){
  .shell{grid-template-columns:minmax(0,1fr)}
  aside{padding:16px;border-right:none;border-bottom:1px solid var(--border);gap:12px}
  aside footer{display:none}.nav{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
  .nav a,.theme a,.action{min-height:44px}
  .topbar{padding:8px 16px}
  main{padding:16px 16px 32px}
  .head{gap:12px}.head>.action{min-height:44px}h1{font-size:24px}
  .panel-head,.panel-body{padding:12px 16px}
  dl{grid-template-columns:minmax(0,1fr);gap:4px}dd{margin-bottom:12px}dd:last-child{margin-bottom:0}
}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
</style>
</head>
<body>
<a class="skip" href="#content">Skip to content</a>
<div class="shell">
<aside>
  <div class="brand"><span class="brand-mark" aria-hidden="true">A</span><div>Agent Control Panel<div class="muted">Enterprise agent infrastructure</div></div></div>
  <div><div class="nav-title">OPERATIONS</div><nav class="nav" aria-label="Operations endpoints">
    <a href="/operations" aria-current="page">Overview</a>
    <a href="/livez">Liveness</a><a href="/readyz">Readiness</a><a href="/api/v1/meta">API metadata</a>
  </nav></div>
  <footer class="muted">Local development · Read only</footer>
</aside>
<div class="workspace">
  <header class="topbar"><div class="breadcrumb">Workspace / <strong>Operations</strong></div>
    <nav class="theme" aria-label="Appearance"><span class="muted">Theme</span>
      <a href="/operations?theme=system"{{if eq .Theme "system"}} aria-current="true"{{end}}>System</a>
      <a href="/operations?theme=light"{{if eq .Theme "light"}} aria-current="true"{{end}}>Light</a>
      <a href="/operations?theme=dark"{{if eq .Theme "dark"}} aria-current="true"{{end}}>Dark</a>
    </nav>
  </header>
  <main id="content">
    <div class="notice"><strong>LOCAL DEVELOPMENT · READ ONLY</strong><br>Operations process only. No task admission or execution. No production deployment or authority claim.</div>
    <div class="head"><div><div class="kicker">SERVICE OBSERVABILITY</div><h1>ACP Operations</h1><p class="muted">Inspect the local HTTP process and its explicit boundaries.</p></div>
      <a class="action" href="/operations?theme={{.Theme}}">Refresh status</a>
    </div>
    <section class="panel" aria-labelledby="readiness"><div class="panel-head"><h2 id="readiness">Service readiness</h2><p class="muted">Current process-level observation</p></div>
      <div class="panel-body summary"><span class="status {{if .Ready}}ready{{else}}not-ready{{end}}" role="status"><span class="dot" aria-hidden="true"></span><strong>{{if .Ready}}Ready{{else}}Not ready{{end}}</strong></span><p>Readiness does not certify database or Runtime health. <a href="/readyz">Check the actual readiness endpoint</a>.</p></div>
    </section>
    <section class="panel" aria-labelledby="capabilities"><div class="panel-head"><h2 id="capabilities">Connected capabilities</h2><p class="muted">This bootstrap presents no inferred business state.</p></div>
      <div class="panel-body"><dl>
        <dt>Runtime / Gateway / MCP</dt><dd><span class="status unknown">Not connected</span></dd>
        <dt>Database health</dt><dd><span class="status unknown">Not checked</span></dd>
        <dt>Task management</dt><dd>No task admission or execution</dd>
        <dt>Goal preparation</dt><dd>Available separately in the offline CLI. A local proposal is not an admitted RunIntent.</dd>
      </dl></div>
    </section>
    <section class="panel" aria-labelledby="next"><div class="panel-head"><h2 id="next">Try the offline Goal CLI</h2><p class="muted">Use the synthetic example in the verified preview archive.</p></div>
      <div class="panel-body"><p>From the extracted preview directory, prepare a local proposal:</p><pre><code>bin/acp-goal prepare --file docs/examples/issue-goal.example.json</code></pre><p class="muted">No network, model call, admission, dispatch, or protected effect is enabled by preparation.</p></div>
    </section>
    <p class="footer-note">Agent Control Panel · API v1 · Development bootstrap</p>
  </main>
</div>
</div>
</body></html>`))

func operationsPage(ready *atomic.Bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		theme := "system"
		switch r.URL.Query().Get("theme") {
		case "light":
			theme = "light"
		case "dark":
			theme = "dark"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = operationsTemplate.Execute(w, operationsView{Ready: ready.Load(), Theme: theme})
	}
}
