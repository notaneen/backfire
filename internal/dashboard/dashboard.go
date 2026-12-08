//go:build linux

// Package dashboard serves a lightweight, zero-CGo localhost web UI and JSON
// API for inspecting alerts, baits, and taking freeze/thaw/kill actions.
package dashboard

import (
	"encoding/json"
	"net/http"

	"backfire/internal/autopsy"
	"backfire/internal/baits"
	"backfire/internal/freezer"
)

// Server exposes the Backfire local web dashboard.
type Server struct {
	AlertDir     string
	ManifestPath string
}

// Handler returns the HTTP handler for the dashboard and API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/api/baits", s.handleBaits)
	mux.HandleFunc("/api/action", s.handleAction)
	return mux
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	list, err := autopsy.LoadAll(s.AlertDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(list)
}

func (s *Server) handleBaits(w http.ResponseWriter, r *http.Request) {
	m, err := baits.LoadManifest(s.ManifestPath)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"baits":[]}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m)
}

func (s *Server) handleAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AlertID string `json:"alert_id"`
		Action  string `json:"action"` // "kill" or "thaw"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	alerts, _ := autopsy.LoadAll(s.AlertDir)
	for _, a := range alerts {
		if a.ID != req.AlertID {
			continue
		}
		switch req.Action {
		case "kill":
			_ = freezer.KillTree(a.FrozenPIDs)
			a.Status = "killed"
		case "thaw":
			_ = freezer.Thaw(a.FrozenPIDs)
			a.Status = "thawed"
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
			return
		}
		_ = autopsy.Save(s.AlertDir, a)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(indexHTML))
}

const indexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Backfire — Linux Behavioral Detector</title>
<style>
  body { font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 24px; }
  h1 { margin: 0 0 8px; font-size: 22px; color: #3fb950; }
  .sub { color: #8b949e; margin-bottom: 24px; font-size: 14px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 16px; }
  .crit { border-color: #f85149; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 12px; font-weight: 600; }
  .badge.critical { background: #f8514933; color: #ff7b72; }
  .badge.warn { background: #d2992233; color: #e3b341; }
  .badge.info { background: #388bfd33; color: #79c0ff; }
  button { background: #21262d; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; padding: 6px 12px; cursor: pointer; margin-right: 8px; }
  button.kill { background: #da3633; border-color: #f85149; }
  code { font-family: ui-monospace, monospace; font-size: 12px; color: #a5d6ff; }
</style>
</head>
<body>
  <h1>Backfire</h1>
  <div class="sub">Linux behavioral backfire (fanotify + cgroup v2 + nftables + /proc memcheck)</div>
  <div class="grid" id="alerts">Loading...</div>
<script>
async function refresh() {
  const res = await fetch('/api/alerts');
  const alerts = await res.json() || [];
  const el = document.getElementById('alerts');
  if (!alerts.length) { el.innerHTML = '<div class="card">No alerts recorded. Armed and watching baits.</div>'; return; }
  el.innerHTML = alerts.map(a => {
    const sev = a.verdict?.severity || 'info';
    const exe = a.verdict?.chain?.[0]?.exe || 'unknown';
    const reasons = (a.verdict?.reasons || []).map(r => '<li>' + r + '</li>').join('');
    const btns = a.status === 'frozen'
      ? '<button class="kill" onclick="act(\''+a.id+'\',\'kill\')">Kill Tree</button><button onclick="act(\''+a.id+'\',\'thaw\')">Thaw</button>'
      : '';
    return '<div class="card '+(sev==='critical'?'crit':'')+'">' +
      '<span class="badge '+sev+'">'+sev.toUpperCase()+'</span> ' +
      '<strong>'+a.bait_id+'</strong> ('+a.status+')<br><br>' +
      '<code>'+exe+'</code><br>' +
      '<ul>'+reasons+'</ul>' +
      btns + '</div>';
  }).join('');
}
async function act(id, action) {
  await fetch('/api/action', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({alert_id:id, action}) });
  refresh();
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>`
