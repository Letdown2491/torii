package relay

import (
	"html/template"
	"net/http"

	"torii/internal/config"
)

var landingTmpl = template.Must(template.New("landing").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Name}}</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 15px/1.6 ui-monospace, SFMono-Regular, Menlo, monospace;
         max-width: 40rem; margin: 4rem auto; padding: 0 1.25rem; }
  h1 { font-size: 1.3rem; margin: 0 0 .25rem; }
  .tag { display: inline-block; padding: .1rem .5rem; border: 1px solid currentColor;
         border-radius: 999px; font-size: .75rem; opacity: .7; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: .3rem 1rem; margin: 1.5rem 0; }
  dt { opacity: .6; }
  .muted { opacity: .55; font-size: .85rem; }
</style>
</head>
<body>
  <h1>{{.Name}} <span class="tag">private</span></h1>
  <p>{{.Description}}</p>
  <dl>
    <dt>members</dt><dd>{{.Members}}</dd>
    <dt>ingesting</dt><dd>{{.Ingesting}} follow-graphs</dd>
    <dt>access</dt><dd>NIP-42 AUTH required</dd>
  </dl>
  <p class="muted">A private outbox aggregator. This is not a public relay &mdash;
  do not add it to your kind:10002. An operational dashboard lives here in a later phase.</p>
</body>
</html>`))

func landingHandler(cfg *config.Config) http.HandlerFunc {
	data := struct {
		Name        string
		Description string
		Members     int
		Ingesting   int
	}{
		Name:        cfg.RelayInfo.Name,
		Description: cfg.RelayInfo.Description,
		Members:     len(cfg.ResolvedMembers()),
		Ingesting:   len(cfg.IngestPubkeys()),
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("content-type", "text/html; charset=utf-8")
		_ = landingTmpl.Execute(w, data)
	}
}
