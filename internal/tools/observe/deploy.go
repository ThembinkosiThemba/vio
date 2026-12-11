package observe

import (
	"encoding/json"

	"github.com/ThembinkosiThemba/vio/internal/tools"
)

// deployStatusScript lists what vio has deployed: apps under /srv with their
// current release, vio containers, and vio's proxy sites. It only reads.
const deployStatusScript = `for d in /srv/*/; do
  [ -d "$d/releases" ] || continue
  app=$(basename "$d")
  cur=$(cat "$d/current" 2>/dev/null || echo none)
  rels=$(ls -1t "$d/releases" 2>/dev/null | grep -v '\.tar$' | tr '\n' ' ')
  echo "app $app  current: $cur  releases: $rels"
done
echo "--- containers"
command -v docker >/dev/null && docker ps -a --filter name=vio- --format '{{.Names}}  {{.Status}}  {{.Ports}}' || echo "docker not installed"
echo "--- proxy sites"
ls -1 /etc/nginx/conf.d/vio-*.conf /etc/caddy/vio/*.caddy 2>/dev/null || echo none
echo "--- certificates"
command -v certbot >/dev/null && certbot certificates 2>/dev/null | grep -E 'Certificate Name|Domains|Expiry' || echo "certbot not installed"`

var deployStatus = cmdTool{
	name:   "deploy_status",
	desc:   "Show what vio has deployed on a server: apps under /srv with their current and past releases, vio's containers, proxy sites and TLS certificates.",
	schema: `{"type":"object","properties":{}}`,
	sudo:   true,
	build: func(_ *tools.Host, raw json.RawMessage) ([]string, error) {
		return []string{"sh", "-c", deployStatusScript}, nil
	},
}
