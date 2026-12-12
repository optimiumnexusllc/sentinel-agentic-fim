#!/bin/bash
# Recette de la preuve à long terme de l'archive : sceaux signés Ed25519 et
# SLH-DSA (FIPS 205), horodatés par une autorité RFC 3161 indépendante
# (openssl ts), exportés et vérifiés hors plateforme, altération détectée.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
cd "$ROOT/server"
go build -o "$W/srv" ./cmd/sentinel-fim-server
go build -o "$W/verify" ./cmd/sentinel-fim-sealverify
# --- authority: own root, time-stamping certificate (critical usage)
T="$W/tsa"; mkdir -p "$T"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/ca.key" -out "$T/ca.pem" -days 30 -subj "/CN=Racine horodatage recette" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$T/tsa.key" -out "$T/tsa.csr" -subj "/CN=TSA recette/O=Banque" 2>/dev/null
printf "extendedKeyUsage=critical,timeStamping\nkeyUsage=digitalSignature\n" > "$T/ext.cnf"
openssl x509 -req -in "$T/tsa.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -out "$T/tsa.pem" -days 30 -extfile "$T/ext.cnf" 2>/dev/null
echo 01 > "$T/serial"
printf '[ tsa ]\ndefault_tsa = t\n[ t ]\nserial = %s\ncrypto_device = builtin\nsigner_digest = sha256\ndefault_policy = 1.3.6.1.4.1.99999.1\ndigests = sha256\naccuracy = secs:1\ness_cert_id_alg = sha256\n' "$T/serial" > "$T/ts.cnf"
cat > "$T/srv.py" <<PY
import http.server, subprocess
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        q = self.rfile.read(int(self.headers['Content-Length']))
        r = subprocess.run(['openssl','ts','-reply','-config','$T/ts.cnf','-queryfile','/dev/stdin','-signer','$T/tsa.pem','-inkey','$T/tsa.key','-out','-'], input=q, capture_output=True)
        self.send_response(200); self.send_header('Content-Type','application/timestamp-reply'); self.end_headers(); self.wfile.write(r.stdout)
s = http.server.HTTPServer(('127.0.0.1', 0), H)
open('$T/port', 'w').write(str(s.server_address[1]))
s.serve_forever()
PY
python3 "$T/srv.py" &
for _ in $(seq 40); do [ -s "$T/port" ] && break; sleep 0.2; done
TSA_PORT=$(cat "$T/port")
# --- server with two completed daily segments
D="$W/data"; mkdir -p "$D/db/events"
for n in 3 2; do
  day=$(date -u -d "-$n day" +%Y%m%d)
  echo "{\"id\":\"e2e-$day\",\"path\":\"/etc/shadow\",\"action\":\"modified\"}" > "$D/db/events/events-$day.jsonl"
done
export SAF_PASSWORD="E2e-Password-2026!" SAF_URL="https://127.0.0.1:18444"
SAF_ADMIN_PASSWORD="$SAF_PASSWORD" "$W/srv" -data "$D" -listen 127.0.0.1:18444 -public-host localhost > "$W/srv.log" 2>&1 &
for _ in $(seq 40); do curl -fsk "$SAF_URL/api/v1/agent/ca.pem" >/dev/null 2>&1 && break; sleep 0.5; done
cd "$ROOT"
python3 - "$T/ca.pem" "$W/export.json" "$TSA_PORT" <<'PY'
import sys, json, ssl, urllib.request
sys.path.insert(0, "tools/e2e")
import safctl
safctl.login()
_, cur = safctl.call("GET", "/api/settings")
st = cur["settings"]; st["tsa_url"] = "http://127.0.0.1:%s/tsr" % sys.argv[3]; st["tsa_ca_pem"] = open(sys.argv[1]).read()
code, r = safctl.call("PUT", "/api/settings", st); assert code == 200, r
code, r = safctl.call("POST", "/api/seals/timestamp", {}); assert code == 200 and r["count"] == 2, r
_, v = safctl.call("GET", "/api/seals")
assert v["ok"] and len(v["seals"]) == 2, v
for s in v["seals"]:
    assert s["status"] == "ok" and s["pq_status"] == "ok" and s["ts_status"] == "trusted", {k: s.get(k) for k in ("day", "status", "pq_status", "ts_status", "tsa", "ts_error")}
    print(" ", s["day"], "intègre · SLH-DSA valide · horodatage reconnu", s["ts_time"], s["tsa"])
_, ex = safctl.call("GET", "/api/seals/export")
json.dump(ex, open(sys.argv[2], "w"))
PY
echo "==> vérification hors plateforme"
"$W/verify" -segments "$D/db/events" -tsa-ca "$T/ca.pem" "$W/export.json"
echo "==> altération d'un segment scellé"
f=$(ls "$D/db/events"/events-*.jsonl | head -1)
echo '{"id":"injecte"}' >> "$f"
if "$W/verify" -segments "$D/db/events" -tsa-ca "$T/ca.pem" "$W/export.json"; then echo "ÉCHEC : altération non détectée"; exit 1; fi
python3 - <<'PY'
import sys; sys.path.insert(0, "tools/e2e")
import safctl
safctl.login()
_, v = safctl.call("GET", "/api/seals")
assert not v["ok"] and any(s["status"] == "altered" for s in v["seals"]), [(s["day"], s["status"]) for s in v["seals"]]
print("  console : altération signalée")
PY
echo "==> recette réussie"
