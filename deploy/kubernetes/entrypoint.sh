#!/bin/sh
# SENTINEL-AGENTIC-FIM — démarrage de l'agent sur un nœud Kubernetes.
# /node : répertoire de l'agent sur le nœud (hostPath /var/lib/sentinel-fim-k8s)
# /secret : secret Kubernetes (server, ca.pem, enroll_secret)
set -eu
NODE_DIR=/var/lib/sentinel-fim-k8s
umask 077
mkdir -p /node/bin /node/etc /node/data
# a newer image replaces the binary on the node (same check as a signed upgrade: the image digest)
cp /opt/sentinel-fim/sentinel-fim-agent /node/bin/sentinel-fim-agent.new && chmod 0755 /node/bin/sentinel-fim-agent.new && mv -f /node/bin/sentinel-fim-agent.new /node/bin/sentinel-fim-agent
install -m 0644 /secret/ca.pem /node/etc/ca.pem
[ -s /node/data/node_key ] || install -m 0600 /secret/enroll_secret /node/etc/enroll_secret
SERVER=$(cat /secret/server)
cat > /node/etc/agent.json <<EOF2
{"server": "$SERVER", "ca_file": "$NODE_DIR/etc/ca.pem", "secret_file": "$NODE_DIR/etc/enroll_secret", "data_dir": "$NODE_DIR/data", "log_file": "$NODE_DIR/agent.log"}
EOF2
chmod 0600 /node/etc/agent.json
# the node's mount namespace: host paths, host processes (hostPID), host network
exec nsenter --target 1 --mount -- "$NODE_DIR/bin/sentinel-fim-agent" run -config "$NODE_DIR/etc/agent.json"
