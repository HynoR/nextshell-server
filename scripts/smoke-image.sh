#!/bin/bash
# Starts an image as deploy/compose.yaml does, on throwaway volumes, and checks what a user relies on:
# it comes up, takes an account, keeps key, certificate and data over a restart with a new container,
# and will not make a new key for an old database. scripts/smoke-image.sh <image>
set -euo pipefail
IMAGE=${1:?usage: scripts/smoke-image.sh <image>}
N=nextshell-panel-smoke-$$
cleanup() { docker rm -f $N >/dev/null 2>&1 || true; docker volume rm $N-data $N-config >/dev/null 2>&1 || true; }
trap cleanup EXIT
start() {
  docker rm -f $N >/dev/null 2>&1 || true
  docker run -d --name $N --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
    -p 127.0.0.1::8443 -v $N-data:/data -v $N-config:/config "$IMAGE" >/dev/null
  URL=https://$(docker port $N 8443/tcp | head -1)
  for _ in $(seq 60); do curl -skf "$URL/api/sync/v1/info" && echo && return; sleep 0.5; done
  docker logs $N; exit 1
}
fingerprint() { docker logs $N 2>&1 | sed -n 's/.*证书指纹.*：\([0-9A-F:]*\)$/\1/p'; }
login() {
  curl -skf "$URL/api/sync/v1/auth/device" -H 'Content-Type: application/json' \
    -d '{"user":"smoke","password":"smoke-password","deviceName":"smoke"}' | grep -q '"token"'
}
start
FP=$(fingerprint)
[ ${#FP} -eq 95 ]
echo smoke-password | docker exec -i $N nextshell-panel user add smoke --role admin
login
for _ in $(seq 40); do H=$(docker inspect -f '{{.State.Health.Status}}' $N); [ "$H" = healthy ] && break; sleep 1; done
[ "$H" = healthy ] || { echo "health: $H"; docker inspect -f '{{json .State.Health}}' $N; exit 1; }
start
[ "$(fingerprint)" = "$FP" ]
login
docker rm -f $N >/dev/null
docker volume rm $N-config >/dev/null
if docker run --rm -v $N-data:/data -v $N-config:/config "$IMAGE"; then echo "started without its master key"; exit 1; fi
echo "image ok"
