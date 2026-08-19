#!/bin/sh
set -eu
export VAULT_ADDR=http://127.0.0.1:8200
INIT_FILE=/vault/file/init.json
vault server -config=/vault/config/vault.hcl &
VAULT_PID=$!
trap 'kill $VAULT_PID; wait $VAULT_PID' INT TERM
while true; do
  STATUS=0
  vault status >/dev/null 2>&1 || STATUS=$?
  [ "$STATUS" -eq 0 ] || [ "$STATUS" -eq 2 ] && break
  sleep 1
done
if ! vault operator init -status >/dev/null 2>&1; then
  INIT_OUTPUT=$(vault operator init -key-shares=1 -key-threshold=1 -format=json)
  printf '%s\n' "$INIT_OUTPUT" > "$INIT_FILE"
fi
UNSEAL_KEY=$(awk -F'"' '/"unseal_keys_b64"/ { getline; print $2; exit }' "$INIT_FILE")
ROOT_TOKEN=$(sed -n 's/.*"root_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$INIT_FILE")
vault operator unseal "$UNSEAL_KEY" >/dev/null
VAULT_TOKEN="$ROOT_TOKEN" vault token create -id=root -policy=root >/dev/null 2>&1 || true
wait $VAULT_PID
