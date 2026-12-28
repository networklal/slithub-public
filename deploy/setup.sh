#!/usr/bin/env bash
# Writes .env with the address and new random secrets. Use: bash setup.sh https://slithub.example.com
set -euo pipefail
cd "$(dirname "$0")"

die() { echo "setup.sh: $*" >&2; exit 1; }

re='^(https?)://([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?$'
[[ $# -eq 1 && $1 =~ $re ]] || die "give one address: http(s)://host or http(s)://host:port, nothing after it"
url=$1 scheme=${BASH_REMATCH[1]} host=${BASH_REMATCH[2]}
[ ! -e .env ] || die ".env exists. It holds the keys of this installation, so it is not overwritten."

rand() { openssl rand -base64 "$1" | tr '+/' '-_' | tr -d '=\r\n'; }
db=$(rand 18) key=$(rand 32) lfs=$(rand 32) oauth=$(rand 32) token=$(rand 64)
[[ ${#db} -eq 24 && ${#key} -eq 43 && ${#lfs} -eq 43 && ${#oauth} -eq 43 && ${#token} -eq 86 ]] || die "openssl returned too little data"

umask 077
{
  echo "SLITHUB_DOMAIN=$host"
  echo "SLITHUB_ROOT_URL=$url/"
  if [ "$scheme" = http ]; then echo "SLITHUB_COOKIE_SECURE=false"; fi
  echo "SLITHUB_DB_PASSWORD=$db"
  echo "SLITHUB_SECRET_KEY=$key"
  echo "SLITHUB_INTERNAL_TOKEN=$token"
  echo "SLITHUB_LFS_JWT_SECRET=$lfs"
  echo "SLITHUB_OAUTH2_JWT_SECRET=$oauth"
} > .env
echo "Wrote $PWD/.env. Keep a copy in a safe place."
