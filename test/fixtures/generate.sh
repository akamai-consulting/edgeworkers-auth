#!/bin/sh
# Regenerates TEST-ONLY keys/certificates. Never use these anywhere real.
set -e
cd "$(dirname "$0")"
gen_rsa() {
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.crt" -days 3650 -subj "/CN=$1" 2>/dev/null
}
gen_rsa idp
gen_rsa attacker
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout idp-ec.key -out idp-ec.crt -days 3650 -subj "/CN=idp-ec" 2>/dev/null
