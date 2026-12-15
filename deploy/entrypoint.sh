#!/bin/sh
# Starts the panel; on the first start it makes the master key and a self-signed certificate.
# `docker run … <image> <subcommand>` runs that subcommand instead.
set -eu
[ $# -eq 0 ] || exec nextshell-panel "$@"
umask 077
if [ ! -e /config/master.key ]; then
  # A new key cannot open an old database: the config volume is missing, not new.
  if [ -e /data/panel.db ]; then
    echo "错误：/data 里已有数据库，但没有 /config/master.key。请把原来的主密钥放回 config 卷。" >&2
    exit 1
  fi
  nextshell-panel keygen /config/master.key
fi
if [ ! -e /config/cert.pem ] && [ ! -e /config/key.pem ]; then
  nextshell-panel selfcert /config/cert.pem /config/key.pem
fi
exec nextshell-panel serve --listen :8443 --cert /config/cert.pem --key /config/key.pem
