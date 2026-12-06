#!/bin/sh
set -eu
config=/etc/filebeat/filebeat.yml
grep -Eq '^[[:space:]]+archives:[[:space:]]*$' "$config"
sed -i '/^[[:space:]]*archives:[[:space:]]*$/,+1 s/^\([[:space:]]*enabled:\).*/\1 true/' "$config"
