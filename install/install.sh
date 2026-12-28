#!/bin/sh
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"

if [ -d "$DIR/../backend/server/conf/" ]; then
    cp "$DIR/httpd.json" "$DIR/../backend/server/conf/"
fi

# the APIBoss app's own NPMs
if [ -f "$DIR/../backend/apps/apiboss/package.json" ]; then
    (cd "$DIR/../backend/apps/apiboss" && npm ci --omit=dev) || exit 1
fi
