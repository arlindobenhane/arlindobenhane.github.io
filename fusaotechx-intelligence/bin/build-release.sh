#!/usr/bin/env bash
# Cria dist/fusaotechx-intelligence.zip pronto para o cPanel, com vendor/ de produção e sem dados nem segredos.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
out="$tmp/fusaotechx-intelligence"
mkdir -p "$out" "$root/dist"
cd "$root"
cp -r app config cron database docs public resources routes tasks bin .htaccess .env.example composer.json composer.lock README.md "$out/"
mkdir -p "$out/storage"/{logs,reports,evidence,cache,sessions,backups}
cp storage/.htaccess "$out/storage/"
touch "$out/storage"/{logs,reports,evidence,cache,sessions,backups}/.gitkeep
composer install -d "$out" --no-dev --optimize-autoloader --no-interaction --quiet
printf 'Require all denied\n' > "$out/vendor/.htaccess"
rm -f "$root/dist/fusaotechx-intelligence.zip"
(cd "$tmp" && zip -qr9 "$root/dist/fusaotechx-intelligence.zip" fusaotechx-intelligence)
echo "Criado: dist/fusaotechx-intelligence.zip ($(du -h "$root/dist/fusaotechx-intelligence.zip" | cut -f1))"
