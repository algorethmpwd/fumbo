#!/bin/sh
# DVWA native lab, free, no Docker. Loopback only.
# Needs: php-cli php-mysqli php-gd mariadb-server (apt, free).
# Usage: sh scripts/dvwa-native.sh [workdir]
# Then: fumbo --project dvwa.fumbo session rule-add dvwa-auth \
#   --tools '*' --action set-cookie --header Cookie \
#   --value "PHPSESSID=<from jar>; security=low"
#       fumbo --project dvwa.fumbo lab run-external dvwa \
#   --url http://127.0.0.1:8081/ --budget 500 --scope 127.0.0.1
set -eu
WORK="${1:-$HOME/workspace/fumbo-labs}"
mkdir -p "$WORK/run" "$WORK/db"
if [ ! -d "$WORK/DVWA" ]; then
  git clone https://github.com/digininja/DVWA.git "$WORK/DVWA"
fi
cd "$WORK/DVWA"
git rev-parse --short HEAD
cp -n config/config.inc.php.dist config/config.inc.php || true
if [ ! -d "$WORK/db/mysql" ]; then
  mariadb-install-db --datadir="$WORK/db" \
    --auth-root-authentication-method=normal --skip-test-db >/dev/null
fi
mariadbd --user=root --datadir="$WORK/db" \
  --socket="$WORK/run/mysql.sock" --pid-file="$WORK/run/mysql.pid" \
  --bind-address=127.0.0.1 --port=3307 >"$WORK/run/mariadb.log" 2>&1 &
sleep 5
mysql --socket="$WORK/run/mysql.sock" -u root -e \
  "CREATE DATABASE IF NOT EXISTS dvwa;
   CREATE USER IF NOT EXISTS 'dvwa'@'127.0.0.1' IDENTIFIED BY 'dvwa-lab-pass';
   GRANT ALL ON dvwa.* TO 'dvwa'@'127.0.0.1'; FLUSH PRIVILEGES;"
DB_PASSWORD=dvwa-lab-pass DB_PORT=3307 DEFAULT_SECURITY_LEVEL=low \
  php -d allow_url_include=On -d allow_url_fopen=On \
  -S 127.0.0.1:8081 -t . >"$WORK/run/php.log" 2>&1 &
sleep 2
cd "$WORK/run"
curl -s -c cookies.txt http://127.0.0.1:8081/setup.php -o setup.html
TOKEN=$(grep -o "user_token' value='[a-f0-9]*'" setup.html | grep -o '[a-f0-9]\{32\}')
curl -s -b cookies.txt -c cookies.txt \
  -d "create_db=Create+%2F+Reset+Database&user_token=$TOKEN" \
  http://127.0.0.1:8081/setup.php -o /dev/null
curl -s -c jar.txt http://127.0.0.1:8081/login.php -o login.html
TOKEN=$(grep -o "user_token' value='[a-f0-9]*'" login.html | grep -o '[a-f0-9]\{32\}')
curl -s -b jar.txt -c jar.txt \
  -d "username=admin&password=password&Login=Login&user_token=$TOKEN" \
  -o /dev/null http://127.0.0.1:8081/login.php
echo "DVWA up on http://127.0.0.1:8081/ security=low"
echo "PHPSESSID: $(grep PHPSESSID jar.txt | awk '{print $7}')"
echo "Stop: pkill -f 'php -d allow_url_include'; mysqladmin --socket=$WORK/run/mysql.sock -u root shutdown"
