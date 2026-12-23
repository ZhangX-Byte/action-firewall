#!/bin/bash
# Load test and rehearsal of a restore against a MySQL 8.4 of their own, in containers.
#
#   bash scripts/ops-check.sh load [flags of scripts/loadtest]
#   bash scripts/ops-check.sh restore     # by a dump, to a point in time, and without protection
#   bash scripts/ops-check.sh all
#
# Needs a Linux host with Docker, and access to the Go modules and to repo.mysql.com.
# It publishes no port, uses no existing database and removes what it has created. If
# something fails, the logs stay in the directory that the last line names.
# AF_GOMOD_VOLUME and AF_GOPROXY help where the Go modules cannot be downloaded,
# AF_MYSQL_MEMORY, AF_MYSQL_CPUS and AF_MYSQL_FLAGS change the database.
set -euo pipefail
what="${1:-}"
case "$what" in load|restore|all) shift ;; *) sed -n '2,12p' "$0"; exit 2 ;; esac
[ "$what" = load ] || [ $# = 0 ] || { echo "only load takes flags" >&2; exit 2; }

src="$(cd "$(dirname "$0")/.." && pwd)"
id="af-ops-$$-$RANDOM"
umask 077
work="$(mktemp -d)"
mkdir "$work/bin" "$work/tmp"
password="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
result=1
cleanup() {
  docker rm -f -v "$id-build" "$id-run" "$id-mysql" >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  rm -f "$work/mysql.env" "$work/run.env"
  if [ "$result" = 0 ]; then rm -rf "$work"; else echo "failed; logs in $work/tmp" >&2; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "building"
docker run --rm --name "$id-build" --memory 3g -v "$src:/src:ro" -v "$work/bin:/out" -v "${AF_GOMOD_VOLUME:-af-ops-gomod}:/go/pkg/mod" -w /src \
  -e CGO_ENABLED=0 -e GOTOOLCHAIN=local ${AF_GOPROXY:+-e "GOPROXY=$AF_GOPROXY"} golang:1.25-alpine \
  sh -c 'set -e; for p in ./cmd/action-firewall ./scripts/loadtest ./scripts/rehearse-restore; do go build -buildvcs=false -trimpath -o /out/ $p; done'
if [ "$what" != load ]; then
  # The image of MySQL has everything but mysqlbinlog. Take it from the package of the same version.
  docker run --rm --name "$id-build" --memory 1g -v "$work/bin:/out" --entrypoint sh mysql:8.4 -c 'set -e; cd /tmp
    curl -fsSL --retry 3 -o client.rpm "https://repo.mysql.com/yum/mysql-8.4-community/el/9/$(uname -m)/mysql-community-client-$MYSQL_VERSION.$(uname -m).rpm"
    rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-mysql; rpm -K client.rpm; rpm -i --nodeps --replacefiles client.rpm; cp /usr/bin/mysqlbinlog /out/'
fi

echo "MYSQL_ROOT_PASSWORD=$password" > "$work/mysql.env"
docker network create "$id" >/dev/null
# shellcheck disable=SC2086 # AF_MYSQL_FLAGS holds several
docker run -d --name "$id-mysql" --network "$id" --network-alias mysql --env-file "$work/mysql.env" \
  --memory "${AF_MYSQL_MEMORY:-2g}" --cpus "${AF_MYSQL_CPUS:-4}" mysql:8.4 \
  --character-set-server=utf8mb4 --collation-server=utf8mb4_bin --transaction-isolation=READ-COMMITTED --max-connections=500 \
  ${AF_MYSQL_FLAGS:-} >/dev/null
# While it initializes, MySQL does not listen on TCP.
for i in $(seq 120); do
  docker exec "$id-mysql" sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysqladmin --protocol=TCP -h127.0.0.1 -uroot --silent ping' >/dev/null 2>&1 && break
  [ "$i" != 120 ] || { docker logs --tail 20 "$id-mysql" >&2; exit 1; }
  sleep 1
done

# The image of MySQL has mysqldump and mysql, and our programs need nothing.
tool() { # database program flags...
  local database="$1" program="$2"; shift 2
  echo "ACTION_FIREWALL_MYSQL_DSN=root:$password@tcp(mysql:3306)/$database" > "$work/run.env"
  docker run --rm --name "$id-run" --memory 2g --network "$id" -e PATH=/usr/local/bin:/usr/bin:/bin:/out --env-file "$work/run.env" -v "$work/bin:/out:ro" -v "$work/tmp:/tmp" \
    -v "$src/migrations:/migrations:ro" -w / --entrypoint "/out/$program" mysql:8.4 -allow-remote -migrations /migrations "$@"
}

if [ "$what" != restore ]; then
  echo "== load"
  tool af_load_1 loadtest -start /out/action-firewall "$@"
fi
if [ "$what" != load ]; then
  echo "== restore of a dump"
  tool af_rehearse_1 rehearse-restore -program /out/action-firewall
  echo "== restore to a point in time"
  tool af_rehearse_2 rehearse-restore -program /out/action-firewall -point-in-time
  echo "== the same without the protection"
  tool af_rehearse_3 rehearse-restore -program /out/action-firewall -unguarded
fi
result=0
echo "ops-check: ok"
