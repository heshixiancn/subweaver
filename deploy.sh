#!/bin/sh
# Run from the Docker host. Never source user-supplied .env as shell code.
set -eu
cd "$(dirname "$0")"
umask 077
fail() { echo "$*" >&2; exit 1; }
compose() { docker compose --env-file .env -f docker-compose.yml "$@"; }

case "${1:-up}" in
  init)
    [ "$#" -eq 3 ] || fail "用法: ./deploy.sh init <NAS IPv4> <MySQL 容器名>"
    [ ! -e .env ] && [ ! -L .env ] || fail "已有 .env，拒绝覆盖。更新请执行 ./deploy.sh"
    ip=$2
    db=$3
    echo "$ip" | awk -F. 'NF!=4 {exit 1} {for(i=1;i<=4;i++) if ($i !~ /^[0-9]+$/ || $i>255) exit 1}' || fail "NAS IPv4 无效"
    [ "$ip" != 0.0.0.0 ] || fail "请指定实际局域网地址"
    case "$db" in ''|-*|*[!a-zA-Z0-9_.-]*) fail "MySQL 容器名无效";; esac
    docker inspect -f '{{with index .NetworkSettings.Networks "mysql-network"}}{{.IPAddress}}{{end}}' "$db" | grep -q . || fail "MySQL 容器未加入 mysql-network"
    subnet=$(docker network inspect mysql-network -f '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' |
      awk -F/ '/^[0-9.]+\/[0-9]+$/ && $2>0 && $2<=32 {
        printf "%s/", $1
        for(i=0;i<4;i++){
          bits=$2-8*i
          printf "%s%d",(i?".":""),(bits>=8?255:(bits<=0?0:256-2^(8-bits)))
        }
        exit
      }')
    [ -n "$subnet" ] || fail "未找到 mysql-network 的 IPv4 网段"
    [ -s sql/init.sql ] || fail "缺少 sql/init.sql"
    # Save a recoverable credential before applying DDL. Never reset an existing account.
    secret=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#secret}" -eq 48 ] || fail "无法生成数据库密码"
    password="Sw9!$secret"
    # Keep root credentials inside the existing MySQL container.
    admin() {
      docker exec -i "$db" sh -ec '
        if [ -n "${MYSQL_ROOT_PASSWORD_FILE:-}" ]; then
          MYSQL_ROOT_PASSWORD=$(cat "$MYSQL_ROOT_PASSWORD_FILE")
        fi
        export MYSQL_PWD="${MYSQL_ROOT_PASSWORD:?请使用 README 中的手动初始化方式}"
        exec mysql -uroot --batch --raw --skip-column-names
      '
    }
    existing=$(printf "SELECT COUNT(*) FROM mysql.user WHERE User='subweaver' AND Host='%s';\n" "$subnet" | admin)
    [ "$existing" = 0 ] || fail "账号已存在，请用已有密码手动配置 .env"
    [ ! -e .env.pending ] || fail "已有 .env.pending，请检查上次初始化结果"
    (set -C; {
      printf 'LAN_IP=%s\nWEB_PORT=15017\nMYSQL_HOST=%s\n' "$ip" "$db"
      printf "MYSQL_PORT=3306\nMYSQL_USER=subweaver\nMYSQL_DATABASE=subweaver\nMYSQL_PASSWORD='%s'\n" "$password"
    } > .env.pending)
    sed -e "s|MYSQL_CLIENT_NET|$subnet|g" -e "s|IDENTIFIED BY RANDOM PASSWORD|IDENTIFIED BY '$password'|" \
      sql/init.sql | admin >/dev/null || fail "初始化失败，请检查数据库和 .env.pending"
    ln .env.pending .env && rm .env.pending || fail "请检查 .env.pending"

    ;;
  up) [ "$#" -le 1 ] || fail "用法: ./deploy.sh";;
  *) fail "用法: ./deploy.sh [up] 或 ./deploy.sh init <NAS IPv4> <MySQL 容器名>";;
esac
[ -f .env ] || fail "未找到 .env，请先按 README 初始化"
docker network inspect mysql-network >/dev/null
compose config --quiet
compose pull subweaver
compose up -d --wait --wait-timeout 120 subweaver
echo "管理页面 http://$(compose port subweaver 5017)/"
