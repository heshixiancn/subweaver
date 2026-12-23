# SubWeaver

聚合多机场订阅，按来源和手选节点分组。Surge 使用分组 SOCKS5 网关，Shadowrocket 可独立导入全量订阅与配置。管理页面保留分流规则、DNS、静态导出与按来源测速。

发布页提供 Clash.Meta YAML 订阅，客户端直接连接兼容节点。导出包含非空分组和可转换的分流规则，随机策略转为轮询，手选节点排在首位。订阅包含凭据，请勿公开。

## 部署

### 两个独立的 Compose 项目

先启动已有的 MySQL 项目。确保两个项目在同一 Docker 主机，共用外部网络 `mysql-network`，MySQL 在此网络中的服务名或别名为 `mysql`。不需要发布数据库端口。应用在启动时对临时连接故障最多重试 9 次，凭据错误直接报错。

```sh
docker network inspect mysql-network --format '{{json .IPAM.Config}}'
cp .env.example .env.local
```

使用管理员账号按顺序执行 [建库](sql/01_database.sql)、[建表](sql/02_schema.sql)、[创建用户](sql/03_user.sql)、[授权](sql/04_grants.sql)。MySQL 8.0.18 起支持脚本中的随机密码。将授权和用户脚本里的 MYSQL_CLIENT_NET 替换为实际网络地址和掩码。例如网络为 172.20.0.0/16 时使用 172.20.0.0/255.255.0.0。这样容器重建后 IP 变化仍可连接。已有账号可跳过创建用户，按实际账号来源授权。

编辑 .env.local，用单引号包裹第三步返回的 MYSQL_PASSWORD，填写 MySQL 网络别名和容器内端口。LAN_IP 填 Docker 主机局域网地址，默认 192.168.0.4。该地址用于绑定管理页面和无认证分组端口，仅在可信局域网使用。Compose 命令加 --env-file .env.local 才会将其中的 LAN_IP 用于端口插值。

```sh
docker compose --env-file .env.local pull
# 仅旧版迁移执行下一行。先停止旧服务，备份 data，确保新表为空。
docker compose --env-file .env.local run --rm --no-deps -v "$PWD/data:/legacy:ro" subweaver python db.py /legacy/shadowrocket.db
docker compose --env-file .env.local up -d
```

常规运行只将配置持久化在外部 MySQL。订阅文件在容器 /tmp/subweaver-output 内重新生成，无需宿主机目录写权限。需要持久保存静态包时用页面导出功能。

旧 MySQL 单表版本请先备份并停止旧服务，执行建表、授权及 [旧表读取授权](sql/05_legacy_access.sql)，再将上面的 SQLite 迁移命令换成 `docker compose --env-file .env.local run --rm --no-deps subweaver python db.py --from-snapshot`。保留旧 sw_config 作为备份。两种迁移方式只选一种，均在首次启动前执行。

迁移只读旧数据，保留节点、分组、规则、密码哈希与发布令牌。已有配置会拒绝覆盖。回退时使用 v1-pre-rewrite 对应镜像及原数据备份，新写入 MySQL 的变更不会回写旧库。

本地开发安装 sing-box 1.12.14（含 QUIC、uTLS、Clash API），用 SING_BOX_BIN 指定路径。配置 .env.local 后执行以下命令。

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
./start.sh
```

## 流量与测速

常驻 sing-box 通过本地认证 SOCKS 入口按节点 ID 请求测速地址，HTTP 2xx 计成功。默认端口 31999，可用 PROBE_PORT 调整。管理 API 仅监听回环地址。手动选择优先，清除后恢复策略。延迟优先使用 URLTest，轮询和随机每 30 秒轮换，故障转移按周期检查并选首个通过的节点。改变节点或监听配置需要重启网关，会断开已有连接。

支持 SS、VMess、VLESS、Trojan、Hysteria、Hysteria2、TUIC、AnyTLS、SOCKS5、HTTP(S) 和密码 SSH 的常见配置。另支持用户态 WireGuard、SOCKS5 over TLS（仅 TCP）、VMess/VLESS/Trojan 的 HTTPUpgrade 传输，以及 SS 的 simple-obfs 和 v2ray-plugin（WebSocket）。页面标注「支持中转」表示能生成网关配置，实际可用性以代理请求测试为准。其他协议可以保留在订阅中，仅端口可达不代表代理成功。上游 DNS、网络限制和协议参数仍会影响连通性。
