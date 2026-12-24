# SubWeaver

把多个机场的节点整理成分组，给 Surge 提供稳定的 SOCKS5 地址。切换节点时无需修改 Surge 配置。网关不可用时，Shadowrocket 和 Clash.Meta 还能使用已导入的节点直接连接。

[快速部署](#快速部署) · [飞牛图形界面部署](#飞牛图形界面部署) · [客户端接入](#客户端接入) · [更新与排查](#更新与排查)

![分组与策略，显示每组的 SOCKS5 地址、当前出口和延迟](docs/images/groups.png)

<details>
<summary>查看节点页与按订阅源测速</summary>

![节点按订阅来源分组，可按协议筛选并查看各节点延迟](docs/images/nodes.png)

</details>

截图来自飞牛部署的 Web 界面，节点、订阅源和延迟均为演示数据。

## 快速部署

适合飞牛 NAS 或其他 Linux Docker 主机。需要 Docker Compose v2（支持 `up --wait`）、已运行的 MySQL 8.0.18+ 和外部 Docker 网络 `mysql-network`。SubWeaver 只部署应用，复用已有数据库服务。

### 首次安装

在 NAS 终端执行。将 `192.168.0.4` 换成 NAS 的局域网 IPv4，将最后一个 `mysql` 换成实际 **MySQL 容器名**。可用 `docker ps` 查看。

```sh
git clone https://github.com/heshixiancn/subweaver.git
cd subweaver
./deploy.sh init 192.168.0.4 mysql
```

脚本从 Docker 读取网段，在现有 MySQL 容器内执行 [sql/init.sql](sql/init.sql)，创建数据库、11 张表及受网段限制的应用账号。随后生成随机密码并写入权限为 `600` 的 `.env`，拉取镜像，等待应用健康检查通过。管理员密码仅在 MySQL 容器内使用。

首次安装要求 MySQL 容器已接入 `mysql-network`，内部端口为 3306，含 `mysql` 客户端，可通过容器内的 `MYSQL_ROOT_PASSWORD` 或 `MYSQL_ROOT_PASSWORD_FILE` 登录。已有账号、数据库由其他管理员维护或需要自定义端口时，使用下方手动方式。

打开 [管理页面](http://192.168.0.4:15017/) 并立即设置管理密码。使用其他 IP 或端口时以脚本输出为准。

> 分组 SOCKS5 端口无需认证。仅向可信局域网开放，避免公网端口映射。请妥善保管 `.env` 和包含节点凭据的订阅链接。

## 飞牛图形界面部署

已用上面的脚本安装可跳过本节。手动部署只需要 [docker-compose.yml](docker-compose.yml)、[.env.example](.env.example) 和 [sql/init.sql](sql/init.sql)。

1. 在飞牛 Docker 中确认 MySQL 已接入 `mysql-network`。查看该网络的 IPv4 子网，也可以执行下方命令。
2. 将 `init.sql` 中的全部 `MYSQL_CLIENT_NET` 替换为网络地址和点分掩码。例如 `172.20.0.0/16` 对应 `172.20.0.0/255.255.0.0`。用管理员账号执行整个文件，保存 `CREATE USER` 返回的随机密码。重复执行不会清空表或重置已有账号密码。
3. 将 `.env.example` 复制为 `.env`，与 `docker-compose.yml` 放在同一目录。填写下表中的参数，密码用单引号包裹。已有完整数据库和账号可直接从这一步开始。
4. 在飞牛 Docker 的 Compose 中选择该目录和编排文件，创建并启动项目。确认端口映射使用了 NAS 的实际地址。

```sh
docker network inspect mysql-network --format '{{json .IPAM.Config}}'
```

| 变量 | 示例 | 用途 |
|---|---|---|
| `LAN_IP` | `192.168.0.4` | 绑定管理和代理端口，也作为 Surge 配置中的中转地址 |
| `WEB_PORT` | `15017` | 宿主机管理端口，容器内部为 5017 |
| `MYSQL_HOST` | `mysql` | 共享网络中的数据库容器名或别名 |
| `MYSQL_PORT` | `3306` | MySQL 容器内部端口，无需对外发布 |
| `MYSQL_USER` / `MYSQL_DATABASE` | `subweaver` | 与初始化脚本中的账号及库名一致 |
| `MYSQL_PASSWORD` | 首次创建时生成 | 应用专用密码 |

## 客户端接入

1. 在「节点」添加订阅源，刷新后测速。可单独测试某个来源。
2. 在「分组与策略」选择跨来源节点，设置策略或手动指定出口。确认卡片显示 SOCKS5 地址和当前出口。
3. 打开「发布订阅」，按客户端选择全量配置或订阅链接。

| 客户端 | 使用方式 |
|---|---|
| Surge | 导入全部中转分组配置，或把分组卡片上的地址添加为 SOCKS5 代理 |
| Shadowrocket | 导入全量配置以使用分组和规则。仅需要节点时选择聚合订阅 |
| Clash.Meta | 导入 YAML，包含兼容节点、非空分组和可转换的规则。随机策略转为轮询，手选节点排在首位 |

默认发布 `18080–18089` 的 TCP 和 UDP 端口。超过此范围时需同步调整 Compose 映射。客户端应使用 NAS 的局域网地址。下面的命令可从同一局域网内验证首个分组，请按实际地址替换。

```sh
curl --max-time 15 --proxy socks5h://192.168.0.4:18080 -I https://www.gstatic.com/generate_204
```

## 更新与排查

已有 `.env` 时直接执行以下命令。脚本拉取 `ghcr.io/heshixiancn/subweaver:latest` 并更新服务，跳过数据库初始化。旧版使用 `.env.local` 的用户请先将配置复制到 `.env`，要保留原管理端口可设置 `WEB_PORT=5017`。

```sh
./deploy.sh
docker compose ps
docker compose logs --tail=100 subweaver
```

- **初始化中断**。如果留下 `.env.pending`，先检查数据库账号是否已创建。已创建时保留其中的密码，补齐授权后将文件改名为 `.env`。未创建时移走临时文件再重试。
- **数据库拒绝连接**。检查网络别名、共享网段、账号来源和密码。MySQL 独立运行，应用对临时连接故障最多重试 9 次。
- **网关不通**。确认卡片上的分组端口已发布，检查 NAS 防火墙和局域网可达性。容器内的健康检查只验证管理服务。
- **备份**。持久数据在 MySQL 中。订阅文件在容器的 `/tmp/subweaver-output` 重新生成，无需挂载宿主机目录。Docker 日志按每个文件 10 MB、最多 3 个文件轮转。

### 旧版迁移

先停止旧服务并备份原数据，手动执行初始化 SQL，准备好 `.env`，确保新表为空。在首次启动前按来源只执行一种迁移。

**SQLite** 将原数据库放在 `data/shadowrocket.db`。

```sh
docker compose run --rm --no-deps -v "$PWD/data:/legacy:ro" subweaver python db.py /legacy/shadowrocket.db
```

**旧版 MySQL 单表** 先替换 [旧表读取授权](sql/05_legacy_access.sql) 中的网段并执行，再运行以下命令。

```sh
docker compose run --rm --no-deps subweaver python db.py --from-snapshot
```

迁移后执行 `./deploy.sh`。保留旧库作为备份。回退时使用 `v1-pre-rewrite` 对应版本及原数据，新写入的数据不会回写旧库。

## 本地开发

安装 sing-box 1.12.14（含 QUIC、uTLS、Clash API），用 `SING_BOX_BIN` 指定路径。配置 `.env.local`，使用开发数据库，随后执行以下命令。

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
./start.sh
```

## 流量与测速

常驻 sing-box 通过本地认证 SOCKS 入口按节点 ID 请求测速地址，HTTP 2xx 计成功。默认端口 31999，可用 PROBE_PORT 调整。管理 API 仅监听回环地址。手动选择优先，清除后恢复策略。延迟优先使用 URLTest，轮询和随机每 30 秒轮换，故障转移按周期检查并选首个通过的节点。改变节点或监听配置需要重启网关，会断开已有连接。

支持 SS、VMess、VLESS、Trojan、Hysteria、Hysteria2、TUIC、AnyTLS、SOCKS5、HTTP(S) 和密码 SSH 的常见配置。另支持用户态 WireGuard、SOCKS5 over TLS（仅 TCP）、VMess/VLESS/Trojan 的 HTTPUpgrade 传输，以及 SS 的 simple-obfs 和 v2ray-plugin（WebSocket）。页面标注「支持中转」表示能生成网关配置，实际可用性以代理请求测试为准。其他协议可以保留在订阅中，仅端口可达不代表代理成功。上游 DNS、网络限制和协议参数仍会影响连通性。
