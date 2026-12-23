# SubWeaver

聚合多机场订阅，按来源和手选节点分组。Surge 使用分组 SOCKS5 网关，Shadowrocket 可独立导入全量订阅与配置。管理页面保留分流规则、DNS、静态导出与按来源测速。

## 部署

准备一个已有的 MySQL 8 数据库，字符集 utf8mb4。复制 .env.example 为 .env，填写 MYSQL_HOST、MYSQL_PORT、MYSQL_DATABASE、MYSQL_USER、MYSQL_PASSWORD。账户需要创建 sw_config 表及查询、写入和更新权限。MYSQL_SSL_CA 可指定容器内挂载的 CA 文件。配置以带版本号的 JSON 保存，写入冲突时返回 409。单实例运行。

Docker 中 MYSQL_HOST 应为容器能访问的地址。SS_SOCKS_ADVERTISE 填客户端可访问的宿主机地址。仅在可信网络开放 5017 和无认证的 18080–18089 TCP/UDP 端口。SUBWEAVER_HTTP_PROXY 只控制订阅下载。

```sh
docker build -t subweaver:local .
```

Compose 默认引用 GHCR latest。测试本地构建时将 image 改为 subweaver:local，或等待新版镜像发布并执行 docker compose pull。

升级旧版时先停止旧服务，备份整个 data 目录，确保目标库为空。在第一次启动新版之前执行以下迁移。全新安装跳过迁移。

```sh
docker compose run --rm --no-deps subweaver python db.py /app/data/shadowrocket.db
docker compose up -d
```

迁移只读 SQLite，保留节点、分组、规则、密码哈希与发布令牌。已有配置会拒绝覆盖。回退时使用 v1-pre-rewrite 对应镜像及原数据备份，新写入 MySQL 的变更不会回写旧库。

本地开发安装 sing-box 1.12.14（含 QUIC、uTLS、Clash API），用 SING_BOX_BIN 指定路径。配置 .env 后执行以下命令。

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
./start.sh
```

## 流量与测速

常驻 sing-box 通过本地认证 SOCKS 入口按节点 ID 请求测速地址，HTTP 2xx 计成功。默认端口 31999，可用 PROBE_PORT 调整。管理 API 仅监听回环地址。手动选择优先，清除后恢复策略。延迟优先使用 URLTest，轮询和随机每 30 秒轮换，故障转移按周期检查并选首个通过的节点。改变节点或监听配置需要重启网关，会断开已有连接。

支持 SS、VMess、VLESS、Trojan、Hysteria、Hysteria2、TUIC、AnyTLS、SOCKS5、HTTP(S) 和密码 SSH 的常见配置。其他协议可以保留在订阅中，仅端口可达不代表代理成功。上游 DNS、网络限制和协议参数仍会影响连通性。
