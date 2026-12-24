-- SubWeaver | MySQL 8.0.18+
-- 管理员执行。先全文替换 MYSQL_CLIENT_NET，例如 172.20.0.0/255.255.0.0。
-- 新账号的随机密码仅在首次执行时返回。重复执行不会清空表或修改已有密码。
-- 已有数据库请先备份。本脚本不升级旧表结构。

-- 使用管理员账号执行。重复执行不会删除已有数据库。
CREATE DATABASE IF NOT EXISTS `subweaver`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

USE subweaver;

CREATE TABLE IF NOT EXISTS sw_state (
 id TINYINT PRIMARY KEY, revision BIGINT NOT NULL, legacy_pending BOOLEAN NOT NULL DEFAULT FALSE
) ENGINE=InnoDB;
INSERT INTO sw_state (id,revision,legacy_pending)
SELECT 1,0,EXISTS(SELECT 1 FROM information_schema.tables
                  WHERE table_schema=DATABASE() AND table_name='sw_config')
ON DUPLICATE KEY UPDATE id=1;

CREATE TABLE IF NOT EXISTS users (
 id TINYINT PRIMARY KEY, password_hash VARCHAR(512), secret_key VARCHAR(256) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS publish_tokens (
 id TINYINT PRIMARY KEY, token VARCHAR(256) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS settings (
 setting_key VARCHAR(128) PRIMARY KEY, setting_value JSON NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS rules (
 kind VARCHAR(32) NOT NULL, pos INT NOT NULL, line TEXT NOT NULL,
 PRIMARY KEY(kind,pos)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS subscriptions (
 id VARCHAR(64) PRIMARY KEY, pos INT NOT NULL, name VARCHAR(512) NOT NULL,
 url TEXT NOT NULL, last_update DATETIME, error TEXT, INDEX(pos)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS nodes (
 id VARCHAR(64) PRIMARY KEY, subscription_id VARCHAR(64), pos INT NOT NULL,
 name TEXT NOT NULL, protocol VARCHAR(32) NOT NULL, server VARCHAR(512) NOT NULL,
 port INT NOT NULL, uri MEDIUMTEXT, protocol_options JSON NOT NULL,
 INDEX(subscription_id,pos), INDEX(protocol),
 FOREIGN KEY(subscription_id) REFERENCES subscriptions(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS node_health (
 node_id VARCHAR(64) PRIMARY KEY, alive BOOLEAN, latency_ms INT, probe VARCHAR(40),
 checked_at DATETIME, probe_error TEXT, INDEX(alive,latency_ms),
 FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS proxy_groups (
 id VARCHAR(64) PRIMARY KEY, pos INT NOT NULL, name VARCHAR(512) NOT NULL,
 strategy VARCHAR(32) NOT NULL, is_default BOOLEAN NOT NULL, socks5_enabled BOOLEAN NOT NULL,
 socks5_listen VARCHAR(255), socks5_port INT, test_url TEXT, interval_secs INT, tolerance INT,
 active_node VARCHAR(64), active_node_fingerprint MEDIUMTEXT,
 FOREIGN KEY(active_node) REFERENCES nodes(id) ON DELETE SET NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS group_nodes (
 group_id VARCHAR(64), node_id VARCHAR(64), pos INT NOT NULL,
 PRIMARY KEY(group_id,node_id), INDEX(group_id,pos),
 FOREIGN KEY(group_id) REFERENCES proxy_groups(id) ON DELETE CASCADE,
 FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS group_subscriptions (
 group_id VARCHAR(64), subscription_id VARCHAR(64), pos INT NOT NULL,
 PRIMARY KEY(group_id,subscription_id), INDEX(group_id,pos),
 FOREIGN KEY(group_id) REFERENCES proxy_groups(id) ON DELETE CASCADE,
 FOREIGN KEY(subscription_id) REFERENCES subscriptions(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- MySQL 8.0.18+。将 MYSQL_CLIENT_NET 替换为 mysql-network 的 IPv4 网段（网络地址/点分十进制掩码）。
-- 首次创建时请保存执行结果中的随机密码，用于 MYSQL_PASSWORD。
-- 已存在的同名账号不会重置密码。
CREATE USER IF NOT EXISTS 'subweaver'@'MYSQL_CLIENT_NET'
  IDENTIFIED BY RANDOM PASSWORD;

-- MYSQL_CLIENT_NET 须与上面的 CREATE USER 保持一致。
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`users` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`publish_tokens` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`settings` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`rules` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`subscriptions` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`nodes` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`node_health` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`proxy_groups` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`group_nodes` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, INSERT, UPDATE, DELETE ON `subweaver`.`group_subscriptions` TO 'subweaver'@'MYSQL_CLIENT_NET';
GRANT SELECT, UPDATE ON `subweaver`.`sw_state` TO 'subweaver'@'MYSQL_CLIENT_NET';
SHOW GRANTS FOR 'subweaver'@'MYSQL_CLIENT_NET';
