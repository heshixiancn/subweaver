-- MySQL 8.0.18+。将 MYSQL_CLIENT_NET 替换为 mysql-network 的 IPv4 网段（网络地址/点分十进制掩码）。
-- 首次创建时请保存执行结果中的随机密码，用于 MYSQL_PASSWORD。
-- 已存在的同名账号不会重置密码。
CREATE USER IF NOT EXISTS 'subweaver'@'MYSQL_CLIENT_NET'
  IDENTIFIED BY RANDOM PASSWORD;
