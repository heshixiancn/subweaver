-- MYSQL_CLIENT_NET 须与 03_user.sql 保持一致。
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
