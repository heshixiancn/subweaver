"""Relational MySQL store for a single application process."""
import copy
import atexit
import threading
import json
from relational import TABLES, HEALTH, rows, unpack, write_diff
import os
import sys
import time
from contextlib import closing, contextmanager

import pymysql
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), '.env.local'))
load_dotenv()


class Conflict(Exception):
    pass


class Store:
    def __init__(self):
        self.options = dict(host=os.environ['MYSQL_HOST'], port=int(os.getenv('MYSQL_PORT', '3306')),
                            user=os.environ['MYSQL_USER'], password=os.environ['MYSQL_PASSWORD'],
                            database=os.environ['MYSQL_DATABASE'], charset='utf8mb4',
                            connect_timeout=5, read_timeout=10, write_timeout=10)
        if os.getenv('MYSQL_SSL_CA'):
            self.options.update(ssl_ca=os.environ['MYSQL_SSL_CA'], ssl_verify_cert=True,
                                ssl_verify_identity=True)
        for attempt in range(10):
            try:
                self.initialize()
                break
            except pymysql.err.OperationalError as exc:
                if exc.args[0] not in (2002, 2003, 2006, 2013) or attempt == 9:
                    raise
                print(f"MySQL 尚未就绪，重试 {attempt + 1}/9", flush=True)
                time.sleep(min(2 ** attempt, 5))

    def initialize(self):
        self.cached = None
        self.lock = threading.RLock()
        self.connection = None
        atexit.register(self.close)
        with closing(self.connect()) as conn, conn.cursor() as cur:
            cur.execute("SELECT revision FROM sw_state WHERE id=1")
            if not cur.fetchone():
                raise RuntimeError("请先执行 sql/init.sql")

    def connect(self):
        return pymysql.connect(**self.options)

    def close(self):
        with self.lock:
            if self.connection is not None:
                self.connection.close()
                self.connection = None

    @contextmanager
    def session(self):
        # 请求持有 store 锁期间复用连接，退出时清理事务状态。
        if self.connection is None:
            self.connection = self.connect()
        conn = self.connection
        try:
            conn.ping(reconnect=True)
            yield conn
            conn.rollback()
        except BaseException:
            conn.close()
            self.connection = None
            raise

    def load_all(self):
        with self.lock, self.session() as conn, conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            cur.execute('SELECT revision,legacy_pending FROM sw_state WHERE id=1')
            rev, pending = cur.fetchone()
            if self.cached is not None and self.cached['_revision'] == rev:
                return copy.deepcopy(self.cached)
            if pending:
                raise RuntimeError('请先执行 python db.py --from-snapshot')
            self.cached = dict(unpack(cur), _revision=rev)
            return copy.deepcopy(self.cached)

    def save_all(self, data, from_snapshot=False):
        with self.lock, self.session() as conn, conn.cursor() as cur:
            rev = data['_revision']
            if rev and self.cached is None:
                self.load_all()
            if rev and self.cached['_revision'] != rev:
                raise Conflict()
            cur.execute('UPDATE sw_state SET revision=revision+1,legacy_pending=0 '
                        'WHERE id=1 AND revision=%s AND (legacy_pending=0 OR %s)',(rev,from_snapshot))
            if not cur.rowcount:
                raise Conflict('配置已变化或迁移目标已有数据')
            before = rows(self.cached) if rev else {k:{} for k in TABLES}
            if not rev:
                for table in TABLES:
                    cur.execute(f'SELECT 1 FROM `{table}` LIMIT 1')
                    if cur.fetchone():
                        raise Conflict('目标表已有数据，拒绝覆盖')
            after = rows(data)
            # Configuration edits must not revert probes completed during a fetch.
            for key, node in after['nodes'].items():
                previous = before['nodes'].get(key)
                if previous and previous[3:] == node[3:]:
                    if key in before['node_health']:
                        after['node_health'][key] = before['node_health'][key]
                    else:
                        after['node_health'].pop(key,None)
            write_diff(cur,before,after)
            conn.commit()
            data['_revision'] += 1
            self.cached = None

    def save_health(self, targets, revision):
        with self.lock, self.session() as conn, conn.cursor() as cur:
            cur.execute('SELECT revision FROM sw_state WHERE id=1 FOR SHARE')
            if cur.fetchone()[0] != revision:
                raise Conflict()
            values = [(n['id'],*(n.get(k) for k in HEALTH)) for n in targets]
            if values:
                updates = ','.join(f'{k}=VALUES({k})' for k in HEALTH)
                cur.executemany('INSERT INTO node_health (node_id,'+','.join(HEALTH)+') '
                                'VALUES (%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE '+updates,values)
            conn.commit()
            if self.cached is not None and self.cached['_revision'] == revision:
                by_id = {n['id']:n for n in targets}
                for n in self.cached['nodes']:
                    if n['id'] in by_id:
                        n.update({k:by_id[n['id']].get(k) for k in HEALTH})

    def snapshot(self):
        with closing(self.connect()) as conn, conn.cursor() as cur:
            cur.execute('SELECT payload FROM sw_config WHERE id=1')
            record = cur.fetchone()
            if not record:
                raise ValueError('旧配置不存在')
            return dict(json.loads(record[0]), _revision=0)


def legacy(path):
    import sqlite3
    from pathlib import Path
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        db.execute('BEGIN')
        data = dict(db.execute('SELECT key,value FROM kv'))
        data['settings'] = json.loads(data.get('settings') or '{}')
        for table in ('subscriptions','nodes','groups'):
            data[table] = [json.loads(r[0]) for r in db.execute(f'SELECT data FROM {table} ORDER BY pos')]
        return dict(data, _revision=0)


if __name__ == '__main__':
    store = Store()
    snapshot = store.snapshot() if sys.argv[1] == '--from-snapshot' else legacy(sys.argv[1])
    store.save_all(snapshot, from_snapshot=sys.argv[1] == '--from-snapshot')
    print('已迁移', {k:len(snapshot[k]) for k in ('subscriptions','nodes','groups')})
