"""Single versioned configuration snapshot, external MySQL only."""
import json
import os
import sys
from contextlib import closing

import pymysql
from dotenv import load_dotenv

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
        with closing(self.connect()) as conn, conn.cursor() as cur:
            cur.execute("CREATE TABLE IF NOT EXISTS sw_config (id INT PRIMARY KEY, "
                        "revision BIGINT NOT NULL, payload JSON NOT NULL) ENGINE=InnoDB")

    def connect(self):
        return pymysql.connect(**self.options)

    def load_all(self):
        with closing(self.connect()) as conn, conn.cursor() as cur:
            cur.execute("SELECT revision,payload FROM sw_config WHERE id=1")
            row = cur.fetchone()
        if not row:
            return dict(nodes=[], subscriptions=[], groups=[], _revision=0)
        return dict(json.loads(row[1]), _revision=row[0])

    def save_all(self, data):
        rev = data['_revision']
        payload = json.dumps({k:v for k,v in data.items() if k != '_revision'}, ensure_ascii=False)
        with closing(self.connect()) as conn, conn.cursor() as cur:
            if rev:
                cur.execute("UPDATE sw_config SET revision=revision+1,payload=%s "
                            "WHERE id=1 AND revision=%s", (payload, rev))
                if not cur.rowcount:
                    raise Conflict()
            else:
                try:
                    cur.execute("INSERT INTO sw_config VALUES (1,1,%s)", (payload,))
                except pymysql.IntegrityError as exc:
                    raise Conflict('目标库已有配置，拒绝覆盖') from exc
            conn.commit()
        data['_revision'] = rev + 1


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
    snapshot = legacy(sys.argv[1])
    Store().save_all(snapshot)
    print('已迁移', {k:len(snapshot[k]) for k in ('subscriptions','nodes','groups')})
