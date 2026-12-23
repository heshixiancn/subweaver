"""Map application records to keyed SQL rows. Preserve source-local ordering."""
import json
from collections import Counter

TABLES = {
    'users': 'id password_hash secret_key',
    'publish_tokens': 'id token',
    'settings': 'setting_key setting_value',
    'rules': 'kind pos line',
    'subscriptions': 'id pos name url last_update error',
    'nodes': 'id subscription_id pos name protocol server port uri protocol_options',
    'node_health': 'node_id alive latency_ms probe checked_at probe_error',
    'proxy_groups': 'id pos name strategy is_default socks5_enabled socks5_listen socks5_port test_url interval_secs tolerance active_node active_node_fingerprint',
    'group_nodes': 'group_id node_id pos',
    'group_subscriptions': 'group_id subscription_id pos',
}
HEALTH = TABLES['node_health'].split()[1:]
NODE_KEYS = set(HEALTH + 'id source source_name name type server port uri'.split())


def dumps(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def rows(d):
    result = {table:{} for table in TABLES}
    def add(table, *row):
        key = row[:2] if table in ('rules','group_nodes','group_subscriptions') else row[:1]
        if key in result[table]:
            raise ValueError('重复主键 ' + table)
        result[table][key] = row

    if d.get('secret_key'):
        add('users',1,d.get('password_hash'),d['secret_key'])
    if d.get('publish_token'):
        add('publish_tokens',1,d['publish_token'])
    for k,v in d.get('settings',{}).items():
        add('settings',k,dumps(v))
    for k in ('rules','surge_rules'):
        for i,line in enumerate((d.get(k) or '').splitlines(True)):
            add('rules',k,i,line)
    for i,s in enumerate(d['subscriptions']):
        add('subscriptions',s['id'],i,s['name'],s['url'],s.get('last_update') or None,s.get('error'))
    positions = Counter()
    for n in d['nodes']:
        source = n.get('source')
        if source == 'custom':
            source = None
        opts = {k:v for k,v in n.items() if k not in NODE_KEYS}
        add('nodes',n['id'],source,positions[source],n['name'],n.get('type','ss'),
            n['server'],int(n['port']),n.get('uri'),dumps(opts))
        positions[source] += 1
        if any(n.get(k) is not None for k in HEALTH):
            add('node_health',n['id'],*(n.get(k) for k in HEALTH))
    for i,g in enumerate(d['groups']):
        gid = g['id']
        active = g.get('active_node')
        if (active,) not in result['nodes']:
            active = None
        add('proxy_groups',gid,i,g['name'],g.get('strategy','manual'),bool(g.get('is_default')),
            bool(g.get('socks5_enabled',True)),g.get('socks5_listen'),g.get('socks5_port',0),
            g.get('test_url',''),g.get('interval',0),g.get('tolerance',50),active,
            g.get('active_node_fingerprint'))
        for key,table,parent in [('members','group_nodes','nodes'),('auto_sources','group_subscriptions','subscriptions')]:
            for pos,item in enumerate(dict.fromkeys(g.get(key) or [])):
                if (item,) in result[parent]:
                    add(table,gid,item,pos)
    return result


def read(cur,table,order=''):
    columns = TABLES[table].split()
    fields = ','.join(f'`{c}`' for c in columns)
    cur.execute(f'SELECT {fields} FROM `{table}` '+order)
    return [dict(zip(columns,r)) for r in cur.fetchall()]


def unpack(cur):
    d = {}
    for u in read(cur,'users'):
        d.update(password_hash=u['password_hash'],secret_key=u['secret_key'])
    for t in read(cur,'publish_tokens'):
        d['publish_token'] = t['token']
    d['settings'] = {r['setting_key']:json.loads(r['setting_value']) for r in read(cur,'settings')}
    for r in read(cur,'rules','ORDER BY kind,pos'):
        d[r['kind']] = d.get(r['kind'],'') + r['line']
    subs = {}
    for s in read(cur,'subscriptions','ORDER BY pos'):
        s.pop('pos')
        s['node_count'] = 0
        if s['last_update']:
            s['last_update'] = s['last_update'].strftime('%Y-%m-%d %H:%M')
        subs[s['id']] = s
    d['subscriptions'] = list(subs.values())
    health = {r.pop('node_id'):r for r in read(cur,'node_health')}
    d['nodes'] = []
    for n in read(cur,'nodes','ORDER BY subscription_id,pos'):
        n.pop('pos')
        n['type'] = n.pop('protocol')
        n['source'] = n.pop('subscription_id') or 'custom'
        if n['source'] in subs:
            sub = subs[n['source']]
            sub['node_count'] += 1
            n['source_name'] = sub['name']
        n.update(json.loads(n.pop('protocol_options')))
        n.update(health.get(n['id'],{}))
        if n.get('alive') is not None:
            n['alive'] = bool(n['alive'])
        if n.get('checked_at'):
            n['checked_at'] = str(n['checked_at'])
        d['nodes'].append(n)
    groups = {}
    for g in read(cur,'proxy_groups','ORDER BY pos'):
        g.pop('pos')
        g.update(interval=g.pop('interval_secs'),members=[],auto_sources=[],
                 active_node=g['active_node'] or '',is_default=bool(g['is_default']),
                 socks5_enabled=bool(g['socks5_enabled']))
        if not g['socks5_listen']:
            g.pop('socks5_listen')
        groups[g['id']] = g
    for r in read(cur,'group_nodes','ORDER BY pos'):
        groups[r['group_id']]['members'].append(r['node_id'])
    for r in read(cur,'group_subscriptions','ORDER BY pos'):
        groups[r['group_id']]['auto_sources'].append(r['subscription_id'])
    d['groups'] = list(groups.values())
    return d


def write_diff(cur, before, after):
    for table in reversed(TABLES):
        removed = before[table].keys() - after[table].keys()
        if removed:
            keys = TABLES[table].split()[:len(next(iter(removed)))]
            where = ' AND '.join(f'`{k}`=%s' for k in keys)
            cur.executemany(f'DELETE FROM `{table}` WHERE {where}',list(removed))
    for table,fields in TABLES.items():
        changed = [row for k,row in after[table].items() if before[table].get(k) != row]
        if not changed:
            continue
        columns = fields.split()
        names = ','.join(f'`{c}`' for c in columns)
        args = ','.join(['%s']*len(columns))
        update = ','.join(f'`{c}`=VALUES(`{c}`)' for c in columns[1:])
        cur.executemany(f'INSERT INTO `{table}` ({names}) VALUES ({args}) ON DUPLICATE KEY UPDATE {update}',changed)
