"""Clash.Meta YAML, independent of the local SOCKS listeners."""
import ipaddress
import re

import yaml


def proxy(n):
    t = n['type']
    p = dict(type=t, server=n['server'], port=int(n['port']), name=n['name'])
    if t in ('ss','ssr'):
        p.update(cipher=n['method'], password=n['password'])
        if t == 'ssr':
            p.update(protocol=n['protocol'], obfs=n['obfs'])
            p['protocol-param'] = n.get('protocol_param','')
            p['obfs-param'] = n.get('obfs_param','')
        if n.get('plugin'):
            plugin = n['plugin'].lower()
            opts = {}
            for pair in (n.get('plugin_opts') or '').split(';'):
                k,sep,v = pair.partition('=')
                if k:
                    opts[k] = v if sep else True
            if plugin in ('simple-obfs','obfs','obfs-local'):
                plugin = 'obfs'
                opts = {'mode':opts.get('obfs','http'),'host':opts.get('obfs-host','')}
            elif plugin == 'v2ray-plugin':
                opts.setdefault('mode','websocket')
                for k in ('tls','mux','skip-cert-verify'):
                    if k in opts:
                        opts[k] = str(opts[k]).lower() in ('true','1')
            else:
                return None
            p.update(plugin=plugin)
            p['plugin-opts'] = opts
    elif t in ('vmess','vless'):
        p.update(uuid=n['uuid'],tls=bool(n.get('tls') or n.get('reality')))
        if t == 'vmess':
            p.update(alterId=int(n.get('aid') or 0),cipher=n.get('method') or 'auto')
        if n.get('flow'):
            p['flow'] = n['flow']
        if n.get('reality'):
            p['reality-opts'] = {'public-key':n['pbk'],'short-id':n.get('sid','')}
            p['client-fingerprint'] = n.get('fp') or 'chrome'
    elif t in ('trojan','anytls','hysteria2','tuic'):
        p['password'] = n.get('password','')
        if t == 'tuic':
            if n.get('token'):
                p.pop('password')
                p['token'] = n['token']
            else:
                p['uuid'] = n['uuid']
            p['congestion-controller'] = n.get('congestion') or 'bbr'
            p['udp-relay-mode'] = n.get('udp_mode') or 'native'
        if t == 'hysteria2':
            if n.get('ports'):
                p['ports'] = n['ports']
            if n.get('obfs'):
                p['obfs'] = 'salamander'
                p['obfs-password'] = n.get('obfs_pw','')
    elif t == 'hysteria':
        p.update(up=str(n.get('up') or 100),down=str(n.get('down') or 100))
        p['auth-str'] = n['auth']
    elif t in ('socks5','socks5-tls','http','ssh'):
        if t != 'ssh':
            p.update(type='http' if t=='http' else 'socks5',tls=t=='socks5-tls' or bool(n.get('tls')))
        if n.get('username'):
            p.update(username=n['username'],password=n.get('password',''))
        if t=='ssh' and n.get('privkey'):
            p['private-key'] = n['privkey']
            if n.get('key_pass'):
                p['private-key-passphrase'] = n['key_pass']
    elif t=='wireguard':
        for value in n['wg_addr'].split(','):
            addr = ipaddress.ip_interface(value.strip())
            p['ip' if addr.version==4 else 'ipv6'] = str(addr.ip)
        p['private-key'],p['public-key'] = n['wg_privkey'],n['wg_pubkey']
        p['allowed-ips'] = [x.strip() for x in (n.get('wg_allowed') or '0.0.0.0/0').split(',')]
        if n.get('wg_psk'):
            p['pre-shared-key'] = n['wg_psk']
        if n.get('wg_mtu'):
            p['mtu'] = int(n['wg_mtu'])
        if n.get('wg_reserved'):
            p['reserved'] = n['wg_reserved']
    elif t=='snell':
        p.update(psk=n['password'],version=int(n.get('version') or 4))
    else:
        return None
    if t in ('vless','vmess','trojan'):
        net = n.get('network') or 'tcp'
        if net in ('ws','httpupgrade'):
            p['network'] = 'ws'
            ws = p['ws-opts'] = {'path':n.get('ws_path') or '/'}
            if n.get('ws_host'):
                ws['headers'] = {'Host':n['ws_host']}
            if net=='httpupgrade':
                ws['v2ray-http-upgrade'] = True
        elif net=='grpc':
            p.update(network='grpc')
            p['grpc-opts'] = {'grpc-service-name':n.get('grpc_service','')}
        elif net not in ('tcp','raw'):
            return None
    if n.get('sni'):
        p['servername' if t in ('vless','vmess') else 'sni'] = n['sni']
    if n.get('insecure'):
        p['skip-cert-verify'] = True
    if n.get('fp'):
        p['client-fingerprint'] = n['fp'].replace('safair','safari')
    if n.get('alpn'):
        p['alpn'] = re.split(r'[,，\s]+',n['alpn'])
    return p


def compatible(n):
    try:
        return proxy(n)
    except (KeyError,ValueError,TypeError,AttributeError):
        return None


def profile(data, members, unique, resolve, options, rules):
    used = {'direct','reject','global','pass','reject-drop','proxy'}
    names,proxies,groups,gids = {},[],[],{}
    for n in data['nodes']:
        p = compatible(n)
        if p:
            names[n['id']] = p['name'] = unique(p['name'],used)
            proxies.append(p)
    for g in data['groups']:
        ids = [n['id'] for n in members(data,g) if n['id'] in names]
        if not ids:
            continue
        name = gids[g['id']] = unique(g['name'],used)
        strategy = g['strategy']
        kind = {'latency':'url-test','failover':'fallback','round_robin':'load-balance',
                'random':'load-balance'}.get(strategy,'select')
        if g.get('active_node') in ids:
            kind = 'select'
            ids.remove(g['active_node'])
            ids.insert(0,g['active_node'])
        item = dict(name=name,type=kind,proxies=[names[i] for i in ids])
        if kind!='select':
            url, interval, tolerance = options(data,g)
            item.update(url=url,interval=interval)
            if kind=='url-test':
                item['tolerance'] = tolerance
            if kind=='load-balance':
                item['strategy'] = 'round-robin'
        groups.append(item)
    if not groups:
        raise ValueError('没有可导出的 Clash 分组')
    default = gids.get((resolve(data) or {}).get('id'),groups[0]['name'])
    mapping = {g['id']:gids.get(g['id'],'REJECT') for g in data['groups']}
    lines = []
    for rule in rules(data,mapping,default):
        parts = rule.split(',')
        if parts[0]=='FINAL':
            lines.append('MATCH,'+parts[1])
        elif parts[0] in ('DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD','IP-CIDR','IP-CIDR6',
                           'GEOIP','PROCESS-NAME','DEST-PORT','SRC-PORT','SRC-IP-CIDR'):
            if parts[0]=='DEST-PORT':
                parts[0]='DST-PORT'
            lines.append(','.join(parts))
    config = {'mode':'rule','proxies':proxies,'proxy-groups':groups,'rules':lines}
    return yaml.safe_dump(config,allow_unicode=True,sort_keys=False,width=4096)
