import atexit
import base64
import ipaddress
from tls_bridge import TLSBridge
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time

import requests


PROBE_PORT = int(os.getenv('PROBE_PORT','31999'))
PROBE_PASSWORD = secrets.token_hex(24)


def wireguard(n, tag):
    def key(value):
        if len(base64.b64decode(value, validate=True)) != 32:
            raise ValueError('invalid key')
        return value

    addresses = [str(ipaddress.ip_interface(x.strip())) for x in n['wg_addr'].split(',')]
    allowed = [str(ipaddress.ip_network(x.strip(), strict=False))
               for x in (n.get('wg_allowed') or '0.0.0.0/0').split(',')]
    peer = dict(address=n['server'], port=int(n['port']), public_key=key(n['wg_pubkey']),
                allowed_ips=allowed, persistent_keepalive_interval=int(n.get('wg_keepalive') or 0))
    if n.get('wg_psk'):
        peer['pre_shared_key'] = key(n['wg_psk'])
    if n.get('wg_reserved'):
        if not isinstance(n['wg_reserved'], list) or len(n['wg_reserved']) != 3:
            raise ValueError('invalid reserved bytes')
        peer['reserved'] = list(bytes(n['wg_reserved']))
    return dict(type='wireguard', tag=tag, system=False, address=addresses,
                private_key=key(n['wg_privkey']), mtu=int(n.get('wg_mtu') or 1408), peers=[peer])


def tls_spec(n):
    return n['server'], int(n['port']), n.get('sni') or n['server'], bool(n.get('insecure'))


def mapped(n):
    try:
        return outbound(n)
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return None


def tags(config):
    return {p['tag'] for k in ('outbounds','endpoints') for p in config.get(k,[])
            if p['tag'].startswith('n-')}


def outbound(n):
    t = n['type']
    p = dict(type=t, tag='n-'+n['id'], server=n['server'], server_port=int(n['port']))
    password = n.get('password') or ''
    if not 1 <= p['server_port'] <= 65535:
        return None
    if t == 'wireguard':
        return wireguard(n,p['tag'])
    if t == 'socks5-tls':
        p.update(type='socks',version='5',network='tcp',username=n.get('username') or '',
                 password=password,server='127.0.0.1',server_port=0)
        return p
    if t == 'ss':
        p.update(type='shadowsocks', method=n['method'], password=password)
        if n.get('plugin'):
            plugin = n['plugin'].strip().lower()
            if plugin in ('simple-obfs','obfs','obfs-local'):
                plugin = 'obfs-local'
            elif plugin != 'v2ray-plugin':
                return None
            opts = n.get('plugin_opts') or ''
            fields = dict(pair.split('=',1) for pair in opts.split(';') if '=' in pair)
            if plugin == 'obfs-local' and fields.get('obfs') not in ('http','tls'):
                return None
            if plugin == 'v2ray-plugin' and fields.get('mode','websocket') != 'websocket':
                return None
            p.update(plugin=plugin, plugin_opts=opts)
    elif t in ('vless','vmess','tuic'):
        p.update(uuid=n['uuid'])
        if t == 'vmess':
            p.update(security=n.get('cipher') or n.get('method') or 'auto', alter_id=int(n.get('aid') or 0))
        if t == 'vless' and n.get('flow'):
            p.update(flow=n['flow'])
        if t == 'tuic':
            p.update(password=password, congestion_control=n.get('congestion') or 'bbr',
                     udp_relay_mode=n.get('udp_mode') or 'native')
    elif t in ('anytls','trojan','hysteria2'):
        p.update(password=password)
        if t == 'hysteria2' and n.get('obfs'):
            p.update(obfs=dict(type='salamander',password=n.get('obfs_pw','')))
        if t == 'hysteria2' and n.get('ports'):
            p.pop('server_port')
            p.update(server_ports=n['ports'].replace('-',':').split(','))
    elif t == 'hysteria':
        p.update(auth_str=n.get('auth',''),up_mbps=int(n.get('up') or 100),down_mbps=int(n.get('down') or 100))
    elif t in ('socks5','http','https','ssh'):
        if t == 'socks5':
            p.update(type='socks',version='5')
        elif t == 'https':
            p.update(type='http')
        p['user' if t=='ssh' else 'username'] = n.get('username') or ''
        p['password'] = password
    else:
        return None
    if n.get('tls') or n.get('reality') or t in ('https','anytls','trojan','tuic','hysteria','hysteria2'):
        tls = p['tls'] = dict(enabled=True,server_name=n.get('sni') or n['server'],
                              insecure=bool(n.get('insecure')))
        if n.get('alpn'):
            tls['alpn'] = re.split(r'[,，\s]+', n['alpn'].strip())
        if n.get('fp') or n.get('reality'):
            tls['utls'] = dict(enabled=True,fingerprint={'safair':'safari'}.get(n.get('fp'),n.get('fp') or 'chrome'))
        if n.get('reality'):
            tls['reality'] = dict(enabled=True,public_key=n['pbk'],short_id=n.get('sid') or '')
    if t in ('vless','vmess','trojan'):
        if n.get('network') == 'httpupgrade':
            p['transport'] = dict(type='httpupgrade',path=n.get('ws_path') or '/',host=n.get('ws_host') or n.get('sni') or n['server'])
        elif n.get('network') == 'ws':
            p['transport'] = dict(type='ws',path=n.get('ws_path') or '/')
            if n.get('ws_host'):
                p['transport']['headers'] = {'Host':n['ws_host']}
        elif n.get('network') == 'grpc':
            p['transport'] = dict(type='grpc',service_name=n.get('grpc_service') or '')
        elif n.get('network') not in (None,'','tcp'):
            return None
    return p


def listen_address(group):
    # Docker publishes ports on the container interface, not its loopback.
    return os.getenv("SS_SOCKS_LISTEN") or group.get("socks5_listen") or "127.0.0.1"


def build(data, members):
    outputs = [p for n in data['nodes'] if (p := mapped(n))]
    tags = {p['tag'] for p in outputs}
    inputs, rules = [], []
    if outputs:
        users = [dict(username=p['tag'],password=PROBE_PASSWORD) for p in outputs]
        inputs.append(dict(type='socks',tag='probe',listen='127.0.0.1',
                           listen_port=PROBE_PORT,users=users))
        for item in outputs:
            rules.append(dict(inbound=['probe'],auth_user=[item['tag']],action='route',outbound=item['tag']))
        rules.append(dict(inbound=['probe'],action='reject'))
    for i,g in enumerate(data['groups']):
        ids = ['n-'+n['id'] for n in members(data,g) if 'n-'+n['id'] in tags]
        if not ids or not g.get('socks5_enabled',True):
            continue
        tag = 'g-'+g['id']
        inputs.append(dict(type='socks',tag=tag,listen=listen_address(g),
                           listen_port=int(g.get('socks5_port') or 18080+i)))
        rules.append(dict(inbound=[tag],action='route',outbound=tag))
        if g['strategy']=='latency':
            outputs.append(dict(type='urltest',tag='auto-'+tag,outbounds=ids,
                                url=g.get('test_url') or data['settings'].get('sr_test_url') or 'https://www.gstatic.com/generate_204',
                                interval=str(int(g.get('interval') or 300))+'s',tolerance=int(g.get('tolerance') or 50)))
            ids = ['auto-'+tag]+ids
        outputs.append(dict(type='selector',tag=tag,outbounds=ids))
    endpoints = [p for p in outputs if p['type']=='wireguard']
    outputs = [p for p in outputs if p['type']!='wireguard']
    return dict(inbounds=inputs,outbounds=outputs,endpoints=endpoints,route=dict(rules=rules),log=dict(level='error'))


class Gateway:
    def __init__(self):
        self.lock = threading.RLock()
        self.proc = self.config = self.bridge = None
        self.config_revision = None
        self.error = ''
        self.session = requests.Session()
        self.session.trust_env = False
        self.secret = secrets.token_urlsafe(32)
        self.session.headers['Authorization'] = 'Bearer '+self.secret
        atexit.register(self.close)

    def status(self):
        with self.lock:
            live = self.proc is not None and self.proc.poll() is None
            return dict(running=live,pid=self.proc.pid if live else None,last_error=self.error)

    def stop(self):
        with self.lock:
            self._terminate()
            if self.bridge:
                self.bridge.close()
                self.bridge = None
            self.config = self.config_revision = None

    def close(self):
        try:
            self.stop()
        finally:
            self.session.close()

    def _terminate(self):
        with self.lock:
            if self.status()['running']:
                self.proc.terminate()
                try:
                    self.proc.wait(3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            self.proc = None

    def proxies(self):
        if self.status()['running']:
            return self.session.get(self.api+'/proxies',timeout=2).json()['proxies']
        return {}

    def apply(self, config):
        with self.lock:
            if config == self.config and self.status()['running']:
                return True
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                addr = '127.0.0.1:'+str(sock.getsockname()[1])
            binary = os.getenv('SING_BOX_BIN','sing-box')
            body = dict(config,experimental=dict(clash_api=dict(external_controller=addr,secret=self.secret)))
            self.error = '网关配置校验失败'
            try:
                with tempfile.NamedTemporaryFile(suffix='.json',mode='w') as f:
                    json.dump(body,f)
                    f.flush()
                    if subprocess.run([binary,'check','-c',f.name],capture_output=True,timeout=10).returncode:
                        return False
                    self._terminate()
                    self.api = 'http://'+addr
                    self.proc = subprocess.Popen([binary,'run','-c',f.name],stdout=subprocess.DEVNULL)
                    for _ in range(60):
                        if self.proc.poll() is not None:
                            break
                        try:
                            if self.session.get(self.api+'/version',timeout=.3).ok:
                                self.config,self.error = config,''
                                return True
                        except requests.RequestException:
                            pass
                        time.sleep(.05)
                    self._terminate()
                    self.error = '网关未就绪，请检查端口占用'
            except (OSError,subprocess.TimeoutExpired) as exc:
                self.error = str(exc)
            return False

    def sync(self, data, members, rotate=False):
        import random
        with self.lock:
            revision = data.get('_revision')
            if (revision is not None and revision == self.config_revision
                    and self.config is not None and self.status()['running']):
                # 健康状态变化只影响策略选择，不改变网关配置。
                config = self.config
            else:
                config = build(data,members)
                specs = {'n-'+n['id']:tls_spec(n) for n in data['nodes']
                         if n.get('type')=='socks5-tls' and mapped(n)}
                previous_bridge = self.bridge
                previous_specs = set(self.bridge.servers) if self.bridge else set()
                if specs:
                    if not self.bridge:
                        self.bridge = TLSBridge()
                    ports = self.bridge.update(set(specs.values()) | set(self.bridge.servers))
                    for p in config['outbounds']:
                        if p['tag'] in specs:
                            p['server_port'] = ports[specs[p['tag']]]
                if not self.apply(config):
                    if self.bridge:
                        if previous_bridge:
                            self.bridge.update(previous_specs)
                        else:
                            self.bridge.close()
                            self.bridge = None
                    self.config_revision = None
                    return False
                if self.bridge:
                    self.bridge.update(set(specs.values()))
                self.config_revision = revision
            self.current = {}
            self.offset = getattr(self,'offset',{})
            selectors = {x['tag']:x['outbounds'] for x in config['outbounds'] if x['type']=='selector'}
            try:
                live = self.proxies()
                for g in data['groups']:
                    tag = 'g-'+g['id']
                    if tag not in selectors:
                        continue
                    options = selectors[tag]
                    choice = 'n-'+(g.get('active_node') or '')
                    if choice not in options:
                        choice = options[0]
                        if g['strategy'] in ('round_robin','random','failover'):
                            pool = ['n-'+n['id'] for n in members(data,g)
                                    if n.get('alive') is True and 'n-'+n['id'] in options] or options
                            index = self.offset.get(tag,0)
                            if rotate and g['strategy']=='round_robin':
                                index += 1
                            if rotate and g['strategy']=='random':
                                index = random.randrange(len(pool))
                            self.offset[tag] = index
                            choice = pool[index % len(pool)]
                    if live[tag]['now'] != choice:
                        self.session.put(self.api+'/proxies/'+tag,json={'name':choice},timeout=2).raise_for_status()
                    self.current[g['id']] = choice
                self.error = ''
                return True
            except (KeyError,requests.RequestException):
                self.error = '节点切换失败'
                return False

    def selected(self):
        try:
            live = self.proxies()
            result = {}
            for tag, item in live.items():
                if tag.startswith('g-'):
                    choice = item.get('now','')
                    if choice.startswith('auto-'):
                        choice = live.get(choice,{}).get('now','')
                    result[tag[2:]] = choice.removeprefix('n-')
            return result
        except requests.RequestException:
            return {}
