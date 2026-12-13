#!/usr/bin/env python3
"""Opt-in all-public-IPv4 TCP + home BadVPN/DNS profile; base bridges stay live."""
import argparse
import hashlib
import ipaddress
import inspect
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import signal
import socket
import struct
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import frp as base

HOME_ROOT = Path('/opt/netfree-full-home')
HOME_META = base.HOME / 'full-profile.json'
ROOT = base.BRIDGE / 'full'
HOME_UNITS = ['netfree-full-home-guard.service', 'netfree-full-home-udp.service']
UNITS = ['frp-full-socks.service', 'frp-full-tcp.service', 'frp-full-dns.service', 'frp-full-route.service']
DENY4 = ['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/4','240.0.0.0/4']
DENY6 = ['::/128','::1/128','::ffff:0:0/96','fc00::/7','fe80::/10','ff00::/8']


def shell_checked(path, text):
    base.write(path, text, 0o700)
    base.command(['sh','-n',path])


def home_guard(ssh_uid, udp_uid):
    if ssh_uid < 1 or udp_uid < 1 or ssh_uid == udp_uid:
        raise base.WizardError('Identidades de servicio inválidas.')
    lines = ['#!/bin/sh','set -eu','if [ "$1" = stop ]; then']
    for tool in ['iptables','ip6tables']:
        for uid in [ssh_uid,udp_uid]:
            lines += [f' {tool} -w -D OUTPUT -m owner --uid-owner {uid} -j NFHOMEFULL || true']
        lines += [f' {tool} -w -F NFHOMEFULL || true',f' {tool} -w -X NFHOMEFULL || true']
    lines += [' exit 0','fi','[ "$1" = start ]',f'[ "$(id -u frp-iphone)" = {ssh_uid} ]',f'[ "$(id -u netfree-udpgw)" = {udp_uid} ]']
    for tool,networks in [('iptables',DENY4),('ip6tables',DENY6)]:
        lines += [f'{tool} -w -N NFHOMEFULL',f'{tool} -w -A NFHOMEFULL -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT']
        if tool=='iptables':
            lines += [f'{tool} -w -A NFHOMEFULL -d 127.0.0.1/32 -p tcp --dport 7301 -j ACCEPT']
            for protocol in ['udp','tcp']:
                lines += [f'{tool} -w -A NFHOMEFULL -d 127.0.0.53/32 -p {protocol} --dport 53 -j ACCEPT']
        lines += [f'{tool} -w -A NFHOMEFULL -d {network} -j REJECT' for network in networks]
        lines += [f'{tool} -w -A NFHOMEFULL -p tcp -j ACCEPT',f'{tool} -w -A NFHOMEFULL -p udp -j ACCEPT',f'{tool} -w -A NFHOMEFULL -j REJECT']
        for uid in [ssh_uid,udp_uid]:
            lines += [f'{tool} -w -I OUTPUT 1 -m owner --uid-owner {uid} -j NFHOMEFULL']
    return '\n'.join(lines)+'\n'


def route_script(user, uid):
    base.route_for(user,uid)
    if user in ('root','robert'):
        raise base.WizardError('La cuenta protegida no se desvía.')
    lines = ['#!/bin/sh','set -eu','if [ "$1" = stop ]; then']
    for table in ['nat','filter']:
        lines += [f' iptables -w -t {table} -D OUTPUT -m owner --uid-owner {uid} -j NFFULL || true',
                  f' iptables -w -t {table} -F NFFULL || true',f' iptables -w -t {table} -X NFFULL || true']
    lines += [' exit 0','fi','[ "$1" = start ]',f'[ "$(id -u {user})" = {uid} ]',
              'iptables -w -t nat -N NFFULL','iptables -w -t filter -N NFFULL',
              'iptables -w -t filter -A NFFULL -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
              'iptables -w -t filter -A NFFULL -d 127.0.0.1/32 -p tcp -m multiport --dports 19446,17301,15354 -j ACCEPT',
              'iptables -w -t filter -A NFFULL -d 127.0.0.1/32 -p udp --dport 15353 -j ACCEPT',
              'iptables -w -t filter -A NFFULL -j REJECT',
              'iptables -w -t nat -A NFFULL -d 127.0.0.1/32 -p tcp --dport 7300 -j REDIRECT --to-ports 17301',
              'iptables -w -t nat -A NFFULL -p udp --dport 53 -j REDIRECT --to-ports 15353',
              'iptables -w -t nat -A NFFULL -p tcp --dport 53 -j REDIRECT --to-ports 15354']
    lines += ['iptables -w -t nat -A NFFULL -d '+network+' -j RETURN' for network in DENY4]
    lines += ['iptables -w -t nat -A NFFULL -p tcp -j REDIRECT --to-ports 19446',
              f'iptables -w -t nat -I OUTPUT 1 -m owner --uid-owner {uid} -j NFFULL',
              f'iptables -w -t filter -I OUTPUT 1 -m owner --uid-owner {uid} -j NFFULL']
    return '\n'.join(lines)+'\n'


def prepare_home(binary, expected):
    if os.geteuid()!=0:
        raise base.WizardError('Se requiere root en casa.')
    binary=Path(binary)
    if not re.fullmatch(r'[a-f0-9]{64}',expected) or hashlib.sha256(binary.read_bytes()).hexdigest()!=expected:
        raise base.WizardError('Binario UDP no coincide con la referencia autenticada.')
    if HOME_META.exists():
        print('La preparación doméstica completa ya existe; no se sobrescribe.');return
    if HOME_ROOT.exists() or any((base.SYSTEMD/u).exists() for u in HOME_UNITS):
        raise base.WizardError('Existe una preparación parcial; revisar antes de repetir.')
    for tool in ['iptables','ip6tables']:
        if subprocess.run([tool,'-S','NFHOMEFULL'],capture_output=True).returncode==0:
            raise base.WizardError('La cadena doméstica ya existe.')
    if 'nameserver 127.0.0.53' not in Path('/etc/resolv.conf').read_text():
        raise base.WizardError('Esta versión requiere el stub DNS local 127.0.0.53; no cambia el DNS global.')
    old=(base.HOME/'sshd_config').read_text()
    for line in ['Port 22222','ListenAddress 127.0.0.1','AllowUsers frp-iphone']:
        if line not in old.splitlines():raise base.WizardError('No coincide el SSH dedicado.')
    matches=re.findall(r'^PermitOpen (.+)$',old,re.M)
    if len(matches)!=1:raise base.WizardError('PermitOpen ambiguo.')
    base.available([('127.0.0.1',7301)])
    try:pwd.getpwnam('netfree-udpgw')
    except KeyError:pass
    else:raise base.WizardError('La cuenta UDP ya existe; no se reutiliza.')
    base.command(['useradd','--system','--no-create-home','--shell','/usr/sbin/nologin','netfree-udpgw'])
    ssh_uid=pwd.getpwnam('frp-iphone').pw_uid;udp_uid=pwd.getpwnam('netfree-udpgw').pw_uid
    HOME_ROOT.mkdir(mode=0o755)
    base.write(HOME_ROOT/'badvpn-udpgw',binary.read_bytes(),0o755)
    base.command([HOME_ROOT/'badvpn-udpgw','--version'])
    shell_checked(HOME_ROOT/'guard.sh',home_guard(ssh_uid,udp_uid))
    guard=f'''[Unit]
Description=Private-network guard for dedicated home SSH and UDP gateway UIDs
Before=netfree-full-home-udp.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={HOME_ROOT}/guard.sh start
ExecStop={HOME_ROOT}/guard.sh stop
[Install]
WantedBy=multi-user.target
'''
    gateway=f'''[Unit]
Description=Home UDP gateway for Netfree full profile
After=netfree-full-home-guard.service network-online.target
Requires=netfree-full-home-guard.service
[Service]
User=netfree-udpgw
Group=netfree-udpgw
ExecStart={HOME_ROOT}/badvpn-udpgw --listen-addr 127.0.0.1:7301 --max-clients 64 --max-connections-for-client 512 --loglevel warning
Restart=on-failure
RestartSec=3
LimitNOFILE=4096
MemoryMax=128M
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectControlGroups=yes
ProtectKernelTunables=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=10.0.0.0/8
IPAddressDeny=100.64.0.0/10
IPAddressDeny=172.16.0.0/12
IPAddressDeny=192.168.0.0/16
IPAddressDeny=fc00::/7
IPAddressDeny=fe80::/10
[Install]
WantedBy=multi-user.target
'''
    base.unit(HOME_UNITS[0],guard);base.unit(HOME_UNITS[1],gateway)
    base.verify_units(HOME_UNITS)
    new=re.sub(r'^PermitOpen .+$','PermitOpen any',old,flags=re.M)
    if re.search(r'^AllowStreamLocalForwarding ',new,re.M):
        new=re.sub(r'^AllowStreamLocalForwarding .+$','AllowStreamLocalForwarding no',new,flags=re.M)
    else:new+='\nAllowStreamLocalForwarding no\n'
    with tempfile.NamedTemporaryFile() as staged:
        staged.write(new.encode());staged.flush();base.command(['/usr/sbin/sshd','-t','-f',staged.name])
    base.write(HOME_ROOT/'sshd-before.conf',old)
    pid=int(base.command(['systemctl','show','frp-test-sshd.service','-p','MainPID','--value']).strip())
    if pid<2:raise base.WizardError('El SSH dedicado no está activo.')
    try:
        base.command(['systemctl','daemon-reload'])
        base.command(['systemctl','start',*HOME_UNITS])
        base.wait_active(HOME_UNITS)
        base.write(base.HOME/'sshd_config',new)
        os.kill(pid,signal.SIGHUP)
        base.wait_active(['frp-test-sshd.service'])
        if int(base.command(['systemctl','show','frp-test-sshd.service','-p','MainPID','--value']).strip())!=pid:
            raise base.WizardError('El listener cambió de identidad; revisar.')
        base.command(['systemctl','enable',*HOME_UNITS])
        base.write(HOME_META,json.dumps({'ssh_uid':ssh_uid,'udp_uid':udp_uid,'sha256':expected,'port':7301}))
    except BaseException:
        base.write(base.HOME/'sshd_config',old);os.kill(pid,signal.SIGHUP)
        subprocess.run(['systemctl','stop',*reversed(HOME_UNITS)],capture_output=True)
        subprocess.run(['sh',str(HOME_ROOT/'guard.sh'),'stop'],capture_output=True)
        raise
    print('Casa: TCP público sin lista de puertos, gateway UDP en localhost:7301 y guardas privadas activas.')
    print('SSH administrativo y sesiones previas no se reiniciaron. Sockets Unix bloqueados en el SSH dedicado.')


def receive(stream,n):
    data=b''
    while len(data)<n:
        part=stream.recv(n-len(data))
        if not part:raise base.WizardError('El enlace de prueba se cerró.')
        data+=part
    return data


def gateway_request(payload, target, port, flags=0, gateway_port=17301):
    frame=struct.pack('<BH',flags,1)+socket.inet_aton(target)+struct.pack('!H',port)+payload
    with socket.create_connection(('127.0.0.1',gateway_port),timeout=5) as stream:
        stream.settimeout(8);stream.sendall(struct.pack('<H',len(frame))+frame)
        size=struct.unpack('<H',receive(stream,2))[0]
        if size<9 or size>65535:raise base.WizardError('Respuesta UDP inválida.')
        return receive(stream,size)[9:]


def dns_query():
    return struct.pack('!HHHHHH',0x4e46,0x100,1,0,0,0)+b'\x07example\x03com\x00'+struct.pack('!HH',1,1)


def valid_dns(data):
    return len(data)>=12 and data[:2]==b'NF' and bool(data[2]&0x80) and (data[3]&15)==0


def udp_egress():
    target=socket.getaddrinfo('stun.cloudflare.com',3478,socket.AF_INET,socket.SOCK_DGRAM)[0][4][0]
    transaction=secrets.token_bytes(12)
    response=gateway_request(struct.pack('!HHI',1,0,0x2112a442)+transaction,target,3478)
    if len(response)<20 or response[:2]!=b'\x01\x01' or response[8:20]!=transaction:
        raise base.WizardError('La prueba STUN no respondió como se esperaba.')
    index=20
    while index+4<=len(response):
        kind,size=struct.unpack('!HH',response[index:index+4]);value=response[index+4:index+4+size]
        if kind==0x20 and len(value)>=8 and value[1]==1:
            return str(ipaddress.IPv4Address(int.from_bytes(value[4:8],'big')^0x2112a442))
        index+=4+((size+3)//4)*4
    raise base.WizardError('No se pudo comprobar la IP de salida UDP.')


def tcp_exit(port):
    return base.command(['curl','--noproxy','','--proxy',f'socks5h://127.0.0.1:{port}','--fail','--silent','--max-time','18','https://api.ipify.org']).strip().decode()


def profile_units(public_ip):
    catalog=base.templates()
    socks=catalog['frp-443-home-socks.service.example'].replace('19082','19086')
    socks=socks.replace('-D 127.0.0.1:19086 home-frp','-D 127.0.0.1:19086 -L 127.0.0.1:17301:127.0.0.1:7301 -L 127.0.0.1:15354:1.1.1.1:53 home-frp')
    tcp=catalog['frp-443-redsocks.service.example'].replace('@VPS_PUBLIC_IPV4@',public_ip).replace('frp-443-home-socks.service',UNITS[0]).replace('/redsocks.conf','/full/tcp.conf')
    tcp=tcp.replace('Description=','Description=Full profile ',1)
    dns=tcp.replace('/full/tcp.conf','/full/dns.conf')
    dns=dns.replace('ExecStart=/opt/frp-443-test/runtime/usr/sbin/redsocks -c /opt/frp-443-test/full/dns.conf', 'ExecStart=/usr/bin/python3 '+str(ROOT/'dns_proxy.py'))
    return socks,tcp,dns


def dns_proxy():
    # Bounded UDP-to-TCP DNS adapter for distributions whose redsocks lacks dnsu2t.
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as server,ThreadPoolExecutor(max_workers=16) as workers:
        server.bind(('127.0.0.1',15353))
        pending=__import__('threading').BoundedSemaphore(32)
        def answer(data,address):
            try:
                with socket.create_connection(('127.0.0.1',15354),timeout=5) as upstream:
                    upstream.settimeout(5);upstream.sendall(struct.pack('!H',len(data))+data)
                    size=struct.unpack('!H',receive(upstream,2))[0]
                    response=receive(upstream,size)
                    server.sendto(response,address)
            except OSError:pass
            finally:pending.release()
        while True:
            data,address=server.recvfrom(4096)
            if len(data)>=12 and pending.acquire(blocking=False):workers.submit(answer,data,address)


def enable(user):
    state=base.load_state();base.verify_routed(state)
    uid=pwd.getpwnam(user).pw_uid
    if user in ('root','robert') or uid<1000 or {'name':user,'uid':uid} not in state['accounts']:
        raise base.WizardError('Solo se permite una cuenta doméstica existente; robert permanece en VPS.')
    if state.get('full_profile'):
        if state['full_profile']['user']!=user or state['full_profile']['uid']!=uid:
            raise base.WizardError('El perfil completo pertenece a otra cuenta.')
        print('Perfil completo ya registrado; no se reaplicó.');return
    if ROOT.exists() or any((base.SYSTEMD/u).exists() for u in UNITS):
        raise base.WizardError('Hay una preparación parcial; revisar antes de repetir.')
    for table in ['nat','filter']:
        if subprocess.run(['iptables','-t',table,'-S','NFFULL'],capture_output=True).returncode==0:
            raise base.WizardError('NFFULL ya existe; no se sobrescribe.')
    base.available([('127.0.0.1',p) for p in [19086,19446,17301,15353,15354]])
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
        probe.bind(('127.0.0.1',15353))
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as route:
        route.connect(('1.1.1.1',53));public_ip=route.getsockname()[0]
    if not ipaddress.IPv4Address(public_ip).is_global:raise base.WizardError('No se detectó origen IPv4 público local.')
    ROOT.mkdir(mode=0o755)
    base.write(ROOT/'dns_proxy.py','import socket, struct\nfrom concurrent.futures import ThreadPoolExecutor\n'+inspect.getsource(receive).replace('base.WizardError','OSError')+'\n'+inspect.getsource(dns_proxy)+'\ndns_proxy()\n',0o644)
    base.write(ROOT/'state-before.json',json.dumps(state),0o600)
    base.write(ROOT/'tcp.conf','base { log_debug=off; log_info=off; log="stderr"; daemon=off; redirector=iptables; }\nredsocks { local_ip=127.0.0.1; local_port=19446; ip=127.0.0.1; port=19086; type=socks5; }\n',0o644)
    base.write(ROOT/'dns.conf','base { log_debug=off; log_info=off; log="stderr"; daemon=off; redirector=iptables; }\ndnsu2t { local_ip=127.0.0.1; local_port=15353; remote_ip=127.0.0.1; remote_port=15354; }\n',0o644)
    shell_checked(ROOT/'route.sh',route_script(user,uid))
    texts=list(profile_units(public_ip))
    texts.append(f'''[Unit]
Description=Full public IPv4 TCP and home UDP/DNS routing for one UID
After=frp-443-route.service frp-full-socks.service frp-full-tcp.service frp-full-dns.service
Wants=frp-full-socks.service frp-full-tcp.service frp-full-dns.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={ROOT}/route.sh start
ExecStop={ROOT}/route.sh stop
[Install]
WantedBy=multi-user.target
''')
    for name,text in zip(UNITS,texts):base.unit(name,text)
    base.verify_units(UNITS)
    for name in ['tcp.conf']:
        base.command([base.BRIDGE/'runtime/usr/sbin/redsocks','-t','-c',ROOT/name])
    try:
        base.command(['systemctl','daemon-reload']);base.command(['systemctl','start',*UNITS[:3]])
        base.wait_active(UNITS[:3])
        for attempt in range(30):
            try:
                with socket.create_connection(('127.0.0.1',19086),timeout=.3) as probe:
                    probe.sendall(b'\x05\x01\x00')
                    if probe.recv(2)==b'\x05\x00':break
            except OSError:time.sleep(.3)
        else:raise base.WizardError('El nuevo SOCKS no está listo.')
        for port in [22,53,443,5223,8443,32400,65535]:base.probe_socks_port(port,socks_port=19086)
        expected=tcp_exit(19082)
        if tcp_exit(19086)!=expected or udp_egress()!=expected:
            raise base.WizardError('TCP y UDP no comparten la IP doméstica; no se activa la ruta.')
        if not valid_dns(gateway_request(dns_query(),'1.1.1.1',53)):
            raise base.WizardError('No se confirmó DNS por el gateway doméstico.')
        base.command(['systemctl','start',UNITS[3]])
        actual=base.command(['runuser','-u',user,'--','curl','--noproxy','*','-4','--fail','--silent','--max-time','18','https://api.ipify.org']).strip().decode()
        if actual!=expected:raise base.WizardError('El UID no utiliza la salida doméstica.')
        base.command(['systemctl','enable',*UNITS])
        state['full_profile']={'user':user,'uid':uid,'family':'IPv4 TCP; BadVPN UDP/DNS home','tcp_ports':'1-65535','udp_ports':'1-65535'}
        state['units']=list(dict.fromkeys([*state['units'],*UNITS]));base.save_state(state)
    except BaseException:
        subprocess.run(['sh',str(ROOT/'route.sh'),'stop'],capture_output=True)
        subprocess.run(['systemctl','disable','--now',*reversed(UNITS)],capture_output=True)
        raise
    print('Perfil IPv4 completo activo para',user,': TCP sin lista de puertos; UDP y DNS por casa.')
    print('Reconecta HTTP Injector para renovar su conexión BadVPN; conserva usuario, contraseña y 443.')
    print('IPv6 TCP permanece bloqueado. Redes privadas protegidas; robert sigue con salida VPS.')


def rollback():
    state=base.load_state()
    if not state.get('full_profile'):raise base.WizardError('No hay perfil completo registrado.')
    base.command(['systemctl','disable','--now',UNITS[3]])
    base.command(['systemctl','disable','--now',*reversed(UNITS[:3])])
    state.pop('full_profile',None)
    state['units']=[unit for unit in state['units'] if unit not in UNITS]
    base.save_state(state)
    print('Retirado solo el perfil completo. Los puentes base y Plex anteriores siguen disponibles.')
    print('Reconecta el teléfono para volver al gateway UDP anterior.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-home',action='store_true')
    parser.add_argument('--udp-binary',type=Path)
    parser.add_argument('--sha256')
    parser.add_argument('--enable',metavar='USUARIO')
    parser.add_argument('--rollback',action='store_true')
    parser.add_argument('--dns-proxy',action='store_true',help=argparse.SUPPRESS)
    args=parser.parse_args()
    if args.dns_proxy:dns_proxy()
    elif args.prepare_home:
        if not args.udp_binary or not args.sha256:raise base.WizardError('Indica el binario UDP confiable y su SHA256 verificado.')
        prepare_home(args.udp_binary,args.sha256)
    elif args.enable:enable(args.enable)
    elif args.rollback:rollback()
    else:parser.print_help()


if __name__=='__main__':
    try:main()
    except (base.WizardError,RuntimeError) as error:
        print(str(error));raise SystemExit(1)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        print('No se completó el perfil; inspecciona el estado. Los detalles privados no se imprimen.');raise SystemExit(1)
