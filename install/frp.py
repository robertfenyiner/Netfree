#!/usr/bin/env python3
"""Guided, opt-in FRP provisioning. Never reinstalls a pre-existing FRP lab."""
import argparse
import base64
import gzip
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import signal
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

VERSION = '0.72.1'
STATE = Path('/etc/netfree/frp-manager')
HOME = Path('/etc/frp-iphone-test')
BRIDGE = Path('/opt/frp-443-test')
DEPLOY = Path('/home/frp-deploy')
PRIVATE = DEPLOY / '.local/share/frp-443-test'
CONFIG = DEPLOY / '.config/frp-test'
BIN = DEPLOY / '.local/lib/frp-test/frps'
SYSTEMD = Path('/etc/systemd/system')
SERVER = 'netfree-frp-server.service'
HOME_UNITS = ['frp-test-sshd.service', 'frp-test-stunnel.service', 'frp-test-frpc.service']
BRIDGE_UNITS = ['frp-443-home-socks.service', 'frp-443-redsocks.service', 'frp-443-route.service']
STREAM_PORTS = (8443, 8548, 32400)
STREAM_UNITS = ['frp-443-extra-socks.service', 'frp-443-extra-redsocks.service', 'frp-443-extra-route.service']
GUIDE = 'https://github.com/robertfenyiner/Netfree/blob/main/docs/frp-casa.md'
BUNDLE_FILES = {'metadata.json', 'token', 'password.txt', 'control-ca.crt',
                'control-client.crt', 'control-client.key', 'transport-ca.crt',
                'transport-server.crt', 'transport-server.key'}


class WizardError(ValueError):
    """A deliberately public diagnostic with no subprocess or secret payload."""


def command(args, data=None, timeout=60):
    result = subprocess.run([str(a) for a in args], input=data, capture_output=True,
                            timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError('Falló ' + Path(str(args[0])).name + '; salida privada omitida.')
    return result.stdout


def write(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise WizardError('No se sobrescriben enlaces simbólicos.')
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data.encode() if isinstance(data, str) else data)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def templates():
    data = json.loads(Path(__file__).with_name('frp_templates.json').read_text())
    if not isinstance(data, dict):
        raise WizardError('Plantillas inválidas.')
    return data


def render(name, settings):
    text = templates()[name + '.example']
    for marker, value in {'VPS_PUBLIC_IPV4': settings['public_ip'],
                          'VPS_TAILSCALE_IPV4': settings['control_ip']}.items():
        text = text.replace('@' + marker + '@', value)
    return text


def settings(public_ip, control_ip):
    public = ipaddress.IPv4Address(public_ip)
    control = ipaddress.IPv4Address(control_ip)
    if not public.is_global or control not in ipaddress.ip_network('100.64.0.0/10'):
        raise WizardError('Indica una IPv4 pública y la IPv4 Tailscale de la VPS.')
    return {'version': VERSION, 'public_ip': str(public), 'control_ip': str(control)}


def available(ports):
    for address, port in ports:
        with socket.socket() as probe:
            try:
                probe.bind((address, port))
            except OSError as error:
                raise WizardError('Puerto ocupado: ' + str(port) + '; no se cambia su servicio.') from error


def preflight(role):
    if os.geteuid() != 0:
        raise WizardError('Ejecuta este asistente como root.')
    if STATE.exists() or HOME.exists() or BRIDGE.exists() or CONFIG.exists():
        raise WizardError('Hay una instalación previa. Usa Estado; no se sobrescribe ni migra.')
    units = [SERVER, *HOME_UNITS, *BRIDGE_UNITS]
    if any((Path('/etc/systemd/system') / unit).exists() for unit in units):
        raise WizardError('Hay unidades FRP previas; no se sobrescriben.')
    required = ['openssl', 'systemctl', 'systemd-analyze', 'systemd-run', 'python3', 'curl']
    required += ['useradd', 'chpasswd', 'sshd', 'stunnel4'] if role == 'home' else ['useradd', 'apt-get', 'dpkg-deb', 'iptables', 'ip6tables']
    missing = [name for name in required if not shutil.which(name)]
    if missing:
        raise WizardError('Instala primero las dependencias: ' + ', '.join(missing) + '. Ver guía.')
    available([('127.0.0.1', 22222), ('127.0.0.1', 22443)] if role == 'home'
              else [('0.0.0.0', 2443), ('127.0.0.1', 19082), ('127.0.0.1', 19443)])


def check_isolation():
    # Test enforcement, rather than a systemd build flag missing on Ubuntu 22.04.
    program = "import socket,errno,sys;s=socket.socket();s.settimeout(2);r=s.connect_ex(('127.0.0.1',9));sys.exit(0 if r in (errno.EPERM,errno.EACCES) else 1)"
    command(['systemd-run', '--quiet', '--wait', '--pipe', '--collect',
             '--unit=netfree-frp-isolation-' + secrets.token_hex(4),
             '--property=IPAddressDeny=any', 'python3', '-c', program], timeout=15)


def account(name, system=False, create_home=False):
    try:
        pwd.getpwnam(name)
    except KeyError:
        args = ['useradd', '--shell', '/usr/sbin/nologin']
        args += ['--system'] if system else []
        args += ['--create-home'] if create_home else ['--no-create-home']
        command([*args, name])
        return
    raise WizardError('Ya existe la cuenta de servicio ' + name + '; no se reutiliza.')


def save_state(data):
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    write(STATE / 'state.json', json.dumps(data, indent=2))


def load_state():
    return json.loads((STATE / 'state.json').read_text())


def download_binary(which, destination):
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise WizardError('Arquitectura no soportada por el asistente.')
    def fetch(url, limit):
        if not url.startswith('https://'):
            raise WizardError('Descarga no HTTPS.')
        req = urllib.request.Request(url, headers={'User-Agent': 'Netfree-FRP'})
        with urllib.request.urlopen(req, timeout=90) as response:
            data = response.read(limit + 1)
        if len(data) > limit:
            raise WizardError('Descarga demasiado grande.')
        return data
    release = json.loads(fetch('https://api.github.com/repos/fatedier/frp/releases/tags/v' + VERSION, 2000000))
    name = 'frp_' + VERSION + '_linux_' + arch + '.tar.gz'
    asset = next(a for a in release['assets'] if a['name'] == name)
    digest = asset.get('digest', '')
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', digest):
        raise WizardError('La release no ofrece digest SHA256; no se instala sin comprobarlo.')
    data = fetch(asset['browser_download_url'], 80000000)
    if hashlib.sha256(data).hexdigest() != digest.split(':')[1]:
        raise WizardError('SHA256 incorrecto; binario rechazado.')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        member = archive.getmember('frp_' + VERSION + '_linux_' + arch + '/' + which)
        if not member.isfile() or member.size > 80000000:
            raise WizardError('Artefacto de FRP inválido.')
        write(destination, archive.extractfile(member).read(), 0o755)
    if command([destination, '--version']).decode().strip() != VERSION:
        raise WizardError('Versión inesperada del binario.')


def make_pki(directory):
    directory.mkdir(mode=0o700)
    for role in ['control', 'transport']:
        command(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', directory / (role + '-ca.key')])
        command(['openssl', 'req', '-new', '-x509', '-sha256', '-days', '90', '-key', directory / (role + '-ca.key'),
                 '-subj', '/CN=Netfree FRP ' + role + ' Test CA', '-out', directory / (role + '-ca.crt'),
                 '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                 '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash'])
    for name, ca, host, usage in [('control-server', 'control', 'frp-control.local', 'serverAuth'),
                                 ('control-client', 'control', 'frp-home-client', 'clientAuth'),
                                 ('transport-server', 'transport', 'frp-test.local', 'serverAuth')]:
        key, csr, cert = [directory / (name + suffix) for suffix in ['.key', '.csr', '.crt']]
        command(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', key])
        command(['openssl', 'req', '-new', '-sha256', '-key', key, '-subj', '/CN=' + host, '-out', csr])
        extension = directory / (name + '.ext')
        write(extension, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
              'extendedKeyUsage=' + usage + '\nsubjectAltName=DNS:' + host + '\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
        command(['openssl', 'x509', '-req', '-sha256', '-days', '60', '-in', csr, '-CA', directory / (ca + '-ca.crt'),
                 '-CAkey', directory / (ca + '-ca.key'), '-CAcreateserial', '-extfile', extension, '-out', cert])
        command(['openssl', 'verify', '-x509_strict', '-CAfile', directory / (ca + '-ca.crt'), cert])
    for path in directory.iterdir():
        path.chmod(0o600)


def owned_file(path, data, user, mode=0o600):
    write(path, data, mode)
    identity = pwd.getpwnam(user)
    os.chown(path, identity.pw_uid, identity.pw_gid)


def unit(name, text):
    write(Path('/etc/systemd/system') / name, text, 0o644)


def verify_units(names):
    command(['systemd-analyze', 'verify', *[str(Path('/etc/systemd/system') / name) for name in names]])


def wait_active(names):
    for name in names:
        for attempt in range(20):
            try:
                if command(['systemctl', 'is-active', name]).strip() == b'active':
                    break
            except RuntimeError:
                pass
            time.sleep(.25)
        else:
            raise WizardError('El servicio dedicado no está activo: ' + name)


def setup_vps(values):
    values = settings(values['public_ip'], values['control_ip'])
    preflight('vps')
    available([(values['control_ip'], 7000)])
    # Account collisions are checked before generating any credentials or units.
    try:
        pwd.getpwnam('frp-deploy')
    except KeyError:
        pass
    else:
        raise WizardError('frp-deploy ya existe; no se modifica.')
    check_isolation()
    data = dict(values, role='vps', phase='preparing', units=[], account=None)
    save_state(data)
    account('frp-deploy', create_home=True)
    pki = STATE / 'pki'
    make_pki(pki)
    token = secrets.token_hex(32) + '\n'
    password = secrets.token_urlsafe(24) + '\n'
    for folder in [CONFIG, CONFIG / 'pki', PRIVATE, BIN.parent]:
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        owner = pwd.getpwnam('frp-deploy')
        os.chown(folder, owner.pw_uid, owner.pw_gid)
    for name in ['control-server.crt', 'control-server.key', 'control-ca.crt']:
        owned_file(CONFIG / 'pki' / name, (pki / name).read_bytes(), 'frp-deploy')
    owned_file(CONFIG / 'token', token, 'frp-deploy')
    owned_file(PRIVATE / 'password.txt', password, 'frp-deploy')
    owned_file(PRIVATE / 'ca.pem', (pki / 'transport-ca.crt').read_bytes(), 'frp-deploy')
    owned_file(CONFIG / 'frps.toml', render('frps.toml', values), 'frp-deploy')
    download_binary('frps', BIN)
    command([BIN, 'verify', '-c', CONFIG / 'frps.toml'])
    text = render('frp-test-frps.service', values).replace('%h/', str(DEPLOY) + '/')
    text = text.replace('Type=simple', 'Type=simple\nUser=frp-deploy\nGroup=frp-deploy').replace('WantedBy=default.target', 'WantedBy=multi-user.target')
    unit(SERVER, text)
    data['units'] = [SERVER]
    save_state(data)
    verify_units([SERVER])
    # A private export contains only endpoint credentials, never either CA private key.
    bundle = STATE / 'home-setup.tar.gz'
    fd = os.open(bundle, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream, tarfile.open(fileobj=stream, mode='w:gz') as archive:
        entries = {'metadata.json': json.dumps(values).encode(), 'token': token.encode(), 'password.txt': password.encode()}
        entries.update({name: (pki / name).read_bytes() for name in BUNDLE_FILES - set(entries)})
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content), 0o600
            archive.addfile(info, io.BytesIO(content))
    command(['systemctl', 'daemon-reload'])
    command(['systemctl', 'enable', '--now', SERVER])
    wait_active([SERVER])
    data['phase'] = 'prepared'
    save_state(data)
    print('VPS preparada. Paquete PRIVADO:', bundle)
    print('Transfiérelo por SCP verificado a casa y ejecuta allí: python3 frp.py --home PAQUETE')
    print('Control solo Tailscale:7000; datos:2443. Revisa el firewall existente sin vaciarlo.')


def read_bundle(path):
    result = {}
    if Path(path).stat().st_size > 2000000:
        raise WizardError('Paquete demasiado grande.')
    with gzip.open(path, 'rb') as compressed:
        data = compressed.read(2000001)
    if len(data) > 2000000:
        raise WizardError('Paquete expandido demasiado grande.')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        for item in archive:
            if item.name not in BUNDLE_FILES or not item.isfile() or item.size > 65536 or item.name in result:
                raise WizardError('Paquete rechazado: rutas, enlaces o archivos inesperados.')
            result[item.name] = archive.extractfile(item).read()
    if set(result) != BUNDLE_FILES:
        raise WizardError('Paquete incompleto.')
    metadata = json.loads(result['metadata.json'])
    if set(metadata) != {'version', 'public_ip', 'control_ip'} or metadata['version'] != VERSION:
        raise WizardError('Versión o metadata incompatible.')
    values = settings(metadata['public_ip'], metadata['control_ip'])
    for key in ['token', 'password.txt']:
        if not re.fullmatch(rb'[A-Za-z0-9_-]{24,128}\n', result[key]):
            raise WizardError('Formato de credencial inválido.')
    return values, result


def setup_home(bundle):
    values, entries = read_bundle(bundle)
    preflight('home')
    for name in ['frp-test', 'frp-iphone']:
        try:
            pwd.getpwnam(name)
        except KeyError:
            continue
        raise WizardError('Ya existe una cuenta de servicio; no se reutiliza.')
    check_isolation()
    data = dict(values, role='home', phase='preparing', units=[])
    save_state(data)
    account('frp-test', system=True)
    account('frp-iphone', system=True)
    HOME.mkdir(mode=0o750)
    group = pwd.getpwnam('frp-test').pw_gid
    os.chown(HOME, 0, group)
    for name in ['control-client.crt', 'control-client.key', 'control-ca.crt', 'token']:
        write(HOME / name, entries[name], 0o640)
        os.chown(HOME / name, 0, group)
    for name in ['transport-server.crt', 'transport-server.key']:
        write(HOME / name, entries[name], 0o640)
        os.chown(HOME / name, 0, pwd.getpwnam('stunnel4').pw_gid)
    command(['chpasswd'], b'frp-iphone:' + entries['password.txt'])
    write(HOME / 'sshd_config', render('sshd_config', values))
    write(HOME / 'stunnel.conf', render('stunnel.conf', values), 0o644)
    owned_file(HOME / 'frpc.toml', render('frpc.toml', values), 'frp-test')
    command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', HOME / 'ssh_host_ed25519_key'])
    Path('/run/sshd').mkdir(exist_ok=True, mode=0o755)
    command(['/usr/sbin/sshd', '-t', '-f', HOME / 'sshd_config'])
    binary = Path('/opt/frp-iphone-test/bin/frpc')
    download_binary('frpc', binary)
    command([binary, 'verify', '-c', HOME / 'frpc.toml'])
    for name in HOME_UNITS:
        unit(name, render(name, values))
    data['units'] = HOME_UNITS
    save_state(data)
    verify_units(HOME_UNITS)
    command(['systemctl', 'daemon-reload'])
    command(['systemctl', 'enable', '--now', *HOME_UNITS])
    wait_active(HOME_UNITS)
    data['phase'] = 'ready'
    save_state(data)
    # This public host key must be authenticated using the SCP transport.
    public = (HOME / 'ssh_host_ed25519_key.pub').read_text().split()
    write(STATE / 'home-known-hosts', '[' + values['public_ip'] + ']:2443 ' + public[0] + ' ' + public[1] + '\n', 0o644)
    print('Casa preparada sin cambiar el SSH administrativo.')
    print('Devuelve por SCP verificado a la VPS el archivo público:', STATE / 'home-known-hosts')
    print('Luego usa Asignar salida a una cuenta en la VPS. No publiques el paquete privado.')


def known_host(path, public_ip):
    lines = Path(path).read_text().splitlines()
    if len(lines) != 1:
        raise WizardError('Se requiere exactamente una clave host doméstica verificada.')
    parts = lines[0].split()
    if len(parts) != 3 or parts[:2] != ['[' + public_ip + ']:2443', 'ssh-ed25519']:
        raise WizardError('Entrada known_hosts inesperada.')
    decoded = base64.b64decode(parts[2], validate=True)
    if len(decoded) != 51 or not decoded.startswith(b'\x00\x00\x00\x0bssh-ed25519'):
        raise WizardError('Clave pública Ed25519 inválida.')
    return lines[0] + '\n'


def route_for(user, uid):
    if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user) or uid < 1000:
        raise WizardError('Selecciona una cuenta Netfree normal; no una cuenta administrativa.')
    text = templates()['route.sh.example']
    text = '\n'.join(line for line in text.splitlines() if '@TEST_UID@' not in line) + '\n'
    return text.replace('@HOME_UID@', str(uid)).replace('id -u robert-casa', 'id -u ' + user)


def configure_account(user, host_file):
    state = load_state()
    if state.get('mode') == 'adopted' or (state.get('phase') == 'ready' and state.get('accounts')):
        return add_adopted_account(user)
    if state['role'] != 'vps' or state['phase'] != 'prepared' or state.get('account'):
        raise WizardError('Esta operación requiere una VPS preparada sin cuenta asignada.')
    identity = pwd.getpwnam(user)
    script = route_for(user, identity.pw_uid)
    if user in ('root', 'robert'):
        raise WizardError('La cuenta protegida conserva la salida VPS.')
    if identity.pw_shell not in ('/bin/false', '/usr/sbin/nologin') or not identity.pw_gecos.startswith('sshm,'):
        raise WizardError('Selecciona una cuenta de túnel creada desde Netfree, no una cuenta administrativa.')
    if identity.pw_uid == int(os.environ.get('SUDO_UID', '-1')):
        raise WizardError('No se modifica la cuenta administrativa que invocó sudo.')
    active = subprocess.run(['pgrep', '-u', str(identity.pw_uid)], capture_output=True)
    if active.returncode == 0:
        raise WizardError('La cuenta tiene procesos/sesiones activos; usa una cuenta nueva desconectada.')
    command(['sshd', '-t'])
    # UID firewall rules do not need any change/reload of the main sshd.
    pin = known_host(host_file, state['public_ip'])
    for family, table in [('iptables', ['-t', 'nat']), ('iptables', ['-t', 'filter']), ('ip6tables', [])]:
        if subprocess.run([family, *table, '-S', 'NF443TEST'], capture_output=True).returncode == 0:
            raise WizardError('La cadena NF443TEST ya existe; no se modifica.')
    BRIDGE.mkdir(mode=0o755)
    packages = BRIDGE / 'packages'
    packages.mkdir()
    result = subprocess.run(['apt-get', 'download', 'redsocks', 'sshpass'], cwd=packages, capture_output=True, timeout=120)
    if result.returncode:
        raise WizardError('No se pudieron descargar las dependencias APT.')
    for package in packages.glob('*.deb'):
        command(['dpkg-deb', '-x', package, BRIDGE / 'runtime'])
    for name in ['usr/bin/sshpass', 'usr/sbin/redsocks']:
        if b'not found' in command(['ldd', BRIDGE / 'runtime' / name]):
            raise WizardError('Faltan bibliotecas; consulta la guía.')
    owned_file(PRIVATE / 'known_hosts', pin, 'frp-deploy')
    owned_file(PRIVATE / 'ssh.conf', render('ssh.conf', state), 'frp-deploy')
    write(BRIDGE / 'redsocks.conf', render('redsocks.conf', state), 0o644)
    write(BRIDGE / 'route.sh', script, 0o700)
    command(['sh', '-n', BRIDGE / 'route.sh'])
    command([BRIDGE / 'runtime/usr/sbin/redsocks', '-t', '-c', BRIDGE / 'redsocks.conf'])
    for name in BRIDGE_UNITS:
        unit(name, render(name, state))
    state['units'] = [SERVER, *BRIDGE_UNITS]
    save_state(state)
    verify_units(BRIDGE_UNITS)
    command(['systemctl', 'daemon-reload'])
    command(['systemctl', 'start', *BRIDGE_UNITS[:2]])
    try:
        for attempt in range(30):
            try:
                with socket.create_connection(('127.0.0.1', 19082), timeout=.3) as connection:
                    connection.sendall(b'\x05\x01\x00')
                    if connection.recv(2) == b'\x05\x00':
                        break
            except OSError:
                time.sleep(.3)
        else:
            raise WizardError('El SOCKS doméstico no está listo.')
        home_ip = command(['curl', '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:19082', '--fail', '--silent', '--max-time', '20', 'https://api.ipify.org']).strip()
        vps_ip = command(['curl', '--noproxy', '*', '-4', '--fail', '--silent', '--max-time', '15', 'https://api.ipify.org']).strip()
        if ipaddress.ip_address(home_ip.decode()) == ipaddress.ip_address(vps_ip.decode()):
            raise WizardError('La salida sigue siendo la VPS; no se activan reglas.')
        command(['systemctl', 'start', BRIDGE_UNITS[2]])
        # Compare real per-UID egress; user must be a newly selected account.
        selected_ip = command(['runuser', '-u', user, '--', 'curl', '--noproxy', '*', '-4', '--fail', '--silent', '--max-time', '20', 'https://api.ipify.org']).strip()
        if selected_ip != home_ip:
            raise WizardError('La prueba por UID no sale por casa.')
    except BaseException:
        command(['systemctl', 'stop', *reversed(BRIDGE_UNITS)])
        raise
    command(['systemctl', 'enable', *BRIDGE_UNITS])
    state.update(phase='ready', account=user, uid=identity.pw_uid,
                 accounts=[{'name': user, 'uid': identity.pw_uid}], route_hash=adoption_fingerprint())
    save_state(state)
    print('Salida doméstica comprobada para', user, '. SSH/TLS original intacto.')
    print('Solo TCP IPv4 80/443. DNS y BadVPN UDP mantienen la salida de la VPS.')


def user_service(args):
    identity = pwd.getpwnam('frp-deploy')
    return ['runuser', '-u', 'frp-deploy', '--', 'env',
            'XDG_RUNTIME_DIR=/run/user/' + str(identity.pw_uid),
            'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/' + str(identity.pw_uid) + '/bus',
            'systemctl', '--user', *args, 'frp-test-frps.service']


def route_accounts():
    selections = []
    for args in [['iptables', '-t', 'nat', '-S', 'OUTPUT'], ['iptables', '-S', 'OUTPUT'], ['ip6tables', '-S', 'OUTPUT']]:
        selected = set()
        for line in command(args).decode().splitlines():
            if '-j NF443TEST' not in line:
                continue
            match = re.fullmatch(r'-A OUTPUT -m owner --uid-owner (\d+) -j NF443TEST', line)
            if not match:
                raise WizardError('Hay reglas FRP no reconocidas; no se adopta automáticamente.')
            selected.add(int(match.group(1)))
        selections.append(selected)
    if not selections[0] or any(s != selections[0] for s in selections):
        raise WizardError('Las selecciones UID de IPv4/IPv6 no coinciden; no se cambia la red.')
    result = []
    for uid in sorted(selections[0]):
        identity = pwd.getpwuid(uid)
        if uid == 0 or identity.pw_name in ('root', 'robert') or identity.pw_shell not in ('/bin/false', '/usr/sbin/nologin'):
            raise WizardError('Las reglas incluyen una cuenta protegida o administrativa.')
        result.append({'name': identity.pw_name, 'uid': uid})
    return result


def adoption_fingerprint():
    path = BRIDGE / 'route.sh'
    if path.is_symlink() or not path.is_file() or path.stat().st_uid != 0 or path.stat().st_mode & 0o022:
        raise WizardError('El script de rutas no tiene propietario/permisos seguros.')
    command(['sh', '-n', path])
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_adopted(state):
    if state.get('mode') != 'adopted' or state.get('role') != 'vps':
        raise WizardError('Esta operación requiere una VPS adoptada.')
    verify_routed(state)


def verify_routed(state):
    if state.get('role') != 'vps' or state.get('phase') != 'ready' or not state.get('accounts') or not state.get('route_hash'):
        raise WizardError('El puente no tiene una configuración de rutas administrada y lista.')
    if state['route_hash'] != adoption_fingerprint() or state['accounts'] != route_accounts():
        raise WizardError('La configuración cambió fuera del asistente; revisa el estado antes de modificarla.')


def home_ready(candidate=None):
    if candidate:
        route_for(candidate, 1000)
        if candidate in ('root', 'robert'):
            raise WizardError('Esta cuenta está reservada para la salida VPS.')
    state = load_state()
    verify_routed(state)
    for name in BRIDGE_UNITS:
        if command(['systemctl', 'is-active', name]).strip() != b'active':
            raise WizardError('El puente de casa está detenido; no se crea una cuenta con salida doméstica.')
    server = user_service(['is-active']) if state.get('mode') == 'adopted' else ['systemctl', 'is-active', SERVER]
    if command(server).strip() != b'active':
        raise WizardError('El servidor FRP está detenido.')
    check_egress()
    print('Salida de casa lista para una cuenta nueva.')


def ensure_vps_user(user):
    identity = pwd.getpwnam(user)
    for args in [['iptables', '-t', 'nat', '-S', 'OUTPUT'], ['iptables', '-S', 'OUTPUT'], ['ip6tables', '-S', 'OUTPUT']]:
        for line in command(args).decode().splitlines():
            if '-j NF443TEST' not in line:
                continue
            selected = re.fullmatch(r'-A OUTPUT -m owner --uid-owner (\d+) -j NF443TEST', line)
            if not selected:
                raise WizardError('Hay una selección UID FRP ambigua; no se asigna VPS automáticamente.')
            if identity.pw_uid == int(selected.group(1)):
                raise WizardError('El UID nuevo conserva una ruta de casa; revisa las reglas antes de habilitarlo.')
    print('La cuenta conserva la salida de la VPS; no se modificaron reglas.')


def adopt_existing():
    if os.geteuid() != 0:
        raise WizardError('La adopción requiere root.')
    if (STATE / 'state.json').exists():
        state = load_state()
        verify_adopted(state)
        print('La instalación existente ya está adoptada; no se modificó.')
        return
    if STATE.exists():
        raise WizardError('Hay una preparación parcial; no se sobrescribe.')
    if not BRIDGE.is_dir() or not CONFIG.is_dir():
        raise WizardError('No se reconoce el puente VPS existente. La adopción doméstica no es remota.')
    for name in BRIDGE_UNITS:
        if not (SYSTEMD / name).is_file():
            raise WizardError('Falta una unidad del puente existente.')
        if command(['systemctl', 'is-active', name]).strip() != b'active':
            raise WizardError('El puente debe estar activo y verificado antes de adoptarlo.')
    if command(user_service(['is-active'])).strip() != b'active':
        raise WizardError('El frps existente no está activo en su unidad de usuario.')
    accounts = route_accounts()
    fingerprint = adoption_fingerprint()
    state = {'role': 'vps', 'phase': 'ready', 'mode': 'adopted', 'version': VERSION,
             'units': list(BRIDGE_UNITS), 'accounts': accounts, 'route_hash': fingerprint,
             'server_scope': 'user', 'server_unit': 'frp-test-frps.service',
             'server_user': 'frp-deploy'}
    if accounts != route_accounts() or fingerprint != adoption_fingerprint():
        raise WizardError('La instalación cambió durante la comprobación; no se adopta.')
    save_state(state)
    print('FRP existente adoptado sin reinicios, recargas ni cambios en rutas o credenciales.')
    print('Cuentas domésticas:', ', '.join(item['name'] for item in accounts))


def active_account_guard(state):
    accounts = state.get('accounts', [])
    if not accounts and state.get('account'):
        accounts = [{'name': state['account'], 'uid': state['uid']}]
    for item in accounts:
        if pwd.getpwnam(item['name']).pw_uid != item['uid']:
            raise WizardError('La identidad de una cuenta cambió; no se detienen servicios.')
        result = subprocess.run(['pgrep', '-u', str(item['uid'])], capture_output=True)
        if result.returncode != 1:
            raise WizardError('Hay sesiones/procesos de una cuenta de casa; detener está bloqueado.')


def start_managed():
    state = load_state()
    if state.get('mode') == 'adopted':
        verify_adopted(state)
        result = subprocess.run(user_service(['is-active']), capture_output=True)
        if result.returncode:
            command(user_service(['enable', '--now']))
    for name in state['units']:
        if name == 'frp-443-route.service' and state.get('mode') == 'adopted':
            # Never flush/reapply a live adopted routing table from a generic start action.
            if subprocess.run(['systemctl', 'is-active', name], capture_output=True).returncode:
                raise WizardError('La unidad de rutas está inactiva; requiere revisión manual sin reaplicar reglas.')
            continue
        result = subprocess.run(['systemctl', 'is-active', name], capture_output=True)
        if result.returncode:
            command(['systemctl', 'enable', '--now', name])
    print('Servicios comprobados; los que estaban activos no se reiniciaron.')


def check_egress():
    state = load_state()
    if state.get('mode') == 'adopted':
        verify_adopted(state)
    if state['role'] != 'vps' or state['phase'] != 'ready':
        raise WizardError('Se necesita un puente VPS listo.')
    home = command(['curl', '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:19082', '--fail', '--silent', '--max-time', '18', 'https://api.ipify.org']).strip()
    direct = command(['curl', '--noproxy', '*', '-4', '--fail', '--silent', '--max-time', '12', 'https://api.ipify.org']).strip()
    if ipaddress.ip_address(home.decode()) == ipaddress.ip_address(direct.decode()):
        raise WizardError('La salida del puente coincide con la VPS; revisar antes de cambiar cuentas.')
    accounts = state.get('accounts', []) or [{'name': state['account'], 'uid': state['uid']}]
    for item in accounts:
        if pwd.getpwnam(item['name']).pw_uid != item['uid']:
            raise WizardError('UID cambiado; no se prueba otra identidad.')
        actual = command(['runuser', '-u', item['name'], '--', 'curl', '--noproxy', '*', '-4', '--fail', '--silent', '--max-time', '18', 'https://api.ipify.org']).strip()
        if actual != home:
            raise WizardError('Una cuenta no utiliza la salida doméstica esperada.')
    # Verify the protected VPS account separately without reading its password.
    try:
        pwd.getpwnam('robert')
    except KeyError:
        pass
    else:
        actual = command(['runuser', '-u', 'robert', '--', 'curl', '--noproxy', '*', '-4', '--fail', '--silent', '--max-time', '18', 'https://api.ipify.org']).strip()
        if actual != direct:
            raise WizardError('La cuenta protegida no conserva la salida VPS.')
    print('HTTPS y separación de salidas comprobadas; no se cambiaron servicios ni reglas.')
    print('La prueba por UID no sustituye la autenticación real desde el iPhone.')


def add_adopted_account(user):
    state = load_state()
    if state.get('mode') == 'adopted':
        verify_adopted(state)
    else:
        verify_routed(state)
    identity = pwd.getpwnam(user)
    uid = identity.pw_uid
    route_for(user, uid)
    if user == 'robert' or uid == int(os.environ.get('SUDO_UID', '-1')):
        raise WizardError('No se desvía la cuenta protegida/administrativa.')
    if identity.pw_shell not in ('/bin/false', '/usr/sbin/nologin') or not identity.pw_gecos.startswith('sshm,'):
        raise WizardError('Selecciona una cuenta de túnel creada en Netfree.')
    if any(item['uid'] == uid for item in state['accounts']):
        print('Esta cuenta ya sale por casa; no se cambió nada.')
        return
    if subprocess.run(['pgrep', '-u', str(uid)], capture_output=True).returncode != 1:
        raise WizardError('La cuenta nueva tiene procesos activos; no se cambia su ruta.')
    check_egress()
    path = BRIDGE / 'route.sh'
    old = path.read_text()
    marker = '[ "$1" = start ]'
    if old.count(marker) != 1:
        raise WizardError('Script de rutas no reconocido; no se modifica.')
    stops, starts, removals = [], [], []
    for tool, table in [('iptables', ['-t', 'nat']), ('iptables', ['-t', 'filter']), ('ip6tables', [])]:
        hook = [tool, '-w', *table, '-I', 'OUTPUT', '1', '-m', 'owner', '--uid-owner', str(uid), '-j', 'NF443TEST']
        removal = [tool, '-w', *table, '-D', 'OUTPUT', '-m', 'owner', '--uid-owner', str(uid), '-j', 'NF443TEST']
        starts.append(hook);removals.append(removal)
        stops.append(' ' + shlex.join(removal) + ' || true')
    # Stop hooks precede chain deletion; start hooks follow existing chain creation.
    text = old.replace('if [ "$1" = stop ]; then', 'if [ "$1" = stop ]; then\n' + '\n'.join(stops), 1)
    text += '\n# Netfree managed additional account\n'
    text += 'if [ "$(id -u ' + user + ' 2>/dev/null || true)" = ' + str(uid) + ' ]; then\n'
    text += '\n'.join(' ' + shlex.join(args) for args in starts) + '\nfi\n'
    with tempfile.NamedTemporaryFile() as staged:
        staged.write(text.encode());staged.flush();command(['sh', '-n', staged.name])
    backup = STATE / ('route-before-' + secrets.token_hex(6) + '.sh')
    write(backup, old)
    inserted = []
    try:
        for add, remove in zip(starts, removals):
            command(add);inserted.append(remove)
        write(path, text, 0o700)
        home = command(['curl', '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:19082', '--fail', '--silent', '--max-time', '18', 'https://api.ipify.org']).strip()
        actual = command(['runuser', '-u', user, '--', 'curl', '--noproxy', '*', '-4', '--fail', '--silent', '--max-time', '18', 'https://api.ipify.org']).strip()
        if actual != home:
            raise WizardError('La cuenta nueva no sale por casa; se revierte solo su cambio.')
        state['accounts'] = sorted([*state['accounts'], {'name': user, 'uid': uid}], key=lambda item: item['uid'])
        state['route_hash'] = hashlib.sha256(text.encode()).hexdigest()
        save_state(state)
    except BaseException:
        write(path, old, 0o700)
        for args in reversed(inserted):
            subprocess.run(args, capture_output=True)
        raise
    print('Cuenta añadida a la salida de casa sin reiniciar ni sustituir las rutas anteriores.')


def allow_home_streaming():
    """Reload only the dedicated listener; existing SSH children keep their sessions."""
    config = HOME / 'sshd_config'
    if os.geteuid() != 0 or config.is_symlink() or not config.is_file():
        raise WizardError('Se requiere root y la configuración SSH dedicada de casa.')
    old = config.read_text()
    for expected in ['Port 22222', 'ListenAddress 127.0.0.1', 'AllowUsers frp-iphone']:
        if expected not in old.splitlines():
            raise WizardError('El SSH dedicado no coincide; no se modifica otro SSH.')
    matches = re.findall(r'^PermitOpen (.+)$', old, re.M)
    if len(matches) != 1 or not set(matches[0].split()).issubset({'*:80', '*:443', *['*:'+str(p) for p in STREAM_PORTS]}):
        raise WizardError('PermitOpen no reconocido; requiere revisión manual.')
    new = re.sub(r'^PermitOpen .+$', 'PermitOpen *:80 *:443 ' + ' '.join('*:'+str(p) for p in STREAM_PORTS), old, flags=re.M)
    if new == old:
        print('El SSH dedicado ya permite estos puertos; no se recargó.')
        return
    pid = int(command(['systemctl', 'show', 'frp-test-sshd.service', '-p', 'MainPID', '--value']).strip())
    if pid < 2 or command(['systemctl', 'is-active', 'frp-test-sshd.service']).strip() != b'active':
        raise WizardError('El listener dedicado no está activo.')
    with tempfile.NamedTemporaryFile() as stage:
        stage.write(new.encode());stage.flush()
        command(['/usr/sbin/sshd', '-t', '-f', stage.name])
    backup = HOME / 'streaming-backups' / ('sshd-' + secrets.token_hex(6) + '.conf')
    backup.parent.mkdir(mode=0o700, exist_ok=True)
    write(backup, old)
    try:
        write(config, new)
        os.kill(pid, signal.SIGHUP)
        wait_active(['frp-test-sshd.service'])
        if int(command(['systemctl', 'show', 'frp-test-sshd.service', '-p', 'MainPID', '--value']).strip()) != pid:
            raise WizardError('El PID del listener cambió; se requiere revisión.')
    except BaseException:
        write(config, old)
        os.kill(pid, signal.SIGHUP)
        raise
    print('PermitOpen doméstico ampliado a TCP 8443, 8548 y 32400; se conservan 80/443.')
    print('Recargado solo el listener dedicado; SSH administrativo y sesiones anteriores intactos.')


def stream_rules(uid):
    if uid < 1000:
        raise WizardError('No se asignan puertos extra a una cuenta de sistema.')
    ports = ','.join(str(p) for p in STREAM_PORTS)
    nat = ['iptables', '-w', '-t', 'nat', '-A', 'NF443TEST', '-m', 'owner', '--uid-owner', str(uid),
           '-p', 'tcp', '-m', 'multiport', '--dports', ports, '-j', 'REDIRECT', '--to-ports', '19445']
    accept = ['iptables', '-w', '-I', 'NF443TEST', '1', '-m', 'owner', '--uid-owner', str(uid),
              '-d', '127.0.0.1/32', '-p', 'tcp', '--dport', '19445', '-j', 'ACCEPT']
    return nat, accept


def stream_script(user, uid):
    route_for(user, uid)
    nat, accept = stream_rules(uid)
    # NAT is appended after the existing private-network RETURNs; never insert ahead.
    deletes = [nat[:4]+['-D']+nat[5:], accept[:2]+['-D', 'NF443TEST']+accept[5:]]
    lines = ['#!/bin/sh', 'set -eu', 'if [ "$1" = stop ]; then']
    lines += [' '+shlex.join(args)+' || true' for args in deletes]
    lines += [' exit 0', 'fi', '[ "$1" = start ]', '[ "$(id -u '+user+')" = '+str(uid)+' ]']
    for args in [accept, nat]:
        if args is nat:
            check = args[:4]+['-C']+args[5:]
        else:
            check = args[:2]+['-C', 'NF443TEST']+args[5:]
        lines.append(shlex.join(check)+' || '+shlex.join(args))
    return '\n'.join(lines)+'\n'


def probe_socks_port(port, endpoint='portquiz.net', socks_port=19085):
    """A public outbound-port test; never touches Plex credentials or LAN targets."""
    with socket.create_connection(('127.0.0.1', socks_port), timeout=6) as stream:
        stream.settimeout(12);stream.sendall(b'\x05\x01\x00')
        if stream.recv(2) != b'\x05\x00':
            raise WizardError('El nuevo SOCKS no está listo.')
        name = endpoint.encode('ascii')
        stream.sendall(b'\x05\x01\x00\x03'+bytes([len(name)])+name+port.to_bytes(2, 'big'))
        data = b''
        while len(data) < 2:
            part = stream.recv(2-len(data))
            if not part:
                break
            data += part
        if data != b'\x05\x00':
            raise WizardError('No se pudo verificar un puerto extra por el SSH nuevo.')


def enable_streaming(user):
    state = load_state();verify_routed(state)
    identity = pwd.getpwnam(user);uid = identity.pw_uid
    if user in ('root', 'robert') or {'name': user, 'uid': uid} not in state['accounts'] or uid < 1000:
        raise WizardError('Selecciona una cuenta doméstica existente; robert conserva salida VPS.')
    if state.get('streaming'):
        if state['streaming']['user'] != user or state['streaming']['uid'] != uid:
            raise WizardError('El puente extra está asignado a otra cuenta; no se sustituye.')
        print('Los puertos extra ya están asignados a esta cuenta; no se cambió nada.')
        return
    if any((SYSTEMD/name).exists() for name in STREAM_UNITS):
        raise WizardError('Hay una preparación extra previa; no se sobrescribe.')
    available([('127.0.0.1', 19085), ('127.0.0.1', 19445)])
    for binary in ['runtime/usr/bin/sshpass', 'runtime/usr/sbin/redsocks']:
        if not (BRIDGE/binary).is_file():
            raise WizardError('Faltan dependencias del puente base.')
    # Derive the local public source used by REDIRECT; no credential config is read.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
        route.connect(('1.1.1.1', 53));public_ip = route.getsockname()[0]
    if not ipaddress.IPv4Address(public_ip).is_global:
        raise WizardError('No se detectó una IPv4 pública local para el aislamiento del adaptador.')
    catalog = templates()
    socks = catalog['frp-443-home-socks.service.example'].replace('19082', '19085').replace('FRP 443 test', 'FRP selected extra ports')
    redsocks = catalog['frp-443-redsocks.service.example'].replace('@VPS_PUBLIC_IPV4@', public_ip).replace('frp-443-home-socks.service', STREAM_UNITS[0]).replace('redsocks.conf', 'redsocks-extra.conf')
    settings = catalog['redsocks.conf.example'].replace('19443', '19445').replace('19082', '19085')
    script = stream_script(user, uid)
    with tempfile.NamedTemporaryFile() as stage:
        stage.write(script.encode());stage.flush();command(['sh', '-n', stage.name])
    route_unit = '''[Unit]
Description=FRP extra outbound TCP ports for selected home UID
After=frp-443-route.service frp-443-extra-redsocks.service
Requires=frp-443-route.service frp-443-extra-redsocks.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/frp-443-test/extra-route.sh start
ExecStop=/opt/frp-443-test/extra-route.sh stop
[Install]
WantedBy=multi-user.target
'''
    try:
        write(BRIDGE/'redsocks-extra.conf', settings, 0o644)
        write(BRIDGE/'extra-route.sh', script, 0o700)
        for name, text in zip(STREAM_UNITS, [socks, redsocks, route_unit]):
            unit(name, text)
        verify_units(STREAM_UNITS)
        command([BRIDGE/'runtime/usr/sbin/redsocks', '-t', '-c', BRIDGE/'redsocks-extra.conf'])
        command(['systemctl', 'daemon-reload'])
        command(['systemctl', 'start', *STREAM_UNITS[:2]])
        wait_active(STREAM_UNITS[:2])
        for attempt in range(30):
            try:
                with socket.create_connection(('127.0.0.1', 19085), timeout=.3) as check:
                    check.sendall(b'\x05\x01\x00')
                    if check.recv(2)==b'\x05\x00':
                        break
            except OSError:
                time.sleep(.25)
        else:
            raise WizardError('El SOCKS extra no está listo; no se activan rutas.')
        # Test PermitOpen on the NEW authenticated session before exposing the new UID path.
        for port in STREAM_PORTS:
            probe_socks_port(port)
        exits = []
        for number in [19082, 19085]:
            exits.append(command(['curl', '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:'+str(number), '--fail', '--silent', '--max-time', '18', 'https://api.ipify.org']).strip())
        if exits[0] != exits[1]:
            raise WizardError('Los puentes base y extra no comparten la salida doméstica.')
        command(['systemctl', 'start', STREAM_UNITS[2]])
        for port in STREAM_PORTS:
            response = command(['runuser', '-u', user, '--', 'curl', '--noproxy', '*', '-4', '--fail', '--silent', '--output', '/dev/null', '--write-out', '%{http_code}', '--max-time', '18', 'http://portquiz.net:'+str(port)+'/']).strip()
            if response != b'200':
                raise WizardError('La prueba por UID no confirmó el puerto extra; se revierte esa rama.')
        command(['systemctl', 'enable', *STREAM_UNITS])
        state['streaming'] = {'user': user, 'uid': uid, 'ports': list(STREAM_PORTS), 'socks': 19085, 'redirect': 19445}
        state['units'] = list(dict.fromkeys([*state['units'], *STREAM_UNITS]))
        save_state(state)
    except BaseException:
        # Remove only the extra branch. Never stop the base SOCKS, SSH or Stunnel.
        subprocess.run(['systemctl', 'disable', '--now', *reversed(STREAM_UNITS)], capture_output=True)
        if (BRIDGE/'extra-route.sh').exists():
            subprocess.run(['sh', str(BRIDGE/'extra-route.sh'), 'stop'], capture_output=True)
        for name in STREAM_UNITS:
            (SYSTEMD/name).unlink(missing_ok=True)
        command(['systemctl', 'daemon-reload'])
        raise
    print('TCP 8443, 8548 y 32400 habilitados solo para', user)
    print('80/443, robert, redes privadas y conexiones anteriores no se modificaron.')


def status():
    if (STATE / 'state.json').exists():
        state = load_state()
        print('FRP administrado:', state['role'], '|', state['phase'])
        if state.get('account'):
            print('Cuenta de casa:', state['account'])
        if state.get('streaming'):
            print('Puertos extra:', state['streaming']['user'], state['streaming']['ports'])
        if state.get('full_profile'):
            print('Perfil completo:', state['full_profile']['user'], 'TCP IPv4 + UDP/DNS por casa')
        if state.get('mode') == 'adopted':
            print('Instalación existente adoptada sin migrar configuraciones.')
            print('Cuentas de casa:', ', '.join(item['name'] for item in state['accounts']))
            result = subprocess.run(user_service(['is-active']), capture_output=True, text=True)
            print('frps (unidad de usuario):', result.stdout.strip() or 'desconocido')
        units = state['units']
    elif BRIDGE.exists() or HOME.exists() or CONFIG.exists():
        print('FRP existente detectado: modo consulta; no se reinstala ni modifica.')
        units = BRIDGE_UNITS if BRIDGE.exists() or CONFIG.exists() else HOME_UNITS
    else:
        print('No hay una instalación FRP detectada.')
        return
    for name in units:
        result = subprocess.run(['systemctl', 'is-active', name], capture_output=True, text=True)
        print(name, ':', result.stdout.strip() or 'desconocido')


def stop_managed():
    state = load_state()
    if state.get('mode') == 'adopted':
        verify_adopted(state)
    active_account_guard(state)
    # Retain route/filter to fail closed for authenticated sessions, including after reboot.
    units = [u for u in state['units'] if u not in ('frp-443-route.service', 'frp-443-extra-route.service', 'frp-full-route.service')]
    if not units:
        print('No hay servicios propios registrados para detener; consulta la preparación parcial.')
        return
    command(['systemctl', 'disable', '--now', *units])
    if state.get('mode') == 'adopted':
        command(user_service(['disable', '--now']))
    print('Servicios propios detenidos. El bloqueo de la cuenta de casa se conserva.')
    print('SSH, Stunnel y BadVPN originales permanecen intactos. Retirada completa: ver guía.')


def menu():
    while True:
        print('\nNetfree | FRP - salida por casa\n'
              '1 Preparar VPS nueva\n2 Importar paquete en servidor de casa\n'
              '3 Asignar salida a una cuenta SSH nueva\n4 Estado (solo consulta)\n'
              '5 Detener módulo administrado (sin sesiones; conservar bloqueo)\n6 Guía de instalación\n'
              '7 Adoptar FRP existente sin reiniciarlo\n8 Comprobar salidas (sin cambios)\n'
              '9 Iniciar solo servicios detenidos\nP Habilitar puertos Plex por cuenta\n'
              'T Perfil completo TCP/UDP/DNS por casa\nR Volver del perfil completo al anterior\n0 Volver')
        choice = input('Opción > ').strip()
        if choice == '0':
            return
        try:
            if choice == '1':
                values = settings(input('IPv4 pública de la VPS: ').strip(), input('IPv4 Tailscale de la VPS: ').strip())
                preflight('vps')
                if input('Preparar FRP nuevo sin tocar SSH/TLS actual. Escribe INSTALAR: ') == 'INSTALAR':
                    setup_vps(values)
            elif choice == '2':
                path = input('Ruta del paquete privado recibido por SCP: ').strip()
                preflight('home')
                if input('Preparar servicios aislados en casa. Escribe INSTALAR: ') == 'INSTALAR':
                    setup_home(path)
            elif choice == '3':
                user = input('Cuenta nueva creada desde Netfree (sin sesiones): ').strip()
                routed = (STATE / 'state.json').exists() and load_state().get('phase') == 'ready' and load_state().get('accounts')
                path = '' if routed else input('Ruta del home-known-hosts recibido por SCP verificado: ').strip()
                if input('Solo esta cuenta saldrá por casa. Escribe APLICAR: ') == 'APLICAR':
                    configure_account(user, path)
            elif choice == '4':
                status()
            elif choice == '5':
                if input('Escribe DETENER para detener solo el módulo administrado: ') == 'DETENER':
                    stop_managed()
            elif choice == '6':
                print(GUIDE)
            elif choice == '7':
                if input('Solo registrar la instalación actual. Escribe ADOPTAR: ') == 'ADOPTAR':
                    adopt_existing()
            elif choice == '8':
                check_egress()
            elif choice == '9':
                if input('Iniciar únicamente servicios dedicados inactivos. Escribe INICIAR: ') == 'INICIAR':
                    start_managed()
            elif choice.lower() == 'p':
                user = input('Cuenta de casa para TCP 8443, 8548 y 32400: ').strip()
                print('Primero ejecuta --home-streaming-ports en casa. No se reinicia el puente base.')
                if input('Escribe APLICAR para añadir solo estos puertos: ') == 'APLICAR':
                    enable_streaming(user)
            elif choice.lower() == 't':
                user = input('Cuenta doméstica para el perfil completo: ').strip()
                print('Primero prepara el gateway UDP y las guardas en casa. TCP IPv6 sigue bloqueado.')
                if input('Escribe APLICAR para habilitar todos los puertos públicos IPv4: ') == 'APLICAR':
                    subprocess.run([sys.executable,str(Path(__file__).with_name('frp_full.py')),'--enable',user],check=True)
            elif choice.lower() == 'r':
                if input('Escribe VOLVER para retirar solo el perfil completo: ') == 'VOLVER':
                    subprocess.run([sys.executable,str(Path(__file__).with_name('frp_full.py')),'--rollback'],check=True)
            else:
                print('Opción inválida.')
        except (WizardError, RuntimeError) as error:
            print(str(error))
        except (ValueError, KeyError, OSError, subprocess.SubprocessError):
            # Never render arbitrary subprocess/config/secret values to the terminal.
            print('No se completó la operación. Comprueba requisitos/estado y consulta la guía.')
            print('Las instalaciones previas no se sobrescriben; no se reintenta una preparación parcial.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--status', action='store_true', help='Consultar sin instalar ni cambiar servicios')
    parser.add_argument('--home', type=Path, help='Importar un paquete privado generado en la VPS')
    parser.add_argument('--adopt', action='store_true', help='Registrar la VPS FRP existente sin cambiar servicios/rutas')
    parser.add_argument('--check', action='store_true', help='Comprobar salidas mediante HTTPS, sin reconfigurar')
    parser.add_argument('--home-ready', action='store_true', help='Comprobar casa antes de crear una cuenta')
    parser.add_argument('--candidate', metavar='USUARIO', help='Validar el nombre de una cuenta doméstica antes de crearla')
    parser.add_argument('--assign-home', metavar='USUARIO', help='Asignar salida doméstica a una cuenta Netfree nueva')
    parser.add_argument('--ensure-vps-user', metavar='USUARIO', help='Rechazar UID con ruta de casa; nunca modifica reglas')
    parser.add_argument('--home-streaming-ports', action='store_true', help='Recargar únicamente PermitOpen del SSH doméstico dedicado')
    parser.add_argument('--enable-streaming', metavar='USUARIO', help='Añadir TCP 8443/8548/32400 mediante un puente paralelo por UID')
    args = parser.parse_args()
    if args.status:
        status()
    elif args.home:
        setup_home(args.home)
    elif args.adopt:
        adopt_existing()
    elif args.check:
        check_egress()
    elif args.home_ready:
        home_ready(args.candidate)
    elif args.assign_home:
        add_adopted_account(args.assign_home)
    elif args.ensure_vps_user:
        ensure_vps_user(args.ensure_vps_user)
    elif args.home_streaming_ports:
        allow_home_streaming()
    elif args.enable_streaming:
        enable_streaming(args.enable_streaming)
    else:
        menu()


if __name__ == '__main__':
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print('\nOperación cancelada.')
    except (WizardError, RuntimeError) as error:
        print(str(error))
        raise SystemExit(1)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        print('FRP no configurado. Consulta la guía y el estado; los detalles privados no se imprimen.')
        raise SystemExit(1)
