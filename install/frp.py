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
import shutil
import socket
import subprocess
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
SERVER = 'netfree-frp-server.service'
HOME_UNITS = ['frp-test-sshd.service', 'frp-test-stunnel.service', 'frp-test-frpc.service']
BRIDGE_UNITS = ['frp-443-home-socks.service', 'frp-443-redsocks.service', 'frp-443-route.service']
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
    if state['role'] != 'vps' or state['phase'] != 'prepared' or state.get('account'):
        raise WizardError('Esta operación requiere una VPS preparada sin cuenta asignada.')
    identity = pwd.getpwnam(user)
    script = route_for(user, identity.pw_uid)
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
    state.update(phase='ready', account=user, uid=identity.pw_uid)
    save_state(state)
    print('Salida doméstica comprobada para', user, '. SSH/TLS original intacto.')
    print('Solo TCP IPv4 80/443. DNS y BadVPN UDP mantienen la salida de la VPS.')


def status():
    if (STATE / 'state.json').exists():
        state = load_state()
        print('FRP administrado:', state['role'], '|', state['phase'])
        if state.get('account'):
            print('Cuenta de casa:', state['account'])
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
    # Retain route/filter to fail closed for authenticated sessions, including after reboot.
    units = [u for u in state['units'] if u != 'frp-443-route.service']
    if not units:
        print('No hay servicios propios registrados para detener; consulta la preparación parcial.')
        return
    command(['systemctl', 'disable', '--now', *units])
    print('Servicios propios detenidos. El bloqueo de la cuenta de casa se conserva.')
    print('SSH, Stunnel y BadVPN originales permanecen intactos. Retirada completa: ver guía.')


def menu():
    while True:
        print('\nNetfree | FRP - salida por casa\n'
              '1 Preparar VPS nueva\n2 Importar paquete en servidor de casa\n'
              '3 Asignar salida a una cuenta SSH nueva\n4 Estado (solo consulta)\n'
              '5 Detener módulo administrado (conservar bloqueo)\n6 Guía de instalación\n0 Volver')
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
                path = input('Ruta del home-known-hosts recibido por SCP verificado: ').strip()
                if input('Solo esta cuenta saldrá por casa. Escribe APLICAR: ') == 'APLICAR':
                    configure_account(user, path)
            elif choice == '4':
                status()
            elif choice == '5':
                if input('Escribe DETENER para detener solo el módulo administrado: ') == 'DETENER':
                    stop_managed()
            elif choice == '6':
                print(GUIDE)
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
    args = parser.parse_args()
    if args.status:
        status()
    elif args.home:
        setup_home(args.home)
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
