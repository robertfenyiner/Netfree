# Netfree: replicar la salida por casa con FRP

Estado verificado el **12 de diciembre de 2026**, hora de Bogotá. Versión usada:
**FRP 0.72.1** en ambos extremos. Esta guía documenta la prueba instalada y las plantillas para repetirla.
El asistente de **Protocolos y herramientas → F · FRP / salida por casa** facilita
instalaciones nuevas y puede adoptar el ensayo existente sin reiniciarlo.

## Asistente integrado en el menú

Desde una VPS con Netfree actualizado: `menu` → **Protocolos y herramientas** →
**F · FRP / salida por casa**. El asistente solicita acciones expresas antes de
instalar; entrar, consultar estado o volver no modifica servicios.

1. **Preparar VPS nueva:** pide IPv4 pública e IPv4 Tailscale, comprueba colisiones,
   descarga FRP 0.72.1 con SHA256 de la release oficial, genera PKI/token privados
   y arranca un frps dedicado. No cambia SSH22 ni Stunnel443. Los puertos de esta
   primera versión son 7000 de control, 2443 de datos, 19082/19443 internos.
2. Transferir `/etc/netfree/frp-manager/home-setup.tar.gz` por SCP con host key
   verificada a casa. Es un paquete **privado** con credenciales de los extremos;
   no contiene las claves privadas de las CA ni se puede publicar en Git.
3. En casa, usar el mismo módulo y catálogo `install/frp.py` +
   `install/frp_templates.json` de este repositorio. No instalar el panel legacy
   sobre un servidor compartido. Ejecutar `sudo python3 frp.py --home PAQUETE` o
   elegir **Importar paquete en servidor de casa** desde el asistente. Preinstalar
   OpenSSH, Stunnel y las dependencias indicadas; el módulo no reemplaza sus servicios
   administrativos ni instala paquetes globales automáticamente.
4. Devolver por SCP autenticado `/etc/netfree/frp-manager/home-known-hosts` a la VPS;
   es la clave host pública doméstica, no una clave privada. Crear antes una cuenta
   de túnel desde Netfree, con la contraseña deseada y sin sesiones activas.
5. **Asignar salida a una cuenta SSH nueva:** solicita usuario y archivo de clave
   host recibido; prueba SOCKS/HTTPS y salida por UID antes de finalizar. Rechaza
   cuentas administrativas, cadenas de red existentes y usuarios con procesos activos.
6. Probar el perfil real desde el iPhone. La comprobación por UID no sustituye la
   prueba de autenticación/TLS del teléfono en su red.

`python3 frp.py --status` solo consulta. **Detener módulo administrado** conserva
el filtro de la cuenta para que falle sin salida si se apaga el puente; no borra
credenciales ni realiza una desinstalación completa. La retirada completa está
documentada más abajo y exige cerrar primero las sesiones de casa.

El estado propio se guarda en `/etc/netfree/frp-manager/state.json` y el frps nuevo
usa `netfree-frp-server.service` con usuario sin privilegios. Esto difiere de la
unidad de usuario `frp-test-frps` del ensayo original, descrita más abajo.
El ensayo existente se detecta primero en modo consulta. La opción **7 · Adoptar**
lo registra sin tocar contraseñas, reglas, servicios ni sesiones; no hay migración
ni sustitución de sus archivos privados. Las instalaciones
parciales tampoco se sobrescriben; inspeccionar el estado antes de retirarlas o repetir.

Las plantillas del asistente están empaquetadas en `install/frp_templates.json`;
las pruebas comprueban que coincidan con `deploy/frp/templates/`. Tras cambiar una
plantilla hay que actualizar ambos. Certificados de prueba: hojas 60 días, CA 90;
la renovación sigue siendo una tarea explícita, no automática.

### Elegir salida al crear un usuario SSH

En **Administrar cuentas SSH → Crear usuario**, después de introducir nombre,
contraseña, duración y límite, Netfree pregunta:

```text
Salida de la nueva cuenta SSH
  1  VPS (predeterminada)
  2  Casa mediante FRP (TCP IPv4 80/443)
  0  Cancelar
```

ENTER elige VPS. Cancelar no crea ninguna cuenta. La elección se aplica solo al
usuario nuevo; `robert`, `robert-casa` y los demás usuarios existentes conservan
contraseña, fecha, límite y ruta. Reutilizar un nombre existente se rechaza antes
de actuar. Los flujos de restauración anteriores, sin elección explícita, conservan
VPS como valor predeterminado.

Casa requiere que el puente esté **listo**, con clave host verificada y rutas
administradas: en una instalación nueva, completar primero la preparación y la
primera asignación desde F · FRP. En la instalación adoptada actual ya está listo.
La comprobación previa valida el nombre y el puente antes de crear la cuenta;
después se añaden solo las reglas de su UID mediante el administrador FRP, sin
reiniciar servicios ni reemplazar los UID existentes. La contraseña sigue siendo
la introducida para esa cuenta; no se copia desde otro usuario.

Si falla la asignación posterior, la cuenta recién creada queda **bloqueada y
expirada**, con sus registros privados para revisión. No se muestra como creación
exitosa ni se habilita silenciosamente con otra salida. Revisar el fallo y la ruta
antes de desbloquear y restablecer su vencimiento; no basta con cambiar la contraseña.
No se elimina automáticamente la cuenta ni se toca a los usuarios anteriores.

VPS no requiere que casa esté conectada. Si el módulo detecta que el UID nuevo
conserva una regla de una cuenta de casa borrada previamente, rechaza habilitarlo
como VPS y exige revisión. Esto evita heredar una salida por reutilización de UID;
no borra reglas de otros usuarios automáticamente.

La integración del panel usa CLI locales del módulo: `--home-ready --candidate NOMBRE`
para comprobar previamente, `--assign-home NOMBRE` para asignar después de crear,
y `--ensure-vps-user NOMBRE` para comprobar que una cuenta VPS no herede reglas.
No pasan contraseñas por esos argumentos. Los registros nuevos de credenciales
se guardan con permisos 0600.

### Administrar el ensayo que ya estaba instalado

En la VPS, la opción **7 · Adoptar FRP existente sin reiniciarlo** (CLI:
`python3 frp.py --adopt`) comprueba los tres servicios del puente, la unidad de
usuario `frp-test-frps` de `frp-deploy`, las selecciones UID de NAT/filter/IPv6 y
los permisos/sintaxis del script de rutas. Rechaza reglas ambiguas, diferencias
entre familias o que `robert` esté desviado a casa. Si todo coincide, escribe
únicamente metadata privada en `/etc/netfree/frp-manager/state.json`.

No reinicia ni recarga servicios, no mueve los archivos de FRP y no lee sus tokens,
contraseñas, claves privadas ni bases de cuentas. Adoptar de nuevo es idempotente.
La unidad frps continúa siendo una **unidad de usuario**, no se transforma en un
servicio root distinto.

Después de adoptar:

- **4 · Estado:** muestra frps y puente, además de las cuentas domésticas adoptadas.
- **8 · Comprobar salidas:** prueba HTTPS por SOCKS y por cada UID doméstico; verifica
  que `robert` conserve salida VPS. Son solicitudes de prueba sin reconfiguración.
- **9 · Iniciar solo servicios detenidos:** no reinicia los activos. No reaplica
  automáticamente la unidad de rutas adoptada si está inactiva: pide revisión manual.
- **3 · Asignar salida:** admite una cuenta de túnel nueva creada en Netfree, sin
  procesos activos. Añade solo sus hooks UID a las cadenas existentes, conserva los
  anteriores y guarda la persistencia con copia de reversión. Si falla la prueba,
  retira únicamente los hooks nuevos y restaura el script; no vacía otras reglas.
- **5 · Detener:** exige la confirmación local y se bloquea si hay sesiones/procesos
  de cualquier cuenta de casa. Conserva la ruta/filtro para impedir fallback directo.
  No detiene SSH22, Stunnel443 ni BadVPN originales.

El asistente detecta cambios externos en los UID o el script y bloquea modificaciones
hasta revisarlos. No renombra, elimina ni cambia la contraseña de cuentas al adoptar.
No cambia la asignación de `robert`, `robert-casa` o la cuenta de ensayo `frp-casa`.
Las nuevas cuentas mantienen sus propias contraseñas de Netfree; este menú no copia
contraseñas entre usuarios.

La administración desde la VPS se limita al frps y al puente locales. Los servicios
domésticos siguen administrándose en casa; la comprobación HTTPS verifica el camino
hasta su salida, pero no instala acceso administrativo remoto al servidor doméstico.
La adopción del ensayo no crea un paquete doméstico nuevo ni permite regenerar sus
credenciales: esa función corresponde a **preparar VPS nueva**, no a una migración.

## 1. Qué se consiguió

El iPhone entra por el **443 que ya utilizaba Netfree**. La cuenta SSH decide la
salida de la navegación, sin cambiar el destino del Stunnel original:

| Cuenta en la VPS | Salida de TCP 80/443 | Contraseña |
| --- | --- | --- |
| `robert` | Internet por la VPS | La que ya tenía |
| `robert-casa` | Internet por casa mediante FRP | La misma de `robert`, por petición del propietario |
| `frp-casa` | Casa; cuenta de prueba conservada para no cortar su sesión | Credencial de prueba independiente |

`frp-iphone` es otra cuenta: vive **en casa**, en un SSH dedicado, y la utiliza el
enlace interno. No cambiar su contraseña al cambiar la de `robert-casa`.

```mermaid
flowchart LR
  I[iPhone: TLS y SSH] --> T[VPS: Stunnel 443 existente]
  T --> S[VPS: SSH 22 existente]
  S -->|robert| V[Internet por VPS]
  S -->|robert-casa: UID seleccionado| R[redsocks: localhost 19443]
  R --> D[SSH SOCKS: localhost 19082]
  D --> F[frps: 2443]
  F --> C[frpc en casa]
  C --> H[Stunnel 22443 y SSH 22222 en casa]
  H --> E[Internet por casa]
```

FRP evita abrir puertos entrantes en el router doméstico. **La VPS sigue en el
recorrido**, así que no implica menor latencia. La prueba móvil mostró navegación
real con IP de casa, pero también latencia elevada. No garantiza que un operador
admita un puerto o una conexión concreta.

**Alcance base:** se desvía IPv4 TCP con destino 80/443. `robert-casa` tiene
además TCP 8443, 8548 y 32400 mediante el perfil por cuenta descrito más abajo. DNS continúa resolviendo
en la VPS; UDP mediante BadVPN también sale por la VPS. IPv6 y otros destinos TCP
se rechazan para las cuentas de casa. No es una VPN que saque todo el tráfico por
la IP doméstica.

## 2. Inventario y requisitos

| Equipo | Servicio / puerto | Exposición |
| --- | --- | --- |
| VPS | SSH 22, Stunnel 443 y BadVPN 7300 existentes | Los dos primeros ya estaban publicados; BadVPN solo localhost |
| VPS | FRP control 7000 | Solo IP de Tailscale |
| VPS | FRP datos 2443 | Público en la prueba; también lo consume el SOCKS local |
| VPS | SOCKS 19082 y redsocks 19443 | Solo `127.0.0.1` |
| Casa | SSH dedicado 22222 y Stunnel 22443 | Solo `127.0.0.1` |

Requisitos: Linux con systemd, OpenSSH, OpenSSL, curl, Python 3, `iptables` e
`ip6tables` en la VPS, Stunnel en casa y conectividad Tailscale entre ambos.
Las restricciones `IPAddressDeny/Allow` requieren soporte de systemd/cgroup BPF:
comprobarlo; no asumir que una advertencia de falta de soporte equivale a aislamiento.

La prueba usa la IP Tailscale de la VPS para el control, TLS mutuo y token FRP.
Las ACL de Tailscale deben admitir casa → VPS:7000. No publicar 7000 en Internet,
no cambiar la ruta por defecto y no activar un exit node para esta instalación.

Antes de empezar en otra máquina:

```bash
systemctl show ssh stunnel4 badvpn -p Id -p MainPID -p ActiveState
ss -lnt
iptables-save > /root/firewall-before-frp.rules
ip6tables-save > /root/firewall6-before-frp.rules
```

Guardar también las conexiones y unidades previas. Son referencias de diagnóstico;
no restaurar todo el firewall sobre un servidor con cambios concurrentes.
Mantener una sesión administrativa abierta y verificar las claves host SSH por
un canal fiable antes de transferir archivos. No desactivar la comprobación SSH.

Las rutas siguientes reproducen los nombres de la prueba. Sustituir en las
[plantillas](../deploy/frp/templates/) los marcadores:

| Marcador | Valor que hay que obtener en la réplica |
| --- | --- |
| `@VPS_PUBLIC_IPV4@` | IPv4 pública propia de la VPS |
| `@VPS_TAILSCALE_IPV4@` | IP Tailscale propia de la VPS |
| `@TEST_UID@` | `id -u frp-casa` en esa VPS |
| `@HOME_UID@` | `id -u robert-casa` en esa VPS |

No copiar los UID de otra instalación. El UID de `robert` debe quedar fuera de
las reglas de casa. Preparar las plantillas fuera del checkout y revisar que no
queden marcadores `@...@` antes de copiarlas a sus destinos.

## 3. Binarios y usuarios

Descargar `frp_0.72.1_linux_amd64.tar.gz` desde la
[release oficial](https://github.com/fatedier/frp/releases/tag/v0.72.1), comprobar
su SHA256 contra el digest publicado por el distribuidor y extraerlo en un
directorio temporal. Para ARM elegir el artefacto correspondiente. No actualizar
solo un extremo durante la instalación.

En la **VPS**, crear `frp-deploy` sin privilegios administrativos. En una máquina
nueva, como root y después de comprobar que la cuenta no existe:

```bash
useradd --create-home --shell /bin/bash frp-deploy
passwd --lock frp-deploy
install -d -m 0755 -o frp-deploy -g frp-deploy /home/frp-deploy/.local/lib/frp-test
install -d -m 0700 -o frp-deploy -g frp-deploy /home/frp-deploy/.config/frp-test/pki
install -d -m 0700 -o frp-deploy -g frp-deploy /home/frp-deploy/.local/share/frp-443-test
install -d -m 0700 -o frp-deploy -g frp-deploy /home/frp-deploy/.config/systemd/user
loginctl enable-linger frp-deploy
```

Instalar el binario `frps` verificado en
`/home/frp-deploy/.local/lib/frp-test/frps`, modo 0755. Para transferir archivos
con esa cuenta se autorizó una clave de despliegue específica; generar una nueva
para otra réplica y conservar la privada en el equipo de origen, sin copiarla a Git.

En **casa**, comprobar primero si están instalados `openssh-server`, `stunnel4`,
`openssl` y `curl`. Instalar solo los paquetes que falten; no purgarlos al retirar
la prueba, porque pueden compartirlos otras aplicaciones. Después, como root:

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin frp-test
useradd --system --no-create-home --shell /usr/sbin/nologin frp-iphone
install -d -m 0755 /opt/frp-iphone-test/bin
install -d -m 0750 -o root -g frp-test /etc/frp-iphone-test
install -d -m 0755 /run/sshd
```

Instalar `frpc` verificado en `/opt/frp-iphone-test/bin/frpc`, modo 0755.
Verificar `frpc --version` y `frps --version`: ambos deben devolver 0.72.1.

## 4. Credenciales y certificados nuevos

Hay **tres credenciales distintas**: token FRP de control, contraseña interna de
`frp-iphone` y contraseña del usuario final en la VPS. No reutilizar claves privadas
de otra instalación ni una clave que haya sido expuesta en un chat.

Crear los secretos en un directorio privado fuera de Git, con `umask 077`:

```bash
umask 077
install -d -m 0700 "$HOME/netfree-frp-private"
cd "$HOME/netfree-frp-private"
test ! -e token && test ! -e password.txt || exit 1
openssl rand -hex 32 > token
openssl rand -hex 16 > password.txt
```

No imprimirlos. Transferir el mismo token por SSH verificado a los dos extremos;
las plantillas usan `tokenSource`, así que el token no va en el TOML de Git.

Se necesitan dos autoridades separadas: una para TLS mutuo de control y otra para
el Stunnel doméstico. En el directorio privado, generar cada CA con RSA 3072:

```bash
for role in control transport; do
  test ! -e "$role-ca.key" || exit 1
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$role-ca.key"
  openssl req -new -x509 -sha256 -days 90 -key "$role-ca.key" \
    -subj "/CN=Netfree FRP $role Test CA" -out "$role-ca.crt" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash'
done
```

Crear tres hojas con claves RSA 3072 distintas: `control-server`, `control-client`
y `transport-server`. La hoja de servidor de control lleva SAN DNS
`frp-control.local`; la de transporte, SAN DNS `frp-test.local`. Ejemplo completo
para la hoja de transporte:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out transport-server.key
openssl req -new -sha256 -key transport-server.key \
  -subj /CN=frp-test.local -out transport-server.csr
cat > transport-server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:frp-test.local
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
openssl x509 -req -sha256 -days 60 -in transport-server.csr \
  -CA transport-ca.crt -CAkey transport-ca.key -CAcreateserial \
  -extfile transport-server.ext -out transport-server.crt
openssl verify -x509_strict -CAfile transport-ca.crt transport-server.crt
```

Repetir ese procedimiento para las otras dos hojas, con estos cambios:

| Hoja | CA firmante | CN / SAN | Extended Key Usage |
| --- | --- | --- | --- |
| `control-server` | `control-ca` | `frp-control.local` / DNS del mismo nombre | `serverAuth` |
| `control-client` | `control-ca` | `frp-home-client` / DNS del mismo nombre | `clientAuth` |

Cambiar todos los nombres de archivo, SAN, CN, CA y EKU del ejemplo al generar cada
hoja. Comprobar ambas con `openssl verify -x509_strict`. Las CA y hojas de prueba
caducan: registrar sus fechas y renovar antes del vencimiento. No hay renovación
automática en esta extensión.

Distribución de archivos, siempre mediante SSH con host key comprobada:

| Destino | Archivos |
| --- | --- |
| VPS: `/home/frp-deploy/.config/frp-test/pki/` | `control-server.crt`, `control-server.key`, `control-ca.crt` |
| VPS: `/home/frp-deploy/.config/frp-test/token` | Token de control |
| Casa: `/etc/frp-iphone-test/` | `control-client.crt`, `control-client.key`, `control-ca.crt`, `token`, `transport-server.crt`, `transport-server.key` |
| VPS: `/home/frp-deploy/.local/share/frp-443-test/` | `transport-ca.crt` renombrado a `ca.pem`; contraseña interna como `password.txt` |

Conservar las claves de las CA fuera de los directorios de servicio y del repo.
En la VPS, propietario `frp-deploy`, secretos modo 0600 y directorios 0700.
En casa, control-client.key y token `root:frp-test`, modo 0640 para que frpc pueda
leerlos; transport-server.key `root:stunnel4`, modo 0640. Certificados públicos
pueden tener modo 0644 dentro del directorio restringido.

## 5. SSH y Stunnel dedicados en casa

Copiar las plantillas `sshd_config.example` y `stunnel.conf.example` a
`/etc/frp-iphone-test/sshd_config` y `stunnel.conf`. No tocar `/etc/ssh/sshd_config`.
Crear una clave host específica para el SSH de prueba, sin sobrescribir otra:

```bash
test ! -e /etc/frp-iphone-test/ssh_host_ed25519_key || exit 1
ssh-keygen -q -t ed25519 -N '' -f /etc/frp-iphone-test/ssh_host_ed25519_key
```

Establecer la contraseña interna con un consumidor local; `password.txt` es el
archivo privado generado antes y no se muestra en pantalla:

```bash
set -o pipefail
awk 'NR==1 {printf "frp-iphone:%s\n",$0;exit}' password.txt | chpasswd
/usr/sbin/sshd -t -f /etc/frp-iphone-test/sshd_config
```

Instalar en `/etc/systemd/system/` las plantillas `frp-test-sshd.service.example`,
`frp-test-stunnel.service.example` y `frp-test-frpc.service.example`, quitando
`.example`. La última requiere sustituir la IP Tailscale de la VPS.

La unidad SSH bloquea rangos privados y Tailscale como destinos; admite reenvío
TCP solo a 80/443, sin shell interactiva, túneles ni reenvío remoto. Stunnel y
frpc quedan restringidos por cgroup a localhost y al control de la VPS.

## 6. FRP en ambos extremos

Preparar `frps.toml.example` para la VPS y `frpc.toml.example` para casa, con sus
IP propias. Estos TOML son reconstrucciones sin secretos basadas en el esquema
oficial; no se exportaron los TOML privados de la instalación en uso.

Destinos: VPS `~frp-deploy/.config/frp-test/frps.toml`; casa
`/etc/frp-iphone-test/frpc.toml`. Modo 0600/0640 respectivamente, con propietarios
que permitan leerlos a `frp-deploy` y `frp-test`. Validarlos con el binario 0.72.1:

```bash
# VPS: ejecutar como frp-deploy
~/.local/lib/frp-test/frps verify -c ~/.config/frp-test/frps.toml
# Casa: ejecutar con acceso a la configuración
/opt/frp-iphone-test/bin/frpc verify -c /etc/frp-iphone-test/frpc.toml
```

El control usa TLS mutuo, un token nuevo y el nombre verificado `frp-control.local`.
Solo se autoriza el puerto remoto 2443. No activar dashboards, vhosts 443 ni otros
proxies en frps para esta prueba.

Instalar `frp-test-frps.service.example` en
`/home/frp-deploy/.config/systemd/user/frp-test-frps.service`. Para administrar esa
unidad desde root sin abrir una shell del usuario:

```bash
DEPLOY_UID=$(id -u frp-deploy)
runuser -u frp-deploy -- env XDG_RUNTIME_DIR="/run/user/$DEPLOY_UID" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$DEPLOY_UID/bus" \
  systemctl --user daemon-reload
runuser -u frp-deploy -- env XDG_RUNTIME_DIR="/run/user/$DEPLOY_UID" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$DEPLOY_UID/bus" \
  systemctl --user enable --now frp-test-frps
```

En casa, validar las tres unidades con `systemd-analyze verify` y después:

```bash
systemctl daemon-reload
systemctl enable --now frp-test-sshd frp-test-stunnel frp-test-frpc
```

Comprobar los listeners y el estado. El firewall de la VPS debe admitir el control
7000 únicamente por Tailscale y el dato TCP 2443 según el alcance de la prueba.
No vaciar las reglas existentes para abrir esos puertos.

Antes de continuar, probar TLS desde la VPS con su propia CA:

```bash
openssl s_client -quiet -connect 127.0.0.1:2443 \
  -servername frp-test.local -verify_hostname frp-test.local \
  -verify_return_error \
  -CAfile /home/frp-deploy/.local/share/frp-443-test/ca.pem
```

Debe verificarse el certificado y aparecer un banner SSH. Interrumpir la sonda
cuando se haya comprobado. **Un TCP abierto no demuestra navegación**.

## 7. SOCKS privado en la VPS

Copiar de forma autenticada la **clave host pública** del SSH dedicado doméstico
a `known_hosts`, con la entrada `[IP_PUBLICA_VPS]:2443`; el valor de la clave debe
coincidir con la pública generada en casa. No confiar en un `ssh-keyscan` sin
compararlo con esa referencia. No transferir la clave host privada.

En `/home/frp-deploy/.local/share/frp-443-test/`, instalar `ssh.conf.example` como
`ssh.conf`, sustituir la IP pública y mantener contraseña, CA y known_hosts en
modo 0600, propietario `frp-deploy`. Este SSH verifica la CA y el nombre del
Stunnel doméstico, además de la clave host del SSH interno.

En la prueba se extrajeron `redsocks` y `sshpass` desde paquetes APT verificados
en un directorio propio, sin instalar servicios globales:

```bash
install -d -m 0755 /opt/frp-443-test/packages /opt/frp-443-test/runtime
cd /opt/frp-443-test/packages
apt-get download redsocks sshpass
for package in ./*.deb; do dpkg-deb -x "$package" /opt/frp-443-test/runtime; done
ldd /opt/frp-443-test/runtime/usr/sbin/redsocks
ldd /opt/frp-443-test/runtime/usr/bin/sshpass
```

No continuar si faltan bibliotecas. Esta extracción no instala dependencias
automáticamente: resolverlas con el gestor de paquetes antes de arrancar.
Registrar `dpkg-deb -f paquete.deb Package Version Architecture` para la réplica.

Instalar `redsocks.conf.example` en `/opt/frp-443-test/redsocks.conf` y las unidades
`frp-443-home-socks.service.example` y `frp-443-redsocks.service.example` en
`/etc/systemd/system/`. La segunda necesita **la IPv4 pública de la propia VPS**
en `IPAddressAllow`, además de localhost: REDIRECT conserva esa dirección como
origen de la conexión local. Omitirla produjo un timeout durante la prueba.

```bash
/opt/frp-443-test/runtime/usr/sbin/redsocks -t -c /opt/frp-443-test/redsocks.conf
systemd-analyze verify /etc/systemd/system/frp-443-home-socks.service \
  /etc/systemd/system/frp-443-redsocks.service
systemctl daemon-reload
systemctl enable --now frp-443-home-socks frp-443-redsocks
curl --noproxy '' --proxy socks5h://127.0.0.1:19082 --fail \
  --max-time 20 https://api.ipify.org
```

Comparar esa IP con `curl -4 https://api.ipify.org` ejecutado directamente en casa
y con la salida directa de la VPS. Debe coincidir con casa y diferir de la VPS.

## 8. Usuarios Netfree y reglas por UID

Crear `robert-casa` desde la gestión de cuentas SSH de Netfree en la VPS. Elegir
la contraseña de `robert` si se quiere alternar cambiando solo el usuario; introducirla
localmente, sin dejarla en argumentos de consola ni en documentación. Usar la fecha
de vencimiento y límite deseados. En esta instalación: 2027-09-30 y 2 conexiones.

El panel registra estas piezas; no son archivos para publicar:

- Cuenta Linux con shell `/bin/false`, comentario `sshm,...` y expiración.
- `/etc/VPS-MX/VPS-MXuser`: usuario, fecha y límite.
- `/etc/VPS-MX/passw/robert-casa` y `/etc/userssh`: registros privados de credenciales;
  permisos 0600 y acceso solo root. El código heredado guarda estas credenciales
  localmente; no exportarlas ni incluirlas en una copia de configuración pública.

Para reproducir también la cuenta de ensayo, crear `frp-casa` con shell nologin
y contraseña independiente. Si se omite, retirar **todas** sus líneas de la
plantilla de rutas; no sustituir su UID por el de `robert`.

Copiar `route.sh.example` como `/opt/frp-443-test/route.sh`, modo 0700. Sustituir
ambos UID por los que devuelve `id -u`; validar con `sh -n` y ShellCheck. El script
rechaza un UID cambiado para `robert-casa`, crea las cadenas `NF443TEST` y enlaza
solo las cuentas seleccionadas al comienzo de OUTPUT.

No arrancarlo si esas cadenas ya existen: inspeccionar primero la instalación
previa. No ejecutar `iptables -F`, `iptables-restore` global ni reemplazar OUTPUT.
Un UID no debe reutilizarse tras borrar una cuenta sin retirar antes sus reglas.

Instalar `frp-443-route.service.example` en `/etc/systemd/system/` y validar antes
de activar. Habilitar la ruta **antes de permitir el primer acceso de la cuenta**;
crear inicialmente la cuenta bloqueada si no se puede completar en una sola sesión.

```bash
sh -n /opt/frp-443-test/route.sh
systemd-analyze verify /etc/systemd/system/frp-443-route.service
systemctl daemon-reload
systemctl enable --now frp-443-route
iptables -t nat -L NF443TEST -n -v
iptables -L NF443TEST -n -v
ip6tables -L NF443TEST -n -v
```

La regla de salida se verificó con conexiones reales de OpenSSH: los sockets
reenviados pertenecen al UID autenticado. **No se enruta por SNI ni por nombre de
usuario leído dentro del TLS**. El SSH existente autentica y las reglas actúan
después. No cambiar `robert`, SSH22 ni Stunnel443 para agregar la cuenta de casa.

Cambiar una contraseña desde Netfree no sincroniza automáticamente la otra cuenta.
La igualdad actual se estableció explícitamente; si se rota una, actualizar ambas
mediante los mecanismos locales de cuentas y comprobarlas otra vez.

## 9. Perfil del iPhone

Duplicar el perfil de la VPS que ya funciona. Mantener modo SSL/TLS → SSH,
servidor, 443, contraseña y ajustes TLS; cambiar únicamente `robert` por
`robert-casa`. Clave privada desactivada cuando se autentica por contraseña.

En la prueba original se conservó el SNI del perfil existente. Ese valor no es
un selector de la salida ni sustituye un certificado válido. Para otra instalación,
usar un nombre y certificado propios. No se emitió ningún certificado para un
dominio de terceros ni se añadió ese dominio a FRP.

El puerto directo 2443 funcionó por WiFi pero falló en los intentos móviles. Se
observaron conexiones TCP que llegaban hasta casa y cortes durante TLS; eso no
demuestra por sí solo un bloqueo total de puerto. La solución que sí se probó
en 5G fue conservar la entrada 443 existente y seleccionar la salida por cuenta.

## Puertos adicionales de Plex por cuenta

En la prueba móvil se observaron rechazos TCP a **32400, 8443 y 8548** mientras
Plex intentaba conectar. HBO Max y Prime Video ya reproducían por `robert-casa`;
no se aplicó una corrección específica a esas apps ni una optimización de velocidad.
Después de permitir los tres puertos, el propietario confirmó **Plex reproduce**.

La configuración aplicada conserva 80/443 por el puente original. Solo el UID de
`robert-casa` añade los tres destinos TCP públicos; `robert` y `frp-casa` no reciben
esa ampliación. Las cuentas nuevas de casa tampoco la heredan automáticamente.
No se abrieron listeners públicos en esos puertos ni puertos en el router doméstico.
Se mantienen los bloqueos de redes privadas/Tailscale, IPv6 y otros puertos; DNS y
UDP mediante BadVPN siguen con su salida anterior.

### Aplicarlo en otra instalación preparada

1. Actualizar `frp.py` en ambos extremos sin ejecutar el instalador principal.
2. En **casa**, como root, ejecutar el módulo con `--home-streaming-ports`.
   Solo acepta el SSH dedicado en localhost:22222 y su usuario `frp-iphone`;
   valida el archivo con `sshd -t`, guarda una copia y añade a PermitOpen
   `*:8443 *:8548 *:32400`, conservando `*:80 *:443`. Envía SIGHUP únicamente al
   listener `frp-test-sshd`, no al SSH administrativo. Las sesiones autenticadas
   anteriores continúan con su proceso y sus permisos originales.
3. En la **VPS**, ir a **F · FRP → P · Habilitar puertos Plex por cuenta** y elegir
   el usuario doméstico ya administrado. Equivalente CLI:
   `python3 frp.py --enable-streaming NOMBRE`. La opción no admite `robert` ni una
   cuenta fuera de las rutas domésticas, y no sustituye una ampliación asignada a otra cuenta.
4. El módulo inicia un **nuevo** SSH SOCKS en localhost:19085 y redsocks en
   localhost:19445. La sesión SSH nueva recoge el PermitOpen ampliado; no se
   reinicia la sesión que sostiene el SOCKS original 19082. Stunnel443 y el puente
   base 19082/19443 permanecen como estaban.
5. Se prueba cada puerto con el servicio público de salida `portquiz.net`, se
   compara la IP de ambos puentes y se comprueba HTTP por el UID elegido. Solo
   entonces se da por terminada la configuración y se habilita su persistencia.
   Un fallo retira únicamente esta rama extra y sus reglas; no para el puente base.
6. Probar Plex desde el iPhone. En esta instalación no hizo falta desconectar
   HTTP Injector; el propietario confirmó reproducción después de reabrir Plex.

El módulo no cambia contraseñas, tokens, certificados ni reglas de otras cuentas.
El equipo de casa se sigue administrando localmente o por su acceso administrativo
existente: la opción de la VPS no instala acceso remoto nuevo para configurarlo.

### Archivos y servicios añadidos

| Ruta / unidad en VPS | Función |
| --- | --- |
| `frp-443-extra-socks.service` | Nueva sesión SSH autenticada a casa, SOCKS 19085 |
| `frp-443-extra-redsocks.service` | Adaptador 19445 hacia ese SOCKS, cgroup aislado |
| `frp-443-extra-route.service` | Dos reglas específicas del UID y persistencia |
| `/opt/frp-443-test/redsocks-extra.conf` | Configuración del adaptador paralelo |
| `/opt/frp-443-test/extra-route.sh` | Añadir/retirar únicamente esas dos reglas |
| `/etc/netfree/frp-manager/state.json` | Cuenta/UID/puertos/unidades; sin credenciales |

NAT añade la regla de puertos extra **después** de los RETURN de redes privadas
de `NF443TEST`, con `--uid-owner` y únicamente los tres puertos. El filtro acepta
localhost:19445 solo para ese mismo UID. No se reemplaza `route.sh` ni se vacían
cadenas. El script extra comprueba el UID al arrancar y usa comprobación `-C` para
evitar reglas duplicadas.

La opción Estado muestra el perfil y las nuevas unidades. Iniciar solo servicios
detenidos respeta los activos. Detener sigue protegido por sesiones/procesos de las
cuentas domésticas; el filtro base impide fallback directo si la rama extra cae.

### Retirar solo la ampliación

Guardar una copia privada del estado. Detener y deshabilitar **solo**
`frp-443-extra-route`, `frp-443-extra-redsocks` y `frp-443-extra-socks` en ese orden.
La primera unidad retira sus reglas exactas sin vaciar las cadenas. Esto corta
únicamente los flujos de los puertos extra; el puente 80/443 no se reinicia.
Retirar esas tres unidades del registro `units` y el campo `streaming` del estado,
manteniéndolo root:root 0600. No retirar las cuentas ni el registro de rutas base.

Si también se decide reducir PermitOpen en casa, restaurar la copia guardada en
`/etc/frp-iphone-test/streaming-backups/`, validar con `sshd -t` y recargar solo el
listener dedicado. No restaurar un archivo sin revisar cambios posteriores.
La retirada completa no se ejecutó durante la prueba; sí se validaron reglas y
procedimientos de fallo aislados.

## 10. Validación y diagnóstico

La prueba instalada pasó estos controles antes de entregarse:

1. FRP control conectado y todos los listeners con el alcance previsto.
2. TLS doméstico verificado con CA y hostname, más clave host SSH fijada.
3. Autenticación SSH real y petición HTTPS desde SOCKS con IP de casa.
4. Entrada real por TLS443 con `robert-casa`, contraseña igual a `robert`, y HTTPS
   con IP doméstica. `robert` conservó la salida de la VPS.
5. Contraseña incorrecta rechazada y destinos privados/SSH administrativo bloqueados.
6. Parar solo el adaptador redsocks dejó sin salida web a la cuenta de casa,
   sin fallback directo; arrancarlo recuperó la navegación.
7. No se reiniciaron SSH, Stunnel ni BadVPN originales y se conservaron sesiones.
8. El propietario confirmó navegación desde el iPhone en 5G.

Para una réplica, hacer una autenticación real con cada usuario; un `runuser curl`
solo comprueba la ruta local, no valida contraseña ni configuración de HTTP Injector.
Puede usarse un cliente SSH `-N -D 127.0.0.1:PUERTO_LIBRE` con el transporte TLS
de la prueba y host key fijada, seguido de curl a ese SOCKS. Cerrar cada cliente
temporal al terminar. No registrar ni publicar las credenciales de esas pruebas.

```bash
# VPS
systemctl is-active frp-443-home-socks frp-443-redsocks frp-443-route
ss -lnt
iptables -t nat -L NF443TEST -n -v
# Casa
systemctl is-active frp-test-sshd frp-test-stunnel frp-test-frpc
```

Revisar localmente los diarios de esas unidades, evitando copiar perfiles,
credenciales o datos de navegación. Errores encontrados durante el montaje:

| Síntoma | Causa comprobada / acción |
| --- | --- |
| `no suitable signature algorithm` | El certificado TLS Ed25519 no era compatible con la oferta del cliente; se reemitieron CA/hoja RSA 3072/SHA256 |
| Validación X509 estricta fallida | Faltaba KeyUsage de CA; añadir extensiones críticas y verificar con `-x509_strict` |
| Certificado no coincide con SNI | El certificado doméstico es para `frp-test.local`; el cliente interno verifica ese nombre con su CA |
| TCP llega pero no hay autenticación SSH | Fallo previo en TLS; revisar firmas, certificados y red antes de cambiar contraseñas |
| REDIRECT cuenta paquetes pero web expira | Comprobar cgroup de redsocks: necesita permitir la IP propia de la VPS como origen |
| Cliente dice Connected sin navegar | Comprobar HTTPS e IP de salida; Connected no prueba DNS, rutas ni autenticación completa |

## 11. Reversión sin tocar la conexión original

En la instalación actual existe `/opt/frp-443-test/disable-test.sh`. No ejecutarlo
durante una simple revisión: retira la extensión 443. Bloquear una contraseña no
termina sesiones ya abiertas; cerrar primero **solo** las sesiones de `robert-casa`
y `frp-casa` si se requiere retirada completa, verificando sus UID. Nunca matar
los procesos de `robert`, root o el SSH administrativo.

La secuencia manual de retirada de la extensión es:

1. Bloquear las dos cuentas de casa y cerrar sus sesiones dedicadas.
2. `systemctl disable --now frp-443-route` para retirar solo sus enlaces/cadenas.
3. `systemctl disable --now frp-443-redsocks frp-443-home-socks`.
4. Retirar únicamente las tres unidades añadidas y hacer `daemon-reload`.
5. Comprobar `robert` y la navegación original. No reiniciar SSH/Stunnel443/BadVPN.

Para retirar también FRP: parar y deshabilitar `frp-test-frpc`, `frp-test-stunnel`
y `frp-test-sshd` en casa; parar/deshabilitar la unidad de usuario `frp-test-frps`
en la VPS mediante el bus de `frp-deploy`. Retirar solo sus archivos y permisos de
firewall específicos, y revocar la clave de despliegue por coincidencia exacta.
No borrar todo `authorized_keys`, claves administrativas, túneles de otras apps,
ni desinstalar paquetes compartidos. Retirar las cuentas Netfree desde su gestión
para limpiar también sus registros privados, sin imprimirlos.

La retirada de toda la instalación no se ejecutó: se documentó y se revisó la
sintaxis de las herramientas de reversión. Las pruebas de caída del adaptador sí
se hicieron de forma controlada.

## 12. Qué se guarda en Git

Esta guía y las plantillas no contienen claves, tokens, contraseñas ni perfiles
del teléfono. No subir los directorios reales `/etc/frp-iphone-test`,
`~/.config/frp-test`, `~/.local/share/frp-443-test`, la PKI privada, bases de cuentas,
paquetes privados ni archivos de estado. Los scripts temporales de la sesión no
son un instalador mantenido del proyecto.

El experimento previo con Cloudflare fue retirado y es independiente. No ejecutarlo
para instalar esta solución. La configuración nueva no necesita Cloudflare ni DDNS.

Referencias para reconstruir las plantillas y revisar futuras actualizaciones:
[FRP](https://github.com/fatedier/frp),
[servidor 0.72.1](https://github.com/fatedier/frp/blob/v0.72.1/conf/frps_full_example.toml),
[cliente 0.72.1](https://github.com/fatedier/frp/blob/v0.72.1/conf/frpc_full_example.toml),
[redsocks](https://github.com/darkk/redsocks).


## Perfil de todos los puertos públicos por cuenta

El menú FRP incorpora `T` para activar y `R` para volver al perfil previo.
Se aplica únicamente a una cuenta doméstica existente, en esta instalación
`robert-casa`. `robert` mantiene salida VPS. No abre puertos entrantes públicos
ni cambia el puerto 443, las contraseñas o el SSH administrativo.

Alcance: TCP público IPv4 1–65535, UDP mediante BadVPN doméstico y DNS por casa.
TCP IPv6 sigue bloqueado. No implica que todas las aplicaciones sean compatibles.
Las conexiones existentes se conservan; reconectar HTTP Injector después de activar
renueva el socket BadVPN para que UDP también use casa.

Preparar primero el servidor doméstico: copiar allí `frp.py`, `frp_full.py` y
`frp_templates.json` juntos. Copiar por SSH autenticado el ejecutable BadVPN que
ya funciona en la VPS; comprobar su SHA256 y arquitectura antes de instalarlo.
No copiar credenciales al repositorio. Ejecutar como root:

```sh
python3 frp_full.py --prepare-home --udp-binary /ruta/badvpn-udpgw --sha256 HASH_VERIFICADO
```

Requiere el SSH dedicado existente en localhost:22222 y resolved en 127.0.0.53.
Instala `/opt/netfree-full-home`, el usuario sin login `netfree-udpgw` y las unidades
`netfree-full-home-guard` y `netfree-full-home-udp`. BadVPN escucha solo en localhost:7301.
Usa el mismo BadVPN 1.999.130 de la instalación; código/licencia original:
https://github.com/ambrop72/badvpn . No es una actualización del componente.
Antes de ampliar PermitOpen del SSH dedicado, instala guardas OUTPUT por UID
contra redes privadas, loopback administrativo, Tailscale y sockets Unix.
El listener SSH dedicado recibe SIGHUP; el SSH principal no se reinicia.

Después, en la VPS:

```sh
python3 /etc/VPS-MX/protocolos/frp_full.py --enable robert-casa
```

Añade cuatro unidades `frp-full-{socks,tcp,dns,route}` y cadenas NFFULL únicamente
para el UID elegido. Conserva puentes y reglas anteriores. Los nuevos listeners
son locales: SOCKS 19086, TCP 19446, gateway 17301 y DNS 15353/15354.
El adaptador DNS UDP→TCP es Python con concurrencia acotada, pues el Redsocks
de Ubuntu instalado no incluye dnsu2t. El socket 7300 usado por el teléfono
se redirige por UID a 17301. No hay salida UDP directa como respaldo.
Comprueba TCP en puertos diversos, DNS y salida UDP STUN antes de registrar éxito.

Reversión de la VPS:

```sh
python3 /etc/VPS-MX/protocolos/frp_full.py --rollback
```

Detiene solo el perfil completo, retira sus metadatos del estado actual y mantiene los
puentes base/Plex. Reconectar el teléfono. Conserva archivos para inspección:
una reinstalación posterior exige revisar esa preparación existente. La reversión
de VPS no retira las guardas domésticas ni estrecha PermitOpen de casa;
su copia anterior está en `/opt/netfree-full-home/sshd-before.conf`.


## Estado de las pruebas de Apple y cierre del diagnóstico

Registro del 13 de diciembre de 2026, zona America/Bogota. El usuario pidió
dejar pendiente este diagnóstico y conservar en Git el trabajo realizado.
La ampliación de puertos permanece activa; no se ejecutó la reversión.

### Resultado confirmado en el iPhone

| Red y perfil | Suscripciones de App Store |
| --- | --- |
| WiFi normal, sin HTTP Injector | Carga |
| WiFi con HTTP Injector | Carga |
| Datos móviles 5G con `robert` (salida VPS) | No carga; queda girando |
| Datos móviles 5G con `robert-casa` (salida casa) | No carga; queda girando |

App Store tiene permitido usar datos móviles. Abrir la misma pantalla desde
Ajustes → nombre de la cuenta → Suscripciones tampoco resolvió el fallo.
Desactivar Cloudflare DNS en HTTP Injector y reconectar tampoco lo resolvió.
En las capturas revisadas estaban activos Reenvío de DNS y Ruta por defecto;
no se observó una opción explícita equivalente a Include All Networks.
No afirmar que Ruta por defecto prueba la inclusión de todos los servicios de iOS.

### Comprobaciones realizadas sin modificar la conexión

- Las pruebas HTTPS IPv4 desde los dos usuarios recibieron respuesta de
  apps.apple.com (301), buy.itunes.apple.com (200), finance-app.itunes.apple.com
  (200) e idmsa.apple.com (200). Son sondas públicas sin sesión de Apple:
  no validan la operación autenticada de consultar suscripciones.
- account.apple.com respondió 403 desde ambas rutas; ese resultado aislado
  no demuestra la causa del fallo del iPhone.
- La sonda IPv6 a finance-app.itunes.apple.com respondió 200 con `robert`.
  El perfil doméstico continúa bloqueando TCP IPv6 por diseño.
- Durante un intento en 5G confirmado por el usuario, se observaron conexiones
  IPv4 del UID doméstico y consultas DNS, sin incremento de rechazos IPv4 en
  NFFULL. Hubo rechazos IPv6. Esa observación no permite atribuir los flujos
  a una app concreta ni demostrar que IPv6 sea la causa.
- Se observaron retransmisiones en una conexión pública TCP 443, pero no se
  confirmó que perteneciera al intento del iPhone. No se cambió MTU/MSS ni se
  diagnosticó un problema de MTU a partir de ese dato.

Conclusión: el fallo no es exclusivo de FRP o de la salida doméstica. La matriz
lo acota a la combinación de red móvil y túnel; no identifica una causa única.
Las hipótesis de rutas fuera del túnel, diferencias DNS, transporte o tratamiento
del tráfico móvil siguen sin confirmar. Abrir todos los puertos públicos IPv4
no resolvió esta pantalla de Apple y no garantiza compatibilidad con toda app.

Si se retoma: el siguiente dato solicitado era el registro de HTTP Injector
durante un intento fallido en 5G, limitado a errores de conexión/canales/DNS,
sin credenciales ni contenido de cuentas. No se recibió antes de pausar.
Contrastar los tiempos con observación del servidor antes de cambiar reglas.

### Qué quedó implementado y publicado

- FRP administrable desde el menú Netfree, selección de salida VPS/casa al crear
  cuentas y perfil paralelo para puertos públicos IPv4, UDP y DNS por casa.
- Guía de instalación, configuración adicional, restricciones y reversión en
  este documento; código en install/frp.py e install/frp_full.py y plantillas
  públicas en deploy/frp/templates e install/frp_templates.json.
- El cambio funcional está en el commit
  `924b8ddc6607496cce5b6cf1a77b857109465aa9`; la batería de 136 pruebas pasó
  durante esa implementación, además de validación de sintaxis y reglas generadas.
- Esta actualización de cierre es solo documental: no reinicia servicios,
  cambia cuentas, contraseñas, certificados, firewall o rutas en los servidores.

No se guardan en Git capturas de cuentas, registros personales, claves, tokens,
contraseñas, paquetes privados ni directorios reales de configuración.
