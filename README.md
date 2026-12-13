# Netfree

Panel de terminal para administrar conexiones y cuentas de una VPS Linux.

## Estado de esta VPS

La conexion que se utiliza actualmente es **SSH + Stunnel (TLS) + BadVPN** con HTTP Injector.
SSH escucha en TCP 22, Stunnel en TCP 443 y BadVPN solamente en `127.0.0.1:7300`.
V2Ray e Hysteria 2 se conservan como modulos opcionales, detenidos y sin inicio automatico.
Activar mas protocolos no aumenta por si solo la velocidad.

## Uso

En una VPS ya instalada, ejecuta:

```bash
menu
```

## Instalacion nueva

El instalador esta pensado para una VPS dedicada. Modifica paquetes, configuracion del
sistema y acceso SSH, y puede reiniciar el equipo al finalizar. No hace falta ejecutarlo
para abrir el panel o aplicar una limpieza del repositorio.

```bash
curl -fL https://raw.githubusercontent.com/robertfenyiner/Netfree/main/netfree.sh -o netfree.sh
less netfree.sh
sudo bash netfree.sh
```

El campo KEY heredado acepta cualquier texto: no corresponde a una licencia comercial.
El instalador heredado y los modulos opcionales siguen teniendo limitaciones; esta
limpieza no equivale a validar todos sus instaladores en un servidor nuevo.

## Estructura y mantenimiento

- `netfree.sh`: instalador principal.
- `install/`: menu, gestion de cuentas y modulos que descarga el instalador.
- `lista-arq`: manifiesto de archivos de instalacion.
- `assets/`, `BIN/`, `SCRIPTMOD/`, `ArchivosUtilitarios/`: recursos que aun usan distintas opciones.
- `vendor/`, `multi-v2ray-x/`, `shadowsocks_install/`: componentes de terceros.
- [Mapa del repositorio](docs/repository-map.md): dependencias, limpieza y limites de la revision.

No subas contrasenas, perfiles de cliente, certificados privados, tokens, copias de
cuentas ni archivos de configuracion de la VPS al repositorio.

Los creditos y licencias de terceros se conservan en sus fuentes. La relacion con el
proyecto original sigue visible en el historial y en la metadata del fork de GitHub.

## Calidad del codigo

Consulta [las correcciones de codigo heredado](docs/legacy-hardening.md) y sus limites.
Las comprobaciones de fuentes no ejecutan instaladores ni reinician servicios:

```bash
python3 tools/check_repository.py
python3 tools/check_shell.py
python3 -m unittest discover -s tools -p 'test_*.py'
```

## Salida por casa mediante FRP

La extensión probada permite conservar el SSH/TLS de la VPS en 443 y elegir salida
por VPS (`robert`) o por casa (`robert-casa`). Consulta la [guía paso a paso](docs/frp-casa.md)
y las [plantillas sin secretos](deploy/frp/README.md). Solo TCP IPv4 80/443 sale por
casa por defecto; DNS y UDP mediante BadVPN conservan la salida de la VPS.
El perfil opcional de puertos Plex añade TCP 8443, 8548 y 32400 a una cuenta
doméstica seleccionada mediante un puente paralelo, sin reiniciar el de 80/443.

En **Protocolos y herramientas → F · FRP / salida por casa** hay un asistente para
preparar una VPS nueva, importar el paquete en casa, asignar una cuenta y consultar
el estado. No requiere reinstalar Netfree. Las instalaciones anteriores se detectan
en modo consulta; la opción **7 · Adoptar** permite registrarlas sin reinicios ni
cambios de rutas o credenciales. No se sobrescriben automáticamente.

Al crear una cuenta SSH se puede elegir **VPS** (predeterminada) o **casa**. La salida
doméstica requiere un puente FRP ya listo y verificado; las cuentas existentes no
se reasignan. Si falla la asignación, la cuenta nueva queda bloqueada.

## Prueba anterior con Cloudflare (retirada)

Este experimento fue retirado del servidor doméstico. Se conserva únicamente como
referencia histórica; no es un requisito de FRP. El perfil [Netfree Casa](deploy/README.md) usa VMess sobre WebSocket/TLS en un contenedor independiente. No ejecuta el instalador legacy sobre el host.
