#!/bin/bash
clear

CTRL_C() {
	exit
}

if [ "$(whoami)" != 'root' ]; then
	echo -e "\e[1;31mPARA PODER USAR EL INSTALADOR ES NECESARIO SER ROOT\nAUN NO SABES COMO INICAR COMO ROOT?\nDIJITA ESTE COMANDO EN TU TERMINAL ( sudo -i )\e[0m"
	exit
fi

trap "CTRL_C" INT TERM

### AUDIT: helpers de seguridad (no borran nada del disco del usuario)
safe_apt_sources() {
	# Descarga una lista de repositorios, la valida y solo entonces la aplica.
	# Si la descarga falla o no parece una lista de repositorios, conserva la actual.
	local link="$1"
	local tmp="/tmp/.apt_sources.$$"
	[[ ! -e /etc/apt/sources.list.back ]] && cp /etc/apt/sources.list /etc/apt/sources.list.back
	if ! wget -q -O "$tmp" "$link" &>/dev/null; then
		rm -f "$tmp"
		echo -e "\033[33m  No se pudo descargar la lista de repositorios; se conserva la actual\033[0m"
		return 1
	fi
	if ! grep -qE '^deb ' "$tmp" &>/dev/null || [[ $(stat -c%s "$tmp" 2>/dev/null || echo 0) -lt 100 ]]; then
		rm -f "$tmp"
		echo -e "\033[33m  Lista de repositorios invalida; se conserva la actual\033[0m"
		return 1
	fi
	# Fuerza HTTPS: la lista upstream usa http://
	sed -i 's|http://us.archive.ubuntu.com|https://archive.ubuntu.com|g; s|http://archive.ubuntu.com|https://archive.ubuntu.com|g; s|http://security.ubuntu.com|https://security.ubuntu.com|g' "$tmp"
	cat "$tmp" >/etc/apt/sources.list
	rm -f "$tmp"
	echo -e "\033[32m  Repositorios actualizados (https)\033[0m"
}

safe_sshd_apply() {
	# Aplica la configuracion SSH como drop-in, valida y recarga.
	# NUNCA sobrescribe /etc/ssh/sshd_config ni deja el archivo con permisos laxos.
	local src="$1"
	local dropin="/etc/ssh/sshd_config.d/70-netfree.conf"
	[[ ! -e /etc/ssh/sshd_config.back ]] && cp /etc/ssh/sshd_config /etc/ssh/sshd_config.back
	if ! wget -q -O "$dropin.new" "$src" &>/dev/null; then
		rm -f "$dropin.new"
		echo -e "\033[33m  No se pudo descargar la configuracion SSH; se conserva la actual\033[0m"
		return 1
	fi
	if ! /usr/sbin/sshd -t -f "$dropin.new" &>/dev/null; then
		rm -f "$dropin.new"
		echo -e "\033[31m  Configuracion SSH invalida; se conserva la actual\033[0m"
		return 1
	fi
	mv -f "$dropin.new" "$dropin"
	chmod 644 "$dropin"
	chmod 600 /etc/ssh/sshd_config
	if /usr/sbin/sshd -t &>/dev/null; then
		systemctl reload ssh &>/dev/null || service ssh reload &>/dev/null
		echo -e "\033[32m  Configuracion SSH aplicada y recargada\033[0m"
	else
		rm -f "$dropin"
		echo -e "\033[31m  sshd -t fallo tras aplicar; revertido\033[0m"
		return 1
	fi
}

time_reboot() {

	REBOOT_TIMEOUT="$1"
	echo -e "	\e[1;97m\e[1;100mREINICIANDO VPS EN$1 SEGUNDOS\e[0m"
	while [ $REBOOT_TIMEOUT -gt 0 ]; do
		msg -ne "	-$REBOOT_TIMEOUT-\r"
		sleep 2
		: $((REBOOT_TIMEOUT--))
	done
	sudo reboot
}

v1=$(curl -sSL "https://raw.githubusercontent.com/robertfenyiner/Netfree/main/vercion")
echo "$v1" >/etc/versin_script

msg() {

	v22=$(cat /etc/versin_script)
	BRAN='\033[1;37m' && ROJO='\e[91m' && VERMELHO='\e[91m' && VERDE='\e[92m' && AMARELO='\e[93m'
	AZUL='\e[94m' && MAGENTA='\e[95m' && MAG='\033[1;96m' && NEGRITO='\e[1m' && SEMCOR='\e[0m'
	case $1 in
	-ne) cor="${VERMELHO}${NEGRITO}" && echo -ne "${cor}${2}${SEMCOR}" ;;
	-nazu) cor="${ROJO}${NEGRITO}" && echo -ne "${cor}${2}${SEMCOR}" ;;
	-nverd) cor="${VERDE}${NEGRITO}" && echo -ne "${cor}${2}${SEMCOR}" ;;
	-nama) cor="${AMARELO}${NEGRITO}" && echo -ne "${cor}${2}${SEMCOR}" ;;
	-ama) cor="${AMARELO}${NEGRITO}" && echo -e "${cor}${2}${SEMCOR}" ;;
	-verm) cor="${AMARELO}${NEGRITO}${VERMELHO}" && echo -e "${cor}${2}${SEMCOR}" ;;
	-azu) cor="${MAG}${NEGRITO}" && echo -e "${cor}${2}${SEMCOR}" ;;
	-verd) cor="${VERDE}${NEGRITO}" && echo -e "${cor}${2}${SEMCOR}" ;;
	-bra) cor="${BRAN}" && echo -ne "${cor}${2}${SEMCOR}" ;;
	-tit) printf "\\033[1;36m  Netfree\\033[0m  |  Panel de conexiones\\n\\033[2m----------------------------------------------------\\033[0m\\n" ;;
	"-bar2" | "-bar") cor="${VERMELHO}————————————————————————————————————————————————————" && echo -e "${SEMCOR}${cor}${SEMCOR}" ;;
	esac
}

fun_ip() {
	MIP2=$(wget -qO- ipv4.icanhazip.com)
	MIP=$(wget -qO- whatismyip.akamai.com)
	if [ $? -eq 0 ]; then
		IP="$MIP"
	else
		IP="$MIP2"
	fi
	echo "$IP" >/bin/IPca
}

os_system() {
	#code by rufu99
	system=$(cat -n /etc/issue | grep 1 | cut -d ' ' -f6,7,8 | sed 's/1//' | sed 's/      //')
	distro=$(echo "$system" | awk '{print $1}')

	case $distro in
	Debian) vercion=$(echo $system | awk '{print $3}' | cut -d '.' -f1) ;;
	Ubuntu) vercion=$(echo $system | awk '{print $2}' | cut -d '.' -f1,2) ;;
	esac

	link="https://raw.githubusercontent.com/robertfenyiner/Netfree/main/Repositorios/${vercion}.list"

	case $vercion in
	8 | 9 | 10 | 11 | 16.04 | 18.04 | 20.04 | 20.10 | 21.04 | 21.10 | 22.04) safe_apt_sources "${link}" ;;
	esac
}

repo_install() {
	[[ -z "$vercion" ]] && os_system
	link="https://raw.githubusercontent.com/robertfenyiner/Netfree/main/Repositorios/${vercion}.list"
	case $vercion in
	8* | 9* | 10* | 11* | 16.04* | 18.04* | 20.04* | 20.10* | 21.04* | 21.10* | 22.04*)
		safe_apt_sources "${link}"
		;;
	esac
}

stop_install() {
	msg -verm "	INSTALACION CANCELADA"
	exit
}

function printTitle {
	echo ""
	echo -e "\033[1;92m$1\033[1;91m"
	printf '%0.s-' $(seq 1 ${#1})
	echo ""
}

del() {
	for ((i = 0; i < $1; i++)); do
		tput cuu1 && tput dl1
	done
}

rootvps() {
	msg -tit
	echo -e "\033[32m     ACCESO ROOT: ya se ejecuta como root; no se requiere el binario externo    "
	# Netfree no ejecuta binarios externos para cambiar el acceso root.
	# Ejecutarlo como root seria ejecucion de codigo arbitrario no verificado. Se omite.
	sleep 1
}

msg -bar
echo -e "\033[1;93m  YA TIENES ACCESO ROOT A TU VPS?\n  ESTO SOLO FUNCIONA PARA (AWS,GOOGLECLOUD,AZURE,ETC)\n  SI YA TIENES ACCESO A ROOT SOLO IGNORA ESTE MENSAJE\n  Y SIGUE CON LA INSTALACION NORMAL..."
msg -bar
read -p "Responde [ s | n ]: " -e -i n rootvps
[[ "$rootvps" = "s" || "$rootvps" = "S" ]] && rootvps

msg -bar
printf '\033[1;36m  Netfree\033[0m\n  Panel de conexiones\n' >/bin/last12
clear

dependencias() {
	msg -tit
	msg -ama "               PREPARANDO INSTALACION"
	msg -bar2

	clear

	printTitle "Limpieza de caché local"
	apt-get clean
	clear
	printTitle "Actualizando paquetes"
	dpkg --configure -a &>/dev/null
	apt -f install -y >/dev/null 2>&1
	apt install sudo -y &>/dev/null
	clear
	os_system

	msg -tit
	echo "$distro $vercion" >/tmp/distro
	echo -e "\e[1;31m	🖥SISTEMA: \e[33m$distro $vercion   "
	echo -e "\e[1;31m	🖥IP: \e[33m$IP   "
	#clear; clear

	echo -e "  \033[41m    -- INSTALACION DE PAQUETES  --    \e[49m"

	msg -bar
	soft="sudo bsdmainutils zip unzip ufw curl python python3 python3-pip openssl screen cron iptables lsof nano at mlocate gawk figlet grep bc jq curl socat netcat net-tools cowsay lolcat figlet toilet pv perl apache2"

	for install in $soft; do
		leng="${#install}"
		puntos=$((21 - $leng))
		pts="."
		for ((a = 0; a < $puntos; a++)); do
			pts+="."
		done
		msg -nazu "   INSTALANDO $install $(msg -ama "$pts")"
		if [[ $(dpkg --get-selections | grep -w "${install}" | head -1) ]] || sudo apt-get install ${install} -y &>/dev/null; then
			msg -verd " INSTALADO"
		else
			msg -verm2 " FALLA"
			sleep 2
			del 1
			if [[ $install = "python" ]]; then
				pts=$(echo ${pts:1})
				msg -nazu "   INSTALANDO python2 $(msg -ama "$pts")"
				if apt-get install python2 -y &>/dev/null; then
					[[ ! -e /usr/bin/python ]] && ln -s /usr/bin/python2 /usr/bin/python
					msg -verd " INSTALADO"
				else
					msg -verm2 " FALLA"
				fi
				continue
			fi
			msg -ama " aplicando fix a $install"
			dpkg --configure -a &>/dev/null
			sleep 2
			del 1
			msg -nazu "   INSTALANDO $install $(msg -ama "$pts")"
			if sudo apt install $install -y &>/dev/null; then
				msg -verd " INSTALADO"
			else
				msg -verm2 " FALLA"
			fi
		fi
	done
	sudo apt-get install apache2 -y &>/dev/null
	sudo apt install lolcat -y &>/dev/null
	sudo snap install lolcat -y &>/dev/null
	sudo apt install figlet -y &>/dev/null
	sudo snap install figlet -y &>/dev/null
	sudo apt install toilet -y &>/dev/null
	[[ $(dpkg --get-selections | grep -w "apache2" | head -1) ]] || apt-get install apache2 -y &>/dev/null
	sed -i "s;Listen 80;Listen 81;g" /etc/apache2/ports.conf >/dev/null 2>&1
	service apache2 restart >/dev/null 2>&1
	clear
}

install_start() {
	clear
	os_system
	msg -bar
	echo -e "\e[1;31m	🖥SISTEMA: \e[33m$distro $vercion   "
	msg -bar
	repo_install
	apt update -y
	apt upgrade -y

}

install_continue() {
	dependencias
	apt autoremove -y &>/dev/null
	[[ "$VERSION_ID" = '9' ]] && apt remove unscd -y &>/dev/null
}

clear
cd $HOME || exit 1

# AUDIT: el instalador ya no se borra a si mismo (permite re-ejecutarlo y mantiene el repo limpio)
SCPdir="/etc/VPS-MX"
SCPinstal=$(mktemp -d /root/netfree-install.XXXXXXXX) || exit 1
SCPidioma="${SCPdir}/idioma"
SCPusr="${SCPdir}/controlador"
SCPfrm="${SCPdir}/herramientas"
SCPinst="${SCPdir}/protocolos"

rm -rf /etc/localtime &>/dev/null
ln -s /usr/share/zoneinfo/America/Bogota /etc/localtime &>/dev/null
rm -rf /usr/local/lib/systemubu1 &>/dev/null
### COLORES Y BARRA
clear

### FIXEADOR PARA SISTEMAS 86_64

clear

fun_ipe() {
	MIP=$(ip addr | grep 'inet' | grep -v inet6 | grep -vE '127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | grep -o -E '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | head -1)
	MIP2=$(wget -qO- ipv4.icanhazip.com)
	[[ "$MIP" != "$MIP2" ]] && IP="$MIP2" || IP="$MIP"
	echo "$IP" >/bin/IPca
}

function_verify() {

	[[ $(dpkg --get-selections | grep -w "curl" | head -1) ]] || apt-get install curl -y &>/dev/null
	### INTALAR VERSION DE SCRIPT
	v1=$(curl -sSL "https://raw.githubusercontent.com/robertfenyiner/Netfree/main/vercion")
	echo "$v1" >/etc/versin_script
}

idioma() {

	clear
	clear
	msg -bar2
	echo -e "$(cat /bin/last12)"
	pv="$(echo es)"
	[[ ${#id} -gt 2 ]] && id="es" || id="$pv"
	byinst="true"
}

install_fim() {
	msg -ama "               Finalizando Instalacion" && msg bar2
	#rm -rf /etc/VPS-MX/controlador/nombre.log &>/dev/null
	[[ $(find /etc/VPS-MX/controlador -name nombre.log | grep -w "nombre.log" | head -1) ]] || wget -O /etc/VPS-MX/controlador/nombre.log https://raw.githubusercontent.com/robertfenyiner/Netfree/main/ArchivosUtilitarios/nombre.log &>/dev/null
	[[ $(find /etc/VPS-MX/controlador -name IDT.log | grep -w "IDT.log" | head -1) ]] || wget -O /etc/VPS-MX/controlador/IDT.log https://raw.githubusercontent.com/robertfenyiner/Netfree/main/ArchivosUtilitarios/IDT.log &>/dev/null
	[[ $(find /etc/VPS-MX/controlador -name tiemlim.log | grep -w "tiemlim.log" | head -1) ]] || wget -O /etc/VPS-MX/controlador/tiemlim.log https://raw.githubusercontent.com/robertfenyiner/Netfree/main/ArchivosUtilitarios/tiemlim.log &>/dev/null
	touch /usr/share/lognull &>/dev/null
	wget https://raw.githubusercontent.com/robertfenyiner/Netfree/main/SR/SPR -O /usr/bin/SPR &>/dev/null
	chmod 775 /usr/bin/SPR &>/dev/null
	[[ -z $(cat /etc/resolv.conf | grep "8.8.8.8") ]] && echo "nameserver	8.8.8.8" >>/etc/resolv.conf
	[[ -z $(cat /etc/resolv.conf | grep "1.1.1.1") ]] && echo "nameserver	1.1.1.1" >>/etc/resolv.conf
	wget -O /usr/bin/SOPORTE https://raw.githubusercontent.com/robertfenyiner/Netfree/main/SOPORTE &>/dev/null
	chmod 775 /usr/bin/SOPORTE &>/dev/null
	SOPORTE &>/dev/null
	echo "ACCESO ACTIVADO" >/usr/bin/SOPORTE
	wget -O /bin/rebootnb https://raw.githubusercontent.com/robertfenyiner/Netfree/main/SCRIPT-8.4/Utilidad/rebootnb &>/dev/null
	chmod +x /bin/rebootnb
	wget -O /bin/resetsshdrop https://raw.githubusercontent.com/robertfenyiner/Netfree/main/SCRIPT-8.4/Utilidad/resetsshdrop &>/dev/null
	chmod +x /bin/resetsshdrop
	wget -O /etc/versin_script_new https://raw.githubusercontent.com/robertfenyiner/Netfree/main/vercion &>/dev/null
	# AUDIT: la configuracion SSH se aplica como drop-in validado; no se sobrescribe
	# /etc/ssh/sshd_config ni se deja con permisos 777 (escalada de privilegios local).
	safe_sshd_apply "https://raw.githubusercontent.com/robertfenyiner/Netfree/main/ZETA/sshd"
	#

	msg -bar2
	echo '#!/bin/sh -e' >/etc/rc.local
	sudo chmod +x /etc/rc.local
	echo "sudo rebootnb" >>/etc/rc.local
	echo "sudo resetsshdrop" >>/etc/rc.local
	echo "sleep 2s" >>/etc/rc.local
	# AUDIT: no se escribe "exit 0" aqui. multi-v2ray anade despues su linea de
	# restauracion de iptables; con "exit 0" antes, esa linea nunca se ejecutaba.
	# Preserve the existing root shell configuration.

	echo 'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games/' >>/etc/profile
	echo 'clear' >>.bashrc
	echo 'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games/' >>.bashrc
	echo 'echo ""' >>.bashrc
	echo 'fecha=$(date +"%d-%b-%y")' >>.bashrc
	echo 'hora=$(date +"%T")' >>.bashrc
	echo 'mn=$(cat /bin/last12)' >>.bashrc
	echo 'echo -e "\033[1;91m——————————————————————————————————————————————————\e[0m" ' >>.bashrc
	echo 'echo -e "${mn}"' >>.bashrc
	#echo 'figlet -f slant "netfree" |lolcat' >> .bashrc
	echo 'mess1="$(less /etc/VPS-MX/message.txt)" ' >>.bashrc
	echo 'echo -e "\033[1;91m——————————————————————————————————————————————————\e[0m" ' >>.bashrc
	echo 'echo -e "\t\033[1;91mPANEL :\e[92m $mess1 "' >>.bashrc
	echo 'echo -e "\t\e[1;33mVERSION: \e[1;31m$(cat /etc/versin_script_new)"' >>.bashrc

	echo 'echo -e "\e[1;97m  HORA: \e[1;91m$hora    \e[1;97mFECHA: \e[1;91m${fecha}\e[0m"' >>.bashrc
	echo 'echo -e "\033[1;91m——————————————————————————————————————————————————\e[0m" ' >>.bashrc
	echo 'echo -e "\t\033[1;100mPARA PODER ENTRAR AL MENÚ ESCRIBA:\e[0m\e[1;41m menu \e[0m"' >>.bashrc

	echo 'echo ""' >>.bashrc
	echo -e "         COMANDO PRINCIPAL PARA ENTRAR AL SCRIPT "
	echo -e "  \033[1;41m               sudo menu             \033[0;37m" && msg -bar2
	rm -rf /usr/bin/pytransform &>/dev/null
	# Se conserva el instalador para revision y mantenimiento.
	rm -rf lista-arq

	service ssh restart &>/dev/null
	export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games/
	time_reboot "10"
}

ofus() {
	unset server
	unset txtofus
	number=$(expr length $1)
	for ((i = 1; i < $number + 1; i++)); do
		txt[$i]=$(echo "$1" | cut -b $i)
		case ${txt[$i]} in
		".") txt[$i]="C" ;;
		"C") txt[$i]="." ;;
		"3") txt[$i]="@" ;;
		"@") txt[$i]="3" ;;
		"5") txt[$i]="9" ;;
		"9") txt[$i]="5" ;;
		"6") txt[$i]="D" ;;
		"D") txt[$i]="6" ;;
		"J") txt[$i]="Z" ;;
		"Z") txt[$i]="J" ;;
		esac
		txtofus+="${txt[$i]}"
	done
	echo "$txtofus" | rev
}

verificar_arq() {
	[[ ! -d ${SCPdir} ]] && mkdir ${SCPdir}
	[[ ! -d ${SCPusr} ]] && mkdir ${SCPusr}
	[[ ! -d ${SCPfrm} ]] && mkdir ${SCPfrm}
	[[ ! -d ${SCPinst} ]] && mkdir ${SCPinst}
	[[ ! -d ${SCPdir}/tmp ]] && mkdir ${SCPdir}/tmp
	[[ ! -d ${SCPdir}/passw ]] && mkdir ${SCPdir}/passw
	case $1 in
	"menu" | "message.txt" | "ID") ARQ="${SCPdir}/" ;;                #Menu
	"usercodes") ARQ="${SCPusr}/" ;;                                  #Panel SSRR
	"C-SSR.sh" | "UDPcustom.sh") ARQ="${SCPinst}/" ;;                 #Panel SSR
	"openssh.sh") ARQ="${SCPinst}/" ;;                                #OpenVPN
	"squid.sh") ARQ="${SCPinst}/" ;;                                  #Squid
	"dropbear.sh" | "proxy.sh" | "wireguard.sh") ARQ="${SCPinst}/" ;; #Instalacao
	"openvpn.sh") ARQ="${SCPinst}/" ;;                                #Instalacao
	"ssl.sh" | "python.py") ARQ="${SCPinst}/" ;;                      #Instalacao
	"shadowsocks.sh") ARQ="${SCPinst}/" ;;                            #Instalacao
	"Shadowsocks-libev.sh") ARQ="${SCPinst}/" ;;                      #Instalacao
	"Shadowsocks-R.sh") ARQ="${SCPinst}/" ;;                          #Instalacao
	"v2ray.sh" | "slowdns.sh") ARQ="${SCPinst}/" ;;                   #Instalacao
	"budp.sh") ARQ="${SCPinst}/" ;;                                   #Instalacao
	#"menu")ARQ="/usr/bin";;
	"name" | "adminkey") ARQ="${SCPdir}/tmp/" ;;                                                        #Instalacao
	"hysteria2.py" | "frp.py" | "frp_full.py" | "frp_templates.json" | "sockspy.sh" | "PDirect.py" | "PPub.py" | "PPriv.py" | "POpen.py" | "PGet.py") ARQ="${SCPinst}/" ;; #Instalacao
	*) ARQ="${SCPfrm}/" ;;                                                                              #Herramientas
	esac
	mv -f ${SCPinstal}/$1 ${ARQ}/$1
	chmod +x ${ARQ}/$1
}

fun_ipe
source /etc/os-release
export PRETTY_NAME

install_start

install_continue

wget -O /usr/bin/trans https://raw.githubusercontent.com/robertfenyiner/Netfree/main/scriptsmx/script/Install/trans &>/dev/null
wget -O /bin/Desbloqueo.sh https://raw.githubusercontent.com/robertfenyiner/Netfree/main/desbloqueo.sh &>/dev/null
chmod +x /bin/Desbloqueo.sh
wget -O /bin/monitor.sh https://raw.githubusercontent.com/robertfenyiner/Netfree/main/SCRIPT-8.4/Utilidad/monitor.sh &>/dev/null
chmod +x /bin/monitor.sh
wget -O /var/www/html/estilos.css https://raw.githubusercontent.com/robertfenyiner/Netfree/main/SCRIPT-8.4/Utilidad/estilos.css &>/dev/null
[[ -f "/usr/sbin/ufw" ]] && ufw allow 443/tcp &>/dev/null
ufw allow 80/tcp &>/dev/null
ufw allow 3128/tcp &>/dev/null
ufw allow 8799/tcp &>/dev/null
ufw allow 8080/tcp &>/dev/null
ufw allow 81/tcp &>/dev/null

[[ $1 = "" ]] && idioma || {
	[[ ${#1} -gt 2 ]] && idioma || id="$1"
}

error_fun() {
	echo ""
	[[ $1 = "" ]] && idioma || {
		[[ ${#1} -gt 2 ]] && idioma || id="$1"
	}
	echo "¡KEY invalido!" >/etc/keyno
	msg -bar2 && msg -verm "ERROR DE GENERADOR | ARCHIVOS INCOMPLETOS\n	KEY USADA" && msg -bar2
	echo -ne "\033[1;97m DESEAS INTENTAR CON OTRA KEY  \033[1;31m[\033[1;93m S \033[1;31m|\033[1;93m N \033[1;31m]\033[1;97m: \033[1;93m" && read ingresar_key
	service apache2 restart >/dev/null 2>&1
	[[ "$ingresar_key" = "s" || "$ingresar_key" = "S" ]] && ingresar_key
	clear && clear
	msg -bar

	echo -e "\033[1;97m          == INSTALACION CANCELADA =="
	msg -bar

	rm -rf lista-arq
	exit 1
}

invalid_key() {

	echo ""
	[[ $1 = "" ]] && idioma || {
		[[ ${#1} -gt 2 ]] && idioma || id="$1"
	}
	echo "¡KEY invalido!" >/etc/keyno
	msg -bar2 && msg -verm "  Code Invalido -- #¡Key Invalida#! " && msg -bar2
	echo -ne "\033[1;97m DESEAS INTENTAR CON OTRA KEY  \033[1;31m[\033[1;93m S \033[1;31m|\033[1;93m N \033[1;31m]\033[1;97m: \033[1;93m" && read ingresar_key
	service apache2 restart >/dev/null 2>&1
	[[ "$ingresar_key" = "s" || "$ingresar_key" = "S" ]] && ingresar_key
	clear && clear
	msg -bar
	echo -e "\033[1;97m          == INSTALACION CANCELADA =="
	msg -bar
	exit 1
}

ingresar_key() {
	# Preserve the existing root shell configuration.
	service apache2 restart >/dev/null 2>&1
	[[ -d /etc/keyno ]] && rm -rf /etc/keyno &>/dev/null
	echo "by @netfree 2024" >/etc/keyno
	unset Key
	while [[ ! $Key ]]; do
		msg -bar2 && msg -ne "\033[1;93m          >>> INGRESE SU KEY ABAJO <<<\n   \033[1;37m" && read Key
		[[ -z "$Key" ]] && Key="NoExiste"
		tput cuu1 && tput dl1
	done
	msg -ne "    # Verificando Key # : "
	cd $HOME || exit 1
	wget -O $HOME/lista-arq "https://raw.githubusercontent.com/robertfenyiner/Netfree/main/lista-arq" &>/dev/null && echo -e "\033[1;32m Ofus Correcto" || {
		echo -e "\033[1;91m ¡Ofus Incorrecto!"
		invalid_key

	}
	IP=$(ofus "$Key" | grep -vE '127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | grep -o -E '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}') && echo "$IP" >/usr/bin/venip
	sleep 1s
	function_verify
	updatedb &>/dev/null
	if [[ -e $HOME/lista-arq ]] && [[ ! $(cat /etc/keyno | grep "¡KEY invalido!") ]]; then
		msg -bar2
		msg -verd "    Archivos Copiados: \e[97m[\e[91mby @conectedmx_bot\e[97m]"
		[[ ! -d ${SCPinstal} ]] && mkdir ${SCPinstal}
		pontos="¡"
		stopping="Descargando Archivos"
		for arqx in $(cat $HOME/lista-arq); do
			msg -verm "${stopping}${pontos}"
			wget -O ${SCPinstal}/${arqx} https://raw.githubusercontent.com/robertfenyiner/Netfree/main/install/${arqx} &>/dev/null && verificar_arq "${arqx}" || {
				error_fun
			}
			#
			tput cuu1 && tput dl1
			pontos+="¡"
		done

		wget -qO- ipv4.icanhazip.com >/etc/VPS-MX/IP.log

		#rm ${SCPdir}/tmp/name &>/dev/null
		rm ${SCPdir}/IP.log &>/dev/null
		rm /tmp/distro &>/dev/null
		[[ ! -d ${SCPdir}/tmp ]] && mkdir ${SCPdir}/tmp
		#
		wget -O ${SCPdir}/tmp/verifi https://raw.githubusercontent.com/robertfenyiner/Netfree/main/verifi &>/dev/null
		wget -O ${SCPdir}/tmp/monitor https://raw.githubusercontent.com/robertfenyiner/Netfree/main/monitor &>/dev/null
		wget -O ${SCPdir}/tmp/autodes https://raw.githubusercontent.com/robertfenyiner/Netfree/main/autodes &>/dev/null
		wget -O ${SCPdir}/tmp/style https://raw.githubusercontent.com/robertfenyiner/Netfree/main/style &>/dev/null
		chmod 750 "${SCPdir}/tmp/verifi" "${SCPdir}/tmp/monitor" "${SCPdir}/tmp/autodes" "${SCPdir}/tmp/style"

		wget -O /etc/VPS-MX/protocolos/chekuser.sh https://raw.githubusercontent.com/robertfenyiner/Netfree/main/chekuser.sh &>/dev/null
		chmod 750 /etc/VPS-MX/protocolos/chekuser.sh
		wget -O /etc/VPS-MX/protocolos/chekuser.py https://raw.githubusercontent.com/robertfenyiner/Netfree/main/chekuser.py &>/dev/null
		chmod 750 /etc/VPS-MX/protocolos/chekuser.py
		# rm ${SCPdir}/ID &>/dev/null
		msg -bar2
		[[ -e $HOME/lista-arq ]] && rm -rf $HOME/lista-arq
		rm -rf /usr/bin/menu
		rm -rf /usr/bin/VPSMX
		ln -s /etc/VPS-MX/menu /usr/bin/menu
		ln -s /etc/VPS-MX/menu /usr/bin/VPSMX
		#
		#update-locale LANG=en_US.UTF-8 LANGUAGE=en
		echo "$Key" >${SCPdir}/key.txt
		[[ -d "$SCPinstal" ]] && rm -rf -- "${SCPinstal:?}"
		[[ ${#id} -gt 2 ]] && echo "es" >${SCPidioma} || echo "${id}" >${SCPidioma}
		msg -bar2
		[[ ${byinst} = "true" ]] && install_fim

	else
		invalid_key
	fi
}

ingresar_key
