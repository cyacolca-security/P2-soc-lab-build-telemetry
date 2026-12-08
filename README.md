# P2 — SOC Lab: Build & Telemetry

> Proyecto 2 de mi ruta de formación en ciberseguridad defensiva.
> Predecesor: [P1 — Malware Traffic Analysis](https://github.com/cyacolca-security/P1-malware-traffic-analysis).
> Sucesores planificados: Proyecto3 (P3), Proyecto4 (P4), Proyecto5 (P5).

## 🎯 Objetivo

Construir desde cero la infraestructura de un laboratorio SOC y desplegar
telemetría de detección: un SIEM **Wazuh** centralizando logs de un endpoint
**Windows 10**, monitoreado desde una máquina atacante **Parrot OS**.

## 🖥️ Arquitectura del lab

| Rol | SO | Red (NAT VMware 192.168.206.0/24) | Estado |
|---|---|---|---|
| **Servidor SIEM** | Ubuntu Server (LVM ~40 GB) | 192.168.206.10 (estático) | ✅ Operativa |
| **Endpoint objetivo** | Windows 10 Enterprise 22H2 (build 19045.5455) | 192.168.206.128 → .20 (estático) | ✅ Operativa |
| **Atacante** | Parrot OS 7.4 (Btrfs) | 192.168.206.30 (estática) ✅ | ✅ Operativa |

- **Hipervisor:** VMware Workstation (red NAT 192.168.206.0/24, gateway .2, DHCP .254) versión 17.3
- **Host:** AMD Ryzen 5 2500U (2.0 GHz, Radeon Vega 8) · 12 GB RAM (10.9 GB utilizables) · SSD 224 GB (C:, VMs activas) + HDD 932 GB (D:, VMs grandes/inactivas)
- **Host alternativo (externo, 64 GB RAM):** utilizado a partir del 03/12 para
sesiones con VMs coexistentes (SIEM + endpoint), tras descartar la coexistencia
en el host original (ver Hallazgo 6).

## 📦 Fase 1 — Infraestructura

### Decisiones de diseño

- Consolidación de controladores/servicios en la única VM Linux disponible,
  priorizando el SIEM como servicio central del lab.
- Asignación de RAM/CPU planificada según el presupuesto real del host: 
  2 VMs concurrentes en Fase 2.
- Política de snapshots: imagen limpia de Windows (`win-clean-updated`) antes
  de instalar el agente y exponer el endpoint.
- Presupuesto de RAM del host (~11 GB utilizables): Fase 2 corre Ubuntu 
  (SIEM) + Windows simultáneamente (~10 GB asignados) — coalición descartada 
  después, ver Hallazgo 6; con Parrot apagada hasta las fases de ataque.

### Hallazgo 1 — Extensión del volumen LVM en Ubuntu

El volumen raíz inicial (~15 GB) quedó corto para albergar Wazuh
(Elasticsearch + índices). Se extendió el disco virtual y se redimensionó
el volumen lógico a 30 GiB en caliente:

```bash
sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
sudo resize2fs /dev/ubuntu-vg/ubuntu-lv
```

![Verificación final con lsblk](img/FIG01.png)

### Hallazgo 2 — Red del lab caída tras manipular vmnets (caso de triage)

Tras manipular los vmnets, el endpoint Windows quedó sin conectividad:
la interfaz auto-asignó una dirección APIPA **169.254.199.85**, señal
clásica de que el DHCP no respondía.

**Diagnóstico:** Los servicios de red de VMware (DHCP/NAT del vmnet8)
no estaban levantados en el host.

**Resolución:** Restaurar los vmnets desde el Virtual Network Editor;
el endpoint recuperó su lease DHCP:

| Dato | Valor |
|---|---|
| IP asignada | 192.168.206.128 |
| Gateway | 192.168.206.2 |
| DHCP | 192.168.206.254 |
| Lease otorgado | viernes, 27 de noviembre de 2026 |

![ipconfig /all del endpoint + Versión de Windows (winver)](img/FIG02.png)

### Hallazgo 3 — Emergency mode en Parrot OS (fstab hgfs frágil)

**Síntoma:** Al encender Parrot, el booteo caía en *emergency mode* de
systemd. La cuenta root está bloqueada por defecto en Parrot, por lo que
la consola de emergencia era inaccesible
(`Cannot open access to console, the root account is locked`).

**Diagnóstico:** Arranque con `init=/bin/bash` desde el editor de GRUB
(la línea `linux` del menú, parámetro temporal). Con el shell root se
comparó `/etc/fstab` contra `blkid`:

- Los UUID de las entradas Btrfs (`/` con subvol `@`, `/home` con subvol
  `@home`) coincidían con el disco real → **sin corrupción de filesystem**.
- La única entrada "fuera de lugar": la montura de carpetas compartidas
  de VMware — `.host:/ /mnt/hgfs fuse.vmhgfs-fuse ...` — que depende de
  que open-vm-tools esté cargado, pero systemd la intenta montar al
  inicio del arranque. Es una **carrera**: si los tools llegan tarde,
  el montaje falla y systemd cae en emergency mode. Intermitente:
  en mudanzas previas C↔D del disco nunca había fallado.

**Resolución (2 pasos):**

1. Comentada la línea ofensiva desde el shell de rescate
   (`sed -i '/hgfs/s/^/#/' /etc/fstab`), `sync` + `reboot -f` →
   arranque limpio al escritorio.
2. Recuperación de las carpetas compartidas, ahora **blindadas**:
   verificado el montaje manual
   (`mount -t fuse.vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other,uid=1000,gid=1000`),
   se reactivó la línea en fstab con opciones a prueba de fallos:

```
.host:/ /mnt/hgfs fuse.vmhgfs-fuse nofail,x-systemd.automount,allow_other,uid=1000,gid=1000 0 0
```

- `nofail`: si el montaje falla, el arranque continúa (jamás otra caída
  en emergency mode por esta línea).
- `x-systemd.automount`: el montaje ocurre bajo demanda, al acceder a
  `/mnt/hgfs`, eliminando la carrera del boot. Validado sin reiniciar:
  `umount` → `systemctl daemon-reload` → dos `ls /mnt/hgfs` consecutivos
  mostrando el contenido (automount activo).

**Post-fix:** snapshot `parrot-clean-fixed` y migración de la VM al HDD
(D:), respondiendo "I moved it" para preservar UUID/MAC.

![Escritorio de Parrot recuperado](img/FIG03.png)

### Decisiones de almacenamiento en el host

Con C: (SSD, 224 GB) llegando al límite, se migró Parrot (~42 GB, VM
inactiva hasta las fases de ataque) al HDD (D:, 932 GB), liberando ~42 GB:

| VM | Ubicación | Criterio |
|---|---|---|
| Ubuntu (SIEM) | SSD (C:) | Crítica en I/O (Elasticsearch) |
| Windows (endpoint) | SSD (C:) | VM activa de trabajo diario |
| Parrot (atacante) | HDD (D:) | Pesada (~42 GB) e inactiva hasta P3+ |

> ⚠️ Al mover una VM, responder **"I moved it"** en VMware para conservar
> UUID y MAC (identidad de red estable para las IPs estáticas).

## ⚙️ Política de snapshots

| VM | Snapshot | Propósito |
|---|---|---|
| Windows 10 | `win-clean-updated` | Base limpia antes del agente Wazuh |
| Windows 10 | `1 - 02/12 Antes de la connexion` | Estado previo al trabajo de red y enrolamiento |
| Parrot OS | `parrot-clean-fixed` | Base estable post-recuperación, previa a fases de ataque |

Regla operativa: apagar siempre con `shutdown`, nunca forzar; los
snapshots se toman con el sistema recién verificado como estable.

### Netplan sin método IPv4 (no-hallazgo, nota operativa)
**Qué hacía:** Verificar red de la Ubuntu tras el boot.

**Síntoma:** ens33 UP pero sin IPv4 (solo fe80:: link-local). DHCP sospechado (vmnet8).

**Diagnóstico:** El YAML de subiquity (/etc/netplan/00-installer-config.yaml) no
declaraba ningún método IPv4 — ni dhcp4 ni addresses. Nadie pidió DHCP: no era
vmnet8 muerto. (dhclient ya no existe en Ubuntu Server moderno; el DHCP
corre vía systemd-networkd.)

**Resolución:** YAML editado con dhcp4: false, .10/24, ruta default vía .2,
DNS .2. Aplicado con `sudo netplan try` (rollback automático de seguridad).

**Lección:** "Interfaz UP sin IP" primero revisa la config declarada antes de
culpar al DHCP; `netplan try` es la forma segura de aplicar red en remoto.

![Reescritura del YAML](img/FIG04.png)

### Despliegue de Wazuh (no-hallazgo, nota operativa)
**Qué hacía:** Verificar que mi máquina ubuntu estuviera apta para descargar Wazuh.

**Diagnóstico:** La VM tenía 3.3 GB de RAM y available 2.8 GB. El mínimo documentado 
de Wazuh all-in-one es 4 GB y el recomendado 8 GB. Correr el instalador así era 
condenarlo a fallar o a andar degenerado.

**Resolución:** Apagar la VM, reajustar RAM a 6144 MB en VMware, re-arrancar. 

**Disco:** 23 G disponibles de 30 G. La doc pide ~20 GB libres en /var/ossec
durante el primer arranque (BD de vulnerabilidades) y ~11 GB estables después.
Margen delgado pero suficiente — vigilar.

![Verificación de los datos de sistema de Ubuntu](img/FIG05.png)

### Hallazgo 4 — Instalación Wazuh: dashboard falla y rollback total
**Fecha/hora:** 29/11/2026, intentos 1 y 2 (fallos), 30/11/2026 intento 3 (éxito) 

**Qué hacía:**  Instalación all-in-one con wazuh-install.sh -a (v4.14.11) 

**Síntoma:** En ambos intentos, ERROR en "dashboard installation failed" al 
desempaquetar el paquete de 204 MB; dpkg-deb moría con "broken pipe". El 
asistente hacía rollback total automático (manager, indexer y filebeat removidos) 
dejando el sistema limpio.

**Estado:** Manager OK, indexer OK, filebeat OK — falló el último componente.

**Diagnóstico (final):** El error real estaba en /var/log/apt/term.log, 10 
líneas debajo del síntoma visible: "failed to write (No space left on device)". 
El disco raíz del guest seguía en 30G a pesar de haber extendido el disco 
virtual: la extensión es una cadena de 3 eslabones (VMDK -> partición/PV -> 
LV/filesystem) y solo se había crecido el primero. El df "con espacio libre" 
que nos confundió se midió POST-rollback, cuando el asistente ya había liberado 
los ~11 GB del manager/indexer: midió otro mundo que el del momento del fallo. 

**Resolución:** Completar la cadena LVM: sudo pvresize /dev/sda3 -> sudo 
lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv -> sudo resize2fs. El 
filesystem pasó de 30G a 40G (~30G disponibles). Higiene previa: apt clean 
(borró los .deb en caché). El du mostró que el rollback ya había limpiado los 
restos (solo quedó el log de instalación, 290K). 

**Lección:** 1) "Broken pipe" es el síntoma; la causa vive más abajo en el log 
(abrir term.log, no conformarse con el resumen del instalador). 2) La evidencia 
de disco se colecta en el momento del fallo o replicando el estado exacto; un 
df posterior a la limpieza mide otra cosa. 3) Extender un disco virtual no 
extiende el filesystem: son tres eslabones. 4) El rollback automático del 
instalador de Wazuh es invaluable: cada reintento arrancó de sistema limpio, 
sin arqueología.

(Hora de 2do intento: 21:21:20)
(Hora de la cancelación del 2do intento: 21:32:04)

**Instalación exitosa ✅ — intento 3**

**Fecha/hora:** 30/11/2026, 20:55–21:14 (~19 minutos) 

**Qué se hizo:** sudo bash ~/wazuh-install.sh -a sobre el sistema con la geometría corregida y 
con watch -n 5 'free -h; df -h /' corriendo en una segunda consola virtual 
(Alt+F2, el kernel ofrece 6 consolas de texto paralelas — monitor de recursos 
en vivo durante toda la instalación). 

**Resultado:** Los tres componentes instalados y arrancados. El instalador imprime 
las credenciales del usuario admin al final. 

**Notas de seguridad:** Las credenciales se guardaron en el documento local, nunca en 
el repo ni en capturas. 

**Duración acumulada del despliegue:** Intento 1 (fallo, ~13 min) + intento 2 (fallo,
 ~11 min) + corrección LVM + intento 3 (éxito, ~19 min).

Verificación de servicios
systemctl status de wazuh-manager, wazuh-indexer y wazuh-dashboard: los tres active 
(running). 

![Verificación de Servicios](img/FIG06.png)

Nota: Los WARNING del indexer son avisos de deprecación benignos de Java/OpenSearch en
el arranque — ruido de log normal, no todo lo que dice WARNING es un problema.

Primer acceso al dashboard
URL: https://192.168.206.10 desde el navegador del host. El certificado es 
autofirmado (lab sin CA propia): El navegador lo advierte y se acepta el riesgo de 
forma consciente. 

![Dashboard Login](img/FIG07.png)

**Observación:** El SIEM se monitorea a sí mismo
El overview del dashboard reportaba 44 alertas de severidad media en las últimas 24 
horas con CERO agentes registrados: el manager procesa por defecto los logs locales 
de su propio host (sesiones, servicios, configuración). El SIEM demostró su función 
antes del primer agente. 

![Overview](img/FIG08.png)

### Capacity planning — dimensionamiento del SIEM
- RAM de un SIEM es costo de operación, no de instalación: el indexer calibra su heap en 
el arranque según la memoria visible. La VM quedó asignada en 6 GB (entre el mínimo 
de 4 y el recomendado de 8), justificado por el presupuesto del host (~11 GB usables) 
y el alcance del lab.
- Con Ubuntu (6 GB) + Windows (4 GB) encendidas, el host opera al 88-93% de memoria 
(medido en vivo durante la instalación) — presupuestable para una VM, límite para dos.
- Regla: Ninguna sesión puede encender las tres VMs a la vez en el host de 12 GB (host 
original); Parrot-Lab solo para pruebas puntuales.
- Durante la instalación con VMs corriendo, el disco C: del host llegó al 100% de 
actividad sostenida: también explica la lentitud percibida en aplicaciones del host 
(browser incluido).
- Estado final del disco del guest: LV de 40G, ~10-12G ocupados por Wazuh tras la 
instalación. Vigilar el crecimiento de índices en Fase 2.

## 🛡️ Fase 2 — Despliegue del SIEM y telemetría del endpoint

### Hallazgo 5 — Rotación de credencial por defecto del dashboard (hardening post-despliegue)
**Fecha/hora:** 02/12/2026, 22:05–22:23 UTC (~18 minutos)

**Contexto:** Al cerrar la Fase 1 se identificó que el despliegue seguía 
operando con la credencial generada automáticamente durante la instalación 
de Wazuh, sin rotación inicial. El despliegue era funcional, pero la persistencia 
de una credencial de instalación es contraria a la práctica recomendada de 
hardening.

**Investigación:** Antes de hacerlo, se identificó que el cambio no solo afectaría 
al dashboard: en un despliegue all-in-one, la credencial del usuario admin vive 
en al menos tres lugares — la base de usuarios internos del indexer (OpenSearch), 
la configuración del dashboard, y la configuración de Filebeat (comunicación 
manager → indexer). 
Un cambio manual en un solo punto rompería silenciosamente el flujo de alertas. 
Se descartó por tanto el cambio desde la UI del dashboard y se optó por la 
herramienta oficial wazuh-passwords-tool.sh (embebida en el indexer), que en 
despliegues all-in-one propaga el cambio a todos los componentes.

**Causa raíz:** Credencial por defecto mantenida tras la instalación, sin 
proceso de rotación definido como paso de cierre del despliegue.

**Resolución:**
1. Cambio de credencial vía herramienta oficial embebida: 
/usr/share/wazuh-indexer/plugins/opensearch-security/tools/wazuh-passwords-tool.sh 
-u admin -p '<clave>'
2. Purga del historial de shell posterior (history -c && history -w) para no generar 
una segunda exposición al remediar la primera.
3. Eliminación de la credencial vieja de todo material local donde figurara.
4. Reinicio del servicio dashboard y verificación de estado.
*Nota técnica del proceso: el primer intento utilizó la variante por 
stdin (printf '%s\n' | ... -p) documentada en la versión actual de la herramienta; 
el script embebido en la instalación (generación 4.14) define -p <password> como 
argumento y rechazó la invocación imprimiendo su ayuda. Diferencia documentada 
entre la versión descargable y la embebida, nada llegó a modificarse en ese intento.

La herramienta reportó: actualización de usuarios internos del indexer, 
backup automático de los mismos, y actualización de filebeat.yml (confirmando el 
análisis multi-componente). Triple verificación posterior:

Confirmación del cambio:

Login con credencial anterior: rechazado — "Invalid username or password" (FIG9)

![Login incorrecto](img/FIG09.png)

Login con credencial nueva: exitoso y sesión operativa sin credenciales legibles 
en captura (FIG9.1)

![Login correcto e interfaz](img/FIG09-1.png)

### Capacity planning — Reajuste de recursos (02/12)
- Ubuntu bajó de 6 GB a 4.5 GB tras medir el stack real 
en operación (indexer ~1.5 GB heap, dashboard ~350 MB, manager ~500 MB → ~3.7 GB 
reales + holgura del 20%). El presupuesto del host obliga a que la Fase 2 corra SIEM + endpoint juntos (8.5 GB) dejando ~2.4 GB al host; medición del 93% de RAM con 6 GB era insostenible para la coexistencia.

### Hallazgo 6 — Coexistencia SIEM+endpoint imposible en el host de 12 GB (congelamiento al 98%)
**Fecha/hora:** 02/12/2026, ~23:30

**Síntoma:** Al encender Ubuntu + Windows simultáneamente, el host se congeló;
VMware "no responde". Administrador de tareas: memoria 10.7/10.9 GB (98%),
disponible 218 MB, SSD C: al 100% de actividad sostenida.

**Diagnóstico:** Agotamiento de RAM física del host: 8.5 GB asignados a VMs +
baseline del host > 10.9 GB usables. El sistema recurrió a paging agresivo a
disco (thrashing) — la caída de VMware fue síntoma, no causa. Ocurre incluso
tras el reajuste a 4.5 GB de la VM SIEM.

**Resolución:** Abortar sesión y redefinir estrategia: coexistencia de VMs reservada 
al host externo (64 GB); el host original queda para sesiones de una VM o documentación.

### Nota operativa — Migración del lab a host externo (03–04/12)
- Copiado de VMs con snapshots a host de una máquina más potente (64 GB de RAM). 
- La red NAT es configuración del host, no de la VM: Virtual Network Editor → 
vmnet8 → subnet 192.168.206.0/24, gateway .2, para preservar el 
direccionamiento documentado.
- Drift de IP empírico: El endpoint Windows pasó de .128 (host original) a .129
(host externo de 64 GB) por renovación DHCP sin intervención alguna — evidencia
viviente de por qué el pendiente de IP fija existía.
- Y quedaba aún corregir la IP de Windows, la cual es el siguiente paso a realizar.

![Migración de Máquinas](img/FIG10.png)
![IP Windows sin corregir](img/FIG11.png)

### Hallazgo 7 — Asimetría de conectividad: ICMP entrante bloqueado en el endpoint
**Fecha/hora:** 04/12/2026

**Síntoma:** Ping Windows→Ubuntu 4/4; ping Ubuntu→Windows 100% pérdida
(35 y 31 paquetes en dos rondas).

**Diagnóstico:** Firewall de Windows Defender bloquea ICMP echo-request
entrante por defecto (regla "Diagnóstico de redes principales: solicitud de
eco ICMP (ICMPv4 de entrada)" en Disabled, perfil Private). La conectividad
asimétrica es esperable: el tráfico saliente se permite por defecto, el
entrante no.

**Fricción de localización documentada:** Los nombres de reglas están
localizados — los tutoriales anglosajones fallan en Windows en español;
-DisplayName sin comodines exige coincidencia exacta (tres transcripciones
fallidas antes del remedio); Get-NetFirewallRule no combina -DisplayName
con -Direction (conjuntos de parámetros incompatibles: "AmbiguousParameterSet").

**Resolución:** Patrón + filtro por propiedad en pipeline:
Get-NetFirewallRule -DisplayName "*solicitud de eco*ICMPv4*" |
Where-Object {$_.Direction -eq 'Inbound'} | Enable-NetFirewallRule
Validación: ping bidireccional 6/6 (FIG13).

**Decisión de diseño:** El lab requiere bidireccionalidad para Fases 3+
(Parrot atacante → endpoint). En producción se discute; en lab de detección
se habilita.

![Asimetría ICMP documentada y resuelta: pings entrantes 100% pérdida (35 y 31 paquetes), reglas ICMPv4 en False, conducto bidireccional 6/6 tras habilitar](img/FIG13.png)

### Endpoint: identidad y enrolamiento
IP estática .20/24 vía netsh confirmada (interfaz Ethernet0), gateway y DNS .2.

![IP .20 estática aplicada vía netsh y confirmada — gateway y DNS .2](img/FIG12.png)

- Persistente a reinicio de Windows Update y al apagón (ver Hallazgo 8).
- Agente Wazuh 4.14.11 (match de versión con manager, generado por el asistente
del dashboard) instalado silencioso vía msiexec, enrolado como win-endpoint,
ID 001. Validación doble: agent_control -l (Active) y dashboard (FIG14–15).

![Creación del Agente](img/FIG14.png)
![Registro del Agente exitoso](img/FIG15.png)

### Endpoint: instrumentación de telemetría (Sysmon y auditorías)
**Qué se usó:** Sysmon 15.22 desplegado con configuración base externa:
sysmonconfig-export.xml de SwiftOnSecurity
(github.com/SwiftOnSecurity/sysmon-config), la config de referencia comunitaria
para detección (reglas curadas durante años: creaciones de proceso con hash,
conexiones de red, writes en Run keys, payloads en LSASS), con filtrado del
ruido conocido incluido. Decisiones: (a) partir de una config probada en vez del
default mínimo de Sysmon da telemetría rica el día uno; (b) en producción cada
organización tunea la suya — este lab documenta la base elegida y su fuente para
reproducibilidad. La config (schema 4.50) fue validada contra el driver instalado
(4.91) por el propio instalador: "Configuration file validated".

**Evidencia de funcionamiento:** A minutos de instalado, ya fluían EIDs
1 (Process Create), 13 (Registry value set) y 5 (Process terminated) en el canal
Operational (FIG16) — capturados por la actividad normal de la sesión, antes de
cualquier generación deliberada de eventos.

![Sysmon instalado con config validada](img/FIG16.png)

**Auditorías nativas:** 4688 vía auditpol ("Creación del proceso" — nombre
localizado; búsqueda previa con auditpol /get /category:*), cmdline en 4688
(ProcessCreationIncludeCmdLine_Enabled=0x1) y PowerShell Script Block Logging
4104 (EnableScriptBlockLogging=0x1), ambos verificados por reg query (FIG17).

**Fricción documentada:** La transcripción manual de valores de registro
produjo huérfanos (ProcessIncludeCmdLine; ..._Enable sin 'd') que el
"operación completada" aceptó sin protestar: el registro crea lo que le
pidan, sirva o no. La detección real la dio el reg query — verificación de
estado, no confirmación de escritura. (Se eliminaron los huérfanos.)

**Verificación de cableado:** tres bloques <log_format>eventchannel</log_format> 
presentes en ossec.conf del agente por defecto en 4.14 (FIG19.1) — el agente 
ya está suscrito a Security, Sysmon/Operational y system; sin configuración 
manual requerida.

![Auditoría Nativa](img/FIG17.png)
![Verificación de cableado](img/FIG19-1.png)

### Hallazgo 8 — Apagón abrupto y recovery sin pérdida de estado
**Fecha/hora:** Corte 04/12/2026 17:30; recuperación 05/12/2026 11:40 (~18 h).

**Qué pasó:** Corte eléctrico total durante Fase 2, con VMs en operación.

**Verificación por capas al retornar:** 1) servicios SIEM (manager con todos
sus daemons, indexer active con heap 1.5G — FIG18); 2) identidad del
endpoint (.20 estática persistida); 3) servicios del agente (WazuhSvc y
Sysmon64 Running — FIG19); 4) conducto (ping 4/4); 5) enrolamiento (agente
Active tras el ciclo completo).

**Resultado:** Cero pérdida de estado. Sin fsck ni reparaciones de índice
necesarias.

![Verificación 1](img/FIG18.png)
![Verificación 2](img/FIG19.png)

### Validación de telemetría y cierre de Fase 2
**Fecha/hora:** 05/12/2026, ~15:00–15:15 UTC (~15 minutos)

**Qué se hizo:** Guion de cinco acciones firmadas ejecutado en el endpoint
(whoami con argumento único, scriptblock marcado en PowerShell, conexión
saliente al manager, write en Run key benigna, login fallido con usuario
inexistente), con 2-3 minutos de latencia de ingesta, y caza posterior en el
dashboard mediante búsqueda de la firma.

**Resultado — circuito validado extremo a extremo:**
- **4688 con commandLine completo:** El evento del whoami firmado recuperado
  por búsqueda (`*firma*`), con contexto SIEM total en el documento: proceso
  padre (powershell.exe), PID, SIDs, mandatoryLabel de integridad (FIG20) —
  la respuesta a la pregunta de diseño de la fase: dónde veo la creación de
  un proceso con su línea de comando.

![Registro del CommandLine](img/FIG20.png)

- **4625 detectado por regla nativa:** El login fallido con usuario fake
  clasificado automáticamente ("Logon Failure — Unknown user or bad
  password", rule 60122, nivel 5) — el SIEM discriminó por sí solo una
  autenticación anómala sin configuración adicional.
- **EIDs de Sysmon fluyendo desde la instalación (FIG16):** 1 (Process
  Create), 13 (Registry value set), 5 (Process terminated), capturados por
  actividad normal de sesión antes de cualquier generación deliberada.
- **Retención demostrada:** 1,761 eventos indexados del endpoint en 24 h,
  incluyendo el valle de silencio del apagón visible en el histograma —
  el lab tiene memoria histórica (FIG20-1).

![Registro general de eventos](img/FIG20-1.png)

**Estado final del lab al cierre de Fase 2:**

| Rol | Nodo | Estado |
|---|---|---|
| SIEM | ubuntu-github (.10) | Wazuh 4.14.11 all-in-one: manager + indexer + dashboard |
| Endpoint | win-endpoint (.20) | Wazuh 4.14.11 + Sysmon 15.22 + auditorías nativas (4688/cmdline, 4104, 4625/4624) |
| Atacante (reserva) | Parrot (.30) | VM inactiva — se incorpora en la Fase 3 |

**Fase 2 cerrada. P2 completo: infraestructura SIEM desplegada, endpoint
instrumentado y telemetría validada extremo a extremo.**


## ✅ Pendientes (Solucionados)

- ~~Windows sigue en DHCP (.128): fijar la .20 estática antes o durante la instalación 
del agente (el agente se registra contra la IP del manager, pero la identidad del 
endpoint conviene fijarla).~~ (RESUELTO 04/12 — IP .20 estática vía netsh, persistente a apagón, FIG10–11)
- ~~Considerar cambiar la contraseña del admin del dashboard (circuló en una captura 
interna).~~ (RESUELTO 02/12 — ver Hallazgo 5: rotación de credencial admin vía 
wazuh-passwords-tool, validación negativa FIG9/9.1)

## 🗺️ Roadmap

- **Fase 1** — ✅ Infraestructura del lab (dentro de P2)
- **Fase 2** — ✅ Despliegue del SIEM y telemetría del endpoint (05/12/2026)
- **Siguientes proyectos:**
  - **Proyecto 3** — Custom Detection Engineering (reglas propias sobre la telemetría validada)
  - **Proyecto 4** — Recrear el ataque del P1 desde Parrot y detectarlo end-to-end
  - **Proyecto 5** — Detección, Respuesta y Automatización (active response, integraciones, scripts)

## 📚 Lecciones aprendidas (Fases 1-2)

- Una IP APIPA (169.254.x.x) siempre significa "sin DHCP": revisar el
  hipervisor antes que la VM.
- Planificar el tamaño del volumen raíz desde el diseño, no después:
  extender LVM en caliente funciona, pero cuesta un ciclo de arranque extra.
- Una entrada de fstab que depende de un servicio (open-vm-tools) debe
  llevar `nofail` y, si es posible, `x-systemd.automount`: el orden de
  arranque es una carrera que pierdes a veces.
- `init=/bin/bash` desde GRUB es la llave de rescate cuando la cuenta root
  está bloqueada: diagnosticar comparando fstab contra blkid antes de
  asumir corrupción de disco.
- Ante un fallo, restaurar un snapshot rebobina, no repara: si la causa
  raíz ya existía en la versión anterior, volver es heredarla y si la causa raíz
  ya se corrigió en disco (ejemplo: Hallazgo 8), no hay nada que rebobinar.
- Higiene de repos: `.gitignore` desde el día 1 y revisión de datos
  personales (SSID, IPs domésticas, credenciales) antes de cada push.
- Rotar credenciales por defecto es el paso 1 de cualquier despliegue, no un 
pendiente post-evidencia.
- En arquitecturas all-in-one, una credencial nunca vive en un solo lugar; usar la 
herramienta oficial evita inconsistencias invisibles.
- La higiene del proceso es parte del cambio: una credencial pasada por línea de 
comandos debe purgarse del historial — remediar sin crear una segunda superficie 
de exposición.
- La validación negativa (credencial vieja rechazada) es la prueba real del cambio, 
no el login exitoso.
- El capacity planning tiene límites físicos insuperables. Documentar y adaptar; insistir solo produce congelamientos.
- Outbound permitido ≠ inbound alcanzable.
- La localización de Windows es fuente documentable de fricción operativa.
- Filtrar por patrón y propiedad supera a transcribir nombres literales.
- El modelo agente→manager operó sin abrir ningún puerto entrante
en el endpoint: la conexión la inicia el agente (saliente). El mismo
principio que dejó salir el ping explica por qué el enrolamiento no
necesitó tocar el firewall.
- Todo lo que importa en este lab vive en disco (IPs estáticas,
reglas de firewall, auditorías, valores de registro, índice del SIEM): el
lab es tolerante a fallos por diseño, no por suerte. Capa sensible
identificada: el índice de OpenSearch — en todo recovery post-incidente,
verificar _cluster/health (green/yellow aceptable; red = shards dañados).
- La firma única en el comando convierte la validación en
búsqueda verificiable: evento conocido → query específica → confirmación,
el workflow del threat hunter aplicado al propio lab.
- La búsqueda por sub-string en campos keyword exige comodines (`*firma*`, 
no `firma`) — el lenguaje de query del dashboard es parte de la curva de 
aprendizaje del SIEM.
- El valor del SIEM sobre el log crudo es el documento enriquecido:
clasificación (rule), contexto (padre, PID, privilegios) y trazabilidad
(timestamps coordinados) en un solo registro.

---

*Última actualización: P2 completo: Fases 1–2 cerradas, 8 hallazgos documentados — 05/12/2026*
