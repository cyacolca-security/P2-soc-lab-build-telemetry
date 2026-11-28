# P2 — SOC Lab: Build & Telemetry

> Proyecto 2 de mi ruta de formación en ciberseguridad defensiva.
> Predecesor: [P1 — Malware Traffic Analysis](https://github.com/cyacolca-security/P1-malware-traffic-analysis).
> Sucesores planificados: P3, P4, P5.

## 🎯 Objetivo

Construir desde cero la infraestructura de un laboratorio SOC y desplegar
telemetría de detección: un SIEM **Wazuh** centralizando logs de un endpoint
**Windows 10**, monitoreado desde una máquina atacante **Parrot OS**.

## 🖥️ Arquitectura del lab

| Rol | SO | Red (NAT VMware 192.168.206.0/24) | Estado |
|---|---|---|---|
| **Servidor SIEM** | Ubuntu Server (LVM ~30 GB) | 192.168.206.10 (planeado, estático) | ✅ Operativa |
| **Endpoint objetivo** | Windows 10 Enterprise 22H2 (build 19045.5455) | 192.168.206.128 → .20 (planeado, estático) | ✅ Operativa |
| **Atacante** | Parrot OS 7.4 (Btrfs) | 192.168.206.30 (estática) ✅ | ✅ Operativa |

- **Hipervisor:** VMware Workstation (red NAT 192.168.206.0/24, gateway .2, DHCP .254) — versión 
- **Host:** AMD Ryzen 5 2500U (2.0 GHz, Radeon Vega 8) · 12 GB RAM (10.9 GB utilizables) · SSD 224 GB (C:, VMs activas) + HDD 932 GB (D:, VMs grandes/inactivas)

## 📦 Fase 1 — Infraestructura

### Decisiones de diseño

- Consolidación de controladores/servicios en la única VM Linux disponible,
  priorizando el SIEM como servicio central del lab.
- Asignación de RAM/CPU planificada según el presupuesto real del host: 
  2 VMs concurrentes en Fase 2.
- Política de snapshots: imagen limpia de Windows (`win-clean-updated`) antes
  de instalar el agente y exponer el endpoint.
- Presupuesto de RAM del host (~11 GB utilizables): Fase 2 corre Ubuntu 
  (SIEM) + Windows simultáneamente (~10 GB asignados), con Parrot apagada 
  hasta las fases de ataque.

### Hallazgo 1 — Extensión del volumen LVM en Ubuntu

El volumen raíz inicial (~15 GB) quedó corto para albergar Wazuh
(Elasticsearch + índices). Se extendió el disco virtual y se redimensionó
el volumen lógico a 30 GiB en caliente:

```bash
sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
sudo resize2fs /dev/ubuntu-vg/ubuntu-lv
```

![Verificación final con lsblk](img/FIG01.png)

### Caso de triage — Red del lab caída (APIPA)

Tras manipular los vmnets, el endpoint Windows quedó sin conectividad:
la interfaz auto-asignó una dirección APIPA **169.254.199.85**, señal
clásica de que el DHCP no respondía.

**Diagnóstico:** los servicios de red de VMware (DHCP/NAT del vmnet8)
no estaban levantados en el host.

**Resolución:** restaurar los vmnets desde el Virtual Network Editor;
el endpoint recuperó su lease DHCP:

| Dato | Valor |
|---|---|
| IP asignada | 192.168.206.128 |
| Gateway | 192.168.206.2 |
| DHCP | 192.168.206.254 |
| Lease otorgado | viernes, 27 de noviembre de 2026 |

![ipconfig /all del endpoint + Versión de Windows (winver)](img/FIG02.png)

### Hallazgo 2 — Emergency mode en Parrot OS (fstab hgfs frágil)

**Síntoma:** al encender Parrot, el booteo caía en *emergency mode* de
systemd. La cuenta root está bloqueada por defecto en Parrot, por lo que
la consola de emergencia era inaccesible
(`Cannot open access to console, the root account is locked`).

**Diagnóstico:** arranque con `init=/bin/bash` desde el editor de GRUB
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

## 🛡️ Política de snapshots

| VM | Snapshot | Propósito |
|---|---|---|
| Windows 10 | `win-clean-updated` | Base limpia antes del agente Wazuh |
| Parrot OS | `parrot-clean-fixed` | Base estable post-recuperación, previa a fases de ataque |

Regla operativa: apagar siempre con `shutdown`, nunca forzar; los
snapshots se toman con el sistema recién verificado como estable.

## ✅ Pendientes (cerrar antes de Fase 2)

- [ ] Verificar IP final de la Ubuntu tras el reset de vmnets (`ip a`)
- [ ] Confirmar snapshot `win-clean-updated` (Windows Update completo)
- [ ] Fijar IPs estáticas: server `.10`, endpoint `.20`

## 🗺️ Roadmap

- **Fase 2** — Despliegue SIEM: Wazuh all-in-one en Ubuntu → agente + Sysmon
  en Windows → auditorías (Event IDs 4624, 4688; Sysmon 1/3/13; PowerShell
  Script Block Logging)
- **Fase 3+** — Ataques controlados desde Parrot y detección

## 📚 Lecciones aprendidas (Fase 1)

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
  raíz ya existía en la versión anterior, volver es heredarla.
- Higiene de repos: `.gitignore` desde el día 1 y revisión de datos
  personales (SSID, IPs domésticas, credenciales) antes de cada push.

---

*Última actualización: Fase 1 completada + Hallazgos 1-3 resueltos — noviembre 2026.*
