# FHEM Modul: APC_SNMP (`72_APC_SNMP.pm`)

> **Sprache / Language:** **Deutsch** | [English](README_en.md)

Natives, **100 % nicht-blockierendes** FHEM-Device-Modul zur Überwachung und optionalen Steuerung von **APC / Schneider Electric USVen** mit **Network Management Card** (NMC1 / NMC2 / NMC3, z. B. AP9617, AP9619, AP9630, AP9631, AP9640, AP9641) über die **PowerNet-MIB / SNMP** — ganz ohne externe Daemons oder Skripte.

---

## Funktionsumfang

- **100 % Non-Blocking & Null externe Daemons:** Sämtliche SNMP-Abfragen und optionalen Schreibbefehle laufen asynchron über FHEMs `BlockingCall` + `Net::SNMP` (blockiert niemals die FHEM-Main-Loop; fehlendes `Net::SNMP` wird sauber abgefangen).
- **SNMPv1, SNMPv2c & SNMPv3 (`noAuthNoPriv`, `authNoPriv`, `authPriv`):**
  - Nicht-sensible Parameter als Attribute (`snmpVersion`, `snmpPort`, `snmpTimeout`, `snmpRetries`, `snmpSecurityLevel`, `snmpAuthProtocol`, `snmpPrivProtocol`, `snmpUsername`).
  - **Strikte Credential-Trennung:** Alle Geheimnisse (Read-/Write-Community, SNMPv3 Auth-/Priv-Passwort) werden ausschließlich per `set`-Befehl in FHEMs Keystore (`setKeyValue`/`getKeyValue`) abgelegt — niemals im Klartext in `fhem.cfg`, `Internals`, `Readings` oder Logs (auch nicht bei `verbose 5`).
  - Sonderzeichen-sichere Übergabe an `BlockingCall` (Base64-JSON statt roher `|`-Trennzeichen), automatische Key-Migration bei `rename` und saubere Bereinigung bei `delete`.
- **Adaptives OID-Probing (Auto-Discovery):**
  - Erkennt beim ersten Connect (und jederzeit per `get <name> rediscover`) automatisch alle unterstützten OIDs des jeweiligen USV-Modells (Smart-UPS SMT/SMX/SRT/SMC/SUA/SU, Back-UPS mit NMC, Symmetra, 1-Phasen & 3-Phasen).
  - Automatischer Fallback von **High-Precision** (`.2.3.*`, `.3.3.*`, `.4.3.*`) auf **Standard-OIDs** (`.2.2.*`, `.3.2.*`, `.4.2.*`) sowie automatische SNMPv1-Einzel-OID-Erholung bei `noSuchName`, sodass ältere Karten niemals komplett ausfallen.
  - Reguläre Polls laufen danach schnell in kompakten, MTU-sicheren Paketen (`<= 8` OIDs unterhalb der 484-Byte-SNMPv1-Grenze).
- **Echte Wirkleistung & driftfreie Energiezähler:**
  - Nutzt `upsAdvOutputActivePower` (`.4.2.8.0`), sobald die USV einen Wert `> 0` liefert; andernfalls (z. B. `SMT1500I`, bei der `.4.2.8.0` konstant `0` meldet) automatische Berechnung aus `load_pct * rated_power_w` über eine datenblatt-verifizierte APC-SKU/Modell-Tabelle oder manuellen Override (`attr ratedPowerW`).
  - Liest den Hardware-Energiezähler `upsHighPrecOutputEnergyUsage` (`.4.3.6.0`, 0,01 kWh) inkl. driftfreier `energy_day_kwh`, `energy_month_kwh` und `energy_year_kwh` (persistente `%.6f`-Anker-Logik mit Rollover- und Zählerreset-Schutz).
  - Auf älteren Modellen ohne `.4.3.6.0` optional saubere Trapez-Integration aus `power_w` (`attr energyFallback 1`, Standard aktiv) mit Lücken-Deckelung gegen Offline-Zeiten.
- **3-Phasen, Outlet-Gruppen & Umweltsensoren (Auto-Discovery):**
  - Erkennt automatisch 3-Phasen-USVen (`upsPhase`: `input_l1..l3_*`, `output_l1..l3_*`), schaltbare Outlet-Gruppen (`upsOutletGroups`: `outlet_group_<idx>_*`) sowie angeschlossene Umweltsensoren an AP9631/AP9641 (`uioSensorStatusTable`: `env_sensor_<port>_<id>_*`) und AP9619 (`iemStatusProbesTable`: `env_probe_<idx>_*` inkl. automatischer °F-zu-°C-Umrechnung).
- **Ausfallsicher & `DbLog`/`FileLog`-freundlich:**
  - Bei Timeouts oder Netzwerkausfällen werden **niemals** vorhandene Messwerte oder kWh-Zähler gelöscht. Nach `offlineThreshold` Fehlern (Standard `2`) setzt das Modul `online = 0` und `state = Offline` und kehrt bei Erreichbarkeit automatisch zu `online = 1` zurück.
  - Sauberes `state` ohne Emojis (z. B. `Netzbetrieb · 100.0 % · 78 W (2h 16m)` bzw. `Online · 100.0 % · 78 W (2h 16m)`, bei fälligem Akkutausch mit ASCII-Präfix `[Batterie tauschen] ` / `[Replace Battery] `).
- **Optionale Diagnose- & Schaltbefehle (gesichert):**
  - Nur nach expliziter Freigabe (`attr enableWrite 1`) und hinterlegter Write-Credential (`set <name> snmpWriteCommunity ...` bzw. SNMPv3-User): `selfTest`, `runtimeCalibration start|cancel`, `outletGroup <idx> on|off|reboot|delayedOn|delayedOff|cancel`. Bewusst kein kompletter USV-Shutdown/Reboot.
- **Mehrsprachig:** Umschaltbares Attribut `language` (`en` Standard / `de`) mit sofortiger Aktualisierung sowie vollständiger englischer und deutscher FHEM-Commandref.

---

## Voraussetzungen (Perl-Pakete)

Auf dem FHEM-Server (Debian / Ubuntu / Raspberry Pi OS) werden die Perl-Pakete klar nach genutzter SNMP-Version getrennt:

### Pflichtpaket für SNMPv1 und SNMPv2c
```bash
sudo apt update
sudo apt install libnet-snmp-perl
```

### Optionale Zusatzpakete für SNMPv3 (`authNoPriv` / `authPriv`)
```bash
sudo apt install libcrypt-des-perl libcrypt-rijndael-perl libdigest-hmac-perl
```

*(Ohne diese Pakete startet FHEM weiterhin fehlerfrei; das Device meldet das fehlende Paket sauber im Reading `last_error`.)*

---

## Installation & Updates in FHEM

### Standard-Installation über FHEM `update` (empfohlen)
In der FHEM-Kommandozeile nacheinander ausführen:
```text
update add https://raw.githubusercontent.com/DennisGrame/FHEM_Modul_APC_SNMP/main/controls_apc_snmp.txt
update
shutdown restart
```
> **Hinweis:** Ein vollständiges `update` aktualisiert neben diesem Modul auch FHEM Core und erfordert daher immer ein `shutdown restart` (nicht `reload`). Nach dem Neustart bereits geöffnete FHEMWEB-Tabs einmal mit `F5` aktualisieren.

### Gezieltes Einzelmodul-Update
```text
update all https://raw.githubusercontent.com/DennisGrame/FHEM_Modul_APC_SNMP/main/controls_apc_snmp.txt
shutdown restart
```
*(Bei kleineren Updates ausschließlich dieses Moduls kann alternativ nach `update all ...` optional `reload 72_APC_SNMP` genutzt werden; bei größeren Updates wird `shutdown restart` empfohlen.)*

### Optionale Syntaxprüfung direkt auf dem Linux-FHEM-Server
Da FHEMs `Blocking.pm` Core-Globals aus `fhem.pl` erwartet, erfolgt der Standalone-Check per Einzeiler:
```bash
perl -I/opt/fhem -I/opt/fhem/FHEM -e 'use vars qw(%defs %attr %cmds %modules $readingFnAttributes $init_done); sub Log($$){} sub Log3($$$){} sub fhemFork(){} require "/opt/fhem/FHEM/72_APC_SNMP.pm"; print "72_APC_SNMP.pm syntax OK\n";'
```

---

## Einrichtung & Beispiele

### 1. Schnelleinstieg mit SNMPv1 (Standard, z. B. NMC1/NMC2/NMC3 mit Community `public`)
```text
define USV_Rack APC_SNMP 192.168.1.50
attr USV_Rack language de
attr USV_Rack pollInterval 30
```
Falls eine eigene Read-Community auf der NMC konfiguriert ist (wird sicher im FHEM-Keystore gespeichert):
```text
set USV_Rack snmpCommunity meine_read_community
```

### 2. Einrichtung mit SNMPv2c
```text
define USV_Rack APC_SNMP 192.168.1.50 30
attr USV_Rack snmpVersion 2c
attr USV_Rack language de
set USV_Rack snmpCommunity meine_read_community
```

### 3. Einrichtung mit verschlüsseltem SNMPv3 (`authPriv`)
```text
define USV_Rack APC_SNMP 192.168.1.50 30
attr USV_Rack snmpVersion 3
attr USV_Rack snmpUsername fhem_ups
attr USV_Rack snmpSecurityLevel authPriv
attr USV_Rack snmpAuthProtocol sha
attr USV_Rack snmpPrivProtocol aes
attr USV_Rack language de
set USV_Rack snmpAuthPassword MeinAuthPasswort
set USV_Rack snmpPrivPassword MeinPrivPasswort
```

### 4. Optionale Diagnose- & Outlet-Steuerung freischalten
```text
attr USV_Rack enableWrite 1
set USV_Rack snmpWriteCommunity meine_write_community
set USV_Rack selfTest
set USV_Rack runtimeCalibration start
set USV_Rack outletGroup 1 reboot
```

### 5. Status & Auto-Discovery prüfen
```text
get USV_Rack status
get USV_Rack capabilities
get USV_Rack rediscover
```

### 6. Beispiel: `FileLog` & Stromausfall-Benachrichtigung (`DOIF`)
```text
define FileLog_USV_Rack FileLog ./log/USV_Rack-%Y-%m.log USV_Rack:(online|status_code|battery_pct|runtime_min|battery_temp_c|load_pct|power_w|energy_kwh|energy_day_kwh|input_volt|output_volt):.*

define DOIF_USV_Alarm DOIF ([USV_Rack:status_code] == 3) \
  (set MyNotifier send USV im Akkubetrieb! Akku [USV_Rack:battery_pct] %, Restlaufzeit [USV_Rack:runtime_hm]) \
DOELSEIF ([USV_Rack:online] == 0) \
  (set MyNotifier send USV nicht erreichbar (Offline)!) \
DOELSEIF ([USV_Rack:status_code] == 2 and [USV_Rack:online] == 1) \
  (set MyNotifier send USV wieder im Netzbetrieb.)
```

---

## Attribute im Überblick

| Attribut | Werte / Bereich | Standard | Beschreibung |
| :--- | :--- | :--- | :--- |
| `disable` | `0`, `1` | `0` | Stoppt Polling, entfernt Timer und beendet laufende Hintergrundabfragen |
| `pollInterval` | Ganzzahl `>= 10` (s) | `30` / `DEF` | Abfrageintervall in Sekunden (hat Vorrang vor `[interval]` in `DEF`) |
| `snmpVersion` | `1`, `2c`, `3` | `1` | SNMP-Protokollversion |
| `snmpPort` | `1..65535` | `161` | UDP-Port der APC NMC |
| `snmpTimeout` | `1..30` (s) | `2` | Timeout pro SNMP-Versuch |
| `snmpRetries` | `0..5` | `1` | Wiederholungen pro Anfrage |
| `snmpSecurityLevel` | `noAuthNoPriv`, `authNoPriv`, `authPriv` | `authPriv` | SNMPv3-Sicherheitsstufe |
| `snmpAuthProtocol` | `md5`, `sha`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512` | `sha` | SNMPv3-Auth-Hashverfahren |
| `snmpPrivProtocol` | `des`, `aes`, `aes128`, `3des` | `aes` | SNMPv3-Verschlüsselung |
| `snmpUsername` | Zeichenkette | *(leer)* | SNMPv3-Benutzername |
| `ratedPowerW` | Ganzzahl `>= 1` (W) | *(auto)* | Manueller Override für USV-Nennwirkleistung |
| `offlineThreshold` | Ganzzahl `>= 1` | `2` | Aufeinanderfolgende Fehler bis `online = 0` / `state = Offline` |
| `language` | `en`, `de` | `en` | Sprache der Statustexte und von `state` |
| `enableWrite` | `0`, `1` | `0` | Gibt SNMP-Schreibbefehle (`selfTest`, `runtimeCalibration`, `outletGroup`) frei |
| `energyFallback` | `0`, `1` | `1` | Trapez-Integration aus `power_w`, falls `.4.3.6.0` fehlt |
| `infoInterval` | Ganzzahl `>= 300` (s) | `21600` | Refresh-Intervall für statische Gerätedaten (Standard 6 h) |

---

## Entwicklung & Tests

Die anonymisierte Unit-Test-Suite deckt u. a. `SMT1500I`/NMC2, ältere `SUA1500`/NMC1 ohne HighPrec-OIDs, SNMPv1/v2c/v3, 3-Phasen, Outlet-Gruppen, UIO/IEM-Umweltsensoren, Offline-Resilienz, 0-Drift-Rollover, `$init_done`/Timer-Übergänge, Hot-Reload und HTML-Tag-Balance der Commandref ab:

```bash
perl -w t/72_APC_SNMP.t
```

---

## Lizenz & Rechtlicher Hinweis / Disclaimer

- **Lizenz:** Dieses Projekt steht unter der **MIT-Lizenz** (siehe [LICENSE](LICENSE)).
- **Markenhinweis:** *APC*, *Smart-UPS*, *Back-UPS*, *Symmetra* und *PowerNet* sind eingetragene Marken von **Schneider Electric SE**. Dies ist ein **inoffizielles, nicht-kommerzielles Community- und Hobbyprojekt** ohne Verbindung zu oder Unterstützung durch Schneider Electric SE.
- **Haftungsausschluss:** Die Software wird ohne jegliche Gewährleistung („AS IS“) bereitgestellt. Insbesondere bei der Aktivierung optionaler Schreibbefehle (`enableWrite 1`, z. B. Selbsttest, Laufzeitkalibrierung oder schaltbare Outlet-Gruppen) liegt die Verantwortung für die abgesicherte Infrastruktur vollständig beim Betreiber.
