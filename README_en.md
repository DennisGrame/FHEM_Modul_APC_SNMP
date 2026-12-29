# FHEM Module: APC_SNMP (`72_APC_SNMP.pm`)

> **Language / Sprache:** [Deutsch](README.md) | **English**

Native, **100% non-blocking** FHEM device module for monitoring and optionally controlling **APC / Schneider Electric UPS** systems with a **Network Management Card** (NMC1 / NMC2 / NMC3, e.g. AP9617, AP9619, AP9630, AP9631, AP9640, AP9641) via **PowerNet-MIB / SNMP** — with zero external daemons or scripts.

---

## Features

- **100% Non-Blocking & Zero External Daemons:** All SNMP polling and optional write commands run asynchronously via FHEM's `BlockingCall` + `Net::SNMP` (never blocks the FHEM main loop; missing `Net::SNMP` is caught cleanly via `eval { require Net::SNMP }`).
- **SNMPv1, SNMPv2c & SNMPv3 (`noAuthNoPriv`, `authNoPriv`, `authPriv`):**
  - Non-sensitive options are stored as FHEM attributes (`snmpVersion`, `snmpPort`, `snmpTimeout`, `snmpRetries`, `snmpSecurityLevel`, `snmpAuthProtocol`, `snmpPrivProtocol`, `snmpUsername`).
  - **Strict Credential Isolation:** All secrets (read/write community, SNMPv3 auth/priv passwords) are stored exclusively via `set` commands in FHEM's keystore (`setKeyValue`/`getKeyValue`) — never written in plaintext to `fhem.cfg`, `Internals`, `Readings`, or logs (not even at `verbose 5`).
  - Binary/special-character-safe IPC transport via Base64-JSON (no raw `|` delimiters), automatic key migration on `rename`, and automatic cleanup on `delete`.
- **Adaptive OID Probing (Auto-Discovery):**
  - Automatically probes supported OIDs on first connect (and on demand via `get <name> rediscover`) across APC models (Smart-UPS SMT/SMX/SRT/SMC/SUA/SU, Back-UPS with NMC, Symmetra, 1-phase & 3-phase).
  - Automatic fallback from **High-Precision** (`.2.3.*`, `.3.3.*`, `.4.3.*`) to **Standard OIDs** (`.2.2.*`, `.3.2.*`, `.4.2.*`) plus automatic SNMPv1 single-OID fallback on `noSuchName` so older NMCs never fail completely.
  - Steady-state polls run fast in compact MTU-safe chunks (`<= 8` OIDs below the 484-byte SNMPv1 packet limit).
- **Real Active Power & Drift-Free Energy Counters:**
  - Uses `upsAdvOutputActivePower` (`.4.2.8.0`) whenever `> 0`; otherwise (e.g. `SMT1500I`, where `.4.2.8.0` constantly returns `0`) automatically calculates Watts from `load_pct * rated_power_w` using a datasheet-verified APC SKU/model lookup table or manual override (`attr ratedPowerW`).
  - Reads hardware energy meter `upsHighPrecOutputEnergyUsage` (`.4.3.6.0`, 0.01 kWh) with drift-free `energy_day_kwh`, `energy_month_kwh`, and `energy_year_kwh` persistent anchors (`%.6f` rollover and counter-reset protection).
  - Optional gap-clamped trapezoidal integration fallback from `power_w` (`attr energyFallback 1`, enabled by default) on UPS models without `.4.3.6.0`.
- **3-Phase, Switchable Outlet Groups & Environmental Sensors (Auto-Discovery):**
  - Automatically discovers 3-phase metrics (`upsPhase`: `input_l1..l3_*`, `output_l1..l3_*`), switchable outlet groups (`upsOutletGroups`: `outlet_group_<idx>_*`), and connected environmental probes on AP9631/AP9641 (`uioSensorStatusTable`: `env_sensor_<port>_<id>_*`) and AP9619 (`iemStatusProbesTable`: `env_probe_<idx>_*` with automatic °F-to-°C conversion).
- **Offline Resilience & `DbLog`/`FileLog` Compatibility:**
  - Existing readings and energy counters are **never** cleared on timeout or network loss. After `offlineThreshold` consecutive failures (default `2`), `online = 0` and `state = Offline` are set, recovering automatically when reachable again.
  - Clean emoji-free `state` summary (e.g. `Online · 100.0 % · 78 W (2h 16m)` or DE `Netzbetrieb · 100.0 % · 78 W (2h 16m)`, with ASCII `[Replace Battery] ` / `[Batterie tauschen] ` prefix when replacement is indicated).
- **Safety-Gated Write Commands:**
  - Only unlocked when `attr enableWrite 1` and explicit write credentials are configured: `selfTest`, `runtimeCalibration start|cancel`, `outletGroup <idx> on|off|reboot|delayedOn|delayedOff|cancel`. Full UPS shutdown/reboot is intentionally omitted for safety.
- **Bilingual:** Switchable `language` attribute (`en` default / `de`) with instant runtime updates and full English + German FHEM Commandref.

---

## Prerequisites (Perl Packages)

Perl dependencies on the FHEM host (Debian / Ubuntu / Raspberry Pi OS) are separated cleanly by SNMP version:

### Required for SNMPv1 and SNMPv2c
```bash
sudo apt update
sudo apt install libnet-snmp-perl
```

### Optional Additional Packages for SNMPv3 (`authNoPriv` / `authPriv`)
```bash
sudo apt install libcrypt-des-perl libcrypt-rijndael-perl libdigest-hmac-perl
```

*(If `Net::SNMP` is missing, FHEM will still start cleanly and the device reports the missing package in `last_error`.)*

---

## Installation & Updates in FHEM

### Standard Installation via FHEM `update` (Recommended)
Run the following commands in the FHEM command line:
```text
update add https://raw.githubusercontent.com/DennisGrame/FHEM_Modul_APC_SNMP/main/controls_apc_snmp.txt
update
shutdown restart
```
> **Note:** A full `update` also updates FHEM Core and therefore always requires `shutdown restart` (never `reload`). Refresh any already-open FHEMWEB browser tabs (`F5`) after the restart.

### Single-Module Update
```text
update all https://raw.githubusercontent.com/DennisGrame/FHEM_Modul_APC_SNMP/main/controls_apc_snmp.txt
shutdown restart
```
*(For minor updates of this module alone after `update all ...`, `reload 72_APC_SNMP` can optionally be used; `shutdown restart` is recommended for major upgrades.)*

### Optional Server-Side Syntax Check (Linux FHEM Host)
Because FHEM's `Blocking.pm` expects core globals declared by `fhem.pl`, run the standalone CLI check with core stubs:
```bash
perl -I/opt/fhem -I/opt/fhem/FHEM -e 'use vars qw(%defs %attr %cmds %modules $readingFnAttributes $init_done); sub Log($$){} sub Log3($$$){} sub fhemFork(){} require "/opt/fhem/FHEM/72_APC_SNMP.pm"; print "72_APC_SNMP.pm syntax OK\n";'
```

---

## Configuration Examples

### 1. Quick Start with SNMPv1 (Default, e.g. NMC1/NMC2/NMC3 with `public`)
```text
define UPS_Rack APC_SNMP 192.168.1.50
attr UPS_Rack pollInterval 30
```
If your NMC uses a custom read community (stored securely in FHEM's keystore):
```text
set UPS_Rack snmpCommunity my_read_community
```

### 2. Setup with SNMPv2c
```text
define UPS_Rack APC_SNMP 192.168.1.50 30
attr UPS_Rack snmpVersion 2c
set UPS_Rack snmpCommunity my_read_community
```

### 3. Setup with Encrypted SNMPv3 (`authPriv`)
```text
define UPS_Rack APC_SNMP 192.168.1.50 30
attr UPS_Rack snmpVersion 3
attr UPS_Rack snmpUsername fhem_ups
attr UPS_Rack snmpSecurityLevel authPriv
attr UPS_Rack snmpAuthProtocol sha
attr UPS_Rack snmpPrivProtocol aes
set UPS_Rack snmpAuthPassword MyAuthPassword
set UPS_Rack snmpPrivPassword MyPrivPassword
```

### 4. Unlock Optional Diagnostics & Switchable Outlet Groups
```text
attr UPS_Rack enableWrite 1
set UPS_Rack snmpWriteCommunity my_write_community
set UPS_Rack selfTest
set UPS_Rack runtimeCalibration start
set UPS_Rack outletGroup 1 reboot
```

### 5. Inspect Status & Discovered Capabilities
```text
get UPS_Rack status
get UPS_Rack capabilities
get UPS_Rack rediscover
```

---

## Attributes Overview

| Attribute | Values / Range | Default | Description |
| :--- | :--- | :--- | :--- |
| `disable` | `0`, `1` | `0` | Disables polling, clears timers, and kills active background calls |
| `pollInterval` | Integer `>= 10` (s) | `30` / `DEF` | Polling interval in seconds (overrides `[interval]` in `DEF`) |
| `snmpVersion` | `1`, `2c`, `3` | `1` | SNMP protocol version |
| `snmpPort` | `1..65535` | `161` | UDP SNMP port |
| `snmpTimeout` | `1..30` (s) | `2` | Timeout per SNMP attempt |
| `snmpRetries` | `0..5` | `1` | Retries per SNMP request |
| `snmpSecurityLevel` | `noAuthNoPriv`, `authNoPriv`, `authPriv` | `authPriv` | SNMPv3 security level |
| `snmpAuthProtocol` | `md5`, `sha`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512` | `sha` | SNMPv3 authentication hash |
| `snmpPrivProtocol` | `des`, `aes`, `aes128`, `3des` | `aes` | SNMPv3 encryption cipher |
| `snmpUsername` | String | *(empty)* | SNMPv3 security username |
| `ratedPowerW` | Integer `>= 1` (W) | *(auto)* | Manual override for rated active output power |
| `offlineThreshold` | Integer `>= 1` | `2` | Consecutive errors before setting `online = 0` / `state = Offline` |
| `language` | `en`, `de` | `en` | Language for status texts and `state` |
| `enableWrite` | `0`, `1` | `0` | Unlocks SNMP write commands (`selfTest`, `runtimeCalibration`, `outletGroup`) |
| `energyFallback` | `0`, `1` | `1` | Enables trapezoidal kWh integration if `.4.3.6.0` is unavailable |
| `infoInterval` | Integer `>= 300` (s) | `21600` | Refresh interval for static device identity fields (default 6 h) |

---

## Development & Unit Tests

Run the included anonymized unit test suite locally with Perl:

```bash
perl -w t/72_APC_SNMP.t
```

---

## License & Disclaimer

- **License:** Released under the **MIT License** (see [LICENSE](LICENSE)).
- **Trademark Notice:** *APC*, *Smart-UPS*, *Back-UPS*, *Symmetra*, and *PowerNet* are registered trademarks of **Schneider Electric SE**. This is an **unofficial, non-commercial community hobby project** not affiliated with or endorsed by Schneider Electric SE.
- **No Warranty:** Provided "AS IS" without warranty of any kind. When enabling optional SNMP write commands (`enableWrite 1`, such as self-test, runtime calibration, or switchable outlet groups), the operator remains solely responsible for the protected equipment.
