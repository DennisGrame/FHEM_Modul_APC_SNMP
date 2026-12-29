# Changelog

All notable changes to `FHEM_Modul_APC_SNMP` (`FHEM/72_APC_SNMP.pm`) are documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Native FHEM device module `FHEM/72_APC_SNMP.pm` (`define <name> APC_SNMP <host> [interval]`), 100% non-blocking via `BlockingCall` + `Net::SNMP` (zero external daemons).
- Full **SNMPv1, SNMPv2c, and SNMPv3** (`noAuthNoPriv`, `authNoPriv`, `authPriv`) support with strict credential isolation in FHEM's keystore (`setKeyValue` / `getKeyValue`), safe Base64-JSON IPC payload transport, automatic key migration on `Rename`, and cleanup on `Delete`.
- **Adaptive OID Auto-Discovery** on first connect and via `get <name> rediscover`:
  - Automatic High-Precision (`.2.3.*`, `.3.3.*`, `.4.3.*`) to Standard (`.2.2.*`, `.3.2.*`, `.4.2.*`) fallback.
  - SNMPv1 `noSuchName` single-OID fallback during discovery so unsupported OIDs never break polling on older NMC1/NMC2 cards, followed by compact MTU-safe `<= 8` OID batches in steady state.
  - Auto-discovered **3-phase** input/output metrics (`upsPhase` `.9.*`), **switchable outlet groups** (`upsOutletGroups` `.12.*`), and **environmental sensors** (`uioSensorStatusTable` for AP9631/AP9641 and `iemStatusProbesTable` with automatic Fahrenheit-to-Celsius conversion for AP9619).
- **Real Active Power & Drift-Free Energy Counters**:
  - Uses `upsAdvOutputActivePower` (`.4.2.8.0`) when `> 0`, otherwise calculates real Watts from `load_pct * rated_power_w` using a datasheet-verified APC SKU/model lookup table and optional manual `attr ratedPowerW` override.
  - Reads hardware energy meter `upsHighPrecOutputEnergyUsage` (`.4.3.6.0`, 0.01 kWh) with drift-free persistent `energy_day_kwh`, `energy_month_kwh`, `energy_year_kwh` anchors (`%.6f` rollover without drift) and optional gap-clamped trapezoidal integration fallback (`attr energyFallback 1`).
- **Offline Resilience**: Preserves all existing readings and energy counters during network outages; configurable `offlineThreshold` (default `2`) sets `online = 0` and `state = Offline`, with automatic recovery.
- **Safety-Gated Write Commands** (`attr enableWrite 1` + explicit write credentials): `selfTest`, `runtimeCalibration start|cancel`, and `outletGroup <idx> on|off|reboot|delayedOn|delayedOff|cancel`.
- **Bilingual Support**: Switchable `language` attribute (`en` default / `de`) with instant runtime refresh, clean emoji-free `state` summary (with ASCII `[Replace Battery]` / `[Batterie tauschen]` prefix), and complete English + German FHEM Commandref.
- Comprehensive anonymized unit test suite (`t/72_APC_SNMP.t`), FHEM `controls_apc_snmp.txt`, GitHub Actions controls updater, and bilingual READMEs (`README.md` / `README_en.md`).
