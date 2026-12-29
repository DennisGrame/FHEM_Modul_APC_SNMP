##############################################################################
# $Id$
#
# 72_APC_SNMP.pm
#
# Native FHEM device module for APC / Schneider Electric UPS systems with
# Network Management Card (NMC1/NMC2/NMC3, e.g. AP9617/AP9619/AP9630/AP9631/
# AP9640/AP9641) via PowerNet-MIB / SNMP (SNMPv1, SNMPv2c, SNMPv3).
#
# Features:
#   - 100% non-blocking SNMP polling & control via BlockingCall + Net::SNMP
#   - Adaptive OID auto-discovery with High-Precision -> Standard fallback
#     and SNMPv1 noSuchName single-OID recovery (MTU-safe <= 8 OID batches)
#   - Strict credential isolation via FHEM setKeyValue/getKeyValue
#   - Real active power (upsAdvOutputActivePower > 0 or load_pct * rated_power_w)
#   - Drift-free daily/monthly/yearly kWh from hardware energy counter or
#     trapezoidal integration fallback
#   - 1-phase & 3-phase (upsPhase), switchable outlet groups (upsOutletGroups),
#     and AP9631/AP9641/AP9619 environmental probes (UIO & legacy IEM)
#   - Resilient offline detection preserving all readings and energy counters
#   - Bilingual status texts & Commandref (English / German)
#
# Copyright (c) 2026 DennisGrame
# Licensed under the MIT License (see LICENSE).
# Unofficial community module; APC and Smart-UPS are trademarks of
# Schneider Electric SE.
#
# Encoding: UTF-8 without BOM, Unix LF line endings, intentionally NO "use utf8;"
##############################################################################

package main;

use strict;
use warnings;
use Blocking;
use JSON::PP ();
use MIME::Base64 ();

my $APC_SNMP_VERSION = '1.0.0';

# APC PowerNet-MIB base OIDs (.1.3.6.1.4.1.318.1.1)
my $OID_UPS = '.1.3.6.1.4.1.318.1.1.1';
my $OID_IEM = '.1.3.6.1.4.1.318.1.1.10.2.3.2.1';
my $OID_UIO = '.1.3.6.1.4.1.318.1.1.25.1.2.1';

# Core scalar OIDs
my %APC_SNMP_CORE_OIDS = (
  status_code       => "$OID_UPS.4.1.1.0",  # upsBasicOutputStatus
  bat_stat_code     => "$OID_UPS.2.1.1.0",  # upsBasicBatteryStatus
  time_on_bat_ticks => "$OID_UPS.2.1.2.0",  # upsBasicBatteryTimeOnBattery (TimeTicks)
  runtime_ticks     => "$OID_UPS.2.2.3.0",  # upsAdvBatteryRunTimeRemaining (TimeTicks)
  bat_replace       => "$OID_UPS.2.2.4.0",  # upsAdvBatteryReplaceIndicator (1=OK, 2=Replace)
  bat_packs         => "$OID_UPS.2.2.5.0",  # upsAdvBatteryNumOfBattPacks
  bat_bad_packs     => "$OID_UPS.2.2.6.0",  # upsAdvBatteryNumOfBadBattPacks
  transfer_code     => "$OID_UPS.3.2.5.0",  # upsAdvInputLineFailCause
  active_power_w    => "$OID_UPS.4.2.8.0",  # upsAdvOutputActivePower (W)
  apparent_power_va => "$OID_UPS.4.2.9.0",  # upsAdvOutputApparentPower (VA)
  energy_100        => "$OID_UPS.4.3.6.0",  # upsHighPrecOutputEnergyUsage (0.01 kWh)
  selftest_code     => "$OID_UPS.7.2.3.0",  # upsAdvTestDiagnosticsResults
  selftest_date     => "$OID_UPS.7.2.4.0",  # upsAdvTestLastDiagnosticsDate
  calib_code        => "$OID_UPS.7.2.6.0",  # upsAdvTestCalibrationResults
);

# Paired High-Precision (scale 10) -> Standard (scale 1) scalar OIDs
my %APC_SNMP_PAIR_OIDS = (
  bat_cap  => { hp => "$OID_UPS.2.3.1.0", hp_scale => 10, std => "$OID_UPS.2.2.1.0", std_scale => 1 },
  bat_temp => { hp => "$OID_UPS.2.3.2.0", hp_scale => 10, std => "$OID_UPS.2.2.2.0", std_scale => 1 },
  bat_volt => { hp => "$OID_UPS.2.3.4.0", hp_scale => 10, std => "$OID_UPS.2.2.8.0", std_scale => 1 },
  in_volt  => { hp => "$OID_UPS.3.3.1.0", hp_scale => 10, std => "$OID_UPS.3.2.1.0", std_scale => 1 },
  in_freq  => { hp => "$OID_UPS.3.3.4.0", hp_scale => 10, std => "$OID_UPS.3.2.4.0", std_scale => 1 },
  out_volt => { hp => "$OID_UPS.4.3.1.0", hp_scale => 10, std => "$OID_UPS.4.2.1.0", std_scale => 1 },
  out_freq => { hp => "$OID_UPS.4.3.2.0", hp_scale => 10, std => "$OID_UPS.4.2.2.0", std_scale => 1 },
  load_pct => { hp => "$OID_UPS.4.3.3.0", hp_scale => 10, std => "$OID_UPS.4.2.3.0", std_scale => 1 },
  out_amp  => { hp => "$OID_UPS.4.3.4.0", hp_scale => 10, std => "$OID_UPS.4.2.4.0", std_scale => 1 },
);

# Static / slowly changing info OIDs (refreshed on discovery and every infoInterval)
my %APC_SNMP_INFO_OIDS = (
  model                => "$OID_UPS.1.1.1.0",  # upsBasicIdentModel
  ups_name             => "$OID_UPS.1.1.2.0",  # upsBasicIdentName
  firmware             => "$OID_UPS.1.2.1.0",  # upsAdvIdentFirmwareRevision
  manufacture_date     => "$OID_UPS.1.2.2.0",  # upsAdvIdentDateOfManufacture
  serial_number        => "$OID_UPS.1.2.3.0",  # upsAdvIdentSerialNumber
  sku                  => "$OID_UPS.1.2.5.0",  # upsAdvIdentSkuNumber
  battery_last_replace => "$OID_UPS.2.1.3.0",  # upsBasicBatteryLastReplaceDate
  battery_model        => "$OID_UPS.2.2.19.0", # upsAdvBatteryInternalSku
  battery_rec_replace  => "$OID_UPS.2.2.21.0", # upsAdvBatteryRecommendedReplaceDate
);

# Write / diagnostic control OIDs
my $OID_CTRL_SELFTEST    = "$OID_UPS.7.2.2.0";    # upsAdvTestDiagnostics (2=testDiagnostics)
my $OID_CTRL_CALIBRATION = "$OID_UPS.7.2.5.0";    # upsAdvTestRuntimeCalibration (2=start, 3=cancel)
my $OID_OUTLET_CTRL_BASE = "$OID_UPS.12.3.2.1.3"; # upsOutletGroupControlCommand.<idx>

my %APC_SNMP_OUTLET_CMD = (
  on         => 1, # upsOutletGroupImmediateOn
  off        => 2, # upsOutletGroupImmediateOff
  reboot     => 3, # upsOutletGroupImmediateRebootWithOrWithoutAC
  delayedOn  => 4, # upsOutletGroupDelayedOn
  delayedOff => 5, # upsOutletGroupDelayedOff
  cancel     => 7, # upsOutletGroupCancelPendingCommand
);

# Localized status maps (EN / DE)
my %APC_SNMP_STATUS_MAP = (
  en => {
    1  => 'Unknown',
    2  => 'Online',
    3  => 'On Battery',
    4  => 'SmartBoost',
    5  => 'Timed Sleeping',
    6  => 'Software Bypass',
    7  => 'Off',
    8  => 'Rebooting',
    9  => 'Switched Bypass',
    10 => 'Hardware Bypass',
    11 => 'Sleeping Until Power Return',
    12 => 'SmartTrim',
    13 => 'Eco Mode',
    14 => 'Hot Standby',
    15 => 'On Battery Test',
    16 => 'Emergency Static Bypass',
    17 => 'Static Bypass Standby',
    18 => 'Power Saving Mode',
    19 => 'Spot Mode',
    20 => 'eConversion',
    21 => 'Charger Spot Mode',
    22 => 'Inverter Spot Mode',
    23 => 'Active Load',
    24 => 'Battery Discharge Spot Mode',
    25 => 'Inverter Standby',
    26 => 'Charger Only',
  },
  de => {
    1  => 'Unbekannt',
    2  => 'Netzbetrieb',
    3  => 'Akkubetrieb',
    4  => 'SmartBoost',
    5  => 'Zeitgest. Schlaf',
    6  => 'Software-Bypass',
    7  => 'Aus',
    8  => 'Neustart',
    9  => 'Bypass',
    10 => 'Hardware-Bypass',
    11 => 'Wartet auf Netz',
    12 => 'SmartTrim',
    13 => 'Eco-Modus',
    14 => 'Hot-Standby',
    15 => 'Akkutest',
    16 => 'Not-Bypass',
    17 => 'Statischer Bypass-Standby',
    18 => 'Energiesparmodus',
    19 => 'Spot-Modus',
    20 => 'eConversion',
    21 => 'Ladegeraet Spot-Modus',
    22 => 'Wechselrichter Spot-Modus',
    23 => 'Aktive Last',
    24 => 'Akkuentladung Spot-Modus',
    25 => 'Wechselrichter-Standby',
    26 => 'Nur Ladegeraet',
  },
);

my %APC_SNMP_BAT_STATUS_MAP = (
  en => {
    1 => 'Unknown',
    2 => 'OK',
    3 => 'Low',
    4 => 'Fault',
  },
  de => {
    1 => 'Unbekannt',
    2 => 'OK',
    3 => 'Niedrig',
    4 => 'Fehler',
  },
);

my %APC_SNMP_TRANSFER_MAP = (
  en => {
    1  => 'No Transfer',
    2  => 'High Line Voltage',
    3  => 'Brownout',
    4  => 'Blackout',
    5  => 'Small Momentary Sag',
    6  => 'Deep Momentary Sag',
    7  => 'Small Momentary Spike',
    8  => 'Large Momentary Spike',
    9  => 'Self Test',
    10 => 'Rate Of Voltage Change',
  },
  de => {
    1  => 'Kein Wechsel',
    2  => 'Überspannung',
    3  => 'Spannungseinbruch',
    4  => 'Spannungsabfall',
    5  => 'Kurzer Einbruch',
    6  => 'Großer Einbruch',
    7  => 'Kleiner Spannungssprung',
    8  => 'Großer Spannungssprung',
    9  => 'Selbsttest',
    10 => 'Frequenzabweichung',
  },
);

my %APC_SNMP_SELFTEST_MAP = (
  en => {
    1 => 'OK',
    2 => 'Failed',
    3 => 'Invalid',
    4 => 'In Progress',
  },
  de => {
    1 => 'OK',
    2 => 'Fehlgeschlagen',
    3 => 'Ungültig',
    4 => 'Läuft',
  },
);

my %APC_SNMP_CALIB_MAP = (
  en => {
    1 => 'OK',
    2 => 'Invalid',
    3 => 'In Progress',
  },
  de => {
    1 => 'OK',
    2 => 'Ungültig',
    3 => 'Läuft',
  },
);

# Datasheet-verified rated active power lookup table (prefix/pattern -> Watts).
# Checked in order; manual attr ratedPowerW always takes precedence.
my @APC_SNMP_RATED_POWER_TABLE = (
  # Smart-UPS SMT (LCD Line-Interactive)
  [ qr/^SMT750/i,    500  ],
  [ qr/^SMT1000/i,   700  ],
  [ qr/^SMT1500/i,   1000 ],
  [ qr/^SMT2200/i,   1980 ],
  [ qr/^SMT3000/i,   2700 ],
  # Smart-UPS SMX (Extended Run)
  [ qr/^SMX750/i,    600  ],
  [ qr/^SMX1000/i,   800  ],
  [ qr/^SMX1500/i,   1200 ],
  [ qr/^SMX2000/i,   1800 ],
  [ qr/^SMX2200/i,   1980 ],
  [ qr/^SMX3000/i,   2700 ],
  # Smart-UPS SRT (Online Double-Conversion)
  [ qr/^SRT1000/i,   900  ],
  [ qr/^SRT1500/i,   1500 ],
  [ qr/^SRT2200/i,   1980 ],
  [ qr/^SRT3000/i,   2700 ],
  [ qr/^SRT5K/i,     4500 ],
  [ qr/^SRT6K/i,     6000 ],
  [ qr/^SRT8K/i,     8000 ],
  [ qr/^SRT10K/i,    10000 ],
  # Smart-UPS C (SMC)
  [ qr/^SMC1000/i,   600  ],
  [ qr/^SMC1500/i,   900  ],
  [ qr/^SMC2000/i,   1300 ],
  [ qr/^SMC3000/i,   2100 ],
  # Legacy Smart-UPS SUA
  [ qr/^SUA750/i,    500  ],
  [ qr/^SUA1000/i,   670  ],
  [ qr/^SUA1500/i,   980  ],
  [ qr/^SUA2200/i,   1980 ],
  [ qr/^SUA3000/i,   2700 ],
  # Smart-UPS RT (SURT / SURTD)
  [ qr/^SURTD?1000/i,  700  ],
  [ qr/^SURTD?2000/i,  1400 ],
  [ qr/^SURTD?3000/i,  2100 ],
  [ qr/^SURTD?5000/i,  3500 ],
  [ qr/^SURTD?6000/i,  4200 ],
  [ qr/^SURTD?8000/i,  6400 ],
  [ qr/^SURTD?10000/i, 8000 ],
  # Classic Smart-UPS SU
  [ qr/^SU700/i,     450  ],
  [ qr/^SU1000/i,    670  ],
  [ qr/^SU1400/i,    950  ],
  [ qr/^SU2200/i,    1600 ],
  [ qr/^SU3000/i,    2250 ],
  # Symmetra
  [ qr/^SYA4K/i,     2800 ],
  [ qr/^SYA8K/i,     5600 ],
  [ qr/^SYA12K/i,    8400 ],
  [ qr/^SYA16K/i,    11200 ],
  # Back-UPS Pro / RS / BX
  [ qr/^BR700/i,     420  ],
  [ qr/^BR900/i,     540  ],
  [ qr/^BR1000/i,    600  ],
  [ qr/^BR1200/i,    720  ],
  [ qr/^BR1300/i,    780  ],
  [ qr/^BR1500/i,    865  ],
  [ qr/^BX950/i,     480  ],
  [ qr/^BX1400/i,    700  ],
  [ qr/^BX1500/i,    865  ],
  # Generic Smart-UPS model strings when SKU is missing
  [ qr/Smart-UPS\s+750\b/i,  500  ],
  [ qr/Smart-UPS\s+1000\b/i, 700  ],
  [ qr/Smart-UPS\s+1500\b/i, 1000 ],
  [ qr/Smart-UPS\s+2200\b/i, 1980 ],
  [ qr/Smart-UPS\s+3000\b/i, 2700 ],
);

my @APC_SNMP_SECRET_SLOTS = qw(community writeCommunity authPassword privPassword);

##############################################################################
# FHEM Module Lifecycle
##############################################################################

sub APC_SNMP_Initialize($) {
  my ($hash) = @_;

  $hash->{DefFn}      = 'APC_SNMP_Define';
  $hash->{UndefFn}    = 'APC_SNMP_Undef';
  $hash->{DeleteFn}   = 'APC_SNMP_Delete';
  $hash->{RenameFn}   = 'APC_SNMP_Rename';
  $hash->{ShutdownFn} = 'APC_SNMP_Shutdown';
  $hash->{SetFn}      = 'APC_SNMP_Set';
  $hash->{GetFn}      = 'APC_SNMP_Get';
  $hash->{AttrFn}     = 'APC_SNMP_Attr';

  $hash->{AttrList} = join(' ',
    'disable:1,0',
    'pollInterval',
    'snmpVersion:1,2c,3',
    'snmpPort',
    'snmpTimeout',
    'snmpRetries',
    'snmpSecurityLevel:noAuthNoPriv,authNoPriv,authPriv',
    'snmpAuthProtocol:md5,sha,sha1,sha224,sha256,sha384,sha512',
    'snmpPrivProtocol:des,aes,aes128,3des',
    'snmpUsername',
    'ratedPowerW',
    'offlineThreshold',
    'language:en,de',
    'enableWrite:0,1',
    'energyFallback:1,0',
    'infoInterval',
    $readingFnAttributes,
  );

  return undef;
}

sub APC_SNMP_Define($$) {
  my ($hash, $def) = @_;
  my @a = split(/\s+/, $def);

  if (scalar(@a) < 3 || scalar(@a) > 4) {
    return 'Usage: define <name> APC_SNMP <host> [interval]';
  }

  my $name     = $a[0];
  my $host     = $a[2];
  my $interval = defined($a[3]) ? $a[3] : 30;

  if ($host !~ /^[A-Za-z0-9.\-:\[\]]+$/) {
    return "Invalid host '$host' (expected IPv4, IPv6, or hostname)";
  }

  if ($interval !~ /^\d+$/ || $interval < 10) {
    return 'Interval must be an integer >= 10 seconds';
  }

  # defmod safety: clear any existing timers or active BlockingCalls
  APC_SNMP_StopTimersAndCalls($hash);

  $hash->{HOST}           = $host;
  $hash->{DEF_INTERVAL}   = int($interval);
  $hash->{MODULE_VERSION} = $APC_SNMP_VERSION;
  $hash->{helper}         = {} if (!defined($hash->{helper}) || ref($hash->{helper}) ne 'HASH');

  # Invalidate cached discovery profile on (re-)define
  delete($hash->{helper}{profile});
  delete($hash->{helper}{last_info_ts});

  if (IsDisabled($name)) {
    readingsSingleUpdate($hash, 'state', 'disabled', 1);
    return undef;
  }

  if (ReadingsVal($name, 'state', '') eq '' || ReadingsVal($name, 'state', '') eq 'disabled') {
    readingsSingleUpdate($hash, 'state', 'initialized', 1);
  }

  # During FHEM startup ($init_done == 0), delay first poll briefly so fhem.cfg
  # attributes (disable, snmpVersion, language, pollInterval) are applied first.
  my $initialDelay = $init_done ? 1 : 3;
  APC_SNMP_SchedulePoll($hash, $initialDelay);

  return undef;
}

sub APC_SNMP_Undef($$) {
  my ($hash, $arg) = @_;
  APC_SNMP_StopTimersAndCalls($hash);
  return undef;
}

sub APC_SNMP_Shutdown($) {
  my ($hash) = @_;
  APC_SNMP_StopTimersAndCalls($hash);
  return undef;
}

sub APC_SNMP_Delete($$) {
  my ($hash, $name) = @_;
  APC_SNMP_StopTimersAndCalls($hash);
  for my $slot (@APC_SNMP_SECRET_SLOTS) {
    APC_SNMP_SetSecret($name, $slot, undef);
  }
  return undef;
}

sub APC_SNMP_Rename($$) {
  my ($newName, $oldName) = @_;
  for my $slot (@APC_SNMP_SECRET_SLOTS) {
    my $val = APC_SNMP_GetSecret($oldName, $slot);
    if (defined($val) && $val ne '') {
      APC_SNMP_SetSecret($newName, $slot, $val);
    }
    APC_SNMP_SetSecret($oldName, $slot, undef);
  }
  return undef;
}

sub APC_SNMP_Attr(@) {
  my ($cmd, $name, $attrName, $attrVal) = @_;
  my $hash = $defs{$name};
  return undef if (!defined($hash));

  if ($attrName eq 'disable') {
    if ($cmd eq 'set') {
      return 'disable must be 0 or 1' if (!defined($attrVal) || $attrVal !~ /^[01]$/);
      if ($attrVal eq '1') {
        APC_SNMP_StopTimersAndCalls($hash);
        readingsSingleUpdate($hash, 'state', 'disabled', 1);
        return undef;
      }
      # disable 0
      return undef if (!$init_done);
      return undef if ($hash->{helper}{TIMER_ACTIVE} || defined($hash->{helper}{RUNNING_PID}));
      APC_SNMP_SchedulePoll($hash, 1, 1);
      return undef;
    }
    else {
      # deleteattr disable
      return undef if (!$init_done);
      return undef if ($hash->{helper}{TIMER_ACTIVE} || defined($hash->{helper}{RUNNING_PID}));
      APC_SNMP_SchedulePoll($hash, 1, 1);
      return undef;
    }
  }

  if ($attrName eq 'pollInterval') {
    if ($cmd eq 'set') {
      return 'pollInterval must be an integer >= 10 seconds'
        if (!defined($attrVal) || $attrVal !~ /^\d+$/ || $attrVal < 10);
    }
    if ($init_done && !IsDisabled($name)) {
      my $newInt = ($cmd eq 'set') ? int($attrVal) : ($hash->{DEF_INTERVAL} || 30);
      $newInt = 10 if ($newInt < 10);
      APC_SNMP_SchedulePoll($hash, $newInt) if (!defined($hash->{helper}{RUNNING_PID}));
    }
    return undef;
  }

  if ($attrName eq 'snmpVersion') {
    if ($cmd eq 'set') {
      return 'snmpVersion must be 1, 2c, or 3'
        if (!defined($attrVal) || $attrVal !~ /^(?:1|2c|3)$/);
    }
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($attrName eq 'snmpPort') {
    if ($cmd eq 'set') {
      return 'snmpPort must be an integer between 1 and 65535'
        if (!defined($attrVal) || $attrVal !~ /^\d+$/ || $attrVal < 1 || $attrVal > 65535);
    }
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($attrName eq 'snmpTimeout') {
    if ($cmd eq 'set') {
      return 'snmpTimeout must be an integer between 1 and 30'
        if (!defined($attrVal) || $attrVal !~ /^\d+$/ || $attrVal < 1 || $attrVal > 30);
    }
    return undef;
  }

  if ($attrName eq 'snmpRetries') {
    if ($cmd eq 'set') {
      return 'snmpRetries must be an integer between 0 and 5'
        if (!defined($attrVal) || $attrVal !~ /^\d+$/ || $attrVal > 5);
    }
    return undef;
  }

  if ($attrName eq 'snmpSecurityLevel') {
    if ($cmd eq 'set') {
      return 'snmpSecurityLevel must be noAuthNoPriv, authNoPriv, or authPriv'
        if (!defined($attrVal) || $attrVal !~ /^(?:noAuthNoPriv|authNoPriv|authPriv)$/);
    }
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($attrName eq 'snmpAuthProtocol') {
    if ($cmd eq 'set') {
      return 'snmpAuthProtocol must be md5, sha, sha1, sha224, sha256, sha384, or sha512'
        if (!defined($attrVal) || $attrVal !~ /^(?:md5|sha|sha1|sha224|sha256|sha384|sha512)$/i);
    }
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($attrName eq 'snmpPrivProtocol') {
    if ($cmd eq 'set') {
      return 'snmpPrivProtocol must be des, aes, aes128, or 3des'
        if (!defined($attrVal) || $attrVal !~ /^(?:des|aes|aes128|3des)$/i);
    }
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($attrName eq 'snmpUsername') {
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($attrName eq 'ratedPowerW') {
    if ($cmd eq 'set') {
      return 'ratedPowerW must be a positive integer (Watts)'
        if (!defined($attrVal) || $attrVal !~ /^\d+$/ || $attrVal < 1);
    }
    if ($init_done) {
      my $override = ($cmd eq 'set') ? int($attrVal) : undef;
      APC_SNMP_ApplyRatedPowerChange($hash, $override);
    }
    return undef;
  }

  if ($attrName eq 'offlineThreshold') {
    if ($cmd eq 'set') {
      return 'offlineThreshold must be an integer >= 1'
        if (!defined($attrVal) || $attrVal !~ /^\d+$/ || $attrVal < 1);
    }
    return undef;
  }

  if ($attrName eq 'language') {
    if ($cmd eq 'set') {
      return 'language must be en or de'
        if (!defined($attrVal) || $attrVal !~ /^(?:en|de)$/);
    }
    if ($init_done) {
      my $lang = ($cmd eq 'set') ? $attrVal : 'en';
      APC_SNMP_RefreshLanguage($hash, $lang);
    }
    return undef;
  }

  if ($attrName eq 'enableWrite') {
    if ($cmd eq 'set') {
      return 'enableWrite must be 0 or 1'
        if (!defined($attrVal) || $attrVal !~ /^[01]$/);
    }
    return undef;
  }

  if ($attrName eq 'energyFallback') {
    if ($cmd eq 'set') {
      return 'energyFallback must be 0 or 1'
        if (!defined($attrVal) || $attrVal !~ /^[01]$/);
    }
    return undef;
  }

  if ($attrName eq 'infoInterval') {
    if ($cmd eq 'set') {
      return 'infoInterval must be an integer >= 300 seconds'
        if (!defined($attrVal) || $attrVal !~ /^\d+$/ || $attrVal < 300);
    }
    return undef;
  }

  return undef;
}

##############################################################################
# Set & Get Commands
##############################################################################

sub APC_SNMP_Set($@) {
  my ($hash, $name, $cmd, @args) = @_;
  return '"set APC_SNMP" needs at least one argument' if (!defined($cmd));

  my $writeEnabled = AttrVal($name, 'enableWrite', 0) ? 1 : 0;
  my $outlets = $hash->{helper}{profile} && ref($hash->{helper}{profile}{outlets}) eq 'ARRAY'
    ? $hash->{helper}{profile}{outlets} : [];

  my @setList = (
    'update:noArg',
    'snmpCommunity',
    'snmpWriteCommunity',
    'snmpAuthPassword',
    'snmpPrivPassword',
    'clearCredentials:all,community,writeCommunity,authPassword,privPassword',
    'resetEnergy:day,month,year,all',
  );

  if ($writeEnabled) {
    push(@setList, 'selfTest:noArg');
    push(@setList, 'runtimeCalibration:start,cancel');
    if (scalar(@$outlets) > 0) {
      push(@setList, 'outletGroup');
    }
  }

  if ($cmd eq '?') {
    return 'Unknown argument ?, choose one of ' . join(' ', @setList);
  }

  if ($cmd eq 'update') {
    return "$name is disabled" if (IsDisabled($name));
    APC_SNMP_StartPoll($hash, 0);
    return undef;
  }

  if ($cmd eq 'snmpCommunity') {
    my $val = join(' ', @args);
    return 'Usage: set <name> snmpCommunity <community>' if ($val eq '');
    my $err = APC_SNMP_SetSecret($name, 'community', $val);
    return "Failed to store snmpCommunity: $err" if (defined($err));
    Log3 $name, 3, "$name: Updated snmpCommunity credential in FHEM keystore";
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($cmd eq 'snmpWriteCommunity') {
    my $val = join(' ', @args);
    return 'Usage: set <name> snmpWriteCommunity <community>' if ($val eq '');
    my $err = APC_SNMP_SetSecret($name, 'writeCommunity', $val);
    return "Failed to store snmpWriteCommunity: $err" if (defined($err));
    Log3 $name, 3, "$name: Updated snmpWriteCommunity credential in FHEM keystore";
    return undef;
  }

  if ($cmd eq 'snmpAuthPassword') {
    my $val = join(' ', @args);
    return 'Usage: set <name> snmpAuthPassword <password>' if ($val eq '');
    my $err = APC_SNMP_SetSecret($name, 'authPassword', $val);
    return "Failed to store snmpAuthPassword: $err" if (defined($err));
    Log3 $name, 3, "$name: Updated snmpAuthPassword credential in FHEM keystore";
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($cmd eq 'snmpPrivPassword') {
    my $val = join(' ', @args);
    return 'Usage: set <name> snmpPrivPassword <password>' if ($val eq '');
    my $err = APC_SNMP_SetSecret($name, 'privPassword', $val);
    return "Failed to store snmpPrivPassword: $err" if (defined($err));
    Log3 $name, 3, "$name: Updated snmpPrivPassword credential in FHEM keystore";
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($cmd eq 'clearCredentials') {
    my $target = defined($args[0]) ? $args[0] : 'all';
    if ($target eq 'all') {
      for my $slot (@APC_SNMP_SECRET_SLOTS) {
        APC_SNMP_SetSecret($name, $slot, undef);
      }
      Log3 $name, 3, "$name: Cleared all SNMP credentials from FHEM keystore";
      delete($hash->{helper}{profile});
      return undef;
    }
    my %allowed = map { $_ => 1 } @APC_SNMP_SECRET_SLOTS;
    return 'Usage: set <name> clearCredentials [all|community|writeCommunity|authPassword|privPassword]'
      if (!$allowed{$target});
    APC_SNMP_SetSecret($name, $target, undef);
    Log3 $name, 3, "$name: Cleared SNMP credential '$target' from FHEM keystore";
    delete($hash->{helper}{profile});
    return undef;
  }

  if ($cmd eq 'resetEnergy') {
    my $scope = defined($args[0]) ? $args[0] : 'day';
    return 'Usage: set <name> resetEnergy [day|month|year|all]'
      if ($scope !~ /^(?:day|month|year|all)$/);
    APC_SNMP_ResetEnergy($hash, $scope);
    return undef;
  }

  if ($cmd eq 'selfTest') {
    return "$name is disabled" if (IsDisabled($name));
    return "Write commands are disabled (set attr $name enableWrite 1 first)" if (!$writeEnabled);
    return APC_SNMP_StartWrite($hash, 'selfTest', $OID_CTRL_SELFTEST, 2);
  }

  if ($cmd eq 'runtimeCalibration') {
    return "$name is disabled" if (IsDisabled($name));
    return "Write commands are disabled (set attr $name enableWrite 1 first)" if (!$writeEnabled);
    my $action = defined($args[0]) ? $args[0] : 'start';
    return 'Usage: set <name> runtimeCalibration <start|cancel>'
      if ($action ne 'start' && $action ne 'cancel');
    my $val = ($action eq 'start') ? 2 : 3;
    return APC_SNMP_StartWrite($hash, "runtimeCalibration:$action", $OID_CTRL_CALIBRATION, $val);
  }

  if ($cmd eq 'outletGroup') {
    return "$name is disabled" if (IsDisabled($name));
    return "Write commands are disabled (set attr $name enableWrite 1 first)" if (!$writeEnabled);
    my ($idx, $action) = @args;
    if (!defined($idx) || $idx !~ /^\d+$/ || $idx < 1 || !defined($action) || !defined($APC_SNMP_OUTLET_CMD{$action})) {
      return 'Usage: set <name> outletGroup <index> <on|off|reboot|delayedOn|delayedOff|cancel>';
    }
    my $oid = "$OID_OUTLET_CTRL_BASE.$idx";
    return APC_SNMP_StartWrite($hash, "outletGroup:$idx:$action", $oid, $APC_SNMP_OUTLET_CMD{$action});
  }

  return "Unknown argument $cmd, choose one of " . join(' ', @setList);
}

sub APC_SNMP_Get($@) {
  my ($hash, $name, $cmd, @args) = @_;
  return '"get APC_SNMP" needs at least one argument' if (!defined($cmd));

  my $getList = 'status:noArg rediscover:noArg capabilities:noArg';

  if ($cmd eq '?') {
    return "Unknown argument ?, choose one of $getList";
  }

  if ($cmd eq 'rediscover') {
    return "$name is disabled" if (IsDisabled($name));
    delete($hash->{helper}{profile});
    delete($hash->{helper}{last_info_ts});
    APC_SNMP_StartPoll($hash, 1);
    return 'Rediscovery started (non-blocking).';
  }

  if ($cmd eq 'capabilities') {
    return APC_SNMP_FormatCapabilities($hash);
  }

  if ($cmd eq 'status') {
    return APC_SNMP_FormatStatusReport($hash);
  }

  return "Unknown argument $cmd, choose one of $getList";
}

##############################################################################
# Timer & Lifecycle Helpers
##############################################################################

sub APC_SNMP_GetInterval {
  my ($hash) = @_;
  my $name = $hash->{NAME};
  my $defInt = $hash->{DEF_INTERVAL} || 30;
  my $int = AttrVal($name, 'pollInterval', $defInt);
  $int = $defInt if (!defined($int) || $int !~ /^\d+$/);
  $int = 10 if ($int < 10);
  return int($int);
}

sub APC_SNMP_SchedulePoll {
  my ($hash, $delay, $forceEnable) = @_;
  return if (!defined($hash));
  my $name = $hash->{NAME};
  return if (!$forceEnable && IsDisabled($name));

  $delay = APC_SNMP_GetInterval($hash) if (!defined($delay) || $delay < 0);
  RemoveInternalTimer($hash, 'APC_SNMP_PollTimer');
  $hash->{helper}{TIMER_ACTIVE} = 1;
  InternalTimer(gettimeofday() + $delay, 'APC_SNMP_PollTimer', $hash, 0);
  return;
}

sub APC_SNMP_StopTimersAndCalls {
  my ($hash) = @_;
  return if (!defined($hash));

  RemoveInternalTimer($hash, 'APC_SNMP_PollTimer');
  RemoveInternalTimer($hash);
  $hash->{helper}{TIMER_ACTIVE} = 0 if (defined($hash->{helper}));

  if (defined($hash->{helper}) && defined($hash->{helper}{RUNNING_PID})) {
    BlockingKill($hash->{helper}{RUNNING_PID});
    delete($hash->{helper}{RUNNING_PID});
  }
  if (defined($hash->{helper}) && defined($hash->{helper}{WRITE_PID})) {
    BlockingKill($hash->{helper}{WRITE_PID});
    delete($hash->{helper}{WRITE_PID});
  }
  return;
}

sub APC_SNMP_PollTimer {
  my ($hash) = @_;
  return if (!defined($hash));
  my $name = $hash->{NAME};
  $hash->{helper}{TIMER_ACTIVE} = 0;

  return if (IsDisabled($name));

  if (defined($hash->{helper}{RUNNING_PID})) {
    Log3 $name, 4, "$name: SNMP poll already running, deferring next timer tick";
    APC_SNMP_SchedulePoll($hash, APC_SNMP_GetInterval($hash));
    return;
  }

  APC_SNMP_StartPoll($hash, 0);
  return;
}

##############################################################################
# Credential Store & Payload Encoding Helpers
##############################################################################

sub APC_SNMP_KeyName {
  my ($name, $slot) = @_;
  return "APC_SNMP_${name}_${slot}";
}

sub APC_SNMP_GetSecret {
  my ($name, $slot) = @_;
  my ($err, $val) = getKeyValue(APC_SNMP_KeyName($name, $slot));
  return undef if (defined($err) || !defined($val) || $val eq '');
  return $val;
}

sub APC_SNMP_SetSecret {
  my ($name, $slot, $val) = @_;
  return setKeyValue(APC_SNMP_KeyName($name, $slot), $val);
}

sub APC_SNMP_EncodePayload {
  my ($data) = @_;
  my $json = JSON::PP::encode_json($data);
  return MIME::Base64::encode_base64($json, '');
}

sub APC_SNMP_DecodePayload {
  my ($encoded) = @_;
  return undef if (!defined($encoded) || $encoded eq '');
  my $data = eval { JSON::PP::decode_json(MIME::Base64::decode_base64($encoded)) };
  return $data;
}

sub APC_SNMP_BuildConnectionConfig {
  my ($hash, $forWrite) = @_;
  my $name     = $hash->{NAME};
  my $ver      = AttrVal($name, 'snmpVersion', '1');
  my $port     = int(AttrVal($name, 'snmpPort', 161));
  my $timeout  = int(AttrVal($name, 'snmpTimeout', 2));
  my $retries  = int(AttrVal($name, 'snmpRetries', 1));
  my %cfg = (
    host    => $hash->{HOST},
    version => $ver,
    port    => $port,
    timeout => $timeout,
    retries => $retries,
  );

  if ($ver eq '3') {
    my $user      = AttrVal($name, 'snmpUsername', '');
    my $secLevel  = AttrVal($name, 'snmpSecurityLevel', 'authPriv');
    my $authProto = lc(AttrVal($name, 'snmpAuthProtocol', 'sha'));
    my $privProto = lc(AttrVal($name, 'snmpPrivProtocol', 'aes'));
    my $authPass  = APC_SNMP_GetSecret($name, 'authPassword');
    my $privPass  = APC_SNMP_GetSecret($name, 'privPassword');

    return (undef, 'SNMPv3 requires attr snmpUsername') if ($user eq '');
    if ($secLevel eq 'authNoPriv' || $secLevel eq 'authPriv') {
      return (undef, "SNMPv3 ($secLevel) requires set $name snmpAuthPassword <password>")
        if (!defined($authPass) || $authPass eq '');
    }
    if ($secLevel eq 'authPriv') {
      return (undef, "SNMPv3 ($secLevel) requires set $name snmpPrivPassword <password>")
        if (!defined($privPass) || $privPass eq '');
    }

    $cfg{username}      = $user;
    $cfg{securityLevel} = $secLevel;
    $cfg{authProtocol}  = $authProto;
    $cfg{privProtocol}  = $privProto;
    $cfg{authPassword}  = $authPass if (defined($authPass));
    $cfg{privPassword}  = $privPass if (defined($privPass));
  }
  else {
    if ($forWrite) {
      my $wcomm = APC_SNMP_GetSecret($name, 'writeCommunity');
      return (undef, "SNMP write requires set $name snmpWriteCommunity <community>")
        if (!defined($wcomm) || $wcomm eq '');
      $cfg{community} = $wcomm;
    }
    else {
      my $comm = APC_SNMP_GetSecret($name, 'community');
      $cfg{community} = (defined($comm) && $comm ne '') ? $comm : 'public';
    }
  }

  return (\%cfg, undef);
}

##############################################################################
# Non-Blocking SNMP Polling (Parent <-> BlockingCall Child)
##############################################################################

sub APC_SNMP_StartPoll {
  my ($hash, $forceDiscover) = @_;
  my $name = $hash->{NAME};

  if (defined($hash->{helper}{RUNNING_PID})) {
    Log3 $name, 4, "$name: Poll already in progress, skipping duplicate start";
    return undef;
  }

  my ($conn, $cfgErr) = APC_SNMP_BuildConnectionConfig($hash, 0);
  if (defined($cfgErr)) {
    Log3 $name, 2, "$name: Configuration error: $cfgErr";
    APC_SNMP_HandlePollError($hash, $cfgErr);
    APC_SNMP_SchedulePoll($hash, APC_SNMP_GetInterval($hash));
    return undef;
  }

  my $profile      = $hash->{helper}{profile};
  my $doDiscover   = ($forceDiscover || !defined($profile) || ref($profile) ne 'HASH') ? 1 : 0;
  my $infoInterval = int(AttrVal($name, 'infoInterval', 21600));
  $infoInterval    = 300 if ($infoInterval < 300);
  my $lastInfoTs   = $hash->{helper}{last_info_ts} || 0;
  my $needInfo     = ($doDiscover || ReadingsVal($name, 'model', '') eq '' || (gettimeofday() - $lastInfoTs) >= $infoInterval) ? 1 : 0;

  my %job = (
    name       => $name,
    conn       => $conn,
    discover   => $doDiscover,
    need_info  => $needInfo,
    profile    => ($doDiscover ? undef : $profile),
  );

  my $perTry   = ($conn->{timeout} || 2) * (($conn->{retries} || 1) + 1);
  my $bcTimeout = $doDiscover ? ($perTry * 12) : ($perTry * 6);
  $bcTimeout = 20 if ($bcTimeout < 20);
  $bcTimeout = 60 if ($bcTimeout > 60);

  my $payload = APC_SNMP_EncodePayload(\%job);
  my $pid = BlockingCall(
    'APC_SNMP_DoPoll',
    $payload,
    'APC_SNMP_PollDone',
    $bcTimeout,
    'APC_SNMP_PollAbort',
    $hash
  );

  if (!defined($pid)) {
    Log3 $name, 2, "$name: Failed to launch BlockingCall for SNMP poll";
    APC_SNMP_HandlePollError($hash, 'BlockingCall fork failed');
    APC_SNMP_SchedulePoll($hash, APC_SNMP_GetInterval($hash));
    return undef;
  }

  $hash->{helper}{RUNNING_PID} = $pid;
  return undef;
}

sub APC_SNMP_BuildSessionArgs {
  my ($conn) = @_;
  my $verMap = { '1' => 'snmpv1', '2c' => 'snmpv2c', '3' => 'snmpv3' };
  my $snmpVer = $verMap->{$conn->{version} || '1'} || 'snmpv1';

  my @args = (
    -hostname  => $conn->{host},
    -port      => $conn->{port}    || 161,
    -timeout   => $conn->{timeout} || 2,
    -retries   => defined($conn->{retries}) ? $conn->{retries} : 1,
    -version   => $snmpVer,
    -translate => [ -timeticks => 0x0 ],
  );

  if ($snmpVer eq 'snmpv3') {
    push(@args, -username => $conn->{username});
    my $secLevel = $conn->{securityLevel} || 'authPriv';
    if ($secLevel eq 'authNoPriv' || $secLevel eq 'authPriv') {
      push(@args,
        -authprotocol => $conn->{authProtocol} || 'sha',
        -authpassword => $conn->{authPassword},
      );
    }
    if ($secLevel eq 'authPriv') {
      push(@args,
        -privprotocol => $conn->{privProtocol} || 'aes',
        -privpassword => $conn->{privPassword},
      );
    }
  }
  else {
    push(@args, -community => (defined($conn->{community}) ? $conn->{community} : 'public'));
  }

  return @args;
}

sub APC_SNMP_IsValidVal {
  my ($v) = @_;
  return 0 if (!defined($v));
  return 0 if ($v eq 'noSuchObject' || $v eq 'noSuchInstance' || $v eq 'endOfMibView');
  return 1;
}

sub APC_SNMP_IsNumeric {
  my ($v) = @_;
  return 0 if (!APC_SNMP_IsValidVal($v));
  return ($v =~ /^-?\d+(?:\.\d+)?$/) ? 1 : 0;
}

sub APC_SNMP_IsNonFatalSnmpError {
  my ($session, $err) = @_;
  my $status = eval { $session->error_status() };
  $status = 0 if (!defined($status));
  # SNMP error_status: 1=tooBig, 2=noSuchName, 3=badValue, 5=genErr
  return 1 if ($status == 1 || $status == 2);
  return 1 if (defined($err) && $err =~ /noSuchName|tooBig|noSuchObject|noSuchInstance/i);
  return 0;
}

sub APC_SNMP_SnmpGetSafe {
  my ($session, $oidsRef, $allowFallback) = @_;
  my %result = ();
  my @oids = grep { defined($_) && $_ ne '' } @$oidsRef;
  return (\%result, undef, 0) if (!@oids);

  my $hadFallback = 0;
  my $chunkSize = 8; # MTU-safe <= 484 bytes for SNMPv1

  for (my $i = 0; $i < scalar(@oids); $i += $chunkSize) {
    my $end = $i + $chunkSize - 1;
    $end = $#oids if ($end > $#oids);
    my @chunk = @oids[$i .. $end];

    my $r = $session->get_request(-varbindlist => \@chunk);
    if (defined($r) && ref($r) eq 'HASH') {
      for my $oid (@chunk) {
        if (exists($r->{$oid}) && APC_SNMP_IsValidVal($r->{$oid})) {
          $result{$oid} = $r->{$oid};
        }
      }
      next;
    }

    my $err = $session->error() || 'SNMP request failed';
    if ($allowFallback && scalar(@chunk) > 1 && APC_SNMP_IsNonFatalSnmpError($session, $err)) {
      $hadFallback = 1;
      for my $singleOid (@chunk) {
        my $sr = $session->get_request(-varbindlist => [$singleOid]);
        if (defined($sr) && ref($sr) eq 'HASH') {
          if (exists($sr->{$singleOid}) && APC_SNMP_IsValidVal($sr->{$singleOid})) {
            $result{$singleOid} = $sr->{$singleOid};
          }
          next;
        }
        my $serr = $session->error() || 'SNMP single-OID request failed';
        if (!APC_SNMP_IsNonFatalSnmpError($session, $serr)) {
          return (undef, $serr, $hadFallback);
        }
      }
      next;
    }

    if ($allowFallback && scalar(@chunk) == 1 && APC_SNMP_IsNonFatalSnmpError($session, $err)) {
      $hadFallback = 1;
      next;
    }

    return (undef, $err, $hadFallback);
  }

  return (\%result, undef, $hadFallback);
}

sub APC_SNMP_SnmpGetTableSafe {
  my ($session, $baseOid) = @_;
  my $tbl = $session->get_table(-baseoid => $baseOid);
  if (defined($tbl) && ref($tbl) eq 'HASH') {
    my %clean = ();
    for my $k (keys %$tbl) {
      $clean{$k} = $tbl->{$k} if (APC_SNMP_IsValidVal($tbl->{$k}));
    }
    return \%clean;
  }
  return {};
}

sub APC_SNMP_Discover {
  my ($session) = @_;

  # Step 1: Fast liveness check on two universal PowerNet-MIB OIDs
  my @probeLive = ($APC_SNMP_CORE_OIDS{status_code}, $APC_SNMP_CORE_OIDS{bat_stat_code});
  my ($liveRes, $liveErr) = APC_SNMP_SnmpGetSafe($session, \@probeLive, 1);
  if (defined($liveErr)) {
    return (undef, undef, $liveErr);
  }
  if (!exists($liveRes->{$APC_SNMP_CORE_OIDS{status_code}}) && !exists($liveRes->{$APC_SNMP_CORE_OIDS{bat_stat_code}})) {
    return (undef, undef, 'Device did not return APC PowerNet-MIB base OIDs');
  }

  # Step 2: Probe all core + paired HighPrec/Standard + info scalar OIDs safely
  my @allScalars = ();
  my %seenOid = ();
  for my $oid (values %APC_SNMP_CORE_OIDS, values %APC_SNMP_INFO_OIDS) {
    next if ($seenOid{$oid}++);
    push(@allScalars, $oid);
  }
  for my $pair (values %APC_SNMP_PAIR_OIDS) {
    for my $oid ($pair->{hp}, $pair->{std}) {
      next if ($seenOid{$oid}++);
      push(@allScalars, $oid);
    }
  }

  my ($raw, $err) = APC_SNMP_SnmpGetSafe($session, \@allScalars, 1);
  return (undef, undef, $err) if (defined($err));

  my %profile = (
    core         => {},
    pairs        => {},
    info         => {},
    has_hp       => 0,
    has_energy   => 0,
    in_phases    => [],
    out_phases   => [],
    outlets      => [],
    env_type     => 'none',
    env_sensors  => [],
  );

  for my $k (sort keys %APC_SNMP_CORE_OIDS) {
    my $oid = $APC_SNMP_CORE_OIDS{$k};
    if (exists($raw->{$oid})) {
      $profile{core}{$k} = $oid;
      $profile{has_energy} = 1 if ($k eq 'energy_100' && APC_SNMP_IsNumeric($raw->{$oid}));
    }
  }

  for my $k (sort keys %APC_SNMP_PAIR_OIDS) {
    my $p = $APC_SNMP_PAIR_OIDS{$k};
    if (exists($raw->{$p->{hp}}) && APC_SNMP_IsNumeric($raw->{$p->{hp}})) {
      $profile{pairs}{$k} = { oid => $p->{hp}, scale => $p->{hp_scale}, mode => 'hp' };
      $profile{has_hp} = 1;
    }
    elsif (exists($raw->{$p->{std}}) && APC_SNMP_IsNumeric($raw->{$p->{std}})) {
      $profile{pairs}{$k} = { oid => $p->{std}, scale => $p->{std_scale}, mode => 'std' };
    }
  }

  for my $k (sort keys %APC_SNMP_INFO_OIDS) {
    my $oid = $APC_SNMP_INFO_OIDS{$k};
    $profile{info}{$k} = $oid if (exists($raw->{$oid}));
  }

  # Step 3: Probe 3-phase tables (only activate if > 1 phase present)
  my $inPhaseTbl = APC_SNMP_SnmpGetTableSafe($session, "$OID_UPS.9.2.3.1");
  my %inPhaseIdx = ();
  for my $oid (keys %$inPhaseTbl) {
    if ($oid =~ /^\Q$OID_UPS.9.2.3.1.3.\E(\d+\.\d+\.\d+)$/) {
      my $idx = $1;
      $inPhaseIdx{$idx} = 1 if (APC_SNMP_IsNumeric($inPhaseTbl->{$oid}) && $inPhaseTbl->{$oid} >= 0);
    }
    elsif ($oid =~ /^\Q$OID_UPS.9.2.3.1.3.\E(\d+\.\d+)$/) {
      my $idx = $1;
      $inPhaseIdx{$idx} = 1 if (APC_SNMP_IsNumeric($inPhaseTbl->{$oid}) && $inPhaseTbl->{$oid} >= 0);
    }
  }
  my @sortedInPhases = sort { APC_SNMP_CmpOidSuffix($a, $b) } keys %inPhaseIdx;
  if (scalar(@sortedInPhases) > 1) {
    $profile{in_phases} = \@sortedInPhases;
    for my $oid (keys %$inPhaseTbl) {
      $raw->{$oid} = $inPhaseTbl->{$oid};
    }
  }

  my $outPhaseTbl = APC_SNMP_SnmpGetTableSafe($session, "$OID_UPS.9.3.3.1");
  my %outPhaseIdx = ();
  for my $oid (keys %$outPhaseTbl) {
    if ($oid =~ /^\Q$OID_UPS.9.3.3.1.3.\E(\d+\.\d+(?:\.\d+)?)$/) {
      my $idx = $1;
      $outPhaseIdx{$idx} = 1 if (APC_SNMP_IsNumeric($outPhaseTbl->{$oid}) && $outPhaseTbl->{$oid} >= 0);
    }
  }
  my @sortedOutPhases = sort { APC_SNMP_CmpOidSuffix($a, $b) } keys %outPhaseIdx;
  if (scalar(@sortedOutPhases) > 1) {
    $profile{out_phases} = \@sortedOutPhases;
    for my $oid (keys %$outPhaseTbl) {
      $raw->{$oid} = $outPhaseTbl->{$oid};
    }
  }

  # Step 4: Probe switchable outlet groups (upsOutletGroupStatusTable .12.1.2.1)
  my $outletTbl = APC_SNMP_SnmpGetTableSafe($session, "$OID_UPS.12.1.2.1");
  my %outletIdx = ();
  for my $oid (keys %$outletTbl) {
    if ($oid =~ /^\Q$OID_UPS.12.1.2.1.\E[23]\.(\d+)$/) {
      $outletIdx{$1} = 1;
    }
  }
  my @sortedOutlets = sort { $a <=> $b } keys %outletIdx;
  if (@sortedOutlets) {
    $profile{outlets} = \@sortedOutlets;
    for my $oid (keys %$outletTbl) {
      $raw->{$oid} = $outletTbl->{$oid};
    }
  }

  # Step 5: Probe environmental sensors — UIO (AP9631/AP9641) first, legacy IEM (AP9619) fallback
  my $uioTbl = APC_SNMP_SnmpGetTableSafe($session, $OID_UIO);
  my %uioIdx = ();
  for my $oid (keys %$uioTbl) {
    if ($oid =~ /^\Q$OID_UIO.10.\E(\d+\.\d+)$/) {
      my $idx = $1;
      my $cs  = $uioTbl->{$oid};
      # commStatus: 1=notInstalled, 2=commsOK, 3=commsLost
      $uioIdx{$idx} = 1 if (APC_SNMP_IsNumeric($cs) && int($cs) != 1);
    }
  }
  my @sortedUio = sort { APC_SNMP_CmpOidSuffix($a, $b) } keys %uioIdx;
  if (@sortedUio) {
    $profile{env_type}    = 'uio';
    $profile{env_sensors} = \@sortedUio;
    for my $oid (keys %$uioTbl) {
      $raw->{$oid} = $uioTbl->{$oid};
    }
  }
  else {
    my $iemTbl = APC_SNMP_SnmpGetTableSafe($session, $OID_IEM);
    my %iemIdx = ();
    for my $oid (keys %$iemTbl) {
      if ($oid =~ /^\Q$OID_IEM.3.\E(\d+)$/) {
        my $idx = $1;
        my $st  = $iemTbl->{$oid};
        # iemStatusProbeStatus: 1=disconnected, 2=connected
        $iemIdx{$idx} = 1 if (APC_SNMP_IsNumeric($st) && int($st) == 2);
      }
    }
    my @sortedIem = sort { $a <=> $b } keys %iemIdx;
    if (@sortedIem) {
      $profile{env_type}    = 'iem';
      $profile{env_sensors} = \@sortedIem;
      for my $oid (keys %$iemTbl) {
        $raw->{$oid} = $iemTbl->{$oid};
      }
    }
  }

  return (\%profile, $raw, undef);
}

sub APC_SNMP_ExtractPollData {
  my ($profile, $raw, $includeInfo) = @_;
  my %data = (
    scalars  => {},
    info     => {},
    in_ph    => [],
    out_ph   => [],
    outlets  => [],
    env      => [],
  );

  for my $k (keys %{ $profile->{core} || {} }) {
    my $oid = $profile->{core}{$k};
    $data{scalars}{$k} = $raw->{$oid} if (exists($raw->{$oid}));
  }

  for my $k (keys %{ $profile->{pairs} || {} }) {
    my $p = $profile->{pairs}{$k};
    if (exists($raw->{$p->{oid}}) && APC_SNMP_IsNumeric($raw->{$p->{oid}})) {
      $data{scalars}{$k} = $raw->{$p->{oid}} / ($p->{scale} || 1);
    }
  }

  if ($includeInfo) {
    for my $k (keys %{ $profile->{info} || {} }) {
      my $oid = $profile->{info}{$k};
      $data{info}{$k} = APC_SNMP_CleanString($raw->{$oid}) if (exists($raw->{$oid}));
    }
  }

  my $pNum = 0;
  for my $idx (@{ $profile->{in_phases} || [] }) {
    $pNum++;
    my %entry = (phase => $pNum, idx => $idx);
    my $vOid = "$OID_UPS.9.2.3.1.3.$idx";
    my $aOid = "$OID_UPS.9.2.3.1.6.$idx";
    $entry{volt} = $raw->{$vOid}      if (exists($raw->{$vOid}) && APC_SNMP_IsNumeric($raw->{$vOid}) && $raw->{$vOid} >= 0);
    $entry{amp}  = $raw->{$aOid} / 10 if (exists($raw->{$aOid}) && APC_SNMP_IsNumeric($raw->{$aOid}) && $raw->{$aOid} >= 0);
    push(@{ $data{in_ph} }, \%entry);
  }

  $pNum = 0;
  for my $idx (@{ $profile->{out_phases} || [] }) {
    $pNum++;
    my %entry = (phase => $pNum, idx => $idx);
    my $vOid = "$OID_UPS.9.3.3.1.3.$idx";
    my $aOid = "$OID_UPS.9.3.3.1.4.$idx";
    my $vaOid = "$OID_UPS.9.3.3.1.7.$idx";
    my $lOid = "$OID_UPS.9.3.3.1.10.$idx";
    $entry{volt}     = $raw->{$vOid}      if (exists($raw->{$vOid})  && APC_SNMP_IsNumeric($raw->{$vOid})  && $raw->{$vOid} >= 0);
    $entry{amp}      = $raw->{$aOid} / 10 if (exists($raw->{$aOid})  && APC_SNMP_IsNumeric($raw->{$aOid})  && $raw->{$aOid} >= 0);
    $entry{va}       = $raw->{$vaOid}     if (exists($raw->{$vaOid}) && APC_SNMP_IsNumeric($raw->{$vaOid}) && $raw->{$vaOid} >= 0);
    $entry{load_pct} = $raw->{$lOid}      if (exists($raw->{$lOid})  && APC_SNMP_IsNumeric($raw->{$lOid})  && $raw->{$lOid} >= 0);
    push(@{ $data{out_ph} }, \%entry);
  }

  for my $idx (@{ $profile->{outlets} || [] }) {
    my $nOid = "$OID_UPS.12.1.2.1.2.$idx";
    my $sOid = "$OID_UPS.12.1.2.1.3.$idx";
    my %entry = (idx => $idx);
    $entry{name}  = APC_SNMP_CleanString($raw->{$nOid}) if (exists($raw->{$nOid}));
    $entry{state} = $raw->{$sOid}                       if (exists($raw->{$sOid}));
    push(@{ $data{outlets} }, \%entry);
  }

  my $envType = $profile->{env_type} || 'none';
  if ($envType eq 'uio') {
    for my $idx (@{ $profile->{env_sensors} || [] }) {
      my $nOid = "$OID_UIO.3.$idx";
      my $tOid = "$OID_UIO.6.$idx";
      my $hOid = "$OID_UIO.7.$idx";
      my $sOid = "$OID_UIO.10.$idx";
      my %entry = (type => 'uio', idx => $idx);
      $entry{name}   = APC_SNMP_CleanString($raw->{$nOid}) if (exists($raw->{$nOid}));
      $entry{status} = $raw->{$sOid}                       if (exists($raw->{$sOid}));
      if (exists($raw->{$tOid}) && APC_SNMP_IsNumeric($raw->{$tOid}) && $raw->{$tOid} != -1 && $raw->{$tOid} >= -50) {
        $entry{temp_c} = $raw->{$tOid};
      }
      if (exists($raw->{$hOid}) && APC_SNMP_IsNumeric($raw->{$hOid}) && $raw->{$hOid} >= 0 && $raw->{$hOid} <= 100) {
        $entry{humidity} = $raw->{$hOid};
      }
      push(@{ $data{env} }, \%entry);
    }
  }
  elsif ($envType eq 'iem') {
    for my $idx (@{ $profile->{env_sensors} || [] }) {
      my $nOid = "$OID_IEM.2.$idx";
      my $sOid = "$OID_IEM.3.$idx";
      my $tOid = "$OID_IEM.4.$idx";
      my $uOid = "$OID_IEM.5.$idx";
      my $hOid = "$OID_IEM.6.$idx";
      my %entry = (type => 'iem', idx => $idx);
      $entry{name}   = APC_SNMP_CleanString($raw->{$nOid}) if (exists($raw->{$nOid}));
      $entry{status} = $raw->{$sOid}                       if (exists($raw->{$sOid}));
      if (exists($raw->{$tOid}) && APC_SNMP_IsNumeric($raw->{$tOid}) && $raw->{$tOid} != -1) {
        my $t = $raw->{$tOid};
        my $u = (exists($raw->{$uOid}) && APC_SNMP_IsNumeric($raw->{$uOid})) ? int($raw->{$uOid}) : 1;
        $t = ($t - 32.0) * 5.0 / 9.0 if ($u == 2); # Fahrenheit -> Celsius
        $entry{temp_c} = $t;
      }
      if (exists($raw->{$hOid}) && APC_SNMP_IsNumeric($raw->{$hOid}) && $raw->{$hOid} >= 0 && $raw->{$hOid} <= 100) {
        $entry{humidity} = $raw->{$hOid};
      }
      push(@{ $data{env} }, \%entry);
    }
  }

  return \%data;
}

sub APC_SNMP_DoPoll {
  my ($encoded) = @_;
  my $job = APC_SNMP_DecodePayload($encoded);
  if (!defined($job) || ref($job) ne 'HASH' || !defined($job->{name})) {
    return APC_SNMP_EncodePayload({ name => '', ok => 0, error => 'Invalid BlockingCall payload' });
  }

  my $name = $job->{name};
  my $res = eval {
    my $hasSnmp = eval { require Net::SNMP; 1; };
    if (!$hasSnmp) {
      return {
        name  => $name,
        ok    => 0,
        error => 'Perl module Net::SNMP missing (install libnet-snmp-perl)',
      };
    }

    my @sessArgs = APC_SNMP_BuildSessionArgs($job->{conn});
    my ($session, $sessErr) = Net::SNMP->session(@sessArgs);
    if (!defined($session)) {
      return {
        name  => $name,
        ok    => 0,
        error => APC_SNMP_CleanString($sessErr || 'SNMP session creation failed'),
      };
    }

    my ($profile, $raw, $err, $needRediscover);
    if ($job->{discover} || !defined($job->{profile})) {
      ($profile, $raw, $err) = APC_SNMP_Discover($session);
      $session->close();
      if (defined($err)) {
        return { name => $name, ok => 0, error => APC_SNMP_CleanString($err) };
      }
      my $data = APC_SNMP_ExtractPollData($profile, $raw, 1);
      return {
        name       => $name,
        ok         => 1,
        discovered => 1,
        got_info   => 1,
        profile    => $profile,
        data       => $data,
      };
    }

    # Regular fast poll using cached discovery profile (<= 8 OID chunks)
    $profile = $job->{profile};
    my @oids = ();
    my %seen = ();
    my $addOid = sub {
      my ($o) = @_;
      return if (!defined($o) || $o eq '' || $seen{$o}++);
      push(@oids, $o);
    };

    for my $k (sort keys %{ $profile->{core} || {} }) {
      $addOid->($profile->{core}{$k});
    }
    for my $k (sort keys %{ $profile->{pairs} || {} }) {
      $addOid->($profile->{pairs}{$k}{oid});
    }
    if ($job->{need_info}) {
      for my $k (sort keys %{ $profile->{info} || {} }) {
        $addOid->($profile->{info}{$k});
      }
    }
    for my $idx (@{ $profile->{in_phases} || [] }) {
      $addOid->("$OID_UPS.9.2.3.1.3.$idx");
      $addOid->("$OID_UPS.9.2.3.1.6.$idx");
    }
    for my $idx (@{ $profile->{out_phases} || [] }) {
      $addOid->("$OID_UPS.9.3.3.1.3.$idx");
      $addOid->("$OID_UPS.9.3.3.1.4.$idx");
      $addOid->("$OID_UPS.9.3.3.1.7.$idx");
      $addOid->("$OID_UPS.9.3.3.1.10.$idx");
    }
    for my $idx (@{ $profile->{outlets} || [] }) {
      $addOid->("$OID_UPS.12.1.2.1.2.$idx");
      $addOid->("$OID_UPS.12.1.2.1.3.$idx");
    }
    my $envType = $profile->{env_type} || 'none';
    if ($envType eq 'uio') {
      for my $idx (@{ $profile->{env_sensors} || [] }) {
        $addOid->("$OID_UIO.3.$idx");
        $addOid->("$OID_UIO.6.$idx");
        $addOid->("$OID_UIO.7.$idx");
        $addOid->("$OID_UIO.10.$idx");
      }
    }
    elsif ($envType eq 'iem') {
      for my $idx (@{ $profile->{env_sensors} || [] }) {
        $addOid->("$OID_IEM.2.$idx");
        $addOid->("$OID_IEM.3.$idx");
        $addOid->("$OID_IEM.4.$idx");
        $addOid->("$OID_IEM.5.$idx");
        $addOid->("$OID_IEM.6.$idx");
      }
    }

    ($raw, $err, $needRediscover) = APC_SNMP_SnmpGetSafe($session, \@oids, 1);
    $session->close();
    if (defined($err)) {
      return { name => $name, ok => 0, error => APC_SNMP_CleanString($err) };
    }

    my $data = APC_SNMP_ExtractPollData($profile, $raw, $job->{need_info} ? 1 : 0);
    return {
      name            => $name,
      ok              => 1,
      discovered      => 0,
      got_info        => ($job->{need_info} ? 1 : 0),
      need_rediscover => ($needRediscover ? 1 : 0),
      data            => $data,
    };
  };

  if ($@) {
    my $dieErr = APC_SNMP_CleanString("$@");
    return APC_SNMP_EncodePayload({ name => $name, ok => 0, error => "Worker exception: $dieErr" });
  }

  return APC_SNMP_EncodePayload($res);
}

sub APC_SNMP_PollDone {
  my ($encoded) = @_;
  my $res = APC_SNMP_DecodePayload($encoded);
  return if (!defined($res) || ref($res) ne 'HASH' || !$res->{name});

  my $name = $res->{name};
  return if (!defined($defs{$name}));
  my $hash = $defs{$name};
  delete($hash->{helper}{RUNNING_PID});

  if (IsDisabled($name)) {
    return;
  }

  if (!$res->{ok}) {
    APC_SNMP_HandlePollError($hash, $res->{error} || 'SNMP poll failed');
    APC_SNMP_SchedulePoll($hash, APC_SNMP_GetInterval($hash));
    return;
  }

  if ($res->{discovered} && ref($res->{profile}) eq 'HASH') {
    $hash->{helper}{profile} = $res->{profile};
  }
  elsif ($res->{need_rediscover}) {
    delete($hash->{helper}{profile});
  }

  $hash->{helper}{last_info_ts} = gettimeofday() if ($res->{got_info});

  APC_SNMP_ApplyPollData($hash, $res->{data}, $res->{discovered});
  APC_SNMP_SchedulePoll($hash, APC_SNMP_GetInterval($hash));
  return;
}

sub APC_SNMP_PollAbort {
  my ($hash, $reason) = @_;
  return if (!defined($hash) || ref($hash) ne 'HASH');
  my $name = $hash->{NAME};
  return if (!defined($defs{$name}));

  delete($hash->{helper}{RUNNING_PID});
  return if (IsDisabled($name));

  my $err = (defined($reason) && $reason ne '') ? "BlockingCall aborted ($reason)" : 'BlockingCall timeout';
  APC_SNMP_HandlePollError($hash, $err);
  APC_SNMP_SchedulePoll($hash, APC_SNMP_GetInterval($hash));
  return;
}

##############################################################################
# Non-Blocking SNMP Write (Diagnostics & Outlet Groups)
##############################################################################

sub APC_SNMP_StartWrite {
  my ($hash, $actionLabel, $oid, $intVal) = @_;
  my $name = $hash->{NAME};

  return "$name: Another SNMP write operation is already running"
    if (defined($hash->{helper}{WRITE_PID}));

  my ($conn, $cfgErr) = APC_SNMP_BuildConnectionConfig($hash, 1);
  return $cfgErr if (defined($cfgErr));

  my %job = (
    name   => $name,
    conn   => $conn,
    action => $actionLabel,
    oid    => $oid,
    value  => int($intVal),
  );

  my $perTry    = ($conn->{timeout} || 2) * (($conn->{retries} || 1) + 1);
  my $bcTimeout = $perTry * 4;
  $bcTimeout    = 15 if ($bcTimeout < 15);
  $bcTimeout    = 45 if ($bcTimeout > 45);

  my $pid = BlockingCall(
    'APC_SNMP_DoWrite',
    APC_SNMP_EncodePayload(\%job),
    'APC_SNMP_WriteDone',
    $bcTimeout,
    'APC_SNMP_WriteAbort',
    $hash
  );

  if (!defined($pid)) {
    return "$name: Failed to launch BlockingCall for SNMP write";
  }

  $hash->{helper}{WRITE_PID} = $pid;
  Log3 $name, 3, "$name: Sending SNMP write command '$actionLabel'";
  return undef;
}

sub APC_SNMP_DoWrite {
  my ($encoded) = @_;
  my $job = APC_SNMP_DecodePayload($encoded);
  if (!defined($job) || ref($job) ne 'HASH' || !defined($job->{name})) {
    return APC_SNMP_EncodePayload({ name => '', ok => 0, error => 'Invalid write payload' });
  }

  my $name   = $job->{name};
  my $action = $job->{action} || 'write';

  my $res = eval {
    my $hasSnmp = eval { require Net::SNMP; 1; };
    if (!$hasSnmp) {
      return {
        name   => $name,
        action => $action,
        ok     => 0,
        error  => 'Perl module Net::SNMP missing (install libnet-snmp-perl)',
      };
    }

    my @sessArgs = APC_SNMP_BuildSessionArgs($job->{conn});
    my ($session, $sessErr) = Net::SNMP->session(@sessArgs);
    if (!defined($session)) {
      return {
        name   => $name,
        action => $action,
        ok     => 0,
        error  => APC_SNMP_CleanString($sessErr || 'SNMP write session failed'),
      };
    }

    my $intType = eval { Net::SNMP::INTEGER() };
    $intType = 0x02 if (!defined($intType));

    my $r = $session->set_request(-varbindlist => [ $job->{oid}, $intType, int($job->{value}) ]);
    my $err = defined($r) ? undef : ($session->error() || 'SNMP SET failed');
    $session->close();

    if (defined($err)) {
      return { name => $name, action => $action, ok => 0, error => APC_SNMP_CleanString($err) };
    }
    return { name => $name, action => $action, ok => 1 };
  };

  if ($@) {
    return APC_SNMP_EncodePayload({
      name   => $name,
      action => $action,
      ok     => 0,
      error  => 'Worker exception: ' . APC_SNMP_CleanString("$@"),
    });
  }

  return APC_SNMP_EncodePayload($res);
}

sub APC_SNMP_WriteDone {
  my ($encoded) = @_;
  my $res = APC_SNMP_DecodePayload($encoded);
  return if (!defined($res) || ref($res) ne 'HASH' || !$res->{name});

  my $name = $res->{name};
  return if (!defined($defs{$name}));
  my $hash = $defs{$name};
  delete($hash->{helper}{WRITE_PID});

  my $action = $res->{action} || 'write';
  readingsBeginUpdate($hash);
  if ($res->{ok}) {
    readingsBulkUpdate($hash, 'last_command', "$action: OK");
    Log3 $name, 3, "$name: SNMP write '$action' succeeded";
  }
  else {
    my $err = $res->{error} || 'SNMP SET failed';
    readingsBulkUpdate($hash, 'last_command', "$action: ERROR ($err)");
    readingsBulkUpdate($hash, 'last_error', $err);
    Log3 $name, 2, "$name: SNMP write '$action' failed: $err";
  }
  readingsEndUpdate($hash, 1);

  # Trigger a quick follow-up poll so state & outlet/test status update promptly
  if ($res->{ok} && !IsDisabled($name) && !defined($hash->{helper}{RUNNING_PID})) {
    APC_SNMP_SchedulePoll($hash, 2);
  }
  return;
}

sub APC_SNMP_WriteAbort {
  my ($hash, $reason) = @_;
  return if (!defined($hash) || ref($hash) ne 'HASH');
  my $name = $hash->{NAME};
  return if (!defined($defs{$name}));

  delete($hash->{helper}{WRITE_PID});
  my $err = (defined($reason) && $reason ne '') ? "SNMP write aborted ($reason)" : 'SNMP write timeout';
  readingsBeginUpdate($hash);
  readingsBulkUpdate($hash, 'last_command', "ERROR ($err)");
  readingsBulkUpdate($hash, 'last_error', $err);
  readingsEndUpdate($hash, 1);
  Log3 $name, 2, "$name: $err";
  return;
}

##############################################################################
# Reading Processing, Power, Energy & Localization
##############################################################################

sub APC_SNMP_HandlePollError {
  my ($hash, $err) = @_;
  my $name  = $hash->{NAME};
  my $fails = ReadingsNum($name, 'poll_errors', 0) + 1;
  my $thr   = int(AttrVal($name, 'offlineThreshold', 2));
  $thr = 1 if ($thr < 1);

  # Preserve all existing measurement and energy readings on error!
  readingsBeginUpdate($hash);
  readingsBulkUpdate($hash, 'poll_errors', $fails);
  readingsBulkUpdate($hash, 'last_error', APC_SNMP_CleanString($err));
  if ($fails >= $thr) {
    readingsBulkUpdate($hash, 'online', 0);
    readingsBulkUpdate($hash, 'state', 'Offline');
  }
  readingsEndUpdate($hash, 1);

  my $logLvl = ($fails == $thr) ? 2 : 4;
  Log3 $name, $logLvl, "$name: SNMP poll failed (#$fails): $err";
  return;
}

sub APC_SNMP_ApplyPollData {
  my ($hash, $data, $wasDiscovery) = @_;
  my $name = $hash->{NAME};
  my $lang = AttrVal($name, 'language', 'en');
  $lang = 'en' if ($lang ne 'de');

  my $sc   = $data->{scalars} || {};
  my $info = $data->{info}    || {};

  my $wasOnline = ReadingsVal($name, 'online', '');
  my $now       = gettimeofday();

  # Static device info
  my $model = (defined($info->{model}) && $info->{model} ne '') ? $info->{model} : ReadingsVal($name, 'model', '');
  my $sku   = (defined($info->{sku})   && $info->{sku}   ne '') ? $info->{sku}   : ReadingsVal($name, 'sku', '');

  # Status & battery enums
  my $statusCode  = defined($sc->{status_code})   ? int($sc->{status_code})   : 1;
  my $batStatCode = defined($sc->{bat_stat_code}) ? int($sc->{bat_stat_code}) : 1;
  my $transCode   = defined($sc->{transfer_code}) ? int($sc->{transfer_code}) : 1;
  my $stCode      = defined($sc->{selftest_code}) ? int($sc->{selftest_code}) : undef;
  my $calCode     = defined($sc->{calib_code})    ? int($sc->{calib_code})    : undef;

  my $statusText  = $APC_SNMP_STATUS_MAP{$lang}{$statusCode}  || "Status $statusCode";
  my $batStatText = $APC_SNMP_BAT_STATUS_MAP{$lang}{$batStatCode} || $APC_SNMP_BAT_STATUS_MAP{$lang}{1};
  my $transText   = $APC_SNMP_TRANSFER_MAP{$lang}{$transCode} || "Reason $transCode";
  my $stText      = defined($stCode)  ? ($APC_SNMP_SELFTEST_MAP{$lang}{$stCode} || $APC_SNMP_BAT_STATUS_MAP{$lang}{1}) : undef;
  my $calText     = defined($calCode) ? ($APC_SNMP_CALIB_MAP{$lang}{$calCode}   || $APC_SNMP_BAT_STATUS_MAP{$lang}{1}) : undef;

  # Cache raw codes for instant language switching via attr language
  $hash->{helper}{last_codes} = {
    status_code   => $statusCode,
    bat_stat_code => $batStatCode,
    transfer_code => $transCode,
    selftest_code => $stCode,
    calib_code    => $calCode,
  };

  my $batPct = defined($sc->{bat_cap}) ? sprintf('%.1f', $sc->{bat_cap}) : undef;
  my ($runMin, $runHm);
  if (defined($sc->{runtime_ticks}) && APC_SNMP_IsNumeric($sc->{runtime_ticks})) {
    $runMin = int(($sc->{runtime_ticks} / 6000) + 0.5);
    $runHm  = APC_SNMP_FormatRuntime($runMin);
  }

  my $timeOnBatSec;
  if (defined($sc->{time_on_bat_ticks}) && APC_SNMP_IsNumeric($sc->{time_on_bat_ticks})) {
    $timeOnBatSec = int(($sc->{time_on_bat_ticks} / 100) + 0.5);
  }

  my $batTemp    = defined($sc->{bat_temp}) ? sprintf('%.1f', $sc->{bat_temp}) : undef;
  my $batVolt    = defined($sc->{bat_volt}) ? sprintf('%.1f', $sc->{bat_volt}) : undef;
  my $batReplace = defined($sc->{bat_replace}) ? ((int($sc->{bat_replace}) == 2) ? 1 : 0) : undef;
  my $inVolt     = defined($sc->{in_volt})  ? sprintf('%.1f', $sc->{in_volt})  : undef;
  my $inFreq     = defined($sc->{in_freq})  ? sprintf('%.1f', $sc->{in_freq})  : undef;
  my $outVolt    = defined($sc->{out_volt}) ? sprintf('%.1f', $sc->{out_volt}) : undef;
  my $outFreq    = defined($sc->{out_freq}) ? sprintf('%.1f', $sc->{out_freq}) : undef;
  my $outAmp     = defined($sc->{out_amp})  ? sprintf('%.1f', $sc->{out_amp})  : undef;
  my $loadPct    = defined($sc->{load_pct}) ? sprintf('%.1f', $sc->{load_pct}) : undef;

  # Rated power & active power calculation
  my ($ratedW, $ratedSrc) = APC_SNMP_ResolveRatedPower($hash, $sku, $model);
  my ($powerW, $powerSrc);
  if (defined($sc->{active_power_w}) && APC_SNMP_IsNumeric($sc->{active_power_w}) && $sc->{active_power_w} > 0) {
    $powerW   = int($sc->{active_power_w} + 0.5);
    $powerSrc = 'direct';
  }
  elsif (defined($sc->{load_pct}) && defined($ratedW) && $ratedW > 0) {
    $powerW   = int(($sc->{load_pct} * $ratedW / 100.0) + 0.5);
    $powerSrc = 'calculated';
  }

  my $apparentVA;
  if (defined($sc->{apparent_power_va}) && APC_SNMP_IsNumeric($sc->{apparent_power_va}) && $sc->{apparent_power_va} > 0) {
    $apparentVA = int($sc->{apparent_power_va} + 0.5);
  }

  # Energy counter (hardware .4.3.6.0 or trapezoidal integration fallback)
  my $hwEnergyKwh;
  if (defined($sc->{energy_100}) && APC_SNMP_IsNumeric($sc->{energy_100}) && $sc->{energy_100} >= 0) {
    $hwEnergyKwh = $sc->{energy_100} / 100.0;
  }
  my $energyRes = APC_SNMP_UpdateEnergy($hash, $hwEnergyKwh, $powerW, $now);

  readingsBeginUpdate($hash);
  readingsBulkUpdate($hash, 'online', 1);
  readingsBulkUpdate($hash, 'poll_errors', 0);
  readingsBulkUpdate($hash, 'last_error', 'none');
  readingsBulkUpdate($hash, 'status_code', $statusCode);
  readingsBulkUpdate($hash, 'status_text', $statusText);
  readingsBulkUpdate($hash, 'battery_status', $batStatText);
  readingsBulkUpdate($hash, 'battery_pct', $batPct)                 if (defined($batPct));
  readingsBulkUpdate($hash, 'runtime_min', $runMin)                 if (defined($runMin));
  readingsBulkUpdate($hash, 'runtime_hm', $runHm)                   if (defined($runHm));
  readingsBulkUpdate($hash, 'time_on_battery_sec', $timeOnBatSec)   if (defined($timeOnBatSec));
  readingsBulkUpdate($hash, 'battery_temp_c', $batTemp)             if (defined($batTemp));
  readingsBulkUpdate($hash, 'battery_volt', $batVolt)               if (defined($batVolt));
  readingsBulkUpdate($hash, 'battery_replace', $batReplace)         if (defined($batReplace));
  readingsBulkUpdate($hash, 'battery_packs', int($sc->{bat_packs}))         if (defined($sc->{bat_packs}) && APC_SNMP_IsNumeric($sc->{bat_packs}));
  readingsBulkUpdate($hash, 'battery_bad_packs', int($sc->{bat_bad_packs})) if (defined($sc->{bat_bad_packs}) && APC_SNMP_IsNumeric($sc->{bat_bad_packs}));

  readingsBulkUpdate($hash, 'load_pct', $loadPct)             if (defined($loadPct));
  readingsBulkUpdate($hash, 'rated_power_w', $ratedW)         if (defined($ratedW));
  readingsBulkUpdate($hash, 'rated_power_source', $ratedSrc)  if (defined($ratedSrc));
  readingsBulkUpdate($hash, 'power_w', $powerW)               if (defined($powerW));
  readingsBulkUpdate($hash, 'power_source', $powerSrc)        if (defined($powerSrc));
  readingsBulkUpdate($hash, 'apparent_power_va', $apparentVA) if (defined($apparentVA));

  if (defined($energyRes)) {
    readingsBulkUpdate($hash, 'energy_source', $energyRes->{source});
    readingsBulkUpdate($hash, 'energy_kwh', $energyRes->{total_fmt});
    readingsBulkUpdate($hash, 'energy_day_tag', $energyRes->{day_tag});
    readingsBulkUpdate($hash, 'energy_day_base', $energyRes->{day_base_fmt});
    readingsBulkUpdate($hash, 'energy_day_kwh', $energyRes->{day_kwh_fmt});
    readingsBulkUpdate($hash, 'energy_month_tag', $energyRes->{month_tag});
    readingsBulkUpdate($hash, 'energy_month_base', $energyRes->{month_base_fmt});
    readingsBulkUpdate($hash, 'energy_month_kwh', $energyRes->{month_kwh_fmt});
    readingsBulkUpdate($hash, 'energy_year_tag', $energyRes->{year_tag});
    readingsBulkUpdate($hash, 'energy_year_base', $energyRes->{year_base_fmt});
    readingsBulkUpdate($hash, 'energy_year_kwh', $energyRes->{year_kwh_fmt});
  }

  readingsBulkUpdate($hash, 'input_volt', $inVolt)    if (defined($inVolt));
  readingsBulkUpdate($hash, 'input_freq_hz', $inFreq) if (defined($inFreq));
  readingsBulkUpdate($hash, 'output_volt', $outVolt)  if (defined($outVolt));
  readingsBulkUpdate($hash, 'output_freq_hz', $outFreq) if (defined($outFreq));
  readingsBulkUpdate($hash, 'output_amp', $outAmp)    if (defined($outAmp));
  readingsBulkUpdate($hash, 'transfer_reason', $transText);
  readingsBulkUpdate($hash, 'selftest_result', $stText) if (defined($stText));
  if (defined($sc->{selftest_date}) && $sc->{selftest_date} ne '') {
    my $isoSt = APC_SNMP_UsDateToIso($sc->{selftest_date});
    readingsBulkUpdate($hash, 'selftest_date', $isoSt) if ($isoSt ne '');
  }
  readingsBulkUpdate($hash, 'calibration_result', $calText) if (defined($calText));

  # Static info readings
  readingsBulkUpdate($hash, 'model', $info->{model})                 if (defined($info->{model}) && $info->{model} ne '');
  readingsBulkUpdate($hash, 'ups_name', $info->{ups_name})           if (defined($info->{ups_name}) && $info->{ups_name} ne '');
  readingsBulkUpdate($hash, 'sku', $info->{sku})                     if (defined($info->{sku}) && $info->{sku} ne '');
  readingsBulkUpdate($hash, 'firmware', $info->{firmware})           if (defined($info->{firmware}) && $info->{firmware} ne '');
  readingsBulkUpdate($hash, 'serial_number', $info->{serial_number}) if (defined($info->{serial_number}) && $info->{serial_number} ne '');
  if (defined($info->{manufacture_date}) && $info->{manufacture_date} ne '') {
    readingsBulkUpdate($hash, 'manufacture_date', APC_SNMP_UsDateToIso($info->{manufacture_date}));
  }
  readingsBulkUpdate($hash, 'battery_model', $info->{battery_model}) if (defined($info->{battery_model}) && $info->{battery_model} ne '');
  if (defined($info->{battery_last_replace}) && $info->{battery_last_replace} ne '') {
    readingsBulkUpdate($hash, 'battery_last_replace', APC_SNMP_UsDateToIso($info->{battery_last_replace}));
  }
  if (defined($info->{battery_rec_replace}) && $info->{battery_rec_replace} ne '') {
    readingsBulkUpdate($hash, 'battery_rec_replace', APC_SNMP_UsDateToIso($info->{battery_rec_replace}));
  }

  # 3-phase readings (only populated when UPS reports > 1 phase)
  for my $ph (@{ $data->{in_ph} || [] }) {
    my $n = $ph->{phase};
    readingsBulkUpdate($hash, "input_l${n}_volt", sprintf('%.1f', $ph->{volt})) if (defined($ph->{volt}));
    readingsBulkUpdate($hash, "input_l${n}_amp",  sprintf('%.1f', $ph->{amp}))  if (defined($ph->{amp}));
  }
  for my $ph (@{ $data->{out_ph} || [] }) {
    my $n = $ph->{phase};
    readingsBulkUpdate($hash, "output_l${n}_volt",     sprintf('%.1f', $ph->{volt}))     if (defined($ph->{volt}));
    readingsBulkUpdate($hash, "output_l${n}_amp",      sprintf('%.1f', $ph->{amp}))      if (defined($ph->{amp}));
    readingsBulkUpdate($hash, "output_l${n}_va",       int($ph->{va} + 0.5))             if (defined($ph->{va}));
    readingsBulkUpdate($hash, "output_l${n}_load_pct", sprintf('%.1f', $ph->{load_pct})) if (defined($ph->{load_pct}));
  }

  # Switchable outlet group readings
  for my $og (@{ $data->{outlets} || [] }) {
    my $idx = $og->{idx};
    readingsBulkUpdate($hash, "outlet_group_${idx}_name", $og->{name}) if (defined($og->{name}) && $og->{name} ne '');
    if (defined($og->{state})) {
      my $st = APC_SNMP_NormalizeOutletState($og->{state});
      readingsBulkUpdate($hash, "outlet_group_${idx}_state", $st);
    }
  }

  # Environmental probes (UIO AP9631/AP9641 or legacy IEM AP9619)
  for my $env (@{ $data->{env} || [] }) {
    my $prefix;
    if ($env->{type} eq 'uio') {
      my $slug = $env->{idx};
      $slug =~ s/\./_/g;
      $prefix = "env_sensor_${slug}";
      my $st = (defined($env->{status}) && APC_SNMP_IsNumeric($env->{status}) && int($env->{status}) == 2)
        ? 'connected' : 'comms_lost';
      readingsBulkUpdate($hash, "${prefix}_status", $st);
    }
    else {
      $prefix = "env_probe_$env->{idx}";
      my $st = (defined($env->{status}) && APC_SNMP_IsNumeric($env->{status}) && int($env->{status}) == 2)
        ? 'connected' : 'disconnected';
      readingsBulkUpdate($hash, "${prefix}_status", $st);
    }
    readingsBulkUpdate($hash, "${prefix}_name", $env->{name}) if (defined($env->{name}) && $env->{name} ne '');
    readingsBulkUpdate($hash, "${prefix}_temp_c", sprintf('%.1f', $env->{temp_c})) if (defined($env->{temp_c}));
    readingsBulkUpdate($hash, "${prefix}_humidity", int($env->{humidity} + 0.5))   if (defined($env->{humidity}));
  }

  my $stateStr = APC_SNMP_FormatState($lang, $statusText, $batPct, $powerW, $runHm, $batReplace);
  readingsBulkUpdate($hash, 'state', $stateStr);
  readingsEndUpdate($hash, 1);

  if ($wasOnline eq '0') {
    Log3 $name, 3, "$name: UPS is back online ($stateStr)";
  }
  elsif ($wasDiscovery) {
    Log3 $name, 3, "$name: Discovery completed (" . APC_SNMP_DiscoverySummary($hash->{helper}{profile}) . ')';
  }
  return;
}

sub APC_SNMP_UpdateEnergy {
  my ($hash, $hwEnergyKwh, $powerW, $now) = @_;
  my $name = $hash->{NAME};

  my $source;
  my $eNum;

  if (defined($hwEnergyKwh)) {
    $source = 'hardware';
    $eNum   = $hwEnergyKwh + 0.0;
    delete($hash->{helper}{energy_int_ts});
    delete($hash->{helper}{energy_int_w});
  }
  elsif (AttrVal($name, 'energyFallback', 1) && defined($powerW)) {
    $source = 'integrated';
    my $prevTotal = ReadingsNum($name, 'energy_kwh', 0);
    $prevTotal = 0 if ($prevTotal < 0 || ReadingsVal($name, 'energy_source', '') eq 'hardware');

    my $prevTs = $hash->{helper}{energy_int_ts};
    my $prevW  = $hash->{helper}{energy_int_w};
    my $maxDt  = APC_SNMP_GetInterval($hash) * 5;
    $maxDt = 300 if ($maxDt < 300);

    my $deltaKwh = 0.0;
    if (defined($prevTs) && defined($prevW)) {
      my $dt = $now - $prevTs;
      if ($dt > 0 && $dt <= $maxDt) {
        $deltaKwh = (($prevW + $powerW) / 2.0) * ($dt / 3600000.0);
      }
    }

    $hash->{helper}{energy_int_ts} = $now;
    $hash->{helper}{energy_int_w}  = $powerW;
    $eNum = $prevTotal + $deltaKwh;
  }
  else {
    return undef;
  }

  my @lt       = localtime(int($now));
  my $dayTag   = sprintf('%04d-%02d-%02d', $lt[5] + 1900, $lt[4] + 1, $lt[3]);
  my $monthTag = sprintf('%04d-%02d',      $lt[5] + 1900, $lt[4] + 1);
  my $yearTag  = sprintf('%04d',           $lt[5] + 1900);

  my $prevEnergy = ReadingsNum($name, 'energy_kwh', -1);
  my $prevSource = ReadingsVal($name, 'energy_source', '');
  my $sameSource = ($prevSource eq '' || $prevSource eq $source) ? 1 : 0;
  my $lastEts    = $hash->{helper}{last_energy_ts};
  my $maxRollGap = APC_SNMP_GetInterval($hash) * 5;
  $maxRollGap    = 300 if ($maxRollGap < 300);
  my $isAdjacent = (defined($lastEts) && ($now - $lastEts) >= 0 && ($now - $lastEts) <= $maxRollGap) ? 1 : 0;
  $hash->{helper}{last_energy_ts} = $now;

  my $anchorFn = sub {
    my ($tagReading, $baseReading, $targetTag) = @_;
    my $curTag = ReadingsVal($name, $tagReading, '');
    my $base   = ReadingsNum($name, $baseReading, -1);

    if (!$sameSource || $base < 0 || $eNum < $base) {
      return ($targetTag, $eNum);
    }
    if ($curTag ne $targetTag) {
      # Drift-free midnight/month/year rollover: anchor to previous reading if adjacent & monotonic
      if ($curTag ne '' && $isAdjacent && $prevEnergy >= $base && $prevEnergy <= $eNum) {
        return ($targetTag, $prevEnergy);
      }
      return ($targetTag, $eNum);
    }
    return ($curTag, $base);
  };

  my ($curDayTag, $dayBase) = $anchorFn->('energy_day_tag',   'energy_day_base',   $dayTag);
  my ($curMonTag, $monBase) = $anchorFn->('energy_month_tag', 'energy_month_base', $monthTag);
  my ($curYrTag,  $yrBase)  = $anchorFn->('energy_year_tag',  'energy_year_base',  $yearTag);

  my $dayDiff = $eNum - $dayBase;   $dayDiff = 0 if ($dayDiff < 0);
  my $monDiff = $eNum - $monBase;   $monDiff = 0 if ($monDiff < 0);
  my $yrDiff  = $eNum - $yrBase;    $yrDiff  = 0 if ($yrDiff  < 0);

  my $totalFmt = ($source eq 'hardware') ? sprintf('%.2f', $eNum) : sprintf('%.6f', $eNum);

  return {
    source         => $source,
    total_fmt      => $totalFmt,
    day_tag        => $curDayTag,
    day_base_fmt   => sprintf('%.6f', $dayBase),
    day_kwh_fmt    => sprintf('%.2f', $dayDiff),
    month_tag      => $curMonTag,
    month_base_fmt => sprintf('%.6f', $monBase),
    month_kwh_fmt  => sprintf('%.2f', $monDiff),
    year_tag       => $curYrTag,
    year_base_fmt  => sprintf('%.6f', $yrBase),
    year_kwh_fmt   => sprintf('%.2f', $yrDiff),
  };
}

sub APC_SNMP_ResetEnergy {
  my ($hash, $scope) = @_;
  my $name   = $hash->{NAME};
  my $source = ReadingsVal($name, 'energy_source', 'hardware');
  my $eNum   = ReadingsNum($name, 'energy_kwh', 0);
  my @lt     = localtime(int(gettimeofday()));
  my $dayTag   = sprintf('%04d-%02d-%02d', $lt[5] + 1900, $lt[4] + 1, $lt[3]);
  my $monthTag = sprintf('%04d-%02d',      $lt[5] + 1900, $lt[4] + 1);
  my $yearTag  = sprintf('%04d',           $lt[5] + 1900);

  readingsBeginUpdate($hash);
  if ($scope eq 'all' && $source eq 'integrated') {
    $eNum = 0;
    readingsBulkUpdate($hash, 'energy_kwh', '0.000000');
  }
  if ($scope eq 'day' || $scope eq 'all') {
    readingsBulkUpdate($hash, 'energy_day_tag',  $dayTag);
    readingsBulkUpdate($hash, 'energy_day_base', sprintf('%.6f', $eNum));
    readingsBulkUpdate($hash, 'energy_day_kwh',  '0.00');
  }
  if ($scope eq 'month' || $scope eq 'all') {
    readingsBulkUpdate($hash, 'energy_month_tag',  $monthTag);
    readingsBulkUpdate($hash, 'energy_month_base', sprintf('%.6f', $eNum));
    readingsBulkUpdate($hash, 'energy_month_kwh',  '0.00');
  }
  if ($scope eq 'year' || $scope eq 'all') {
    readingsBulkUpdate($hash, 'energy_year_tag',  $yearTag);
    readingsBulkUpdate($hash, 'energy_year_base', sprintf('%.6f', $eNum));
    readingsBulkUpdate($hash, 'energy_year_kwh',  '0.00');
  }
  readingsEndUpdate($hash, 1);
  Log3 $name, 3, "$name: Reset energy anchor ($scope)";
  return;
}

sub APC_SNMP_ResolveRatedPower {
  my ($hash, $sku, $model, $ignoreAttr) = @_;
  my $name = $hash->{NAME};

  if (!$ignoreAttr) {
    my $attrW = AttrVal($name, 'ratedPowerW', undef);
    if (defined($attrW) && $attrW =~ /^\d+$/ && $attrW > 0) {
      return (int($attrW), 'attribute');
    }
  }

  for my $candidate ($sku, $model) {
    next if (!defined($candidate) || $candidate eq '');
    for my $row (@APC_SNMP_RATED_POWER_TABLE) {
      if ($candidate =~ $row->[0]) {
        return ($row->[1], 'table');
      }
    }
  }

  # Fallback heuristic from VA / kVA number in SKU or model name (PF ~ 0.7)
  for my $candidate ($sku, $model) {
    next if (!defined($candidate) || $candidate eq '');
    if ($candidate =~ /(\d+(?:\.\d+)?)\s*kVA\b/i) {
      my $w = int(($1 * 1000 * 0.7) + 0.5);
      return ($w, 'estimate') if ($w > 0);
    }
    if ($candidate =~ /\b(\d{3,5})\s*VA\b/i) {
      my $w = int(($1 * 0.7) + 0.5);
      return ($w, 'estimate') if ($w > 0);
    }
  }

  return (undef, undef);
}

sub APC_SNMP_ApplyRatedPowerChange {
  my ($hash, $overrideW) = @_;
  my $name  = $hash->{NAME};
  my $sku   = ReadingsVal($name, 'sku', '');
  my $model = ReadingsVal($name, 'model', '');

  my ($ratedW, $ratedSrc);
  if (defined($overrideW) && $overrideW > 0) {
    ($ratedW, $ratedSrc) = ($overrideW, 'attribute');
  }
  else {
    ($ratedW, $ratedSrc) = APC_SNMP_ResolveRatedPower($hash, $sku, $model, 1);
  }

  return if (!defined($ratedW));
  readingsBeginUpdate($hash);
  readingsBulkUpdate($hash, 'rated_power_w', $ratedW);
  readingsBulkUpdate($hash, 'rated_power_source', $ratedSrc) if (defined($ratedSrc));
  if (ReadingsVal($name, 'power_source', '') eq 'calculated') {
    my $loadPct = ReadingsNum($name, 'load_pct', -1);
    if ($loadPct >= 0) {
      my $newW = int(($loadPct * $ratedW / 100.0) + 0.5);
      readingsBulkUpdate($hash, 'power_w', $newW);
      if (ReadingsVal($name, 'online', '0') eq '1') {
        my $lang = AttrVal($name, 'language', 'en');
        $lang = 'en' if ($lang ne 'de');
        my $st = APC_SNMP_FormatState(
          $lang,
          ReadingsVal($name, 'status_text', ''),
          ReadingsVal($name, 'battery_pct', undef),
          $newW,
          ReadingsVal($name, 'runtime_hm', undef),
          ReadingsVal($name, 'battery_replace', 0)
        );
        readingsBulkUpdate($hash, 'state', $st);
      }
    }
  }
  readingsEndUpdate($hash, 1);
  return;
}

sub APC_SNMP_RefreshLanguage {
  my ($hash, $lang) = @_;
  my $name = $hash->{NAME};
  $lang = 'en' if (!defined($lang) || $lang ne 'de');

  my $codes = $hash->{helper}{last_codes};
  return if (!defined($codes) || ref($codes) ne 'HASH');
  return if (IsDisabled($name));

  my $statusText  = $APC_SNMP_STATUS_MAP{$lang}{$codes->{status_code}}      || "Status $codes->{status_code}";
  my $batStatText = $APC_SNMP_BAT_STATUS_MAP{$lang}{$codes->{bat_stat_code}} || $APC_SNMP_BAT_STATUS_MAP{$lang}{1};
  my $transText   = $APC_SNMP_TRANSFER_MAP{$lang}{$codes->{transfer_code}}  || "Reason $codes->{transfer_code}";

  readingsBeginUpdate($hash);
  readingsBulkUpdate($hash, 'status_text', $statusText);
  readingsBulkUpdate($hash, 'battery_status', $batStatText);
  readingsBulkUpdate($hash, 'transfer_reason', $transText);
  if (defined($codes->{selftest_code})) {
    my $stText = $APC_SNMP_SELFTEST_MAP{$lang}{$codes->{selftest_code}} || $APC_SNMP_BAT_STATUS_MAP{$lang}{1};
    readingsBulkUpdate($hash, 'selftest_result', $stText);
  }
  if (defined($codes->{calib_code})) {
    my $calText = $APC_SNMP_CALIB_MAP{$lang}{$codes->{calib_code}} || $APC_SNMP_BAT_STATUS_MAP{$lang}{1};
    readingsBulkUpdate($hash, 'calibration_result', $calText);
  }
  if (ReadingsVal($name, 'online', '0') eq '1') {
    my $batPct = ReadingsVal($name, 'battery_pct', undef);
    my $powerW = ReadingsVal($name, 'power_w', undef);
    my $runHm  = ReadingsVal($name, 'runtime_hm', undef);
    my $batRep = ReadingsVal($name, 'battery_replace', 0);
    my $stStr  = APC_SNMP_FormatState($lang, $statusText, $batPct, $powerW, $runHm, $batRep);
    readingsBulkUpdate($hash, 'state', $stStr);
  }
  readingsEndUpdate($hash, 1);
  return;
}

##############################################################################
# Formatting & Normalization Helpers
##############################################################################

sub APC_SNMP_FormatRuntime {
  my ($runMin) = @_;
  $runMin = 0 if (!defined($runMin) || $runMin < 0);
  my $h = int($runMin / 60);
  my $m = $runMin % 60;
  return ($h > 0) ? sprintf('%dh %02dm', $h, $m) : sprintf('%dm', $m);
}

sub APC_SNMP_FormatState {
  my ($lang, $statusText, $batPct, $powerW, $runHm, $batReplace) = @_;
  my @parts = ($statusText);
  push(@parts, "$batPct %") if (defined($batPct) && $batPct ne '');

  my $loadStr = '';
  if (defined($powerW) && $powerW ne '') {
    $loadStr = "$powerW W";
    $loadStr .= " ($runHm)" if (defined($runHm) && $runHm ne '');
  }
  elsif (defined($runHm) && $runHm ne '') {
    $loadStr = "($runHm)";
  }
  push(@parts, $loadStr) if ($loadStr ne '');

  my $summary = join(' · ', @parts);
  if (defined($batReplace) && int($batReplace) == 1) {
    my $prefix = ($lang eq 'de') ? '[Batterie tauschen] ' : '[Replace Battery] ';
    $summary = $prefix . $summary;
  }
  return $summary;
}

sub APC_SNMP_NormalizeOutletState {
  my ($raw) = @_;
  return 'unknown' if (!defined($raw));
  if ($raw =~ /^\d+$/) {
    return 'on'  if (int($raw) == 1);
    return 'off' if (int($raw) == 2);
    return 'unknown';
  }
  return 'on'  if ($raw =~ /\bon\b/i);
  return 'off' if ($raw =~ /\boff\b/i);
  return 'unknown';
}

sub APC_SNMP_UsDateToIso {
  my ($s) = @_;
  return '' if (!defined($s));
  $s =~ s/^\s+|\s+$//g;
  if ($s =~ /^(\d{2})\/(\d{2})\/(\d{4})$/) {
    return "$3-$1-$2";
  }
  if ($s =~ /^(\d{2})\/(\d{2})\/(\d{2})$/) {
    my $yy = int($3);
    my $yyyy = ($yy >= 70) ? (1900 + $yy) : (2000 + $yy);
    return sprintf('%04d-%s-%s', $yyyy, $1, $2);
  }
  return $s;
}

sub APC_SNMP_CmpOidSuffix {
  my ($a, $b) = @_;
  my @pa = split(/\./, $a);
  my @pb = split(/\./, $b);
  my $n  = (@pa < @pb) ? scalar(@pa) : scalar(@pb);
  for (my $i = 0; $i < $n; $i++) {
    my $cmp = ($pa[$i] <=> $pb[$i]);
    return $cmp if ($cmp != 0);
  }
  return (scalar(@pa) <=> scalar(@pb));
}

sub APC_SNMP_CleanString {
  my ($v) = @_;
  return '' if (!defined($v));
  $v =~ s/[\r\n\t]+/ /g;
  $v =~ s/^\s+|\s+$//g;
  return $v;
}

sub APC_SNMP_DiscoverySummary {
  my ($profile) = @_;
  return 'not discovered' if (!defined($profile) || ref($profile) ne 'HASH');
  my @f = ();
  push(@f, $profile->{has_hp} ? 'HighPrec' : 'Standard');
  push(@f, $profile->{has_energy} ? 'HW-Energy' : 'No-HW-Energy');
  my $inP  = scalar(@{ $profile->{in_phases}  || [] });
  my $outP = scalar(@{ $profile->{out_phases} || [] });
  push(@f, "Phases:${inP}in/${outP}out") if ($inP > 1 || $outP > 1);
  my $og = scalar(@{ $profile->{outlets} || [] });
  push(@f, "Outlets:$og") if ($og > 0);
  my $envN = scalar(@{ $profile->{env_sensors} || [] });
  push(@f, "Env:$profile->{env_type}($envN)") if ($envN > 0);
  return join(', ', @f);
}

sub APC_SNMP_FormatCapabilities {
  my ($hash) = @_;
  my $p = $hash->{helper}{profile};
  return "No discovery profile cached yet. Wait for the first poll or run 'get $hash->{NAME} rediscover'."
    if (!defined($p) || ref($p) ne 'HASH');

  my @lines = (
    "APC_SNMP Discovered Capabilities ($hash->{NAME})",
    '----------------------------------------------',
    'Summary        : ' . APC_SNMP_DiscoverySummary($p),
    'Hardware Energy: ' . ($p->{has_energy} ? 'supported (.4.3.6.0)' : 'not supported (fallback integration)'),
  );

  my @pairInfo = ();
  for my $k (sort keys %{ $p->{pairs} || {} }) {
    push(@pairInfo, "$k=$p->{pairs}{$k}{mode}");
  }
  push(@lines, 'Metrics        : ' . (@pairInfo ? join(', ', @pairInfo) : 'none'));

  my @coreInfo = sort keys %{ $p->{core} || {} };
  push(@lines, 'Core OIDs      : ' . (@coreInfo ? join(', ', @coreInfo) : 'none'));

  my $inP  = scalar(@{ $p->{in_phases}  || [] });
  my $outP = scalar(@{ $p->{out_phases} || [] });
  push(@lines, 'Multi-Phase    : ' . (($inP > 1 || $outP > 1) ? "${inP} input / ${outP} output phases" : 'single-phase'));

  my $og = $p->{outlets} || [];
  push(@lines, 'Outlet Groups  : ' . (@$og ? join(', ', @$og) : 'none'));

  my $env = $p->{env_sensors} || [];
  push(@lines, 'Env Sensors    : ' . (@$env ? "$p->{env_type} (" . join(', ', @$env) . ')' : 'none'));

  return join("\n", @lines);
}

sub APC_SNMP_FormatStatusReport {
  my ($hash) = @_;
  my $name = $hash->{NAME};
  my $ver  = AttrVal($name, 'snmpVersion', '1');
  my $port = AttrVal($name, 'snmpPort', 161);
  my $int  = APC_SNMP_GetInterval($hash);

  my $credStatus;
  if ($ver eq '3') {
    my $u  = AttrVal($name, 'snmpUsername', '') ne '' ? 'set' : 'MISSING';
    my $ap = defined(APC_SNMP_GetSecret($name, 'authPassword')) ? 'configured' : 'not set';
    my $pp = defined(APC_SNMP_GetSecret($name, 'privPassword')) ? 'configured' : 'not set';
    $credStatus = "SNMPv3 user=$u, sec=" . AttrVal($name, 'snmpSecurityLevel', 'authPriv') . ", authPass=$ap, privPass=$pp";
  }
  else {
    my $rc = defined(APC_SNMP_GetSecret($name, 'community'))      ? 'configured' : 'default (public)';
    my $wc = defined(APC_SNMP_GetSecret($name, 'writeCommunity')) ? 'configured' : 'not set';
    $credStatus = "readCommunity=$rc, writeCommunity=$wc";
  }

  my @lines = (
    "APC_SNMP Status ($name, v$APC_SNMP_VERSION)",
    '----------------------------------------------',
    "Host / SNMP    : $hash->{HOST}:$port (SNMPv$ver, interval ${int}s)",
    "Credentials    : $credStatus",
    'Write Commands : ' . (AttrVal($name, 'enableWrite', 0) ? 'enabled' : 'disabled'),
    'State          : ' . ReadingsVal($name, 'state', 'unknown'),
    'Online / Errors: ' . ReadingsVal($name, 'online', '?') . ' / ' . ReadingsVal($name, 'poll_errors', 0)
                        . ' (last_error: ' . ReadingsVal($name, 'last_error', 'none') . ')',
    'Model / SKU    : ' . ReadingsVal($name, 'model', '-') . ' / ' . ReadingsVal($name, 'sku', '-'),
    'Firmware       : ' . ReadingsVal($name, 'firmware', '-'),
    'Battery        : ' . ReadingsVal($name, 'battery_pct', '-') . ' %, '
                        . ReadingsVal($name, 'runtime_hm', '-') . ', '
                        . ReadingsVal($name, 'battery_temp_c', '-') . ' C, '
                        . ReadingsVal($name, 'battery_volt', '-') . ' V',
    'Load / Power   : ' . ReadingsVal($name, 'load_pct', '-') . ' %, '
                        . ReadingsVal($name, 'power_w', '-') . ' W (source: '
                        . ReadingsVal($name, 'power_source', '-') . ', rated: '
                        . ReadingsVal($name, 'rated_power_w', '-') . ' W)',
    'Energy         : ' . ReadingsVal($name, 'energy_kwh', '-') . ' kWh (day: '
                        . ReadingsVal($name, 'energy_day_kwh', '-') . ', month: '
                        . ReadingsVal($name, 'energy_month_kwh', '-') . ', year: '
                        . ReadingsVal($name, 'energy_year_kwh', '-') . ', source: '
                        . ReadingsVal($name, 'energy_source', '-') . ')',
    'Capabilities   : ' . APC_SNMP_DiscoverySummary($hash->{helper}{profile}),
  );

  return join("\n", @lines);
}

1;

=pod
=item device
=item summary Monitor and control APC UPS devices via PowerNet-MIB / SNMP
=item summary_DE APC-USV-Geraete ueber PowerNet-MIB / SNMP ueberwachen und steuern

=begin html

<a id="APC_SNMP"></a>
<h3>APC_SNMP</h3>
<ul>
  <p>
    Native, 100% non-blocking FHEM device module for APC / Schneider Electric
    Uninterruptible Power Supplies (UPS) equipped with a Network Management Card
    (NMC1 / NMC2 / NMC3, e.g. AP9617, AP9619, AP9630, AP9631, AP9640, AP9641)
    using the APC PowerNet-MIB over SNMPv1, SNMPv2c, or SNMPv3.
  </p>
  <p>
    <b>Prerequisites:</b> Install Perl module <code>Net::SNMP</code> (on Debian/Ubuntu:
    <code>sudo apt install libnet-snmp-perl</code>). For encrypted SNMPv3
    (<code>authPriv</code> / <code>authNoPriv</code>), additionally install
    <code>libcrypt-des-perl</code>, <code>libcrypt-rijndael-perl</code>, and
    <code>libdigest-hmac-perl</code>.
  </p>

  <a id="APC_SNMP-define"></a>
  <h4>Define</h4>
  <ul>
    <code>define &lt;name&gt; APC_SNMP &lt;host&gt; [interval]</code>
    <p>
      Defines an APC UPS device polled via SNMP.
    </p>
    <ul>
      <li><code>&lt;host&gt;</code>: IPv4 address, IPv6 address, or hostname of the APC Network Management Card.</li>
      <li><code>[interval]</code>: Optional polling interval in seconds (default: <code>30</code>, minimum: <code>10</code>). Overridden by attribute <code>pollInterval</code> if set.</li>
    </ul>
    <p>Examples:</p>
    <pre>define UPS_Rack APC_SNMP 192.168.1.50
define UPS_Rack APC_SNMP 192.168.1.50 60</pre>
  </ul>

  <a id="APC_SNMP-set"></a>
  <h4>Set</h4>
  <ul>
    <li><code>update</code>: Trigger an immediate non-blocking SNMP poll.</li>
    <li><code>snmpCommunity &lt;community&gt;</code>: Store SNMPv1/v2c read community securely in FHEM's keystore (never written to <code>fhem.cfg</code> or logs). Default when unset: <code>public</code>.</li>
    <li><code>snmpWriteCommunity &lt;community&gt;</code>: Store SNMPv1/v2c write community securely in FHEM's keystore (required for write commands on SNMPv1/v2c).</li>
    <li><code>snmpAuthPassword &lt;password&gt;</code>: Store SNMPv3 authentication password securely in FHEM's keystore.</li>
    <li><code>snmpPrivPassword &lt;password&gt;</code>: Store SNMPv3 privacy/encryption password securely in FHEM's keystore.</li>
    <li><code>clearCredentials [all|community|writeCommunity|authPassword|privPassword]</code>: Remove stored SNMP credentials from FHEM's keystore.</li>
    <li><code>resetEnergy [day|month|year|all]</code>: Reset daily, monthly, yearly, or all energy anchors.</li>
    <li><code>selfTest</code> <i>(requires <code>attr enableWrite 1</code>)</i>: Start a UPS diagnostic self-test (<code>upsAdvTestDiagnostics</code>).</li>
    <li><code>runtimeCalibration &lt;start|cancel&gt;</code> <i>(requires <code>attr enableWrite 1</code>)</i>: Start or cancel a UPS battery runtime calibration (<code>upsAdvTestRuntimeCalibration</code>).</li>
    <li><code>outletGroup &lt;index&gt; &lt;on|off|reboot|delayedOn|delayedOff|cancel&gt;</code> <i>(requires <code>attr enableWrite 1</code>)</i>: Control a switchable outlet group discovered on the UPS (<code>upsOutletGroupControlCommand</code>).</li>
  </ul>

  <a id="APC_SNMP-get"></a>
  <h4>Get</h4>
  <ul>
    <li><code>status</code>: Display a compact summary of connection, credentials state (without plaintext), live power/energy metrics, and discovered capabilities.</li>
    <li><code>rediscover</code>: Clear the cached OID capability profile and trigger a fresh adaptive discovery poll.</li>
    <li><code>capabilities</code>: Display all auto-discovered OIDs and hardware features (High-Precision vs. Standard, hardware energy counter, multi-phase, outlet groups, environmental sensors).</li>
  </ul>

  <a id="APC_SNMP-attr"></a>
  <h4>Attributes</h4>
  <ul>
    <li><code>disable &lt;0|1&gt;</code>: Disable polling, cancel timers, and abort running background calls.</li>
    <li><code>pollInterval &lt;seconds&gt;</code>: Polling interval in seconds (minimum <code>10</code>); overrides optional <code>[interval]</code> in <code>DEF</code>.</li>
    <li><code>snmpVersion &lt;1|2c|3&gt;</code>: SNMP protocol version (default: <code>1</code>).</li>
    <li><code>snmpPort &lt;port&gt;</code>: UDP SNMP port (default: <code>161</code>).</li>
    <li><code>snmpTimeout &lt;seconds&gt;</code>: SNMP request timeout per try, <code>1..30</code> (default: <code>2</code>).</li>
    <li><code>snmpRetries &lt;count&gt;</code>: SNMP retries per request, <code>0..5</code> (default: <code>1</code>).</li>
    <li><code>snmpSecurityLevel &lt;noAuthNoPriv|authNoPriv|authPriv&gt;</code>: SNMPv3 security level (default: <code>authPriv</code>).</li>
    <li><code>snmpAuthProtocol &lt;md5|sha|sha1|sha224|sha256|sha384|sha512&gt;</code>: SNMPv3 auth hash algorithm (default: <code>sha</code>).</li>
    <li><code>snmpPrivProtocol &lt;des|aes|aes128|3des&gt;</code>: SNMPv3 encryption cipher (default: <code>aes</code>).</li>
    <li><code>snmpUsername &lt;name&gt;</code>: SNMPv3 security username.</li>
    <li><code>ratedPowerW &lt;watts&gt;</code>: Manual override for UPS rated active output power in Watts (used when <code>upsAdvOutputActivePower</code> returns <code>0</code> or is unavailable).</li>
    <li><code>offlineThreshold &lt;count&gt;</code>: Consecutive failed polls before setting <code>online = 0</code> and <code>state = Offline</code> (default: <code>2</code>). Existing counters and readings are always preserved.</li>
    <li><code>language &lt;en|de&gt;</code>: Language for human-readable status texts and <code>state</code> (default: <code>en</code>).</li>
    <li><code>enableWrite &lt;0|1&gt;</code>: Explicitly unlock SNMP write commands (<code>selfTest</code>, <code>runtimeCalibration</code>, <code>outletGroup</code>; default: <code>0</code>).</li>
    <li><code>energyFallback &lt;0|1&gt;</code>: Enable trapezoidal kWh integration from <code>power_w</code> on UPS models without hardware energy counter <code>.4.3.6.0</code> (default: <code>1</code>).</li>
    <li><code>infoInterval &lt;seconds&gt;</code>: Refresh interval for static device info such as model, SKU, firmware, and battery dates (default: <code>21600</code>, minimum: <code>300</code>).</li>
  </ul>

  <a id="APC_SNMP-readings"></a>
  <h4>Readings</h4>
  <ul>
    <li><b>Connectivity &amp; Status:</b> <code>state</code>, <code>online</code>, <code>poll_errors</code>, <code>last_error</code>, <code>status_code</code>, <code>status_text</code>, <code>transfer_reason</code>, <code>last_command</code></li>
    <li><b>Battery:</b> <code>battery_status</code>, <code>battery_pct</code>, <code>runtime_min</code>, <code>runtime_hm</code>, <code>time_on_battery_sec</code>, <code>battery_temp_c</code>, <code>battery_volt</code>, <code>battery_replace</code>, <code>battery_packs</code>, <code>battery_bad_packs</code>, <code>battery_model</code>, <code>battery_last_replace</code>, <code>battery_rec_replace</code></li>
    <li><b>Power &amp; Energy:</b> <code>load_pct</code>, <code>power_w</code>, <code>power_source</code>, <code>rated_power_w</code>, <code>rated_power_source</code>, <code>apparent_power_va</code>, <code>energy_source</code>, <code>energy_kwh</code>, <code>energy_day_kwh</code>, <code>energy_month_kwh</code>, <code>energy_year_kwh</code> (plus persistent anchor readings <code>energy_*_base</code> / <code>energy_*_tag</code>)</li>
    <li><b>Line &amp; Output:</b> <code>input_volt</code>, <code>input_freq_hz</code>, <code>output_volt</code>, <code>output_freq_hz</code>, <code>output_amp</code>, plus per-phase readings (<code>input_l1..l3_*</code>, <code>output_l1..l3_*</code>) on 3-phase models</li>
    <li><b>Diagnostics &amp; Identity:</b> <code>selftest_result</code>, <code>selftest_date</code>, <code>calibration_result</code>, <code>model</code>, <code>ups_name</code>, <code>sku</code>, <code>firmware</code>, <code>serial_number</code>, <code>manufacture_date</code></li>
    <li><b>Outlet Groups &amp; Environmental Probes (auto-discovered):</b> <code>outlet_group_&lt;idx&gt;_name</code>, <code>outlet_group_&lt;idx&gt;_state</code>, <code>env_sensor_&lt;port&gt;_&lt;id&gt;_*</code> (UIO AP9631/AP9641), <code>env_probe_&lt;idx&gt;_*</code> (IEM AP9619)</li>
  </ul>
</ul>

=end html

=begin html_DE

<a id="APC_SNMP"></a>
<h3>APC_SNMP</h3>
<ul>
  <p>
    Natives, 100 % nicht-blockierendes FHEM-Device-Modul für APC- /
    Schneider-Electric-USVen mit Network Management Card (NMC1 / NMC2 / NMC3,
    z. B. AP9617, AP9619, AP9630, AP9631, AP9640, AP9641) über die APC
    PowerNet-MIB per SNMPv1, SNMPv2c oder SNMPv3.
  </p>
  <p>
    <b>Voraussetzungen:</b> Perl-Modul <code>Net::SNMP</code> installieren (unter
    Debian/Ubuntu: <code>sudo apt install libnet-snmp-perl</code>). Für
    verschlüsseltes SNMPv3 (<code>authPriv</code> / <code>authNoPriv</code>)
    zusätzlich <code>libcrypt-des-perl</code>, <code>libcrypt-rijndael-perl</code>
    und <code>libdigest-hmac-perl</code> installieren.
  </p>

  <a id="APC_SNMP-define"></a>
  <h4>Define</h4>
  <ul>
    <code>define &lt;name&gt; APC_SNMP &lt;host&gt; [interval]</code>
    <p>
      Legt ein per SNMP abgefragtes APC-USV-Device an.
    </p>
    <ul>
      <li><code>&lt;host&gt;</code>: IPv4-Adresse, IPv6-Adresse oder Hostname der APC Network Management Card.</li>
      <li><code>[interval]</code>: Optionales Abfrageintervall in Sekunden (Standard: <code>30</code>, Minimum: <code>10</code>). Wird bei gesetztem Attribut <code>pollInterval</code> überschrieben.</li>
    </ul>
    <p>Beispiele:</p>
    <pre>define USV_Rack APC_SNMP 192.168.1.50
define USV_Rack APC_SNMP 192.168.1.50 60</pre>
  </ul>

  <a id="APC_SNMP-set"></a>
  <h4>Set</h4>
  <ul>
    <li><code>update</code>: Löst sofort eine nicht-blockierende SNMP-Abfrage aus.</li>
    <li><code>snmpCommunity &lt;community&gt;</code>: Speichert die SNMPv1/v2c-Read-Community sicher im FHEM-Keystore (niemals im Klartext in <code>fhem.cfg</code> oder Logs). Standard ohne Angabe: <code>public</code>.</li>
    <li><code>snmpWriteCommunity &lt;community&gt;</code>: Speichert die SNMPv1/v2c-Write-Community sicher im FHEM-Keystore (Pflicht für Schreibbefehle unter SNMPv1/v2c).</li>
    <li><code>snmpAuthPassword &lt;passwort&gt;</code>: Speichert das SNMPv3-Authentifizierungspasswort sicher im FHEM-Keystore.</li>
    <li><code>snmpPrivPassword &lt;passwort&gt;</code>: Speichert das SNMPv3-Verschlüsselungspasswort sicher im FHEM-Keystore.</li>
    <li><code>clearCredentials [all|community|writeCommunity|authPassword|privPassword]</code>: Entfernt gespeicherte SNMP-Zugangsdaten aus dem FHEM-Keystore.</li>
    <li><code>resetEnergy [day|month|year|all]</code>: Setzt Tages-, Monats-, Jahres- oder alle Energie-Anker zurück.</li>
    <li><code>selfTest</code> <i>(erfordert <code>attr enableWrite 1</code>)</i>: Startet einen USV-Selbsttest (<code>upsAdvTestDiagnostics</code>).</li>
    <li><code>runtimeCalibration &lt;start|cancel&gt;</code> <i>(erfordert <code>attr enableWrite 1</code>)</i>: Startet oder bricht eine Laufzeitkalibrierung ab (<code>upsAdvTestRuntimeCalibration</code>).</li>
    <li><code>outletGroup &lt;index&gt; &lt;on|off|reboot|delayedOn|delayedOff|cancel&gt;</code> <i>(erfordert <code>attr enableWrite 1</code>)</i>: Steuert eine erkannte schaltbare Outlet-Gruppe (<code>upsOutletGroupControlCommand</code>).</li>
  </ul>

  <a id="APC_SNMP-get"></a>
  <h4>Get</h4>
  <ul>
    <li><code>status</code>: Kompakte Statusübersicht (Verbindung, Credential-Status ohne Klartext, Live-Leistung/Energie, erkannte Fähigkeiten).</li>
    <li><code>rediscover</code>: Verwirft das gecachte OID-Profil und startet sofort eine neue adaptive Auto-Discovery.</li>
    <li><code>capabilities</code>: Zeigt alle per Auto-Discovery erkannten OIDs und Hardware-Fähigkeiten (High-Precision vs. Standard, Hardware-Energiezähler, Mehrphasen, Outlet-Gruppen, Umweltsensoren).</li>
  </ul>

  <a id="APC_SNMP-attr"></a>
  <h4>Attribute</h4>
  <ul>
    <li><code>disable &lt;0|1&gt;</code>: Deaktiviert das Polling, entfernt Timer und beendet laufende Hintergrundabfragen.</li>
    <li><code>pollInterval &lt;sekunden&gt;</code>: Abfrageintervall in Sekunden (Minimum <code>10</code>); hat Vorrang vor einem optionalen <code>[interval]</code> in <code>DEF</code>.</li>
    <li><code>snmpVersion &lt;1|2c|3&gt;</code>: SNMP-Protokollversion (Standard: <code>1</code>).</li>
    <li><code>snmpPort &lt;port&gt;</code>: UDP-SNMP-Port (Standard: <code>161</code>).</li>
    <li><code>snmpTimeout &lt;sekunden&gt;</code>: SNMP-Timeout pro Versuch, <code>1..30</code> (Standard: <code>2</code>).</li>
    <li><code>snmpRetries &lt;anzahl&gt;</code>: Anzahl Wiederholungen pro Anfrage, <code>0..5</code> (Standard: <code>1</code>).</li>
    <li><code>snmpSecurityLevel &lt;noAuthNoPriv|authNoPriv|authPriv&gt;</code>: SNMPv3-Sicherheitsstufe (Standard: <code>authPriv</code>).</li>
    <li><code>snmpAuthProtocol &lt;md5|sha|sha1|sha224|sha256|sha384|sha512&gt;</code>: SNMPv3-Auth-Verfahren (Standard: <code>sha</code>).</li>
    <li><code>snmpPrivProtocol &lt;des|aes|aes128|3des&gt;</code>: SNMPv3-Verschlüsselungsverfahren (Standard: <code>aes</code>).</li>
    <li><code>snmpUsername &lt;name&gt;</code>: SNMPv3-Benutzername.</li>
    <li><code>ratedPowerW &lt;watt&gt;</code>: Manuelle Vorgabe der USV-Nennwirkleistung in Watt (wird genutzt, falls <code>upsAdvOutputActivePower</code> <code>0</code> liefert oder fehlt).</li>
    <li><code>offlineThreshold &lt;anzahl&gt;</code>: Aufeinanderfolgende Fehler bis <code>online = 0</code> und <code>state = Offline</code> (Standard: <code>2</code>). Vorhandene Zähler und Readings bleiben immer erhalten.</li>
    <li><code>language &lt;en|de&gt;</code>: Sprache der Statustexte und von <code>state</code> (Standard: <code>en</code>).</li>
    <li><code>enableWrite &lt;0|1&gt;</code>: Gibt SNMP-Schreibbefehle (<code>selfTest</code>, <code>runtimeCalibration</code>, <code>outletGroup</code>) explizit frei (Standard: <code>0</code>).</li>
    <li><code>energyFallback &lt;0|1&gt;</code>: Aktiviert Trapez-Integration aus <code>power_w</code> für Modelle ohne Hardware-Energiezähler <code>.4.3.6.0</code> (Standard: <code>1</code>).</li>
    <li><code>infoInterval &lt;sekunden&gt;</code>: Aktualisierungsintervall für statische Gerätedaten wie Modell, SKU, Firmware und Batteriedaten (Standard: <code>21600</code>, Minimum: <code>300</code>).</li>
  </ul>

  <a id="APC_SNMP-readings"></a>
  <h4>Readings</h4>
  <ul>
    <li><b>Verbindung &amp; Status:</b> <code>state</code>, <code>online</code>, <code>poll_errors</code>, <code>last_error</code>, <code>status_code</code>, <code>status_text</code>, <code>transfer_reason</code>, <code>last_command</code></li>
    <li><b>Akku:</b> <code>battery_status</code>, <code>battery_pct</code>, <code>runtime_min</code>, <code>runtime_hm</code>, <code>time_on_battery_sec</code>, <code>battery_temp_c</code>, <code>battery_volt</code>, <code>battery_replace</code>, <code>battery_packs</code>, <code>battery_bad_packs</code>, <code>battery_model</code>, <code>battery_last_replace</code>, <code>battery_rec_replace</code></li>
    <li><b>Leistung &amp; Energie:</b> <code>load_pct</code>, <code>power_w</code>, <code>power_source</code>, <code>rated_power_w</code>, <code>rated_power_source</code>, <code>apparent_power_va</code>, <code>energy_source</code>, <code>energy_kwh</code>, <code>energy_day_kwh</code>, <code>energy_month_kwh</code>, <code>energy_year_kwh</code> (sowie persistente Anker-Readings <code>energy_*_base</code> / <code>energy_*_tag</code>)</li>
    <li><b>Netz &amp; Ausgang:</b> <code>input_volt</code>, <code>input_freq_hz</code>, <code>output_volt</code>, <code>output_freq_hz</code>, <code>output_amp</code> sowie Phasen-Readings (<code>input_l1..l3_*</code>, <code>output_l1..l3_*</code>) bei 3-Phasen-USVen</li>
    <li><b>Diagnose &amp; Identität:</b> <code>selftest_result</code>, <code>selftest_date</code>, <code>calibration_result</code>, <code>model</code>, <code>ups_name</code>, <code>sku</code>, <code>firmware</code>, <code>serial_number</code>, <code>manufacture_date</code></li>
    <li><b>Outlet-Gruppen &amp; Umweltsensoren (Auto-Discovery):</b> <code>outlet_group_&lt;idx&gt;_name</code>, <code>outlet_group_&lt;idx&gt;_state</code>, <code>env_sensor_&lt;port&gt;_&lt;id&gt;_*</code> (UIO AP9631/AP9641), <code>env_probe_&lt;idx&gt;_*</code> (IEM AP9619)</li>
  </ul>
</ul>

=end html_DE

=cut
