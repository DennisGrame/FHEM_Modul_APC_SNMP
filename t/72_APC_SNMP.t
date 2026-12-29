#!/usr/bin/env perl
##############################################################################
# t/72_APC_SNMP.t
# Comprehensive unit test suite for FHEM/72_APC_SNMP.pm
# Run with: perl -w t/72_APC_SNMP.t  (or prove -v t/72_APC_SNMP.t)
# Uses RFC 5737 documentation IPs (192.0.2.x) and anonymized mock fixtures.
##############################################################################

use strict;
use warnings;
use Test::More;
use File::Basename qw(dirname);
use File::Spec;

my $ROOT_DIR   = File::Spec->rel2abs(File::Spec->catdir(dirname(__FILE__), '..'));
my $MODULE_PM  = File::Spec->catfile($ROOT_DIR, 'FHEM', '72_APC_SNMP.pm');
my $CONTROLS   = File::Spec->catfile($ROOT_DIR, 'controls_apc_snmp.txt');

##############################################################################
# FHEM Runtime Stubs & Mock Net::SNMP / Blocking Framework
##############################################################################

{
  package main;
  use vars qw(%modules %defs %attr $readingFnAttributes $init_done);
  $readingFnAttributes = 'event-on-change-reading event-on-update-reading stateFormat';
  $init_done = 0;
}

my %KEYSTORE     = ();
my @LOG_MESSAGES = ();
my %TIMERS       = (); # key => { fn, arg, at }
my $NEXT_PID     = 1000;
my %ACTIVE_PIDS  = ();
my @KILLED_PIDS  = ();
my @LAST_BC      = ();
my $FAKE_TIME    = 1798585185; # 2026-12-29 23:59:45 UTC (deterministic)

# Provide core Blocking.pm stub in %INC before loading 72_APC_SNMP.pm
$INC{'Blocking.pm'} = __FILE__;

{
  package main;

  sub gettimeofday { return $FAKE_TIME; }

  sub Log3 {
    my ($dev, $lvl, $msg) = @_;
    push(@LOG_MESSAGES, { dev => $dev, lvl => $lvl, msg => $msg });
    return;
  }

  sub AttrVal {
    my ($name, $aName, $default) = @_;
    return $attr{$name}{$aName}
      if (defined($name) && exists($attr{$name}) && exists($attr{$name}{$aName}) && defined($attr{$name}{$aName}));
    return $default;
  }

  sub IsDisabled {
    my ($name) = @_;
    my $d = AttrVal($name, 'disable', 0);
    return ($d eq '1') ? 1 : 0;
  }

  sub ReadingsVal {
    my ($name, $rName, $default) = @_;
    return $defs{$name}{READINGS}{$rName}{VAL}
      if (defined($name) && exists($defs{$name}) && exists($defs{$name}{READINGS}{$rName})
          && defined($defs{$name}{READINGS}{$rName}{VAL}));
    return $default;
  }

  sub ReadingsNum {
    my ($name, $rName, $default) = @_;
    my $v = ReadingsVal($name, $rName, undef);
    return $default if (!defined($v) || $v !~ /^-?\d+(?:\.\d+)?/);
    return $v + 0;
  }

  sub readingsBeginUpdate {
    my ($hash) = @_;
    $hash->{'.BULK'} = {};
    return;
  }

  sub readingsBulkUpdate {
    my ($hash, $rName, $val) = @_;
    $hash->{READINGS}{$rName} = { VAL => $val, TIME => '2026-12-29 23:59:45' };
    return;
  }

  sub readingsEndUpdate {
    my ($hash, $doTrigger) = @_;
    delete($hash->{'.BULK'});
    return;
  }

  sub readingsSingleUpdate {
    my ($hash, $rName, $val, $doTrigger) = @_;
    $hash->{READINGS}{$rName} = { VAL => $val, TIME => '2026-12-29 23:59:45' };
    return;
  }

  sub InternalTimer {
    my ($at, $fn, $arg, $waitIfInitNotDone) = @_;
    my $key = "$fn:" . (ref($arg) ? ($arg->{NAME} || "$arg") : "$arg");
    $TIMERS{$key} = { fn => $fn, arg => $arg, at => $at };
    return;
  }

  sub RemoveInternalTimer {
    my ($arg, $fn) = @_;
    my $id = ref($arg) ? ($arg->{NAME} || "$arg") : "$arg";
    for my $k (keys %TIMERS) {
      if (defined($fn)) {
        delete($TIMERS{$k}) if ($k eq "$fn:$id");
      }
      else {
        delete($TIMERS{$k}) if ($k =~ /:\Q$id\E$/);
      }
    }
    return;
  }

  sub getKeyValue {
    my ($k) = @_;
    return (undef, $KEYSTORE{$k}) if (exists($KEYSTORE{$k}));
    return (undef, undef);
  }

  sub setKeyValue {
    my ($k, $v) = @_;
    if (!defined($v)) {
      delete($KEYSTORE{$k});
    }
    else {
      $KEYSTORE{$k} = $v;
    }
    return undef;
  }

  sub BlockingCall {
    my ($blockingFn, $arg, $finishFn, $timeout, $abortFn, $abortArg) = @_;
    my $pid = { pid => ++$NEXT_PID, fn => $blockingFn, arg => $arg, finish => $finishFn, abort => $abortFn, abortArg => $abortArg };
    $ACTIVE_PIDS{$pid->{pid}} = $pid;
    push(@LAST_BC, $pid);
    return $pid;
  }

  sub BlockingKill {
    my ($pid) = @_;
    return if (!defined($pid) || ref($pid) ne 'HASH');
    push(@KILLED_PIDS, $pid->{pid});
    delete($ACTIVE_PIDS{$pid->{pid}});
    return;
  }
}

# Configurable Mock Net::SNMP
my %MOCK_SNMP = (
  mode         => 'ok',   # ok | timeout | v1_strict | missing
  oids         => {},
  tables       => {},
  last_session => undef,
  last_set     => undef,
  get_chunks   => [],
  max_chunk    => 0,
);

$INC{'Net/SNMP.pm'} = __FILE__;

{
  package Net::SNMP;

  sub INTEGER { return 0x02; }

  sub session {
    my ($class, %args) = @_;
    $MOCK_SNMP{last_session} = \%args;
    if ($MOCK_SNMP{mode} eq 'session_fail') {
      return (undef, 'Mock SNMP session authentication error');
    }
    my $self = bless {
      args         => \%args,
      error        => '',
      error_status => 0,
    }, $class;
    return ($self, '');
  }

  sub error        { my ($self) = @_; return $self->{error}; }
  sub error_status { my ($self) = @_; return $self->{error_status}; }
  sub close        { return 1; }

  sub get_request {
    my ($self, %args) = @_;
    my $list = $args{-varbindlist} || [];
    push(@{ $MOCK_SNMP{get_chunks} }, [@$list]);
    $MOCK_SNMP{max_chunk} = scalar(@$list) if (scalar(@$list) > $MOCK_SNMP{max_chunk});

    if ($MOCK_SNMP{mode} eq 'timeout') {
      $self->{error}        = 'No response from remote host "192.0.2.10"';
      $self->{error_status} = 0;
      return undef;
    }

    my $ver = $self->{args}{-version} || 'snmpv1';
    my %out = ();
    for my $oid (@$list) {
      if (exists($MOCK_SNMP{oids}{$oid})) {
        $out{$oid} = $MOCK_SNMP{oids}{$oid};
      }
      else {
        if ($ver eq 'snmpv1') {
          $self->{error}        = 'Received noSuchName(2) error-status';
          $self->{error_status} = 2;
          return undef;
        }
        else {
          $out{$oid} = 'noSuchObject';
        }
      }
    }
    $self->{error}        = '';
    $self->{error_status} = 0;
    return \%out;
  }

  sub get_table {
    my ($self, %args) = @_;
    my $base = $args{-baseoid} || '';
    if ($MOCK_SNMP{mode} eq 'timeout') {
      $self->{error}        = 'No response from remote host';
      $self->{error_status} = 0;
      return undef;
    }
    if (exists($MOCK_SNMP{tables}{$base}) && scalar(keys %{ $MOCK_SNMP{tables}{$base} }) > 0) {
      $self->{error} = '';
      return { %{ $MOCK_SNMP{tables}{$base} } };
    }
    $self->{error} = 'The requested table is empty or does not exist';
    return undef;
  }

  sub set_request {
    my ($self, %args) = @_;
    if ($MOCK_SNMP{mode} eq 'timeout') {
      $self->{error} = 'No response from remote host';
      return undef;
    }
    $MOCK_SNMP{last_set} = $args{-varbindlist};
    return { $args{-varbindlist}[0] => $args{-varbindlist}[2] };
  }
}

# Helper to drive the most recent queued BlockingCall synchronously
sub run_last_bc {
  my $bc = pop(@LAST_BC);
  die 'No BlockingCall queued' if (!$bc);
  no strict 'refs';
  my $res = &{ "main::$bc->{fn}" }($bc->{arg});
  &{ "main::$bc->{finish}" }($res);
  return $bc;
}

sub abort_last_bc {
  my $bc = pop(@LAST_BC);
  die 'No BlockingCall queued' if (!$bc);
  no strict 'refs';
  &{ "main::$bc->{abort}" }($bc->{abortArg});
  return $bc;
}

sub count_timers_for {
  my ($name) = @_;
  my @m = grep { /:\Q$name\E$/ } keys %TIMERS;
  return scalar(@m);
}

sub fire_poll_timer {
  my ($hash) = @_;
  my $key = "APC_SNMP_PollTimer:$hash->{NAME}";
  delete($TIMERS{$key});
  main::APC_SNMP_PollTimer($hash);
}

sub set_attr {
  my ($name, $aName, $val) = @_;
  my $err = main::APC_SNMP_Attr('set', $name, $aName, $val);
  if (!defined($err)) {
    $main::attr{$name}{$aName} = $val;
  }
  return $err;
}

sub del_attr {
  my ($name, $aName) = @_;
  my $err = main::APC_SNMP_Attr('del', $name, $aName);
  if (!defined($err)) {
    delete($main::attr{$name}{$aName});
  }
  return $err;
}

sub create_device {
  my ($name, $defArgs) = @_;
  my $hash = { NAME => $name, TYPE => 'APC_SNMP', READINGS => {} };
  $main::defs{$name} = $hash;
  $main::attr{$name} = {};
  my $err = main::APC_SNMP_Define($hash, "$name APC_SNMP $defArgs");
  return ($hash, $err);
}

sub reset_mock {
  $MOCK_SNMP{mode}         = 'ok';
  $MOCK_SNMP{oids}         = {};
  $MOCK_SNMP{tables}       = {};
  $MOCK_SNMP{last_session} = undef;
  $MOCK_SNMP{last_set}     = undef;
  $MOCK_SNMP{get_chunks}   = [];
  $MOCK_SNMP{max_chunk}    = 0;
  @LAST_BC                 = ();
}

##############################################################################
# TEST 1: File Encoding, Line Endings, POD/Commandref HTML Balance & Reload
##############################################################################

subtest 'File hygiene, POD header, HTML tag balance & hot-reload safety' => sub {
  open(my $fh, '<:raw', $MODULE_PM) or die "Cannot read $MODULE_PM: $!";
  local $/;
  my $raw = <$fh>;
  close($fh);

  ok(substr($raw, 0, 3) ne "\xEF\xBB\xBF", 'No UTF-8 BOM');
  unlike($raw, qr/\r\n/, 'Unix LF line endings only (no CRLF)');
  unlike($raw, qr/^\s*use\s+utf8\s*;/m, 'No "use utf8;" declaration');
  like($raw, qr/^=pod\n=item device\n=item summary .+\n=item summary_DE .+/m, 'Standard FHEM POD header intact');

  # Verify balanced HTML tags in both =begin html and =begin html_DE
  for my $sec (qw(html html_DE)) {
    ok($raw =~ /=begin $sec\n(.*?)\n=end $sec/s, "Found =begin $sec section");
    my $html = $1 || '';
    for my $tag (qw(ul li b code h3 h4 a p pre i)) {
      my $opens  = () = $html =~ /<$tag(?:\s[^>]*)?>/g;
      my $closes = () = $html =~ /<\/$tag>/g;
      is($opens, $closes, "Balanced <$tag> tags in =begin $sec ($opens/$closes)");
    }
  }

  # Simulate another FHEM module (e.g. JSON / JSON::XS) having imported decode_json ($) into main::
  {
    package main;
    eval 'sub decode_json ($) { return $_[0]; } sub encode_json ($) { return $_[0]; }';
  }

  # Load and hot-reload module with warning capture
  my @warns = ();
  local $SIG{__WARN__} = sub { push(@warns, @_); };

  ok(eval { require $MODULE_PM; 1; }, 'Initial require succeeds') or diag($@);
  my @initProtoWarns = grep { /Prototype mismatch/i } @warns;
  is(scalar(@initProtoWarns), 0, 'Zero prototype mismatch warnings against existing main::decode_json ($)');
  my %mod = ();
  main::APC_SNMP_Initialize(\%mod);
  is($mod{DefFn},      'APC_SNMP_Define',   'DefFn registered');
  is($mod{UndefFn},    'APC_SNMP_Undef',    'UndefFn registered');
  is($mod{DeleteFn},   'APC_SNMP_Delete',   'DeleteFn registered');
  is($mod{RenameFn},   'APC_SNMP_Rename',   'RenameFn registered');
  is($mod{ShutdownFn}, 'APC_SNMP_Shutdown', 'ShutdownFn registered');
  is($mod{SetFn},      'APC_SNMP_Set',      'SetFn registered');
  is($mod{GetFn},      'APC_SNMP_Get',      'GetFn registered');
  is($mod{AttrFn},     'APC_SNMP_Attr',     'AttrFn registered');

  # Simulate FHEM "reload 72_APC_SNMP"
  @warns = ();
  delete($INC{$MODULE_PM});
  {
    no warnings 'redefine';
    ok(eval { require $MODULE_PM; 1; }, 'Hot-reload succeeds without syntax/prototype errors') or diag($@);
  }
  my @protoWarns = grep { /Prototype mismatch/i } @warns;
  is(scalar(@protoWarns), 0, 'Zero prototype mismatch warnings on hot-reload');
};

##############################################################################
# TEST 2: Startup ($init_done=0), disable 0/1, defmod, Undef, Shutdown, Rename, Delete
##############################################################################

subtest 'Lifecycle, startup $init_done guard, timers, BlockingKill, Rename & Delete' => sub {
  %TIMERS = (); %KEYSTORE = (); @KILLED_PIDS = (); @LAST_BC = ();

  # Startup ($init_done = 0) with attr disable 0 -> must NOT double-schedule
  $main::init_done = 0;
  my ($h1, $err1) = create_device('UPS_Start', '192.0.2.10');
  ok(!defined($err1), 'Define succeeded');
  is(count_timers_for('UPS_Start'), 1, 'Exactly 1 startup timer scheduled');
  is(set_attr('UPS_Start', 'disable', '0'), undef, 'attr disable 0 at startup accepted');
  is(count_timers_for('UPS_Start'), 1, 'Still exactly 1 timer (no duplicate poll at startup)');

  # Startup ($init_done = 0) with attr disable 1 -> must stop timer immediately
  my ($h2, $err2) = create_device('UPS_Dis', '192.0.2.11 60');
  ok(!defined($err2), 'Define disabled candidate succeeded');
  is(count_timers_for('UPS_Dis'), 1, 'Timer initially scheduled');
  is(set_attr('UPS_Dis', 'disable', '1'), undef, 'attr disable 1 at startup accepted');
  is(count_timers_for('UPS_Dis'), 0, 'Timer cleared immediately on disable 1 during startup');
  is(main::ReadingsVal('UPS_Dis', 'state', ''), 'disabled', 'State set to disabled');

  # Runtime ($init_done = 1) transitions
  $main::init_done = 1;
  is(set_attr('UPS_Dis', 'disable', '0'), undef, 'Runtime disable 1 -> 0 accepted');
  is(count_timers_for('UPS_Dis'), 1, 'Timer re-scheduled on runtime disable 1 -> 0');

  # deleteattr disable while already enabled -> no duplicate timer
  is(del_attr('UPS_Dis', 'disable'), undef, 'deleteattr disable accepted');
  is(count_timers_for('UPS_Dis'), 1, 'Still 1 timer after deleteattr disable');

  # Repeated Define (defmod) while a BlockingCall is active
  fire_poll_timer($h1);
  ok(defined($h1->{helper}{RUNNING_PID}), 'RUNNING_PID set on active poll');
  my $oldPid = $h1->{helper}{RUNNING_PID}{pid};
  my $redefErr = main::APC_SNMP_Define($h1, 'UPS_Start APC_SNMP 192.0.2.10 45');
  ok(!defined($redefErr), 'defmod succeeded');
  is($h1->{DEF_INTERVAL}, 45, 'DEF_INTERVAL updated by defmod');
  ok((grep { $_ == $oldPid } @KILLED_PIDS), 'Active BlockingCall killed on defmod');
  is(count_timers_for('UPS_Start'), 1, 'Single timer after defmod');

  # pollInterval attribute overrides DEF interval
  is(main::APC_SNMP_GetInterval($h1), 45, 'Uses DEF interval when pollInterval unset');
  is(set_attr('UPS_Start', 'pollInterval', '15'), undef, 'attr pollInterval 15 accepted');
  is(main::APC_SNMP_GetInterval($h1), 15, 'attr pollInterval overrides DEF interval');
  ok(defined(set_attr('UPS_Start', 'pollInterval', '5')), 'pollInterval < 10 rejected');

  # Store secrets, test Rename, Undef, Shutdown, Delete
  is(main::APC_SNMP_Set($h1, 'UPS_Start', 'snmpCommunity', 's3cr|et!'), undef, 'Stored community with pipe');
  is(main::APC_SNMP_Set($h1, 'UPS_Start', 'snmpWriteCommunity', 'wr|te!'), undef, 'Stored writeCommunity');
  ok(exists($KEYSTORE{'APC_SNMP_UPS_Start_community'}), 'Key stored under old name');

  # Undef & Shutdown must kill timers/PIDs but KEEP keystore secrets (defmod/restart safe)
  fire_poll_timer($h1);
  my $pid2 = $h1->{helper}{RUNNING_PID}{pid};
  main::APC_SNMP_Undef($h1, 'UPS_Start');
  ok((grep { $_ == $pid2 } @KILLED_PIDS), 'Undef killed active BlockingCall');
  is(count_timers_for('UPS_Start'), 0, 'Undef removed all timers');
  ok(exists($KEYSTORE{'APC_SNMP_UPS_Start_community'}), 'Undef preserved keystore credentials');

  # Shutdown also kills active calls & timers
  APC_SNMP_SchedulePoll($h1, 10);
  fire_poll_timer($h1);
  my $pid3 = $h1->{helper}{RUNNING_PID}{pid};
  main::APC_SNMP_Shutdown($h1);
  ok((grep { $_ == $pid3 } @KILLED_PIDS), 'Shutdown killed active BlockingCall');
  is(count_timers_for('UPS_Start'), 0, 'Shutdown removed all timers');

  # Rename migrates secrets cleanly
  main::APC_SNMP_Rename('UPS_Renamed', 'UPS_Start');
  ok(!exists($KEYSTORE{'APC_SNMP_UPS_Start_community'}),   'Old key deleted after Rename');
  is($KEYSTORE{'APC_SNMP_UPS_Renamed_community'}, 's3cr|et!', 'Secret migrated cleanly on Rename');

  # Delete removes secrets cleanly
  main::APC_SNMP_Delete($h1, 'UPS_Renamed');
  ok(!exists($KEYSTORE{'APC_SNMP_UPS_Renamed_community'}),      'Community removed on Delete');
  ok(!exists($KEYSTORE{'APC_SNMP_UPS_Renamed_writeCommunity'}), 'WriteCommunity removed on Delete');
};

##############################################################################
# TEST 3: Credential Security & Special Characters (No Plaintext Leaks)
##############################################################################

subtest 'Credential isolation, special characters & zero log leaks' => sub {
  reset_mock(); %KEYSTORE = (); @LOG_MESSAGES = ();
  $main::init_done = 1;

  my ($h, $err) = create_device('UPS_Sec', '192.0.2.20');
  ok(!defined($err), 'Device created');
  my $secretComm = "p|pe&sp ace\nsecret";
  my $secretAuth = 'A|uth#Pass$99';
  my $secretPriv = 'Pr|v!Key*42';

  is(main::APC_SNMP_Set($h, 'UPS_Sec', 'snmpCommunity',    $secretComm), undef, 'Set community');
  is(main::APC_SNMP_Set($h, 'UPS_Sec', 'snmpAuthPassword', $secretAuth), undef, 'Set authPassword');
  is(main::APC_SNMP_Set($h, 'UPS_Sec', 'snmpPrivPassword', $secretPriv), undef, 'Set privPassword');

  # Verify no secret appears in logs, internals, readings, attrs, or get status
  my $statusOut = main::APC_SNMP_Get($h, 'UPS_Sec', 'status');
  for my $sec ($secretComm, $secretAuth, $secretPriv) {
    unlike($statusOut, qr/\Q$sec\E/, 'Secret absent from get status');
    for my $l (@LOG_MESSAGES) {
      unlike($l->{msg}, qr/\Q$sec\E/, 'Secret absent from Log3');
    }
    for my $k (keys %$h) {
      next if (ref($h->{$k}));
      unlike($h->{$k}, qr/\Q$sec\E/, "Secret absent from Internal $k");
    }
  }
  like($statusOut, qr/readCommunity=configured/, 'get status reports configured without leaking value');

  # Verify special characters survive BlockingCall Base64-JSON payload roundtrip
  $MOCK_SNMP{oids} = {
    '.1.3.6.1.4.1.318.1.1.1.4.1.1.0' => 2,
    '.1.3.6.1.4.1.318.1.1.1.2.1.1.0' => 2,
  };
  main::APC_SNMP_Set($h, 'UPS_Sec', 'update');
  run_last_bc();
  is($MOCK_SNMP{last_session}{-community}, $secretComm, 'Special-char community preserved through BlockingCall');

  # clearCredentials
  is(main::APC_SNMP_Set($h, 'UPS_Sec', 'clearCredentials', 'community'), undef, 'Cleared single credential');
  ok(!exists($KEYSTORE{'APC_SNMP_UPS_Sec_community'}), 'community cleared');
  ok(exists($KEYSTORE{'APC_SNMP_UPS_Sec_authPassword'}), 'authPassword untouched');
  is(main::APC_SNMP_Set($h, 'UPS_Sec', 'clearCredentials', 'all'), undef, 'Cleared all credentials');
  ok(!exists($KEYSTORE{'APC_SNMP_UPS_Sec_authPassword'}), 'authPassword cleared');
};

##############################################################################
# TEST 4: Smart-UPS SMT1500I + AP9630 (SNMPv1, ActivePower=0, HW Energy, DE/EN)
##############################################################################

subtest 'SMT1500I / AP9630 full SNMPv1 discovery, power calc, HW energy & language switch' => sub {
  reset_mock(); %KEYSTORE = (); %TIMERS = ();
  $main::init_done = 1;
  $FAKE_TIME = 1798585185; # 2026-12-29 23:59:45 UTC

  my ($h, $err) = create_device('UPS_SMT', '192.0.2.30 30');
  ok(!defined($err), 'SMT1500I device defined');

  $MOCK_SNMP{oids} = {
    '.1.3.6.1.4.1.318.1.1.1.4.1.1.0'  => 2,                # Online
    '.1.3.6.1.4.1.318.1.1.1.2.1.1.0'  => 2,                # Battery OK
    '.1.3.6.1.4.1.318.1.1.1.2.1.2.0'  => 0,                # TimeOnBattery
    '.1.3.6.1.4.1.318.1.1.1.2.3.1.0'  => 1000,             # 100.0 %
    '.1.3.6.1.4.1.318.1.1.1.2.2.3.0'  => 816000,           # 136 min = 2h 16m
    '.1.3.6.1.4.1.318.1.1.1.2.3.2.0'  => 333,              # 33.3 C
    '.1.3.6.1.4.1.318.1.1.1.2.3.4.0'  => 270,              # 27.0 V
    '.1.3.6.1.4.1.318.1.1.1.2.2.4.0'  => 1,                # Battery replace OK
    '.1.3.6.1.4.1.318.1.1.1.3.3.1.0'  => 2375,             # 237.5 V
    '.1.3.6.1.4.1.318.1.1.1.3.3.4.0'  => 499,              # 49.9 Hz
    '.1.3.6.1.4.1.318.1.1.1.3.2.5.0'  => 1,                # No transfer
    '.1.3.6.1.4.1.318.1.1.1.4.3.1.0'  => 2375,             # 237.5 V
    '.1.3.6.1.4.1.318.1.1.1.4.3.3.0'  => 78,               # 7.8 % load
    '.1.3.6.1.4.1.318.1.1.1.4.3.4.0'  => 3,                # 0.3 A
    '.1.3.6.1.4.1.318.1.1.1.4.2.8.0'  => 0,                # ActivePower returns 0 on SMT1500I!
    '.1.3.6.1.4.1.318.1.1.1.4.3.6.0'  => 105025,           # 1050.25 kWh
    '.1.3.6.1.4.1.318.1.1.1.7.2.3.0'  => 1,                # SelfTest OK
    '.1.3.6.1.4.1.318.1.1.1.7.2.4.0'  => '03/15/2025',     # US Date
    '.1.3.6.1.4.1.318.1.1.1.1.1.1.0'  => 'Smart-UPS 1500',
    '.1.3.6.1.4.1.318.1.1.1.1.2.5.0'  => 'SMT1500I',
    '.1.3.6.1.4.1.318.1.1.1.1.2.1.0'  => 'UPS 08.8 (ID18)',
    '.1.3.6.1.4.1.318.1.1.1.2.2.19.0' => 'RBC7',
    '.1.3.6.1.4.1.318.1.1.1.2.1.3.0'  => '01/10/2024',
    '.1.3.6.1.4.1.318.1.1.1.2.2.21.0' => '01/10/2027',
  };

  fire_poll_timer($h);
  run_last_bc();

  ok($MOCK_SNMP{max_chunk} <= 8, "MTU-safe chunk size <= 8 (got $MOCK_SNMP{max_chunk})");
  is(main::ReadingsVal('UPS_SMT', 'online', ''),          '1',         'online = 1');
  is(main::ReadingsVal('UPS_SMT', 'status_text', ''),     'Online',    'Default EN status_text');
  is(main::ReadingsVal('UPS_SMT', 'battery_pct', ''),     '100.0',     'battery_pct = 100.0');
  is(main::ReadingsVal('UPS_SMT', 'runtime_min', ''),     '136',       'runtime_min = 136');
  is(main::ReadingsVal('UPS_SMT', 'runtime_hm', ''),      '2h 16m',    'runtime_hm = 2h 16m');
  is(main::ReadingsVal('UPS_SMT', 'rated_power_w', ''),   '1000',      'SMT1500I rated_power_w = 1000');
  is(main::ReadingsVal('UPS_SMT', 'power_w', ''),         '78',        'Calculated power_w = 78 W');
  is(main::ReadingsVal('UPS_SMT', 'power_source', ''),    'calculated','power_source = calculated');
  is(main::ReadingsVal('UPS_SMT', 'energy_source', ''),   'hardware',  'energy_source = hardware');
  is(main::ReadingsVal('UPS_SMT', 'energy_kwh', ''),      '1050.25',   'energy_kwh = 1050.25');
  is(main::ReadingsVal('UPS_SMT', 'selftest_date', ''),   '2025-03-15','US date converted to ISO');
  is(main::ReadingsVal('UPS_SMT', 'battery_last_replace', ''), '2024-01-10', 'battery_last_replace ISO');
  is(main::ReadingsVal('UPS_SMT', 'state', ''),           'Online · 100.0 % · 78 W (2h 16m)', 'EN state formatted cleanly without emojis');

  # Instant runtime language switch EN -> DE
  is(set_attr('UPS_SMT', 'language', 'de'), undef, 'attr language de accepted');
  is(main::ReadingsVal('UPS_SMT', 'status_text', ''),     'Netzbetrieb', 'DE status_text updated immediately');
  is(main::ReadingsVal('UPS_SMT', 'transfer_reason', ''), 'Kein Wechsel', 'DE transfer_reason updated');
  is(main::ReadingsVal('UPS_SMT', 'state', ''),           'Netzbetrieb · 100.0 % · 78 W (2h 16m)', 'DE state formatted cleanly');

  # Battery replace prefix (DE & EN, ASCII, no emoji)
  $MOCK_SNMP{oids}{'.1.3.6.1.4.1.318.1.1.1.2.2.4.0'} = 2; # Replace battery
  $MOCK_SNMP{oids}{'.1.3.6.1.4.1.318.1.1.1.4.3.6.0'} = 105027; # +0.02 kWh
  $MOCK_SNMP{get_chunks} = [];
  fire_poll_timer($h);
  run_last_bc();
  is(main::ReadingsVal('UPS_SMT', 'battery_replace', ''), '1', 'battery_replace = 1');
  is(main::ReadingsVal('UPS_SMT', 'energy_day_kwh', ''),  '0.02', 'energy_day_kwh incremented accurately');
  is(main::ReadingsVal('UPS_SMT', 'state', ''), '[Batterie tauschen] Netzbetrieb · 100.0 % · 78 W (2h 16m)', 'DE ASCII replace prefix');
  # Steady-state poll should NOT trigger single-OID fallback (all cached OIDs exist!)
  ok(scalar(@{ $MOCK_SNMP{get_chunks} }) <= 3, 'Steady-state poll ran in <= 3 compact batches');

  is(set_attr('UPS_SMT', 'language', 'en'), undef, 'Switch back to EN');
  is(main::ReadingsVal('UPS_SMT', 'state', ''), '[Replace Battery] Online · 100.0 % · 78 W (2h 16m)', 'EN ASCII replace prefix');

  # Zero-drift midnight rollover test (advance clock by 30s across midnight)
  # Use localtime-based day transition cleanly by jumping to next day's 00:00:15
  my @ltNow = localtime($FAKE_TIME);
  my $secLeftToday = (23 - $ltNow[2]) * 3600 + (59 - $ltNow[1]) * 60 + (60 - $ltNow[0]);
  # First anchor a tick 15s before local midnight at 1050.50 kWh
  $FAKE_TIME = $FAKE_TIME + $secLeftToday - 15;
  $h->{helper}{last_energy_ts} = $FAKE_TIME - 30;
  $MOCK_SNMP{oids}{'.1.3.6.1.4.1.318.1.1.1.4.3.6.0'} = 105050;
  fire_poll_timer($h);
  run_last_bc();
  is(main::ReadingsVal('UPS_SMT', 'energy_kwh', ''), '1050.50', 'Pre-midnight energy = 1050.50');

  # Now tick 30s later (00:00:15 next local day) at 1050.52 kWh -> day_kwh must be 0.02 (0 drift!)
  $FAKE_TIME += 30;
  $MOCK_SNMP{oids}{'.1.3.6.1.4.1.318.1.1.1.4.3.6.0'} = 105052;
  fire_poll_timer($h);
  run_last_bc();
  is(main::ReadingsVal('UPS_SMT', 'energy_day_base', ''), '1050.500000', 'Midnight rollover anchored to previous tick (0 drift)');
  is(main::ReadingsVal('UPS_SMT', 'energy_day_kwh', ''),  '0.02',        'Post-midnight 0.02 kWh preserved without drift');

  # Hardware counter reset protection (counter drops below base -> re-anchor cleanly, no negative)
  $FAKE_TIME += 30;
  $MOCK_SNMP{oids}{'.1.3.6.1.4.1.318.1.1.1.4.3.6.0'} = 5; # 0.05 kWh after NMC reset
  fire_poll_timer($h);
  run_last_bc();
  is(main::ReadingsVal('UPS_SMT', 'energy_day_kwh', ''), '0.00', 'Counter reset re-anchored cleanly without negative kWh');
};

##############################################################################
# TEST 5: Legacy SUA1500 + AP9617 (SNMPv1 noSuchName Fallback & Trapezoidal kWh)
##############################################################################

subtest 'Legacy SUA1500 SNMPv1 noSuchName fallback & trapezoidal energy integration' => sub {
  reset_mock(); %KEYSTORE = (); %TIMERS = ();
  $main::init_done = 1;
  $FAKE_TIME = 1798500000;

  my ($h, $err) = create_device('UPS_Legacy', '192.0.2.40 30');
  ok(!defined($err), 'Legacy device defined');

  # Only Standard (.2.2.*, .3.2.*, .4.2.*) OIDs exist; ALL HighPrec & Energy OIDs missing!
  $MOCK_SNMP{oids} = {
    '.1.3.6.1.4.1.318.1.1.1.4.1.1.0' => 2,      # Online
    '.1.3.6.1.4.1.318.1.1.1.2.1.1.0' => 2,      # Battery OK
    '.1.3.6.1.4.1.318.1.1.1.2.2.1.0' => 98,     # Standard 1% battery cap
    '.1.3.6.1.4.1.318.1.1.1.2.2.2.0' => 28,     # Standard 1C temp
    '.1.3.6.1.4.1.318.1.1.1.2.2.3.0' => 360000, # 60 min
    '.1.3.6.1.4.1.318.1.1.1.2.2.8.0' => 27,     # Standard 1V bat volt
    '.1.3.6.1.4.1.318.1.1.1.3.2.1.0' => 232,    # Standard input V
    '.1.3.6.1.4.1.318.1.1.1.3.2.4.0' => 50,     # Standard input Hz
    '.1.3.6.1.4.1.318.1.1.1.3.2.5.0' => 3,      # Brownout
    '.1.3.6.1.4.1.318.1.1.1.4.2.1.0' => 232,    # Standard output V
    '.1.3.6.1.4.1.318.1.1.1.4.2.3.0' => 50,     # 50% load -> 50% * 980W = 490W
    '.1.3.6.1.4.1.318.1.1.1.1.1.1.0' => 'Smart-UPS 1500',
    '.1.3.6.1.4.1.318.1.1.1.1.2.5.0' => 'SUA1500I',
  };

  fire_poll_timer($h);
  run_last_bc();

  is(main::ReadingsVal('UPS_Legacy', 'online', ''),        '1',          'SNMPv1 survived missing HighPrec OIDs');
  is(main::ReadingsVal('UPS_Legacy', 'battery_pct', ''),   '98.0',       'Standard battery_pct fallback');
  is(main::ReadingsVal('UPS_Legacy', 'battery_temp_c', ''),'28.0',       'Standard battery_temp_c fallback');
  is(main::ReadingsVal('UPS_Legacy', 'rated_power_w', ''), '980',        'SUA1500I rated_power_w = 980 W');
  is(main::ReadingsVal('UPS_Legacy', 'power_w', ''),       '490',        'Calculated power_w = 490 W');
  is(main::ReadingsVal('UPS_Legacy', 'energy_source', ''), 'integrated', 'Trapezoidal fallback activated');
  is(main::ReadingsVal('UPS_Legacy', 'energy_kwh', ''),    '0.000000',   'Initial integrated energy = 0.000000');

  # Advance 60s at constant 490 W -> 490 * 60 / 3600000 = 0.008167 kWh
  $FAKE_TIME += 60;
  fire_poll_timer($h);
  run_last_bc();
  my $e1 = main::ReadingsNum('UPS_Legacy', 'energy_kwh', 0);
  ok(abs($e1 - (490 * 60 / 3600000)) < 0.00001, "Trapezoidal integration exact ($e1 kWh)");

  # Long offline gap (3600s > maxDt 300s) must NOT add phantom energy
  $FAKE_TIME += 3600;
  fire_poll_timer($h);
  run_last_bc();
  my $e2 = main::ReadingsNum('UPS_Legacy', 'energy_kwh', 0);
  ok(abs($e2 - $e1) < 0.000001, 'Offline gap clamped to 0 phantom kWh');

  # resetEnergy all clears integrated total
  is(main::APC_SNMP_Set($h, 'UPS_Legacy', 'resetEnergy', 'all'), undef, 'resetEnergy all succeeded');
  is(main::ReadingsVal('UPS_Legacy', 'energy_kwh', ''), '0.000000', 'Integrated energy reset to 0');
};

##############################################################################
# TEST 6: SNMPv3 + 3-Phase + Direct ActivePower + Outlet Groups + UIO Sensors
##############################################################################

subtest 'SNMPv3 authPriv, 3-phase, direct ActivePower, Outlet Groups & UIO env sensors' => sub {
  reset_mock(); %KEYSTORE = (); %TIMERS = ();
  $main::init_done = 1;

  my ($h, $err) = create_device('UPS_3P', '192.0.2.50');
  ok(!defined($err), '3-phase device defined');
  is(set_attr('UPS_3P', 'snmpVersion',       '3'),        undef, 'snmpVersion 3');
  is(set_attr('UPS_3P', 'snmpUsername',      'upsmon'),   undef, 'snmpUsername');
  is(set_attr('UPS_3P', 'snmpSecurityLevel', 'authPriv'), undef, 'snmpSecurityLevel authPriv');
  is(set_attr('UPS_3P', 'snmpAuthProtocol',  'sha'),      undef, 'snmpAuthProtocol sha');
  is(set_attr('UPS_3P', 'snmpPrivProtocol',  'aes'),      undef, 'snmpPrivProtocol aes');
  is(main::APC_SNMP_Set($h, 'UPS_3P', 'snmpAuthPassword', 'AuthSecret123'), undef, 'authPassword set');
  is(main::APC_SNMP_Set($h, 'UPS_3P', 'snmpPrivPassword', 'PrivSecret456'), undef, 'privPassword set');

  $MOCK_SNMP{oids} = {
    '.1.3.6.1.4.1.318.1.1.1.4.1.1.0' => 2,
    '.1.3.6.1.4.1.318.1.1.1.2.1.1.0' => 2,
    '.1.3.6.1.4.1.318.1.1.1.2.3.1.0' => 1000,
    '.1.3.6.1.4.1.318.1.1.1.2.2.3.0' => 180000, # 30m
    '.1.3.6.1.4.1.318.1.1.1.4.3.3.0' => 350,    # 35.0%
    '.1.3.6.1.4.1.318.1.1.1.4.2.8.0' => 2145,   # Direct ActivePower > 0!
    '.1.3.6.1.4.1.318.1.1.1.4.2.9.0' => 2280,   # Apparent Power VA
    '.1.3.6.1.4.1.318.1.1.1.1.2.5.0' => 'SRT6KXLI',
  };

  # 3-phase input & output tables
  $MOCK_SNMP{tables}{'.1.3.6.1.4.1.318.1.1.1.9.2.3.1'} = {
    '.1.3.6.1.4.1.318.1.1.1.9.2.3.1.3.1.1.1' => 231,
    '.1.3.6.1.4.1.318.1.1.1.9.2.3.1.3.1.1.2' => 232,
    '.1.3.6.1.4.1.318.1.1.1.9.2.3.1.3.1.1.3' => 230,
    '.1.3.6.1.4.1.318.1.1.1.9.2.3.1.6.1.1.1' => 32,  # 3.2 A
    '.1.3.6.1.4.1.318.1.1.1.9.2.3.1.6.1.1.2' => 35,  # 3.5 A
    '.1.3.6.1.4.1.318.1.1.1.9.2.3.1.6.1.1.3' => 31,  # 3.1 A
  };
  $MOCK_SNMP{tables}{'.1.3.6.1.4.1.318.1.1.1.9.3.3.1'} = {
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.3.1.1.1'  => 230,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.3.1.1.2'  => 230,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.3.1.1.3'  => 230,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.4.1.1.1'  => 30,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.4.1.1.2'  => 33,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.4.1.1.3'  => 31,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.7.1.1.1'  => 700,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.7.1.1.2'  => 800,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.7.1.1.3'  => 780,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.10.1.1.1' => 35,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.10.1.1.2' => 40,
    '.1.3.6.1.4.1.318.1.1.1.9.3.3.1.10.1.1.3' => 39,
  };

  # Switchable outlet groups
  $MOCK_SNMP{tables}{'.1.3.6.1.4.1.318.1.1.1.12.1.2.1'} = {
    '.1.3.6.1.4.1.318.1.1.1.12.1.2.1.2.1' => 'Main Outlets',
    '.1.3.6.1.4.1.318.1.1.1.12.1.2.1.3.1' => 1, # on
    '.1.3.6.1.4.1.318.1.1.1.12.1.2.1.2.2' => 'Switched Group 1',
    '.1.3.6.1.4.1.318.1.1.1.12.1.2.1.3.2' => 2, # off
  };

  # UIO Environmental Sensors (AP9631/AP9641): sensor 1.1 connected, 2.1 notInstalled
  $MOCK_SNMP{tables}{'.1.3.6.1.4.1.318.1.1.25.1.2.1'} = {
    '.1.3.6.1.4.1.318.1.1.25.1.2.1.3.1.1'  => 'Rack Front',
    '.1.3.6.1.4.1.318.1.1.25.1.2.1.6.1.1'  => 23,   # 23 C
    '.1.3.6.1.4.1.318.1.1.25.1.2.1.7.1.1'  => 45,   # 45 %
    '.1.3.6.1.4.1.318.1.1.25.1.2.1.10.1.1' => 2,    # commsOK
    '.1.3.6.1.4.1.318.1.1.25.1.2.1.3.2.1'  => 'Empty Port',
    '.1.3.6.1.4.1.318.1.1.25.1.2.1.6.2.1'  => -1,
    '.1.3.6.1.4.1.318.1.1.25.1.2.1.7.2.1'  => -1,
    '.1.3.6.1.4.1.318.1.1.25.1.2.1.10.2.1' => 1,    # notInstalled -> skipped!
  };

  fire_poll_timer($h);
  run_last_bc();

  is($MOCK_SNMP{last_session}{-version},      'snmpv3',       'SNMPv3 session created');
  is($MOCK_SNMP{last_session}{-username},     'upsmon',       'SNMPv3 username passed');
  is($MOCK_SNMP{last_session}{-authpassword}, 'AuthSecret123','SNMPv3 authPassword passed');
  is($MOCK_SNMP{last_session}{-privpassword}, 'PrivSecret456','SNMPv3 privPassword passed');
  ok(!exists($MOCK_SNMP{last_session}{-community}),           'No -community passed for SNMPv3');

  is(main::ReadingsVal('UPS_3P', 'power_w', ''),          '2145',    'Direct ActivePower used');
  is(main::ReadingsVal('UPS_3P', 'power_source', ''),     'direct',  'power_source = direct');
  is(main::ReadingsVal('UPS_3P', 'apparent_power_va', ''),'2280',    'apparent_power_va populated');
  is(main::ReadingsVal('UPS_3P', 'input_l2_volt', ''),    '232.0',   '3-phase input L2 voltage');
  is(main::ReadingsVal('UPS_3P', 'input_l3_amp', ''),     '3.1',     '3-phase input L3 current (0.1A scaled)');
  is(main::ReadingsVal('UPS_3P', 'output_l2_va', ''),     '800',     '3-phase output L2 VA');
  is(main::ReadingsVal('UPS_3P', 'output_l3_load_pct', ''), '39.0',  '3-phase output L3 load %');
  is(main::ReadingsVal('UPS_3P', 'outlet_group_1_name', ''),  'Main Outlets', 'Outlet group 1 name');
  is(main::ReadingsVal('UPS_3P', 'outlet_group_1_state', ''), 'on',  'Outlet group 1 state');
  is(main::ReadingsVal('UPS_3P', 'outlet_group_2_state', ''), 'off', 'Outlet group 2 state');
  is(main::ReadingsVal('UPS_3P', 'env_sensor_1_1_name', ''),  'Rack Front', 'UIO sensor 1.1 name');
  is(main::ReadingsVal('UPS_3P', 'env_sensor_1_1_temp_c', ''),'23.0','UIO sensor 1.1 temp C');
  is(main::ReadingsVal('UPS_3P', 'env_sensor_1_1_humidity', ''), '45', 'UIO sensor 1.1 humidity %');
  is(main::ReadingsVal('UPS_3P', 'env_sensor_2_1_name', 'ABSENT'), 'ABSENT', 'notInstalled UIO sensor ignored');

  my $cap = main::APC_SNMP_Get($h, 'UPS_3P', 'capabilities');
  like($cap, qr/3 input \/ 3 output phases/, 'capabilities reports 3-phase');
  like($cap, qr/Outlet Groups\s*:\s*1, 2/,   'capabilities reports outlet groups');
  like($cap, qr/Env Sensors\s*:\s*uio \(1\.1\)/, 'capabilities reports UIO sensor');
};

##############################################################################
# TEST 7: Legacy IEM Environmental Probe (Fahrenheit -> Celsius Conversion)
##############################################################################

subtest 'Legacy IEM probe (AP9619) Fahrenheit to Celsius conversion' => sub {
  reset_mock(); %KEYSTORE = (); %TIMERS = ();
  $main::init_done = 1;

  my ($h, $err) = create_device('UPS_IEM', '192.0.2.55');
  ok(!defined($err), 'IEM device defined');

  $MOCK_SNMP{oids} = {
    '.1.3.6.1.4.1.318.1.1.1.4.1.1.0' => 2,
    '.1.3.6.1.4.1.318.1.1.1.2.1.1.0' => 2,
  };
  $MOCK_SNMP{tables}{'.1.3.6.1.4.1.318.1.1.10.2.3.2.1'} = {
    '.1.3.6.1.4.1.318.1.1.10.2.3.2.1.2.1' => 'Server Room',
    '.1.3.6.1.4.1.318.1.1.10.2.3.2.1.3.1' => 2,  # connected
    '.1.3.6.1.4.1.318.1.1.10.2.3.2.1.4.1' => 77, # 77 F == 25.0 C
    '.1.3.6.1.4.1.318.1.1.10.2.3.2.1.5.1' => 2,  # Fahrenheit
    '.1.3.6.1.4.1.318.1.1.10.2.3.2.1.6.1' => 52, # 52 % RH
  };

  fire_poll_timer($h);
  run_last_bc();

  is(main::ReadingsVal('UPS_IEM', 'env_probe_1_name', ''),     'Server Room', 'IEM probe name');
  is(main::ReadingsVal('UPS_IEM', 'env_probe_1_status', ''),   'connected',   'IEM probe status');
  is(main::ReadingsVal('UPS_IEM', 'env_probe_1_temp_c', ''),   '25.0',        '77 F converted to 25.0 C');
  is(main::ReadingsVal('UPS_IEM', 'env_probe_1_humidity', ''), '52',          'IEM probe humidity');
};

##############################################################################
# TEST 8: Offline Resilience, Reading Preservation & Recovery
##############################################################################

subtest 'Offline threshold, reading preservation & automatic recovery' => sub {
  reset_mock(); %KEYSTORE = (); %TIMERS = ();
  $main::init_done = 1;

  my ($h, $err) = create_device('UPS_Off', '192.0.2.60');
  ok(!defined($err), 'Device created');
  is(set_attr('UPS_Off', 'offlineThreshold', '2'), undef, 'offlineThreshold 2');

  $MOCK_SNMP{oids} = {
    '.1.3.6.1.4.1.318.1.1.1.4.1.1.0' => 2,
    '.1.3.6.1.4.1.318.1.1.1.2.1.1.0' => 2,
    '.1.3.6.1.4.1.318.1.1.1.2.3.1.0' => 1000,
    '.1.3.6.1.4.1.318.1.1.1.4.3.6.0' => 123456,
  };
  fire_poll_timer($h);
  run_last_bc();
  is(main::ReadingsVal('UPS_Off', 'online', ''),     '1',       'Initially online');
  is(main::ReadingsVal('UPS_Off', 'energy_kwh', ''), '1234.56', 'Initial energy recorded');

  # Failure #1: below threshold -> stays online, readings preserved
  $MOCK_SNMP{mode} = 'timeout';
  fire_poll_timer($h);
  run_last_bc();
  is(main::ReadingsVal('UPS_Off', 'poll_errors', ''), '1',       'poll_errors = 1');
  is(main::ReadingsVal('UPS_Off', 'online', ''),      '1',       'Still online after 1 transient error');
  is(main::ReadingsVal('UPS_Off', 'energy_kwh', ''),  '1234.56', 'Energy preserved on failure #1');

  # Failure #2: hits threshold -> Offline, readings STILL preserved!
  fire_poll_timer($h);
  run_last_bc();
  is(main::ReadingsVal('UPS_Off', 'poll_errors', ''), '2',       'poll_errors = 2');
  is(main::ReadingsVal('UPS_Off', 'online', ''),      '0',       'online = 0 at threshold');
  is(main::ReadingsVal('UPS_Off', 'state', ''),       'Offline', 'state = Offline');
  is(main::ReadingsVal('UPS_Off', 'energy_kwh', ''),  '1234.56', 'Energy preserved while Offline');
  is(main::ReadingsVal('UPS_Off', 'battery_pct', ''), '100.0',   'Battery preserved while Offline');

  # BlockingCall abort callback increments poll_errors cleanly
  fire_poll_timer($h);
  abort_last_bc();
  is(main::ReadingsVal('UPS_Off', 'poll_errors', ''), '3', 'BlockingCall abort incremented poll_errors');
  is(main::ReadingsVal('UPS_Off', 'last_error', ''),  'BlockingCall timeout', 'last_error set on abort');

  # Recovery
  $MOCK_SNMP{mode} = 'ok';
  fire_poll_timer($h);
  run_last_bc();
  is(main::ReadingsVal('UPS_Off', 'online', ''),      '1',    'Recovered to online = 1');
  is(main::ReadingsVal('UPS_Off', 'poll_errors', ''), '0',    'poll_errors reset to 0');
  is(main::ReadingsVal('UPS_Off', 'last_error', ''),  'none', 'last_error reset to none');
  like(main::ReadingsVal('UPS_Off', 'state', ''), qr/^Online/, 'state restored');
};

##############################################################################
# TEST 9: SNMP Write Commands & Safety Gates
##############################################################################

subtest 'Write commands safety gates (enableWrite, writeCommunity, selfTest, calib, outletGroup)' => sub {
  reset_mock(); %KEYSTORE = (); %TIMERS = ();
  $main::init_done = 1;

  my ($h, $err) = create_device('UPS_Wr', '192.0.2.70');
  ok(!defined($err), 'Write test device defined');

  # Blocked by default when enableWrite == 0
  like(main::APC_SNMP_Set($h, 'UPS_Wr', 'selfTest'), qr/enableWrite 1/, 'selfTest blocked when enableWrite=0');
  like(main::APC_SNMP_Set($h, 'UPS_Wr', 'runtimeCalibration', 'start'), qr/enableWrite 1/, 'calibration blocked when enableWrite=0');
  like(main::APC_SNMP_Set($h, 'UPS_Wr', 'outletGroup', '1', 'off'), qr/enableWrite 1/, 'outletGroup blocked when enableWrite=0');

  # Enable write, but still blocked without explicit snmpWriteCommunity (never uses public!)
  is(set_attr('UPS_Wr', 'enableWrite', '1'), undef, 'enableWrite 1 set');
  like(main::APC_SNMP_Set($h, 'UPS_Wr', 'selfTest'), qr/snmpWriteCommunity/, 'Write blocked without snmpWriteCommunity');

  # Configure write community & execute write commands
  is(main::APC_SNMP_Set($h, 'UPS_Wr', 'snmpWriteCommunity', 'private_wr'), undef, 'Write community set');

  is(main::APC_SNMP_Set($h, 'UPS_Wr', 'selfTest'), undef, 'selfTest dispatched non-blocking');
  run_last_bc();
  is($MOCK_SNMP{last_session}{-community}, 'private_wr', 'Used write community');
  is($MOCK_SNMP{last_set}[0], '.1.3.6.1.4.1.318.1.1.1.7.2.2.0', 'selfTest OID exact');
  is($MOCK_SNMP{last_set}[2], 2, 'selfTest INTEGER value 2');
  is(main::ReadingsVal('UPS_Wr', 'last_command', ''), 'selfTest: OK', 'last_command updated');

  is(main::APC_SNMP_Set($h, 'UPS_Wr', 'runtimeCalibration', 'cancel'), undef, 'calibration cancel dispatched');
  run_last_bc();
  is($MOCK_SNMP{last_set}[0], '.1.3.6.1.4.1.318.1.1.1.7.2.5.0', 'calibration OID exact');
  is($MOCK_SNMP{last_set}[2], 3, 'calibration cancel INTEGER value 3');

  is(main::APC_SNMP_Set($h, 'UPS_Wr', 'outletGroup', '2', 'reboot'), undef, 'outletGroup reboot dispatched');
  run_last_bc();
  is($MOCK_SNMP{last_set}[0], '.1.3.6.1.4.1.318.1.1.1.12.3.2.1.3.2', 'outletGroup 2 control OID exact');
  is($MOCK_SNMP{last_set}[2], 3, 'outletGroup reboot INTEGER value 3');
};

##############################################################################
# TEST 10: SNMPv2c noSuchObject, ratedPowerW runtime override, rediscover & missing Net::SNMP
##############################################################################

subtest 'SNMPv2c noSuchObject, ratedPowerW override/delete, rediscover & missing Net::SNMP' => sub {
  reset_mock(); %KEYSTORE = (); %TIMERS = ();
  $main::init_done = 1;

  my ($h, $err) = create_device('UPS_V2', '192.0.2.80');
  ok(!defined($err), 'SNMPv2c device created');
  is(set_attr('UPS_V2', 'snmpVersion', '2c'), undef, 'snmpVersion 2c set');

  $MOCK_SNMP{oids} = {
    '.1.3.6.1.4.1.318.1.1.1.4.1.1.0' => 2,
    '.1.3.6.1.4.1.318.1.1.1.2.1.1.0' => 2,
    '.1.3.6.1.4.1.318.1.1.1.2.2.1.0' => 95,
    '.1.3.6.1.4.1.318.1.1.1.4.3.3.0' => 100, # 10.0%
    '.1.3.6.1.4.1.318.1.1.1.1.2.5.0' => 'SMT1500I',
  };

  fire_poll_timer($h);
  run_last_bc();
  is($MOCK_SNMP{last_session}{-version}, 'snmpv2c', 'SNMPv2c session created');
  is(main::ReadingsVal('UPS_V2', 'battery_pct', ''), '95.0', 'SNMPv2c fell back cleanly from noSuchObject HighPrec');
  is(main::ReadingsVal('UPS_V2', 'power_w', ''),     '100',  '10.0% * 1000W = 100W');

  # Manual attr ratedPowerW override updates power_w immediately
  is(set_attr('UPS_V2', 'ratedPowerW', '1500'), undef, 'ratedPowerW override accepted');
  is(main::ReadingsVal('UPS_V2', 'rated_power_w', ''),      '1500',      'rated_power_w updated');
  is(main::ReadingsVal('UPS_V2', 'rated_power_source', ''), 'attribute', 'rated_power_source = attribute');
  is(main::ReadingsVal('UPS_V2', 'power_w', ''),            '150',       'power_w recalculated immediately to 150W');

  # Delete attr ratedPowerW restores table value immediately
  is(del_attr('UPS_V2', 'ratedPowerW'), undef, 'deleteattr ratedPowerW accepted');
  is(main::ReadingsVal('UPS_V2', 'rated_power_w', ''),      '1000',  'rated_power_w restored from table');
  is(main::ReadingsVal('UPS_V2', 'rated_power_source', ''), 'table', 'rated_power_source = table');
  is(main::ReadingsVal('UPS_V2', 'power_w', ''),            '100',   'power_w restored to 100W');

  # get rediscover invalidates profile & triggers discovery
  my $rdMsg = main::APC_SNMP_Get($h, 'UPS_V2', 'rediscover');
  like($rdMsg, qr/Rediscovery started/i, 'get rediscover returned message');
  ok(!defined($h->{helper}{profile}), 'profile cleared prior to rediscovery completion');
  run_last_bc();
  ok(defined($h->{helper}{profile}), 'profile repopulated after rediscovery');

  # Missing Net::SNMP handled gracefully without crashing
  local $INC{'Net/SNMP.pm'} = undef;
  local @INC = ();
  my $savedInc = delete $INC{'Net/SNMP.pm'};
  main::APC_SNMP_Set($h, 'UPS_V2', 'update');
  run_last_bc();
  $INC{'Net/SNMP.pm'} = $savedInc;
  like(main::ReadingsVal('UPS_V2', 'last_error', ''), qr/Net::SNMP missing/i, 'Graceful error when Net::SNMP unavailable');
};

##############################################################################
# TEST 11: Controls File Exact Byte Size Verification (when present)
##############################################################################

subtest 'controls_apc_snmp.txt exact byte size match' => sub {
  if (!-f $CONTROLS) {
    pass('controls_apc_snmp.txt not yet generated (skipped until created)');
    return;
  }
  my $actualSize = -s $MODULE_PM;
  open(my $fh, '<:raw', $CONTROLS) or die "Cannot read $CONTROLS: $!";
  local $/;
  my $txt = <$fh>;
  close($fh);

  unlike($txt, qr/\r\n/, 'controls_apc_snmp.txt has Unix LF line endings');
  ok($txt =~ /^UPD \d{4}-\d{2}-\d{2}_\d{2}:\d{2}:\d{2} (\d+) FHEM\/72_APC_SNMP\.pm$/m, 'controls entry format valid');
  is($1, $actualSize, "controls_apc_snmp.txt byte size ($1) matches FHEM/72_APC_SNMP.pm ($actualSize)");
};

done_testing();
