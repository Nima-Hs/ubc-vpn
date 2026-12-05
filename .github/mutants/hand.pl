#!/usr/bin/env perl
# The files of hand-written mutants (.github/mutants/hand/*.json) and the
# one change each makes. Used by hand.sh and hand-mutants.yml. Perl with
# only its core modules, because Linux, macOS and Git Bash on Windows all
# have it, and none has jq everywhere a developer runs the tests.
#
#   hand.pl check <file>...
#       Each file is well formed, and no id is used twice in any of them.
#   hand.pl plan <changed> <file>...
#       The matrix of shards hand-mutants.yml runs, as JSON: every file when
#       <changed> is `all`, otherwise those that a path in the file <changed>
#       (one path per line) reaches: the file itself, a file one of its
#       mutants changes, a path under its `paths`, or a path named in a
#       mutant's test or in its setup, since weakening the test that must
#       catch a mutant is what the mutant is there to show.
#   hand.pl artifacts <file>
#       The file's artifacts, one "<workflow> <name>" per line.
#   hand.pl verify <dir>
#       Every file in <dir> is listed in <dir>/SHA256SUMS, as sha256sum
#       writes it, with that SHA-256, and every file listed is there. No
#       links. The producing workflow writes SHA256SUMS into the artifact.
#   hand.pl split <file> <shard> <shards> <dir>
#       This shard's mutants, one folder each in <dir>, and the file's setup
#       and time limit.
#   hand.pl apply <path> <find> <replace>
#       Replaces the text in file <find> with that in file <replace>, in
#       <path>. The text must be there exactly once.
#
# A file of mutants:
#
#   {
#     "os": ["linux", "macos"],          where each mutant runs
#     "paths": ["packaging/macos/"],     optional: changes here run them too
#     "artifacts": [{"workflow": "installer-macos.yml", "name": "pkg"}],
#     "setup": "bash ...",               optional: once per shard, unmutated
#     "timeout": 1800,                   optional: seconds per test run
#     "mutants": [
#       {
#         "id": "check-any-line",        letters, digits, '.', '_', '-'
#         "file": ".github/ran/check.sh",
#         "find": "grep -qxF",           exactly once in the file
#         "replace": "grep -qF",
#         "test": "bash .github/ran/test.sh",
#         "expect": "must not satisfy"   in the test's output when it fails
#       }
#     ]
#   }
use strict;
use warnings;
use JSON::PP;

my %RUNNER = (linux => 'ubuntu-24.04', windows => 'windows-latest', macos => 'macos-latest');
# Mutants per shard. A file with more is split over several runners of
# each of its OSes.
my $PER_SHARD = 4;

sub fail { print STDERR "$_[0]\n"; exit 1 }

sub slurp {
  my ($path) = @_;
  open my $fh, '<:raw', $path or fail("Cannot read $path: $!");
  local $/;
  my $text = <$fh>;
  close $fh;
  return defined $text ? $text : '';
}

sub spew {
  my ($path, $text) = @_;
  open my $fh, '>:raw', $path or fail("Cannot write $path: $!");
  print {$fh} $text;
  close $fh or fail("Cannot write $path: $!");
}

sub is_string { defined $_[0] && !ref $_[0] && length $_[0] }

# A path in the repository: relative, with no `..` and no odd characters.
sub is_path {
  my ($p) = @_;
  return is_string($p) && $p =~ m{^[A-Za-z0-9_.][A-Za-z0-9_./-]*$} && $p !~ m{(^|/)\.\.(/|$)};
}

# Reads and checks one file. Returns the decoded object.
sub load {
  my ($file) = @_;
  my $data = eval { JSON::PP->new->utf8->decode(slurp($file)) };
  fail("$file: not JSON: $@") unless defined $data;
  fail("$file: not an object") unless ref $data eq 'HASH';
  my %known = map { $_ => 1 } qw(os paths artifacts setup timeout mutants);
  for my $key (sort keys %$data) {
    fail("$file: unknown key '$key'") unless $known{$key};
  }
  my $os = $data->{os};
  fail("$file: os must be a list of linux, windows and macos")
    unless ref $os eq 'ARRAY' && @$os && !grep { !is_string($_) || !$RUNNER{$_} } @$os;
  my %seen_os;
  for (@$os) { fail("$file: os '$_' is named twice") if $seen_os{$_}++ }
  my $paths = $data->{paths} // [];
  fail("$file: paths must be a list of paths") unless ref $paths eq 'ARRAY' && !grep { !is_path($_) } @$paths;
  my $artifacts = $data->{artifacts} // [];
  fail("$file: artifacts must be a list") unless ref $artifacts eq 'ARRAY';
  for my $a (@$artifacts) {
    fail("$file: each artifact needs a workflow file name and an artifact name")
      unless ref $a eq 'HASH' && keys %$a == 2
      && is_string($a->{workflow}) && $a->{workflow} =~ /^[A-Za-z0-9_.-]+\.ya?ml$/
      && is_string($a->{name}) && $a->{name} =~ /^[A-Za-z0-9_.-]+$/;
  }
  fail("$file: setup must be a command") if exists $data->{setup} && !is_string($data->{setup});
  fail("$file: timeout must be whole seconds, 1 to 7200")
    if exists $data->{timeout} && !(defined $data->{timeout} && $data->{timeout} =~ /^[1-9][0-9]*$/ && $data->{timeout} <= 7200);
  my $mutants = $data->{mutants};
  fail("$file: mutants must be a list with at least one") unless ref $mutants eq 'ARRAY' && @$mutants;
  my %mkeys = map { $_ => 1 } qw(id file find replace test expect);
  for my $i (0 .. $#$mutants) {
    my $m = $mutants->[$i];
    my $n = $i + 1;
    fail("$file: mutant $n is not an object") unless ref $m eq 'HASH';
    for my $key (sort keys %$m) { fail("$file: mutant $n: unknown key '$key'") unless $mkeys{$key} }
    fail("$file: mutant $n: the id must be letters, digits, '.', '_' and '-'")
      unless is_string($m->{id}) && $m->{id} =~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
    my $id = $m->{id};
    fail("$file: $id: file must be a path in the repository") unless is_path($m->{file});
    fail("$file: $id: find must be some text") unless is_string($m->{find});
    fail("$file: $id: replace must be text") unless defined $m->{replace} && !ref $m->{replace};
    fail("$file: $id: replace must differ from find") if $m->{replace} eq $m->{find};
    fail("$file: $id: test must be a command on one line, with no tabs")
      unless is_string($m->{test}) && $m->{test} !~ /[\t\r\n]/;
    fail("$file: $id: expect must be some text the failing test prints")
      unless is_string($m->{expect}) && $m->{expect} !~ /[\r\n]/;
  }
  return $data;
}

sub check_all {
  my @files = @_;
  fail("No files of mutants.") unless @files;
  my (%ids, @loaded);
  for my $file (@files) {
    my $data = load($file);
    for my $m (@{ $data->{mutants} }) {
      fail("$file: the id '$m->{id}' is used in $ids{$m->{id}} too") if $ids{ $m->{id} };
      $ids{ $m->{id} } = $file;
    }
    push @loaded, [$file, $data];
  }
  return @loaded;
}

my $command = shift // '';
if ($command eq 'check') {
  my @loaded = check_all(@ARGV);
  my $count = 0;
  $count += @{ $_->[1]{mutants} } for @loaded;
  print scalar(@loaded) . " files, $count mutants.\n";
} elsif ($command eq 'plan') {
  my $changed = shift;
  fail("Usage: hand.pl plan <changed> <file>...") unless defined $changed;
  my @loaded = check_all(@ARGV);
  my @paths;
  if ($changed ne 'all') {
    @paths = grep { length } split /\r?\n/, slurp($changed);
  }
  my @include;
  for my $entry (@loaded) {
    my ($file, $data) = @$entry;
    my $wanted = $changed eq 'all';
    for my $p (@paths) {
      last if $wanted;
      $wanted = 1 if $p eq $file;
      $wanted = 1 if grep { $p eq $_->{file} } @{ $data->{mutants} };
      $wanted = 1 if grep { substr($p, 0, length $_) eq $_ } @{ $data->{paths} // [] };
      $wanted = 1 if grep { index($_->{test}, $p) >= 0 } @{ $data->{mutants} };
      $wanted = 1 if defined $data->{setup} && index($data->{setup}, $p) >= 0;
    }
    next unless $wanted;
    my $count = @{ $data->{mutants} };
    my $shards = int(($count + $PER_SHARD - 1) / $PER_SHARD);
    for my $os (@{ $data->{os} }) {
      for my $shard (0 .. $shards - 1) {
        push @include, { file => $file, os => $os, runner => $RUNNER{$os}, shard => $shard, shards => $shards };
      }
    }
  }
  print JSON::PP->new->canonical->encode({ include => \@include }), "\n";
} elsif ($command eq 'split') {
  my ($file, $shard, $shards, $dir) = @ARGV;
  fail("Usage: hand.pl split <file> <shard> <shards> <dir>") unless defined $dir && @ARGV == 4;
  fail("The shard must be a number below the number of shards.")
    unless $shard =~ /^[0-9]+$/ && $shards =~ /^[1-9][0-9]*$/ && $shard < $shards;
  my (undef, $data) = @{ (check_all($file))[0] };
  mkdir $dir or fail("Cannot make $dir: $!");
  spew("$dir/setup", $data->{setup} // '');
  spew("$dir/timeout", ($data->{timeout} // 1800) . "\n");
  my $n = 0;
  my $mutants = $data->{mutants};
  for my $i (0 .. $#$mutants) {
    next unless $i % $shards == $shard;
    $n++;
    my $m = $mutants->[$i];
    mkdir "$dir/$n" or fail("Cannot make $dir/$n: $!");
    for my $key (qw(id file find replace test expect)) {
      my $text = $m->{$key};
      utf8::encode($text);
      spew("$dir/$n/$key", $text);
    }
  }
  spew("$dir/count", "$n\n");
  print "$n of the " . scalar(@$mutants) . " mutants in $file are in shard $shard of $shards.\n";
} elsif ($command eq 'apply') {
  my ($path, $find_file, $replace_file) = @ARGV;
  fail("Usage: hand.pl apply <path> <find> <replace>") unless defined $replace_file && @ARGV == 3;
  fail("There is no file $path.") unless -f $path;
  my $text = slurp($path);
  my $find = slurp($find_file);
  my $replace = slurp($replace_file);
  # A checkout on Windows can have CRLF line ends; the file of mutants has
  # LF ones.
  if (index($text, "\r\n") >= 0) {
    s/\r?\n/\r\n/g for $find, $replace;
  }
  my ($count, $from) = (0, 0);
  while ((my $at = index($text, $find, $from)) >= 0) {
    $count++;
    $from = $at + 1;
  }
  fail("The text to replace is not in $path.") if $count == 0;
  fail("The text to replace is in $path $count times; it must be there once.") if $count > 1;
  substr($text, index($text, $find), length $find) = $replace;
  spew($path, $text);
} elsif ($command eq 'artifacts') {
  my ($file) = @ARGV;
  fail("Usage: hand.pl artifacts <file>") unless defined $file && @ARGV == 1;
  my (undef, $data) = @{ (check_all($file))[0] };
  print "$_->{workflow} $_->{name}\n" for @{ $data->{artifacts} // [] };
} elsif ($command eq 'verify') {
  my ($dir) = @ARGV;
  fail("Usage: hand.pl verify <dir>") unless defined $dir && @ARGV == 1;
  require Digest::SHA;
  require File::Find;
  fail("There is no SHA256SUMS in $dir.") unless -f "$dir/SHA256SUMS" && !-l "$dir/SHA256SUMS";
  my %listed;
  for my $line (split /\n/, slurp("$dir/SHA256SUMS")) {
    $line =~ s/\r$//;
    next if $line eq '';
    fail("$dir/SHA256SUMS: not a line of sha256sum: $line")
      unless $line =~ /^([0-9a-f]{64}) [ *](.+)$/;
    my ($sum, $path) = ($1, $2);
    $path =~ s{^\./}{};
    fail("$dir/SHA256SUMS: $path is not a path inside the artifact") unless is_path($path);
    fail("$dir/SHA256SUMS: $path is listed twice") if exists $listed{$path};
    $listed{$path} = $sum;
  }
  fail("$dir/SHA256SUMS lists no file.") unless %listed;
  my @found;
  File::Find::find({ no_chdir => 1, wanted => sub {
    my $rel = substr($File::Find::name, length($dir) + 1);
    return if $rel eq '' || $rel eq 'SHA256SUMS';
    fail("$dir/$rel is a link.") if -l $File::Find::name;
    push @found, $rel if -f $File::Find::name;
  } }, $dir);
  for my $rel (sort @found) {
    fail("$dir/$rel is not listed in SHA256SUMS.") unless exists $listed{$rel};
    my $sum = Digest::SHA->new(256)->addfile("$dir/$rel", 'b')->hexdigest;
    fail("$dir/$rel does not match its SHA-256 in SHA256SUMS.") unless $sum eq $listed{$rel};
  }
  my %have = map { $_ => 1 } @found;
  for my $rel (sort keys %listed) {
    fail("$dir/$rel is listed in SHA256SUMS but is not there.") unless $have{$rel};
  }
  print scalar(@found) . " files in $dir match SHA256SUMS.\n";
} else {
  fail("Usage: hand.pl check|plan|split|apply|artifacts|verify ...");
}
