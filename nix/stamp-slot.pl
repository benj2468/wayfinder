#!/usr/bin/env perl
# Stamp a build identity into a wayfinder binary's identity slot.
#
#   stamp-slot.pl FILE VERSION COMMIT
#
# The slot is a 16-byte magic followed by 144 bytes, defined in
# libs/wayfinder-version/src/lib.rs (`slot`); the two must agree. The payload
# is `VERSION NUL COMMIT NUL`, zero-padded. Refuses anything but exactly one
# blank slot, so it can neither miss (a binary built without it would report
# "unknown" while looking stamped) nor patch some unrelated bytes that happen
# to match.
use strict;
use warnings;

my ( $file, $version, $commit ) = @ARGV;
die "usage: $0 FILE VERSION COMMIT\n" unless defined $commit;

my $magic    = "WFYIDENTSLOT\xa5\x5a\xc3\x3c";
my $capacity = 144;

open( my $in, '<:raw', $file ) or die "$file: $!\n";
local $/;
my $data = <$in>;
close $in;

my $at = index( $data, $magic );
die "$file: no identity slot (was it built without wayfinder-version's std feature?)\n"
  if $at < 0;
die "$file: more than one identity slot\n"
  if index( $data, $magic, $at + 1 ) >= 0;
die "$file: identity slot is already stamped\n"
  unless substr( $data, $at + length $magic, $capacity ) eq "\0" x $capacity;

my $payload = "$version\0$commit\0";
die "identity does not fit in the slot ($capacity bytes): $version / $commit\n"
  if length($payload) > $capacity or $version =~ /\0/ or $commit =~ /\0/;
$payload .= "\0" x ( $capacity - length $payload );

substr( $data, $at + length $magic, $capacity ) = $payload;

open( my $out, '>:raw', $file ) or die "$file: $!\n";
print $out $data;
close $out or die "$file: $!\n";
