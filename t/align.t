# Test that md5 works on unaligned memory blocks

use strict;
use warnings;

use Test::More tests => 1;

use Digest::MD5 qw(md5_hex);

my $str = "\100" x 20;
substr($str, 0, 1) = "";  # chopping off first char makes the string unaligned

is(md5_hex($str), "c7ebb510e59ee96f404f288d14cc656a",
   "md5_hex on unaligned string");
