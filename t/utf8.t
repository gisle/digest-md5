#!perl -w

use strict;
use warnings;

use Test::More;

use Digest::MD5 qw(md5_hex);

my $str;
$str = "foo\xFF\x{100}";

eval {
    md5_hex($str);
};
like($@, qr/^(Big byte|Wide character)/,
     "wide character in input croaks");

my $exp = ord "A" == 193 ? # EBCDIC
    "c307ec81deba65e9a222ca81cd8f6ccd" :
    "503debffe559537231ed24f25651ec20"; # Latin 1

chop($str);  # only bytes left
is(md5_hex($str), $exp,
   "md5_hex after chopping wide char");

# reference
is(md5_hex("foo\xFF"), $exp,
   "md5_hex on byte string matches");

# autopromotion
SKIP: {
    skip "Perl too old for unicode semantics", 2 unless $] >= 5.007003;

    my $unistring = "Oslo.pm har sosialt medlemsm\xC3\xB8te onsdag 1. April 2008, klokken 18:30. Vi treffes p\xC3\xA5 Marhaba Caf\xC3\xA9, Keysersgate 1.";

    require Encode;
    $unistring = Encode::decode_utf8($unistring);
    ok(utf8::is_utf8($unistring), "string is UTF-8 flagged before md5_hex");

    md5_hex($unistring, "");
    ok(utf8::is_utf8($unistring), "UTF-8 flag preserved after md5_hex");
}

done_testing;
