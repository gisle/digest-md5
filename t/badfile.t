use strict;
use warnings;

use Test::More tests => 2;

use Digest::MD5 ();

my $md5 = Digest::MD5->new;

eval {
   use vars qw(*FOO);
   $md5->addfile(*FOO);
};
like($@, qr/^Bad filehandle: FOO at/, "addfile with unopened glob croaks");

open(BAR, "no-existing-file.$$");
eval {
    $md5->addfile(*BAR);
};
like($@, qr/^No filehandle passed at/, "addfile with closed filehandle croaks");
