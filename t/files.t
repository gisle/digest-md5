use strict;
use warnings;

use Test::More;
use Digest::MD5 qw(md5 md5_hex md5_base64);

# To update the EBCDIC section even on a Latin 1 platform,
# run this script with $ENV{EBCDIC_MD5SUM} set to a true value.
# (You'll need to have Perl 5.7.3 or later, to have the Encode installed.)
# (And remember that under the Perl core distribution you should
#  also have the $ENV{PERL_CORE} set to a true value.)

my $EXPECT;
if (ord "A" == 193) { # EBCDIC
    $EXPECT = <<EOT;
0956ffb4f6416082b27d6680b4cf73fc  README
f9d533188a37309320d2805372db0b0e  MD5.xs
276da0aa4e9a08b7fe09430c9c5690aa  rfc1321.txt
EOT
} else {
    # This is the output of: 'md5sum README MD5.xs rfc1321.txt'
    $EXPECT = <<EOT;
2f93400875dbb56f36691d5f69f3eba5  README
f4b5da4e0f19b4c0ab374b7085ed8955  MD5.xs
754b9db19f79dbc4992f7166eb0f37ce  rfc1321.txt
EOT
}

if (!(-f "README") && -f "../README") {
   chdir("..") or die "Can't chdir: $!";
}

my $B64 = 1;
eval { require MIME::Base64; };
if ($@) {
    diag "$@: Will not test base64 methods";
    $B64 = 0;
}

plan tests => 3;

for (split /^/, $EXPECT) {
    my($md5hex, $file) = split ' ';
    my $base = $file;

    if ($ENV{PERL_CORE}) {
        # Don't have these in core.
        if ($file eq 'rfc1321.txt' or $file eq 'README') {
          SKIP: {
                skip "PERL_CORE: $file not available", 1;
            }
            next;
        }
    }

    unless (-f $file) {
        warn "No such file: $file\n";
        next;
    }

    if ($ENV{EBCDIC_MD5SUM}) {
        require Encode;
        my $data = cat_file($file);
        Encode::from_to($data, 'latin1', 'cp1047');
        diag md5_hex($data) . "  $base";
        pass("EBCDIC MD5 for $file");
        next;
    }

    my $md5bin = pack("H*", $md5hex);
    my $md5b64;
    if ($B64) {
        $md5b64 = MIME::Base64::encode($md5bin, "");
        chop($md5b64); chop($md5b64);   # remove padding
    }

    subtest $file => sub {
        is(digest_file($file, 'digest'), $md5bin, "$file: digest");
        is(digest_file($file, 'hexdigest'), $md5hex, "$file: hexdigest");

        if ($B64) {
            is(digest_file($file, 'b64digest'), $md5b64, "$file: b64digest");
        }

        my $data = cat_file($file);
        is(md5($data), $md5bin, "$file: md5()");
        is(md5_hex($data), $md5hex, "$file: md5_hex()");

        if ($B64) {
            is(md5_base64($data), $md5b64, "$file: md5_base64()");
        }

        is(Digest::MD5->new->add($data)->digest, $md5bin,
            "$file: MD5->new->add->digest");
        is(Digest::MD5->new->add($data)->hexdigest, $md5hex,
            "$file: MD5->new->add->hexdigest");

        if ($B64) {
            is(Digest::MD5->new->add($data)->b64digest, $md5b64,
                "$file: MD5->new->add->b64digest");
        }

        my @data = split //, $data;
        is(md5(@data), $md5bin, "$file: md5(\@data)");
        is(Digest::MD5->new->add(@data)->digest, $md5bin,
            "$file: MD5->new->add(\@data)->digest");

        my $md5 = Digest::MD5->new;
        for (@data) {
            $md5->add($_);
        }
        is($md5->digest, $md5bin, "$file: add()-loop digest");
    };
}


sub digest_file
{
    my($file, $method) = @_;
    $method ||= "digest";

    open(my $fh, '<', $file) or die "Can't open $file: $!";
    my $digest = Digest::MD5->new->addfile($fh)->$method();
    close($fh);

    $digest;
}

sub cat_file
{
    my($file) = @_;
    local $/;  # slurp
    open(my $fh, '<', $file) or die "Can't open $file: $!";

    # For PerlIO in case of UTF-8 locales.
    eval 'binmode($fh, ":bytes")' if $] >= 5.008;

    my $tmp = <$fh>;
    close($fh);
    $tmp;
}
