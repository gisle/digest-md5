#!perl -w

use strict;
use warnings;

use Test::More tests => 9;

use Digest::MD5 qw(md5_hex);

my $a = Digest::MD5->new;
$a->add("a");
my $b = $a->clone;

is($b->clone->hexdigest, md5_hex("a"),
   "clone of partial state matches");

$a->add("a");
is($a->hexdigest, md5_hex("aa"),
   "original continues independently after clone");

is($a->hexdigest, md5_hex(""),
   "hexdigest resets state");

$b->add("b");
is($b->clone->hexdigest, md5_hex("ab"),
   "clone after further add");

$b->add("c");
is($b->clone->hexdigest, md5_hex("abc"),
   "clone after two adds");

# Test that cloning picks up the correct class for subclasses.
{
   package MD5;
   @MD5::ISA = qw(Digest::MD5);
}

$a = MD5->new;
$a->add("a");
$b = $a->clone;

is(ref($b), "MD5", "clone preserves subclass");
is($b->add("b")->hexdigest, md5_hex("ab"),
   "cloned subclass computes correct digest");

# Test reset() method
my $c = Digest::MD5->new;
$c->add("hello");
$c->reset;
is($c->hexdigest, md5_hex(""),
   "reset() clears accumulated state");

$c->add("world");
$c->reset;
$c->add("foo");
is($c->hexdigest, md5_hex("foo"),
   "reset() mid-stream allows fresh computation");
