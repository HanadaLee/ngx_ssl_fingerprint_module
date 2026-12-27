#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

for my $case (
    [ 1, 0, 'http on, stream off' ],
    [ 0, 1, 'http off, stream on' ],
    [ 0, 0, 'both off' ],
    [ 1, 1, 'both on' ],
) {
    my ($http_enabled, $stream_enabled, $name) = @$case;
    my $t = Test::Nginx->new()
        ->has(qw/http http_ssl stream stream_ssl stream_return socket_ssl
              ngx_ssl_fingerprint_module/)
        ->has_daemon('openssl');

    my $config = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_fingerprint __HTTP_SETTING__;
    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen 127.0.0.1:8443 ssl;
        return 200 "$ssl_fingerprint_ja4";
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_fingerprint __STREAM_SETTING__;
    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen 127.0.0.1:8444 ssl;
        return "$ssl_fingerprint_ja4";
    }
}

EOF

    $config =~ s/__HTTP_SETTING__/$http_enabled ? 'on' : 'off'/e;
    $config =~ s/__STREAM_SETTING__/$stream_enabled ? 'on' : 'off'/e;
    $t->write_file_expand('nginx.conf', $config);

    $t->write_file('openssl.conf', <<'EOF');
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

    my $d = $t->testdir();
    system('openssl req -x509 -new '
        . "-config $d/openssl.conf -subj /CN=localhost/ "
        . "-out $d/localhost.crt -keyout $d/localhost.key "
        . ">>$d/openssl.out 2>&1") == 0
        or die "Can't create certificate: $!\n";

    $t->run();

    my $http = http_content(http_get('/', SSL => 1,
                                     SSL_hostname => 'localhost'));
    my $stream = stream(
        PeerAddr => '127.0.0.1:' . port(8444),
        SSL => 1,
        SSL_hostname => 'localhost'
    )->io('');

    my $expected_http = $http_enabled ? qr/^t\d{2}/ : qr/^$/;
    my $expected_stream = $stream_enabled ? qr/^t\d{2}/ : qr/^$/;
    like($http, $expected_http, "$name HTTP setting");
    like($stream, $expected_stream, "$name Stream setting");

    my $error_log = $t->read_file('error.log');
    unlike($error_log, qr/\[alert\]/, "$name has no alert errors");
    unlike($error_log, qr/Sanitizer/i, "$name has no Sanitizer errors");

    $t->stop();
}

done_testing();
