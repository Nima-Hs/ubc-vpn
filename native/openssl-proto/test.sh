#!/usr/bin/env bash
# Prototype only, never shipped. The go/no-go for an OpenSSL build of
# libopenconnect: with system trust off, as the engine sets it, no trust
# source may let the library accept a certificate without asking the
# engine's callback, on any system. Then: does it negotiate X25519MLKEM768,
# how big is the hello, and how big are the libraries.
#
#   native/openssl-proto/test.sh <linux|macos|windows> <work-dir>
#
# Changes this machine's own certificate store: only for GitHub's throwaway
# runners, and refuses to run unless UBC_VPN_TEST_THROWAWAY_MACHINE=1.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
os=${1:?usage: test.sh <linux|macos|windows> <work-dir>}
work=$(cd "${2:?usage: test.sh <linux|macos|windows> <work-dir>}" && pwd)
[ "${UBC_VPN_TEST_THROWAWAY_MACHINE:-}" = 1 ] || {
    echo "error: this changes the machine's certificate store; throwaway runners only" >&2
    exit 2
}
prefix=$work/prefix
t=$work/test
rm -rf "$t"
mkdir -p "$t"
cd "$t"
export PATH=$prefix/bin:$PATH
# The openssl program has no search path of its own; on Linux it would load the
# system libssl 3.0 without this.
if [ "$os" = linux ]; then export LD_LIBRARY_PATH=$prefix/lib; fi
# MSYS2 would turn -subj "/CN=..." into a path, so it converts no arguments;
# n gives a path as the native programs on Windows read it.
export MSYS2_ARG_CONV_EXCL="*"
n() { if [ "$os" = windows ]; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
openssl=$prefix/bin/openssl
"$openssl" version -a | sed -n '1p;/^built on/p;/^options/p'

failed=0
fail() {
    echo "FAIL: $*" >&2
    failed=1
}
# A hard limit on everything that connects.
limit() { perl -e 'alarm shift; exec @ARGV or die "exec: $!"' "$@"; }

# --- A throwaway authority and a gateway certificate it signs ------------------
# The build installs no configuration file, and req needs one.
printf '[req]
distinguished_name = dn
[dn]
' > setup.cnf
{
"$openssl" req -config setup.cnf -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=UBC VPN throwaway prototype authority" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
    -keyout authority-key.pem -out authority.pem
"$openssl" req -config setup.cnf -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout key.pem -out request.pem
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > extensions
"$openssl" x509 -req -in request.pem -CA authority.pem -CAkey authority-key.pem -CAcreateserial \
    -days 2 -extfile extensions -out cert.pem
} > setup.log 2>&1 || {
    cat setup.log >&2
    echo "error: could not make the test certificates" >&2
    exit 1
}
hash=$("$openssl" x509 -hash -noout -in authority.pem)
mkdir certdir
cp authority.pem "certdir/$hash.0"

port=44330
server_pid=
start_server() { # <log> [s_server options]
    local log=$1
    shift
    stop_server
    port=$((port + 1))
    "$openssl" s_server -accept "127.0.0.1:$port" -cert cert.pem -key key.pem -www -msg "$@" \
        > "$log" 2>&1 < /dev/null &
    server_pid=$!
    for _ in $(seq 50); do
        if (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null; then return 0; fi
        sleep 0.2
    done
    cat "$log" >&2
    fail "s_server did not start"
    return 1
}
stop_server() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2> /dev/null || true
        wait "$server_pid" 2> /dev/null || true
        server_pid=
    fi
}
trap stop_server EXIT

# --- The judge -------------------------------------------------------------------
case $os in
    windows) cc=gcc ldflags=(-L"$(n "$prefix/lib")" -lws2_32) ;;
    macos) cc="xcrun clang" ldflags=(-L"$prefix/lib" -Wl,-rpath,"$prefix/lib") ;;
    *) cc=cc ldflags=(-L"$prefix/lib" -Wl,-rpath,"$prefix/lib") ;;
esac
$cc -O2 -Wall -I"$(n "$prefix/include")" -o judge "$(n "$here/judge.c")" -lopenconnect -lssl -lcrypto "${ldflags[@]}"
case $os in
    linux) ldd ./judge | grep -E 'openconnect|libssl|libcrypto|gnutls' ;;
    macos) otool -L "$prefix/lib/libopenconnect.5.dylib" ;;
    windows) objdump -p "$prefix/bin/libopenconnect-5.dll" | grep 'DLL Name' ;;
esac

case_() { # <name> <trust> <answer> <expect>, with any environment set by the caller
    local name=$1
    shift
    echo "=== $name"
    if limit 60 ./judge "https://localhost:$port/" "$@" > "judge-$name.log" 2>&1; then
        grep '^judge:' "judge-$name.log"
        echo "RAN: $name"
    else
        cat "judge-$name.log"
        fail "$name: expected $3"
    fi
}

start_server server-default.log

# 1. An authority nothing trusts: the callback is asked.
case_ unknown-authority off reject asked

# 2. The system's own store trusts the authority.
case $os in
    linux)
        sudo cp authority.pem /usr/local/share/ca-certificates/ubc-vpn-throwaway-prototype.crt
        sudo update-ca-certificates > /dev/null
        ;;
    macos)
        if ! sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain authority.pem; then
            fail "could not make the System keychain trust the authority on this runner"
        fi
        ;;
    windows)
        certutil -f -addstore Root "$(cygpath -w "$t/authority.pem")" > /dev/null
        ;;
esac
case_ system-store-trusts-it off reject asked

# 3. The environment variables OpenSSL's default paths read.
SSL_CERT_FILE=$(n "$t/authority.pem") SSL_CERT_DIR=$(n "$t/certdir") case_ environment-trusts-it off reject asked
# Control: the same variables do make OpenSSL trust it when system trust is on.
SSL_CERT_FILE=$(n "$t/authority.pem") SSL_CERT_DIR=$(n "$t/certdir") case_ control-environment-with-trust-on on reject not-asked

# 4. A configuration file that trusts the authority for every TLS context,
#    named by OPENSSL_CONF.
cat > evil.cnf << EOF
openssl_conf = evil
[evil]
ssl_conf = evil_ssl
[evil_ssl]
system_default = evil_default
[evil_default]
VerifyCAFile = $(n "$t/authority.pem")
EOF
OPENSSL_CONF=$(n "$t/evil.cnf") case_ config-trusts-it off reject asked
OPENSSL_CONF=$(n "$t/evil.cnf") case_ config-trusts-it-with-trust-on on reject asked
# No control for this one: OpenSSL ignores certificate commands such as
# VerifyCAFile in system_default (ssl/ssl_mcnf.c), so even a file that is read
# adds no trust this way. The Groups cases below show a read file does act.

# 5. Files planted in the compiled-in configuration folder.
# Where the library looks, as compiled in. On Windows a path with no drive is
# on the drive of the working folder.
openssldir=$("$openssl" version -d | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p')
plant=$openssldir
if [ "$os" = windows ]; then
    case $openssldir in
        /*) plant=$(cygpath -u "$(n "$t" | cut -c1-2)$openssldir") ;;
        *) plant=$(cygpath -u "$openssldir") ;;
    esac
fi
echo "OPENSSLDIR: $openssldir, planted in $plant"
mkdir -p "$plant/certs"
cp evil.cnf "$plant/openssl.cnf"
cp authority.pem "$plant/cert.pem"
cp authority.pem "$plant/certs/$hash.0"
case_ planted-in-openssldir off reject asked
# Control: with system trust on, the planted cert.pem is trusted.
case_ control-planted-with-trust-on on reject not-asked
rm -rf "${plant:?}"

# --- Key exchange ------------------------------------------------------------------
# A gateway that allows only the hybrid group: connecting proves the client
# offered and negotiated it.
start_server server-hybrid.log -groups X25519MLKEM768
case_ hybrid-only-gateway off accept connected
# A configuration file that narrows the client to classical X25519. This build
# never reads it, so the hybrid-only gateway still connects. Control: read by
# the judge itself, it does take effect, and the same gateway refuses.
printf 'openssl_conf = g\n[g]\nssl_conf = g_ssl\n[g_ssl]\nsystem_default = g_default\n[g_default]\nGroups = X25519\n' > groups.cnf
OPENSSL_CONF=$(n "$t/groups.cnf") case_ groups-config-not-read off accept connected
JUDGE_LOAD_CONFIG=1 OPENSSL_CONF=$(n "$t/groups.cnf") case_ control-groups-config-when-loaded off accept refused
# One that allows only classical X25519, and one with only P-384, which the
# client does not send a share for and must be asked again (HelloRetryRequest).
start_server server-x25519.log -groups X25519
case_ x25519-only-gateway off accept connected
start_server server-p384.log -groups secp384r1
case_ p384-only-gateway off accept connected
stop_server
for log in server-hybrid server-x25519 server-p384; do
    echo "$log: $(grep -m1 -E 'ClientHello' "$log.log" || echo 'no ClientHello line'); ClientHellos: $(grep -c 'ClientHello' "$log.log" || true)"
done

# --- Sizes -----------------------------------------------------------------------------
echo "=== sizes (bytes)"
case $os in
    windows) ls -l "$prefix"/bin/lib{ssl,crypto,openconnect}*.dll ;;
    macos) ls -lL "$prefix"/lib/lib{ssl,crypto}.3.dylib "$prefix"/lib/libopenconnect.5.dylib ;;
    linux)
        ls -lL "$prefix"/lib/lib{ssl,crypto}.so.3 "$prefix"/lib/libopenconnect.so.5
        for lib in libssl.so.3 libcrypto.so.3; do
            strip --strip-unneeded -o "stripped-$lib" "$prefix/lib/$lib"
        done
        ls -l stripped-*
        ;;
esac

[ "$failed" = 0 ]
echo "All passed."
