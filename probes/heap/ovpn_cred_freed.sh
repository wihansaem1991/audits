#!/bin/bash
# OpenVPN credential residue measurement (Linux).  Which freed heap blocks still hold
# a user password, a management-interface password or a private-key passphrase?
# Uses ovpn_keysrc_freed.so (LD_PRELOAD free()/realloc() scanner) with OW_SECRETS from the env;
# an unpatched OpenVPN build is enough.
#
# Layout (W=~/audit-work/ovcred):
#   $W/openvpn          source (git archive of the commit under test)
#   $W/build/src/openvpn/openvpn   built with -O1 -g -fno-omit-frame-pointer
#   $W/ovpn_keysrc_freed.so
# Usage: ovpn_cred_freed.sh <scenario>...   scenarios: authfile mgmt askpass keyfile inline
set -u
W=${W:-$HOME/audit-work/ovcred}
OV=${OV:-$W/build/src/openvpn/openvpn}
SO=$W/ovpn_keysrc_freed.so
R=$W/run
PORT=${PORT:-31295}
MPORT=${MPORT:-31296}
# >= 16 bytes, >= 12 distinct bytes per 16-byte window (scanner rule)
PW_FILE='Kq7mZ2vR9xL4pT8wJ3nB6'      # --auth-user-pass file password
PW_MGMT='Hc5Ye1Uo0Ga4Ws8Dk2Fj7'      # password sent over the management interface
PW_KEY='Nb3Qv7Xt1Lm9Pz5Rc8Ws2'       # private key passphrase (--askpass file)
PW_INLINE='Ej6Tg2Ar8Ky4Hm0Sd5Vu3'    # password in an inline <auth-user-pass> block
mkdir -p "$R"; cd "$R" || exit 2
export PATH="$HOME/.local/bin:$PATH"
export LD_LIBRARY_PATH="$HOME/.local/lib:$HOME/.local/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

mkcerts() {
    [ -f ca.crt ] && return
    printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=x\n' > openssl.cnf
    export OPENSSL_CONF=$R/openssl.cnf
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt \
        -subj "/CN=owtest-ca" -days 3 -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    for who in server client; do
        local eku=serverAuth; [ $who = client ] && eku=clientAuth
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $who.key -out $who.csr \
            -subj "/CN=owtest-$who" 2>/dev/null
        printf 'keyUsage=digitalSignature,keyAgreement\nextendedKeyUsage=%s\n' $eku > $who.ext
        openssl x509 -req -in $who.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out $who.crt -days 3 \
            -extfile $who.ext 2>/dev/null
    done
    # encrypted copy of the client key for --askpass
    openssl pkey -in client.key -aes256 -passout "pass:$PW_KEY" -out client-enc.key
    printf 'owuser\n%s\n' "$PW_FILE" > up.txt
    printf '%s\n' "$PW_KEY" > keypass.txt
    printf '#!/bin/sh\nexit 0\n' > accept.sh
    chmod 600 up.txt keypass.txt client-enc.key; chmod 700 accept.sh
    # tls-crypt-v2 keys (generated without the scanner)
    "$OV" --genkey tls-crypt-v2-server srv.tcv2 >/dev/null
    "$OV" --genkey tls-crypt-v2-client cli.tcv2 --tls-crypt-v2 srv.tcv2 >/dev/null
    # client config with the private key and the credentials inline
    { echo '<key>'; cat client.key; echo '</key>'; echo '<auth-user-pass>'; echo owuser; echo "$PW_INLINE"; echo '</auth-user-pass>'; } > inline.ovpn
    chmod 600 srv.tcv2 cli.tcv2 inline.ovpn
}
# a 21-character slice of the base64 body (line 2) of a PEM-like file
slice() { sed -n 2p "$1" | cut -c5-25; }

SRV_PID=""; CLI_PID=""
wait_log() { local i; for ((i = 0; i < $3 * 5; i++)); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.2; done; return 1; }
alive() { kill -0 "$1" 2>/dev/null; }
stop_pid() { local pid=$1 i; [ -z "$pid" ] && return; alive "$pid" || return; kill -TERM "$pid" 2>/dev/null
    for ((i = 0; i < $2 * 5; i++)); do alive "$pid" || return; sleep 0.2; done; kill -KILL "$pid" 2>/dev/null; }

start_server() { local name=$1; shift
    LD_PRELOAD=$SO OW_LOG=$R/$name.srv.ow "$OV" --mode server --tls-server --dev null --local 127.0.0.1 \
        --lport $PORT --proto udp --server 10.78.0.0 255.255.255.0 --ifconfig-noexec --route-noexec \
        --ca ca.crt --cert server.crt --key server.key --dh none --verb 3 --script-security 2 \
        --auth-user-pass-verify "$R/accept.sh" via-env "$@" > $name.srv.log 2>&1 &
    SRV_PID=$!
    wait_log $name.srv.log "Initialization Sequence Completed" 10 || { echo "server did not start"; tail -5 $name.srv.log; }
}
start_client() { local name=$1; shift
    LD_PRELOAD=$SO OW_LOG=$R/$name.cli.ow "$OV" --client --dev null --nobind --remote 127.0.0.1 $PORT udp \
        --ca ca.crt --cert client.crt --remote-cert-tls server --ifconfig-noexec --route-noexec --verb 3 \
        --resolv-retry 0 --connect-retry-max 1 "$@" > $name.cli.log 2>&1 &
    CLI_PID=$!
}

report() { python3 -I - "$R" "$1" "$OV" <<'PY'
import glob, re, subprocess, sys
R, name, OV = sys.argv[1:4]
def resolve(fr):
    m = re.match(r'(\S+?)\+0x([0-9a-f]+)(\((\w+)\))?$', fr)
    if not m: return fr
    mod, off, _, sym = m.groups()
    if mod == 'openvpn':
        o = subprocess.run(['addr2line', '-f', '-i', '-p', '-C', '-e', OV, '0x' + off], capture_output=True, text=True).stdout.strip().replace('\n', ' <- ')
        return re.sub(r'/home/\S*/openvpn/src/openvpn/', '', o)
    return (sym or '') + '@' + mod
for who in ('srv', 'cli'):
    for path in sorted(glob.glob(f'{R}/{name}.{who}.ow.*')):
        lines = open(path).read().splitlines()
        summ = [l for l in lines if l.startswith('OW_SUMMARY') and 'openvpn' in l]
        if not summ: continue
        print(f'[{name}/{who}] {summ[0]}')
        hits = [l for l in lines if l.startswith('OW_HIT')]
        if not hits: print('  blocks with secret bytes: 0')
        for h in hits:
            m = re.match(r'OW_HIT (\S+) size=(\d+) off=(\d+) count=(\d+) present=\{(.*?)\} alloc=\[(.*?)\] free=\[(.*)\]$', h)
            if not m: print('  ' + h); continue
            nm, size, off, cnt, pres, a, f = m.groups()
            print(f'  HIT {nm}: {size}-byte block x{cnt}, secrets in it: {pres}')
            print('    alloc: ' + ' | '.join(resolve(x) for x in a.split()[:4]))
            print('    free:  ' + ' | '.join(resolve(x) for x in f.split()[:5]))
PY
}

scenario() { local s=$1
    echo "=== scenario $s"; rm -f $s.srv.* $s.cli.*
    case $s in
    authfile)   # client reads username/password from a file; server checks it with a via-env script
        start_server $s
        start_client $s --key client.key --auth-user-pass up.txt
        wait_log $s.cli.log "Initialization Sequence Completed" 15 || echo "client did not connect"
        sleep 2; stop_pid $CLI_PID 10; stop_pid $SRV_PID 10 ;;
    mgmt)       # client asks for the password over the management interface (as GUIs do)
        start_server $s
        start_client $s --key client.key --auth-user-pass --management 127.0.0.1 $MPORT \
            --management-query-passwords --management-hold
        sleep 1
        python3 -I - $MPORT "$PW_MGMT" <<'PY'
import socket, sys, time
port, pw = int(sys.argv[1]), sys.argv[2]
s = socket.create_connection(('127.0.0.1', port), timeout=10)
buf = b''
def until(tok, t=15):
    global buf
    end = time.time() + t
    while tok not in buf and time.time() < end:
        try: buf += s.recv(4096)
        except socket.timeout: break
    return tok in buf
s.sendall(b'hold release\n')
until(b">PASSWORD:Need 'Auth' username/password")
s.sendall(b'username "Auth" owuser\n')
s.sendall(('password "Auth" "%s"\n' % pw).encode())
until(b'CONNECTED,SUCCESS', 20)
time.sleep(1)
s.sendall(b'signal SIGTERM\n'); time.sleep(1); s.close()
PY
        sleep 2; stop_pid $CLI_PID 10; stop_pid $SRV_PID 10 ;;
    askpass)    # client private key decrypted with the passphrase from an --askpass file
        start_server $s
        start_client $s --key client-enc.key --askpass keypass.txt --auth-user-pass up.txt
        wait_log $s.cli.log "Initialization Sequence Completed" 15 || echo "client did not connect"
        sleep 2; stop_pid $CLI_PID 10; stop_pid $SRV_PID 10 ;;
    keyfile)    # tls-crypt-v2 server and client keys read from files
        start_server $s --tls-crypt-v2 srv.tcv2
        start_client $s --key client.key --tls-crypt-v2 cli.tcv2 --auth-user-pass up.txt
        wait_log $s.cli.log "Initialization Sequence Completed" 15 || echo "client did not connect"
        sleep 2; stop_pid $CLI_PID 10; stop_pid $SRV_PID 10 ;;
    inline)     # private key and credentials inline in the client config file
        start_server $s
        start_client $s --config inline.ovpn
        wait_log $s.cli.log "Initialization Sequence Completed" 15 || echo "client did not connect"
        sleep 2; stop_pid $CLI_PID 10; stop_pid $SRV_PID 10 ;;
    esac
    grep -h -E 'AUTH_FAILED|Initialization Sequence Completed|ERROR|Exiting' $s.cli.log | head -3
    report $s
}

mkcerts
export OW_SECRETS="pw_file=str:$PW_FILE,pw_mgmt=str:$PW_MGMT,pw_key=str:$PW_KEY,pw_inline=str:$PW_INLINE,tcv2_srv=str:$(slice srv.tcv2),tcv2_cli=str:$(slice cli.tcv2),inline_key=str:$(slice client.key)"
echo "OW_SECRETS=$OW_SECRETS" | sed 's/str:[^,]*/str:<...>/g'
for s in "$@"; do scenario "$s"; done
