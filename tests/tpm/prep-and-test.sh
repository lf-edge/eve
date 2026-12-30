
#!/bin/bash
# Copyright (c) 2023 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
set -e

CWD=$(pwd)

SNIFF=0
for arg in "$@"; do
    case "$arg" in
        -sniff) SNIFF=1 ;;
    esac
done

TPM_SRV_PORT=1337
TPM_CTR_PORT=$((TPM_SRV_PORT + 1))
EK_HANDLE=0x81000001
SRK_HANDLE=0x81000002
AIK_HANDLE=0x81000003
QUOTE_KEY_HANDLE=0x81000004
ECDH_HANDLE=0x81000005
DEVICE_KEY_HANDLE=0x817FFFFF
EK_CERT_HANDLE=0x01C00002
EVE_TPM_STATE=/tmp/eve-tpm
EVE_TPM_CTRL="$EVE_TPM_STATE/ctrl.sock"
# this path is hardcoded in the pkg/pillar/evetpm/testhelper.go, so if you change
# it here, change it there too.
EVE_TPM_SRV="$EVE_TPM_STATE/srv.sock"

echo "[+] Installing build dependencies and tpm2-tools ..."
export DEBIAN_FRONTEND=noninteractive
sudo -E apt-get -qq update -y > /dev/null
sudo -E apt-get install -y -qq -o Dpkg::Options::="--force-confdef" \
    curl git tpm2-tools automake autoconf autoconf-archive libtool \
    build-essential libssl-dev libgnutls28-dev gnutls-bin libtasn1-dev \
    libjson-glib-dev libjson-c-dev libseccomp-dev expect gawk net-tools \
    socat libtirpc-dev > /dev/null

# Purge distro ZFS and libtpms so their libraries can't shadow the versions we
# build from source below.
sudo -E apt-get remove -y -qq --purge 'libtpms*' 'libzfs*' 'libnvpair*' \
    'libzpool*' 'libzfslinux*' 'zfs*' > /dev/null 2>&1 || true

# Build libtpms from the same commit as pkg/vtpm/Dockerfile
echo "[+] Building libtpms from source (commit fd5b417) ..."
LIBTPMS_BUILD=$(mktemp -d)
git clone --branch stable-0.10 https://github.com/stefanberger/libtpms.git "$LIBTPMS_BUILD"
cd "$LIBTPMS_BUILD"
git checkout fd5b4174622032e131b70389b40ec6add4da3237
./autogen.sh --prefix=/usr --with-tpm2 > /dev/null
make -j "$(getconf _NPROCESSORS_ONLN)" > /dev/null
sudo make install > /dev/null
sudo ldconfig

# Build swtpm from the same commit as pkg/vtpm/Dockerfile
echo "[+] Building swtpm from source (commit 732bbd6) ..."
SWTPM_BUILD=$(mktemp -d)
git clone https://github.com/stefanberger/swtpm.git "$SWTPM_BUILD"
cd "$SWTPM_BUILD"
git checkout 732bbd6ad3a52b9552b5a1620e03a9f6449a1aab
./autogen.sh --prefix=/usr > /dev/null
make -j "$(getconf _NPROCESSORS_ONLN)" > /dev/null
sudo make install > /dev/null

echo "[+] Building zfs (pillar dependency)..."
ZFS_BUILD=$(mktemp -d)
ZFS_URL="https://github.com/openzfs/zfs/archive/refs/tags/zfs-2.3.3.tar.gz"
curl -sL "$ZFS_URL" | tar -xz --strip-components=1 -C "$ZFS_BUILD"
cd "$ZFS_BUILD"
./autogen.sh > /dev/null
./configure \
  --prefix=/usr \
  --with-tirpc \
  --sysconfdir=/etc \
  --mandir=/usr/share/man \
  --infodir=/usr/share/info \
  --localstatedir=/var \
  --with-config=user \
  --with-udevdir=/lib/udev \
  --disable-systemd \
  --disable-static > /dev/null
./scripts/make_gitrev.sh > /dev/null
make -j "$(getconf _NPROCESSORS_ONLN)" > /dev/null
sudo make install-strip > /dev/null
sudo ldconfig

echo "[+] preparing the environment ..."
rm -rf $EVE_TPM_STATE
mkdir -p $EVE_TPM_STATE

flushtpm() {
  tpm2 flushcontext -t
  tpm2 flushcontext -l
  tpm2 flushcontext -s
}

echo "[+] swtpm version and capabilities:"
swtpm --version
swtpm socket --tpm2 --print-capabilities
echo "========================================================"

swtpm socket --tpm2 \
    --server port="$TPM_SRV_PORT" \
    --ctrl type=tcp,port="$TPM_CTR_PORT" \
    --tpmstate dir="$EVE_TPM_STATE" \
    --flags startup-clear &

PID=$!

# Set Transmission Interface (TCTI) to swtpm tcp socket, so tpm2-tools use it
# instead of the default char device interface.
export TPM2TOOLS_TCTI="swtpm:host=localhost,port=$TPM_SRV_PORT"

# start fresh
tpm2 clear

# The ek, srk and aik are created here based on what we do in createOtherKeys
# in pkg/pillar/cmd/tpmmgr/tpmmgr.go.
#
# create Endorsement Key, use -L to set the standard EK auth policy,
# so we end up with the same EK as EVE creates.
printf '\x83\x71\x97\x67\x44\x84\xb3\xf8\x1a\x90\xcc\x8d\x46\xa5\xd7\x24\xfd\x52\xd7\x6e\x06\x52\x0b\x64\xf2\xa1\xda\x1b\x33\x14\x69\xaa' > "$EVE_TPM_STATE/ek_policy.bin"
tpm2 createprimary -C e -G rsa2048:aes128cfb -g sha256 -c ek.ctx \
    -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt' \
    -L "$EVE_TPM_STATE/ek_policy.bin"
flushtpm

# Issue an EK certificate from a test CA for the TCG EK (default template L-1,
# derived transiently, as a vendor certifies it), and store it in the standard
# EK cert NV index (0x01C00002) with the CA certificate in the EK certificate
# chain range (0x01C00100).
EK_CERT_HANDLE=0x01C00002
EK_CHAIN_HANDLE=0x01C00100
EK_CERT_FILE="$EVE_TPM_STATE/ek_test.cert.der"
EK_CA_FILE="$EVE_TPM_STATE/ek_test_ca.cert.der"
tpm2 createek -G rsa -c tcg_ek.ctx -u /dev/null
tpm2 readpublic -c tcg_ek.ctx -f pem -o "$EVE_TPM_STATE/tcg_ek.pub.pem" > /dev/null
flushtpm
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$EVE_TPM_STATE/ek_test_ca.key" \
    -out "$EVE_TPM_STATE/ek_test_ca.cert.pem" -days 365 -subj "/CN=Test EK CA/" 2>/dev/null
openssl x509 -in "$EVE_TPM_STATE/ek_test_ca.cert.pem" -outform DER -out "$EK_CA_FILE"
openssl req -new -newkey rsa:2048 -nodes -keyout "$EVE_TPM_STATE/ek_test.key" \
    -subj "/CN=Test EK Cert/" -out "$EVE_TPM_STATE/ek_test.csr" 2>/dev/null
# No authorityInfoAccess: TestValidGetEkCert in vcomlink downloads its URLs.
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,keyEncipherment' \
    > "$EVE_TPM_STATE/ek_test.ext"
openssl x509 -req -in "$EVE_TPM_STATE/ek_test.csr" \
    -force_pubkey "$EVE_TPM_STATE/tcg_ek.pub.pem" \
    -CA "$EVE_TPM_STATE/ek_test_ca.cert.pem" -CAkey "$EVE_TPM_STATE/ek_test_ca.key" \
    -CAcreateserial -days 365 -extfile "$EVE_TPM_STATE/ek_test.ext" \
    -outform DER -out "$EK_CERT_FILE" 2>/dev/null
tpm2 nvdefine $EK_CERT_HANDLE -C o -s "$(wc -c < "$EK_CERT_FILE")" -a "authread|ownerwrite"
tpm2 nvwrite $EK_CERT_HANDLE -C o -i "$EK_CERT_FILE"
tpm2 nvdefine $EK_CHAIN_HANDLE -C o -s "$(wc -c < "$EK_CA_FILE")" -a "ownerread|ownerwrite"
tpm2 nvwrite $EK_CHAIN_HANDLE -C o -i "$EK_CA_FILE"
rm tcg_ek.ctx
flushtpm

# create srk
tpm2 createprimary -C o -G rsa2048:aes128cfb -g sha256 -c srk.ctx \
                   -a 'restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth'
flushtpm

# create aik
tpm2 createprimary -C o -G rsa:rsassa-sha256:null -g sha256 -c aik.ctx \
                   -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign|noda'
flushtpm

# create quote key (same as aik but at different handle for attestation)
tpm2 createprimary -C o -G rsa:rsassa-sha256:null -g sha256 -c quotekey.ctx \
                   -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign|noda'
flushtpm

# create ecdh key
tpm2 createprimary -C o -G ecc256:ecdh-sha256 -c ecdh.ctx \
                   -a 'noda|decrypt|sensitivedataorigin|userwithauth'
flushtpm

# create device key (used for device certificate and EncryptDecryptUsingTpm)
tpm2 createprimary -C o -G ecc256 -g sha256 -c device.ctx \
                   -a 'sign|noda|decrypt|sensitivedataorigin|userwithauth'
flushtpm

# create and store a self signed EK certificate in NV index
openssl genrsa -out ek_temp.key 2048 2>/dev/null
openssl req -new -x509 -key ek_temp.key \
        -out ek_cert.pem -days 3650 \
        -subj "/CN=TPM Endorsement Key" 2>/dev/null


# store it
openssl x509 -in ek_cert.pem -outform DER -out ek_cert.der 2>/dev/null
EK_CERT_SIZE=$(wc -c < ek_cert.der)
tpm2 nvdefine $EK_CERT_HANDLE -C o -s $EK_CERT_SIZE \
    -a "ownerread|ownerwrite|authread|policywrite|ppwrite" 2>/dev/null || true
tpm2 nvwrite $EK_CERT_HANDLE -C o -i ek_cert.der 2>/dev/null
flushtpm

# make persisted know-good-handles out of ek, srk, aik, quotekey, ecdh and device keys.
tpm2 evictcontrol -C o -c ek.ctx $EK_HANDLE;flushtpm
tpm2 evictcontrol -C o -c srk.ctx $SRK_HANDLE;flushtpm
tpm2 evictcontrol -C o -c aik.ctx $AIK_HANDLE;flushtpm
tpm2 evictcontrol -C o -c quotekey.ctx $QUOTE_KEY_HANDLE;flushtpm
tpm2 evictcontrol -C o -c ecdh.ctx $ECDH_HANDLE;flushtpm
tpm2 evictcontrol -C o -c device.ctx $DEVICE_KEY_HANDLE;flushtpm

# create device certificate (required by EncryptDecryptUsingTpm)
# The EncryptDecryptUsingTpm function only needs to extract the ECC public key
# from the certificate, so for testing we create a simple self-signed cert.
openssl ecparam -genkey -name prime256v1 -out "$EVE_TPM_STATE/device.key.pem" 2>/dev/null
openssl req -new -x509 -key "$EVE_TPM_STATE/device.key.pem" \
        -out "$EVE_TPM_STATE/device.cert.pem" \
        -days 3650 -subj "/O=The Linux Foundation/CN=EVE" \
        -set_serial 1 2>/dev/null

# Create ECDH certificate signed by device certificate
# We use a temporary key for CSR, but force the public key to be the TPM's ECDH key
tpm2 readpublic -c $ECDH_HANDLE -f pem -o "$EVE_TPM_STATE/ecdh.pub.pem" 2>/dev/null
openssl ecparam -genkey -name prime256v1 -out "$EVE_TPM_STATE/temp_ecdh.key" 2>/dev/null
openssl req -new -key "$EVE_TPM_STATE/temp_ecdh.key" \
    -subj "/CN=Device ECDH certificate" \
    -out "$EVE_TPM_STATE/ecdh.csr" 2>/dev/null

openssl x509 -req -in "$EVE_TPM_STATE/ecdh.csr" \
    -CA "$EVE_TPM_STATE/device.cert.pem" \
    -CAkey "$EVE_TPM_STATE/device.key.pem" \
    -CAcreateserial \
    -out "$EVE_TPM_STATE/ecdh.cert.pem" \
    -days 365 \
    -force_pubkey "$EVE_TPM_STATE/ecdh.pub.pem" 2>/dev/null

# Clean up temps
rm "$EVE_TPM_STATE/temp_ecdh.key" "$EVE_TPM_STATE/ecdh.csr" "$EVE_TPM_STATE/ecdh.pub.pem"

# clean up
rm -f ek.ctx srk.ctx aik.ctx quotekey.ctx ecdh.ctx device.ctx ek_temp.key ek_cert.pem ek_cert.der

# kill swtpm, we are going to start it again with unix sockets
kill $PID

# start swtpm again, but this time with unix sockets for tests to use,
# in case we need to debug this, cat the log file.
SNIFFER_PID=""
if [ "$SNIFF" -eq 1 ]; then
    # In sniff mode, swtpm listens on a separate socket and the sniffer
    # bridges EVE_TPM_SRV → srv.real.sock so tests connect transparently.
    EVE_TPM_SRV_REAL="$EVE_TPM_STATE/srv.real.sock"
    swtpm socket --tpm2 \
        --flags startup-clear \
        --server type=unixio,path="$EVE_TPM_SRV_REAL" \
        --ctrl type=unixio,path="$EVE_TPM_CTRL" \
        --tpmstate dir="$EVE_TPM_STATE" \
        --log file="$EVE_TPM_STATE/swtpm.log" &
    PID=$!
    echo "[+] Building sniffer ..."
    (cd "$CWD/tests/tpm/sniffer" && go build -buildvcs=false -o sniffer .)
    "$CWD/tests/tpm/sniffer/sniffer" \
        -real "$EVE_TPM_SRV_REAL" \
        -listen "$EVE_TPM_SRV" &
    SNIFFER_PID=$!
    echo "[+] Sniffer started (PID $SNIFFER_PID), intercepting TPM traffic on $EVE_TPM_SRV"
else
    swtpm socket --tpm2 \
        --flags startup-clear \
        --server type=unixio,path="$EVE_TPM_SRV" \
        --ctrl type=unixio,path="$EVE_TPM_CTRL" \
        --tpmstate dir="$EVE_TPM_STATE" \
        --log file="$EVE_TPM_STATE/swtpm.log" &
    PID=$!
fi

# copy test data, so it is accessible from the go tests
cp "$CWD/tests/tpm/testdata/binary_bios_measurement" $EVE_TPM_STATE
cp "$CWD/tests/tpm/testdata/measurefs_tpm_event_log" $EVE_TPM_STATE
cp "$CWD/tests/tpm/testdata/ec_key_leading_zero.pem" $EVE_TPM_STATE
openssl req -new -x509 -key "$EVE_TPM_STATE/ec_key_leading_zero.pem" \
        -out "$EVE_TPM_STATE/ec_key_leading_zero.cert" \
        -days 1337 -subj "/CN=ECDH Test Key With Leading Zero/"

# give swtpm time to start and init the TPM
sleep 1

# disable set -e so all tests run regardless of individual failures
set +e

# add any test that requires the TPM here ...
echo "[+] Running tests ..."
echo "========================================================"

FAILED=0
run_test() {
    "$@"
    local rc=$?
    if [ $rc -ne 0 ]; then
        echo "[!] FAILED: $*"
        FAILED=1
    fi
}

run_test sh -c "cd \"$CWD/pkg/pillar/evetpm\" && go test -v -race -coverprofile=\"evetpm.coverage.txt\" -covermode=atomic"
run_test sh -c "cd \"$CWD/pkg/pillar/cmd/msrv\" && go test -v -test.run '^(TestTpmActivateCred|TestTpmQuote)$' -coverprofile=\"actcred.coverage.txt\" -covermode=atomic"
run_test sh -c "cd \"$CWD/pkg/pillar/cmd/vcomlink\" && go test -v -coverprofile=\"vcomlink.coverage.txt\" -covermode=atomic"
run_test sh -c "cd \"$CWD/pkg/vtpm/swtpm-vtpm\" && go test -v -test.run ^TestLaunchWithRealTPMEncryption$ ./src/ -coverprofile=\"swtpm-vtpm.coverage.txt\" -covermode=atomic"

# we are done, kill swtpm and sniffer
kill $PID
[ -n "$SNIFFER_PID" ] && kill "$SNIFFER_PID"
rm -rf $EVE_TPM_STATE

exit $FAILED
