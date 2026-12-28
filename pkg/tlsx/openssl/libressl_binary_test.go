package openssl

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func setupFakeBinary(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script based fake binary")
	}
	t.Setenv("OPENSSL_CONF", "")
	origPath, origConf, origLibre, origTag, origTrace := BinaryPath, OPENSSL_CONF, IsLibreSSL, PkgTag, traceSupported
	t.Cleanup(func() {
		BinaryPath, OPENSSL_CONF, IsLibreSSL, PkgTag, traceSupported = origPath, origConf, origLibre, origTag, origTrace
	})
	bin := filepath.Join(t.TempDir(), "openssl")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	return bin
}

// fake OpenSSL: execOpenSSL passes the subcommand as argv[0], which a shell
// script cannot observe, so it reports the exported OPENSSL_CONF instead
const fakeOpenSSL = `if [ -n "$OPENSSL_CONF" ]; then echo "conf=$OPENSSL_CONF"; exit 0; fi
echo 'OpenSSL 3.0.2 15 Mar 2022'
`

func assertConfExported(t *testing.T) {
	t.Helper()
	res, err := execOpenSSL(t.Context(), []string{"s_client"})
	if err != nil || res.Stdout != "conf="+OPENSSL_CONF+"\n" {
		t.Fatalf("OPENSSL_CONF not exported on later call: err=%v stdout=%q", err, res.Stdout)
	}
}

func TestUseOpenSSLBinaryLibreSSLAfterOpenSSL(t *testing.T) {
	// fake LibreSSL that fails to load the OpenSSL-only config
	bin := setupFakeBinary(t, "if [ -n \"$OPENSSL_CONF\" ]; then echo 'Error configuring OpenSSL' >&2; exit 1; fi\necho 'LibreSSL 3.3.6'\n")
	// state as left by init() when OpenSSL was found first on PATH
	IsLibreSSL = false
	OPENSSL_CONF = filepath.Join(t.TempDir(), "openssl.cnf")

	UseOpenSSLBinary(bin)
	if !IsLibreSSL || PkgTag != "LibreSSL3.3.6" {
		t.Fatalf("libressl not detected: IsLibreSSL=%v PkgTag=%q", IsLibreSSL, PkgTag)
	}
}

func TestUseOpenSSLBinaryOpenSSLKeepsConf(t *testing.T) {
	bin := setupFakeBinary(t, fakeOpenSSL)
	// state as left by init() when LibreSSL was found first on PATH
	IsLibreSSL, OPENSSL_CONF = true, ""
	UseOpenSSLBinary(bin)
	if IsLibreSSL || PkgTag != "OpenSSL3.0.2" || OPENSSL_CONF == "" {
		t.Fatalf("unexpected state: IsLibreSSL=%v PkgTag=%q OPENSSL_CONF=%q", IsLibreSSL, PkgTag, OPENSSL_CONF)
	}
	assertConfExported(t)
}

func TestInitSetupKeepsConf(t *testing.T) {
	BinaryPath = setupFakeBinary(t, fakeOpenSSL)
	IsLibreSSL, OPENSSL_CONF = false, ""
	if err := openSSLSetup(); err != nil {
		t.Fatal(err)
	}
	if OPENSSL_CONF == "" {
		t.Fatal("OPENSSL_CONF cleared after setup")
	}
	assertConfExported(t)
}
