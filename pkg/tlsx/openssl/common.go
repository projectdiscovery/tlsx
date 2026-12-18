package openssl

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/projectdiscovery/gologger"
	errorutils "github.com/projectdiscovery/utils/errors" //nolint
)

var (
	ErrParse             = errorutils.NewWithTag("openssl", "failed to parse openssl response")                       //nolint
	ErrCertParse         = errorutils.NewWithTag("openssl", "failed to parse server certificate")                     //nolint
	ErrNotImplemented    = errorutils.NewWithTag("openssl", "feature not implemented")                                //nolint
	ErrNotAvailable      = errorutils.NewWithTag("openssl", "executable not installed or in PATH")                    //nolint
	ErrNoSession         = errorutils.NewWithTag("openssl", "session not created/found")                              //nolint
	ErrProxyNotSupported = errorutils.NewWithTag("openssl", "socks5 proxy is not supported by the openssl scan mode") //nolint
)

var (
	BinaryPath   = ""
	OPENSSL_CONF = ""
	IsLibreSSL   = false
	PkgTag       = "" // Header or Tag value that will be reflected in all errors (include openssl(libressl) and version)
)

// Certain distro provide openssl config with different min protocol version ex: Ubuntu 18,19,20 etc
// In such case override using a config file in the user's cache directory with below config
// this override is only done to openssl and not `LibreSSL`(due to certain inconsistencies).
var openSSLConfig string = `openssl_conf = default_conf

[ default_conf ]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = SSLv3
CipherString = DEFAULT:@SECLEVEL=0
`

func init() {
	if runtime.GOOS == "windows" {
		BinaryPath, _ = exec.LookPath("openssl.exe")
	} else {
		BinaryPath, _ = exec.LookPath("openssl")
	}
	if BinaryPath == "" {
		// not available or failed to get return
		gologger.Debug().Label("openssl").Msg("openssl binary not found skipping")
		return
	}
	if err := openSSLSetup(); err != nil {
		gologger.Debug().Label("openssl").Msg(err.Error()) //nolint
	}
}

const (
	configDirPerm  = 0o700
	configFilePerm = 0o600
)

// writeOpenSSLConfig writes openSSLConfig to <user cache dir>/tlsx/openssl.cnf
// and returns its path, or an empty path on error. It avoids os.TempDir, which
// is shared by all users on most Linux systems: the first user to write a fixed
// file name there owns it, and other users can neither write nor trust it.
func writeOpenSSLConfig() (string, error) {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("could not locate user cache dir: %w", err)
	}

	dir := filepath.Join(cacheDir, "tlsx")

	err = os.MkdirAll(dir, configDirPerm)
	if err != nil {
		return "", fmt.Errorf("could not create config dir: %w", err)
	}

	path := filepath.Join(dir, "openssl.cnf")

	err = os.WriteFile(path, []byte(openSSLConfig), configFilePerm)
	if err != nil {
		return "", fmt.Errorf("could not write config file: %w", err)
	}

	return path, nil
}

// fetch openssl version
func openSSLSetup() errorutils.Error { //nolint
	// run the version probe without exporting OPENSSL_CONF: the generated
	// config is OpenSSL-only and LibreSSL fails to load it
	IsLibreSSL = true
	result, err := execOpenSSL(context.TODO(), []string{"version"})
	IsLibreSSL = false
	if err != nil {
		return errorutils.NewWithErr(err).WithTag("openssl").Msgf("%s", result.Stderr) //nolint
	}
	arr := strings.Fields(result.Stdout)
	if len(arr) < 2 {
		return errorutils.NewWithTag("openssl", fmt.Sprintf("failed to parse openssl version got %q", result.Stdout)) //nolint
	}
	if arr[0] == "LibreSSL" {
		IsLibreSSL = true
	}
	// else assume given is openssl
	OpenSSLVersion := arr[1]
	// This config is only valid for openssl and not "LibreSSL"
	if !IsLibreSSL {
		OPENSSL_CONF, err = writeOpenSSLConfig()
		if err != nil {
			gologger.Debug().Label("openssl").Msgf("Failed to create openssl.cnf file: %v", err)
		}
		PkgTag = "OpenSSL" + OpenSSLVersion
	} else {
		PkgTag = "LibreSSL" + OpenSSLVersion
	}

	return nil
}

// check if openssl if available for use
func IsAvailable() bool {
	return BinaryPath != ""
}

// UseOpenSSLBinary From Path
func UseOpenSSLBinary(binpath string) {
	BinaryPath = binpath
	if err := openSSLSetup(); err != nil {
		// do not fallback
		gologger.Fatal().Label("openssl").Msg(err.Error()) //nolint
	}
}
