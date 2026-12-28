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
	ErrALPNNotSupported  = errorutils.NewWithTag("openssl", "alpn is not supported by the openssl scan mode")         //nolint
)

var (
	BinaryPath     = ""
	OPENSSL_CONF   = ""
	IsLibreSSL     = false
	traceSupported = false
	PkgTag         = "" // Header or Tag value that will be reflected in all errors (include openssl(libressl) and version)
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
// and returns its path. When the user cache dir is unknown or not writable
// (HOME unset, read-only root filesystem), it falls back to a new file with a
// random name in os.TempDir, owned by the current user. It never uses a fixed
// file name in os.TempDir, which is shared by all users on most Linux systems:
// the first user to write it owns it, and other users can neither write nor
// trust it.
func writeOpenSSLConfig() (string, error) {
	path, err := writeCachedOpenSSLConfig()
	if err == nil {
		return path, nil
	}

	path, tmpErr := writeTempOpenSSLConfig()
	if tmpErr != nil {
		return "", fmt.Errorf("%w; %w", err, tmpErr)
	}

	return path, nil
}

// writeTempOpenSSLConfig writes openSSLConfig to a new file in os.TempDir.
func writeTempOpenSSLConfig() (string, error) {
	f, err := os.CreateTemp("", "tlsx-openssl-*.cnf")
	if err != nil {
		return "", fmt.Errorf("could not create temp config file: %w", err)
	}

	_, err = f.WriteString(openSSLConfig)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("could not write temp config file: %w", err)
	}

	return f.Name(), nil
}

// writeCachedOpenSSLConfig writes openSSLConfig to <user cache dir>/tlsx/openssl.cnf.
func writeCachedOpenSSLConfig() (string, error) {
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
	traceSupported = false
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
	IsLibreSSL = arr[0] == "LibreSSL"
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
	if !IsLibreSSL {
		help, _ := execOpenSSL(context.TODO(), []string{"s_client", "-help"})
		if help != nil {
			traceSupported = supportsOpenSSLTrace(help.Stdout + "\n" + help.Stderr)
		}
	}

	return nil
}

func supportsOpenSSLTrace(helpOutput string) bool {
	for _, line := range strings.Split(helpOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "-trace" {
			return true
		}
	}
	return false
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
