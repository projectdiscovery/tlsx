package supportedgroups

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const maxCapturedHandshakeBytes = 64 * 1024

// RecordingConn keeps a bounded copy of bytes read from a TLS connection so
// the encrypted TLS 1.3 EncryptedExtensions message can be inspected after the
// TLS implementation has completed the handshake.
type RecordingConn struct {
	net.Conn
	mu   sync.Mutex
	data []byte
}

// NewRecordingConn wraps conn and records the first TLS handshake bytes read.
func NewRecordingConn(conn net.Conn) *RecordingConn {
	return &RecordingConn{Conn: conn}
}

func (c *RecordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		remaining := maxCapturedHandshakeBytes - len(c.data)
		if remaining > 0 {
			captured := n
			if captured > remaining {
				captured = remaining
			}
			c.data = append(c.data, p[:captured]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

// SnapshotAndClear returns a copy of the recorded bytes and clears the buffer.
func (c *RecordingConn) SnapshotAndClear() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	data := bytes.Clone(c.data)
	clear(c.data)
	c.data = nil
	return data
}

// KeyLogCapture captures only the TLS 1.3 server handshake traffic secret.
// The key log is kept in memory and is never written to disk or output.
type KeyLogCapture struct {
	mu     sync.Mutex
	secret []byte
}

func (k *KeyLogCapture) Write(p []byte) (int, error) {
	scanner := bufio.NewScanner(bytes.NewReader(p))
	for scanner.Scan() {
		fields := bytes.Fields(scanner.Bytes())
		if len(fields) != 3 || !bytes.Equal(fields[0], []byte("SERVER_HANDSHAKE_TRAFFIC_SECRET")) {
			continue
		}
		secret := make([]byte, hex.DecodedLen(len(fields[2])))
		if _, err := hex.Decode(secret, fields[2]); err != nil {
			clear(secret)
			continue
		}
		k.mu.Lock()
		clear(k.secret)
		k.secret = secret
		k.mu.Unlock()
	}
	return len(p), nil
}

// TakeServerHandshakeSecret returns the captured secret and clears the capture.
func (k *KeyLogCapture) TakeServerHandshakeSecret() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	secret := bytes.Clone(k.secret)
	clear(k.secret)
	k.secret = nil
	return secret
}

// FromTLS13Records extracts the server-advertised supported_groups list from
// TLS 1.3 records captured during a completed handshake. It returns advertised
// false when the extension is absent or the handshake cannot be decoded.
func FromTLS13Records(records, serverHandshakeSecret []byte, cipherSuite uint16) ([]string, bool) {
	if len(serverHandshakeSecret) == 0 {
		return nil, false
	}
	newAEAD, hashFunc, keySize, ok := cipherParameters(cipherSuite)
	if !ok {
		return nil, false
	}
	key, iv, ok := trafficKeyAndIV(hashFunc, serverHandshakeSecret, keySize)
	if !ok {
		return nil, false
	}
	defer clear(key)
	defer clear(iv)
	aead, err := newAEAD(key)
	if err != nil {
		return nil, false
	}

	var handshake bytes.Buffer
	var sequence uint64
	for len(records) >= 5 {
		header := records[:5]
		recordLength := int(binary.BigEndian.Uint16(header[3:5]))
		if recordLength > len(records)-5 {
			return nil, false
		}
		record := records[5 : 5+recordLength]
		recordType := header[0]
		records = records[5+recordLength:]

		switch recordType {
		case 20: // TLS 1.3 compatibility ChangeCipherSpec
			continue
		case 22: // cleartext handshake records, including ServerHello
			handshake.Write(record)
		case 23: // TLS 1.3 encrypted handshake records
			plaintext, ok := openRecord(aead, iv, sequence, header, record)
			sequence++
			if !ok {
				return nil, false
			}
			contentType, content, ok := unwrapTLS13InnerPlaintext(plaintext)
			if !ok || contentType != 22 {
				clear(plaintext)
				return nil, false
			}
			handshake.Write(content)
			clear(plaintext)
		default:
			return nil, false
		}

		if groups, advertised, complete := parseEncryptedExtensions(handshake.Bytes()); complete {
			return groups, advertised
		}
	}
	return nil, false
}

func cipherParameters(cipherSuite uint16) (func([]byte) (cipher.AEAD, error), func() hash.Hash, int, bool) {
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256:
		return newAESGCM, sha256.New, 16, true
	case tls.TLS_AES_256_GCM_SHA384:
		return newAESGCM, sha512.New384, 32, true
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return chacha20poly1305.New, sha256.New, chacha20poly1305.KeySize, true
	default:
		return nil, nil, 0, false
	}
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func trafficKeyAndIV(hashFunc func() hash.Hash, secret []byte, keySize int) ([]byte, []byte, bool) {
	key, ok := expandLabel(hashFunc, secret, "key", keySize)
	if !ok {
		return nil, nil, false
	}
	iv, ok := expandLabel(hashFunc, secret, "iv", 12)
	if !ok {
		clear(key)
		return nil, nil, false
	}
	return key, iv, true
}

func expandLabel(hashFunc func() hash.Hash, secret []byte, label string, length int) ([]byte, bool) {
	fullLabel := []byte("tls13 " + label)
	if len(fullLabel) > 255 || length > 65535 {
		return nil, false
	}
	info := make([]byte, 2+1+len(fullLabel)+1)
	binary.BigEndian.PutUint16(info[:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:], fullLabel)
	info[len(info)-1] = 0 // empty context
	defer clear(info)

	reader := hkdf.Expand(hashFunc, secret, info)
	output := make([]byte, length)
	if _, err := io.ReadFull(reader, output); err != nil {
		clear(output)
		return nil, false
	}
	return output, true
}

func openRecord(aead cipher.AEAD, iv []byte, sequence uint64, header, ciphertext []byte) ([]byte, bool) {
	nonce := bytes.Clone(iv)
	defer clear(nonce)
	var sequenceBytes [8]byte
	binary.BigEndian.PutUint64(sequenceBytes[:], sequence)
	for i := range sequenceBytes {
		nonce[len(nonce)-len(sequenceBytes)+i] ^= sequenceBytes[i]
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, header)
	return plaintext, err == nil
}

func unwrapTLS13InnerPlaintext(plaintext []byte) (byte, []byte, bool) {
	for len(plaintext) > 0 && plaintext[len(plaintext)-1] == 0 {
		plaintext = plaintext[:len(plaintext)-1]
	}
	if len(plaintext) == 0 {
		return 0, nil, false
	}
	contentType := plaintext[len(plaintext)-1]
	return contentType, plaintext[:len(plaintext)-1], true
}

func parseEncryptedExtensions(handshake []byte) ([]string, bool, bool) {
	for len(handshake) >= 4 {
		messageType := handshake[0]
		messageLength := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if messageLength > len(handshake)-4 {
			return nil, false, false
		}
		message := handshake[4 : 4+messageLength]
		handshake = handshake[4+messageLength:]
		if messageType != 8 { // EncryptedExtensions
			continue
		}
		groups, advertised := parseSupportedGroupsExtension(message)
		return groups, advertised, true
	}
	return nil, false, false
}

func parseSupportedGroupsExtension(body []byte) ([]string, bool) {
	if len(body) < 2 {
		return nil, false
	}
	extensionsLength := int(binary.BigEndian.Uint16(body[:2]))
	if extensionsLength != len(body)-2 {
		return nil, false
	}
	for extensions := body[2:]; len(extensions) > 0; {
		if len(extensions) < 4 {
			return nil, false
		}
		extensionType := binary.BigEndian.Uint16(extensions[:2])
		extensionLength := int(binary.BigEndian.Uint16(extensions[2:4]))
		if extensionLength > len(extensions)-4 {
			return nil, false
		}
		extension := extensions[4 : 4+extensionLength]
		extensions = extensions[4+extensionLength:]
		if extensionType != 10 { // supported_groups
			continue
		}
		if len(extension) < 2 {
			return nil, false
		}
		groupsLength := int(binary.BigEndian.Uint16(extension[:2]))
		if groupsLength != len(extension)-2 || groupsLength%2 != 0 {
			return nil, false
		}
		groups := make([]string, 0, groupsLength/2)
		for groupList := extension[2:]; len(groupList) > 0; groupList = groupList[2:] {
			groups = append(groups, Name(binary.BigEndian.Uint16(groupList)))
		}
		return groups, true
	}
	return nil, false
}

// Name returns the registered name for a known group, or its hexadecimal IANA ID.
func Name(id uint16) string {
	// Go's CurveID currently names only a subset of the IANA supported groups.
	// Keep the other assigned names useful in output as well.
	switch id {
	case 1:
		return "sect163k1"
	case 2:
		return "sect163r1"
	case 3:
		return "sect163r2"
	case 4:
		return "sect193r1"
	case 5:
		return "sect193r2"
	case 6:
		return "sect233k1"
	case 7:
		return "sect233r1"
	case 8:
		return "sect239k1"
	case 9:
		return "sect283k1"
	case 10:
		return "sect283r1"
	case 11:
		return "sect409k1"
	case 12:
		return "sect409r1"
	case 13:
		return "sect571k1"
	case 14:
		return "sect571r1"
	case 15:
		return "secp160k1"
	case 16:
		return "secp160r1"
	case 17:
		return "secp160r2"
	case 18:
		return "secp192k1"
	case 19:
		return "secp192r1"
	case 20:
		return "secp224k1"
	case 21:
		return "secp224r1"
	case 22:
		return "secp256k1"
	case 26:
		return "brainpoolP256r1"
	case 27:
		return "brainpoolP384r1"
	case 28:
		return "brainpoolP512r1"
	case 30:
		return "x448"
	case 31:
		return "brainpoolP256r1tls13"
	case 32:
		return "brainpoolP384r1tls13"
	case 33:
		return "brainpoolP512r1tls13"
	case 34:
		return "GC256A"
	case 35:
		return "GC256B"
	case 36:
		return "GC256C"
	case 37:
		return "GC256D"
	case 38:
		return "GC512A"
	case 39:
		return "GC512B"
	case 40:
		return "GC512C"
	case 41:
		return "curveSM2"
	case 42:
		return "bign-curve256v1"
	case 43:
		return "bign-curve384v1"
	case 44:
		return "bign-curve512v1"
	case 256:
		return "ffdhe2048"
	case 257:
		return "ffdhe3072"
	case 258:
		return "ffdhe4096"
	case 259:
		return "ffdhe6144"
	case 260:
		return "ffdhe8192"
	case 512:
		return "MLKEM512"
	case 513:
		return "MLKEM768"
	case 514:
		return "MLKEM1024"
	case 4585:
		return "SecP256r1MLKEM512"
	case 4586:
		return "MLKEM512X25519"
	case 4587:
		return "SecP256r1MLKEM768"
	case 4588:
		return "X25519MLKEM768"
	case 4589:
		return "SecP384r1MLKEM1024"
	case 4590:
		return "curveSM2MLKEM768"
	case 4591:
		return "MLKEM1024X448"
	case 25497:
		return "X25519Kyber768Draft00"
	case 25498:
		return "SecP256r1Kyber768Draft00"
	}
	name := tls.CurveID(id).String()
	if strings.HasPrefix(name, "CurveID(") {
		return fmt.Sprintf("0x%04X", id)
	}
	return name
}

// FromOpenSSLTrace extracts the supported_groups list from OpenSSL's decoded
// EncryptedExtensions trace. ClientHello supported_groups entries are ignored.
func FromOpenSSLTrace(output string) []string {
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		if !strings.Contains(line, "EncryptedExtensions") {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			if strings.Contains(lines[j], "Received TLS Record") || strings.Contains(lines[j], "Sent TLS Record") {
				break
			}
			if !strings.Contains(lines[j], "extension_type=supported_groups(10)") {
				continue
			}
			var groups []string
			for k := j + 1; k < len(lines); k++ {
				line := strings.TrimSpace(lines[k])
				if line == "" || strings.Contains(line, "extension_type=") || strings.Contains(line, "EncryptedExtensions") || strings.Contains(line, "Received TLS Record") || strings.Contains(line, "Sent TLS Record") {
					break
				}
				if id, ok := parseTraceGroupID(line); ok {
					groups = append(groups, Name(id))
				}
			}
			if len(groups) > 0 {
				return groups
			}
			return nil
		}
	}
	return nil
}

func parseTraceGroupID(line string) (uint16, bool) {
	open := strings.LastIndexByte(line, '(')
	close := strings.LastIndexByte(line, ')')
	if open < 0 || close <= open+1 {
		return 0, false
	}
	value := strings.TrimSpace(line[open+1 : close])
	parsed, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(parsed), true
}
