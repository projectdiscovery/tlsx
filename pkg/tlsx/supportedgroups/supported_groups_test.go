package supportedgroups

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestFromTLS13Records(t *testing.T) {
	for _, cipherSuite := range []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	} {
		t.Run(tls.CipherSuiteName(cipherSuite), func(t *testing.T) {
			secret := bytes.Repeat([]byte{0xA5}, 32)
			records := makeServerRecords(t, secret, cipherSuite, []uint16{4588, 23, 0xFEED})
			groups, advertised := FromTLS13Records(records, secret, cipherSuite)
			if !advertised {
				t.Fatal("expected supported_groups extension to be detected")
			}
			want := []string{"X25519MLKEM768", "CurveP256", "0xFEED"}
			if !reflect.DeepEqual(groups, want) {
				t.Fatalf("expected %v, got %v", want, groups)
			}
		})
	}
}

func TestFromTLS13RecordsKnownAnswer(t *testing.T) {
	// This static TLS_AES_128_GCM_SHA256 record was generated independently
	// using RFC 8446 HKDF-Expand-Label and AES-GCM, not the production helpers.
	secret, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	record, err := hex.DecodeString("17030300232d08e730ab3a6f97e635f8dbd5c44d824c74bf8f107c60cc33c4db7dd55e9b54574c12")
	if err != nil {
		t.Fatal(err)
	}

	groups, advertised := FromTLS13Records(record, secret, tls.TLS_AES_128_GCM_SHA256)
	if !advertised {
		t.Fatal("expected known-answer EncryptedExtensions record to decrypt")
	}
	want := []string{"X25519MLKEM768", "CurveP256", "0xFEED"}
	if !reflect.DeepEqual(groups, want) {
		t.Fatalf("expected %v, got %v", want, groups)
	}
}

func TestFromTLS13RecordsWithoutSupportedGroups(t *testing.T) {
	secret := bytes.Repeat([]byte{0x3C}, 32)
	records := makeServerRecords(t, secret, tls.TLS_AES_128_GCM_SHA256, nil)
	groups, advertised := FromTLS13Records(records, secret, tls.TLS_AES_128_GCM_SHA256)
	if advertised || len(groups) != 0 {
		t.Fatalf("expected no supported_groups extension, got %v (advertised=%t)", groups, advertised)
	}
}

func TestName(t *testing.T) {
	for id, want := range map[uint16]string{
		30:     "x448",
		31:     "brainpoolP256r1tls13",
		41:     "curveSM2",
		256:    "ffdhe2048",
		512:    "MLKEM512",
		513:    "MLKEM768",
		514:    "MLKEM1024",
		4585:   "SecP256r1MLKEM512",
		4586:   "MLKEM512X25519",
		4587:   "SecP256r1MLKEM768",
		4588:   "X25519MLKEM768",
		4589:   "SecP384r1MLKEM1024",
		4590:   "curveSM2MLKEM768",
		4591:   "MLKEM1024X448",
		25497:  "X25519Kyber768Draft00",
		25498:  "SecP256r1Kyber768Draft00",
		0xFEED: "0xFEED",
	} {
		if got := Name(id); got != want {
			t.Errorf("Name(%d) = %q, want %q", id, got, want)
		}
	}
}

func TestParseEncryptedExtensions(t *testing.T) {
	extension := []byte{0, 10, 0, 8, 0, 6, 0x11, 0xEC, 0, 23, 0xFE, 0xED}
	body := []byte{0, byte(len(extension))}
	body = append(body, extension...)
	handshake := []byte{8, 0, 0, byte(len(body))}
	handshake = append(handshake, body...)
	groups, advertised, complete := parseEncryptedExtensions(handshake)
	if !complete || !advertised || !reflect.DeepEqual(groups, []string{"X25519MLKEM768", "CurveP256", "0xFEED"}) {
		t.Fatalf("unexpected EncryptedExtensions parse: %v, advertised=%t, complete=%t", groups, advertised, complete)
	}
}

func TestKeyLogCapture(t *testing.T) {
	capture := &KeyLogCapture{}
	secret := bytes.Repeat([]byte{0x42}, 32)
	line := fmt.Sprintf("CLIENT_HANDSHAKE_TRAFFIC_SECRET 00 %064x\nSERVER_HANDSHAKE_TRAFFIC_SECRET 00 %x\n", 1, secret)
	if n, err := capture.Write([]byte(line)); err != nil || n != len(line) {
		t.Fatalf("write returned (%d, %v)", n, err)
	}
	got := capture.TakeServerHandshakeSecret()
	if !bytes.Equal(got, secret) {
		t.Fatalf("captured the wrong secret")
	}
	clear(got)
	if got := capture.TakeServerHandshakeSecret(); len(got) != 0 {
		t.Fatalf("expected capture to be cleared")
	}
}

func TestFromOpenSSLTrace(t *testing.T) {
	trace := `ClientHello, Length=40
  extensions, length = 36
    extension_type=supported_groups(10), length=4
      ecdh_x25519 (29)
      secp256r1 (P-256) (23)
EncryptedExtensions, Length=20
  extensions, length = 18
    extension_type=supported_groups(10), length=6
      X25519MLKEM768 (4588)
      MLKEM768 (513)
      MLKEM512X25519 (4586)
      UNKNOWN (65073)
    extension_type=server_name(0), length=0
Received TLS Record
`
	want := []string{"X25519MLKEM768", "MLKEM768", "MLKEM512X25519", "0xFE31"}
	if got := FromOpenSSLTrace(trace); !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

func TestFromOpenSSLTraceWithoutServerExtension(t *testing.T) {
	trace := `ClientHello
  extension_type=supported_groups(10), length=4
    ecdh_x25519 (29)
ServerHello
  extension_type=key_share(51), length=6
`
	if got := FromOpenSSLTrace(trace); got != nil {
		t.Fatalf("expected no server-supported groups, got %v", got)
	}
}

func TestRecordingConnPreservesRead(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	input := bytes.Repeat([]byte{0x7B}, maxCapturedHandshakeBytes+100)
	writeDone := make(chan error, 1)
	go func() {
		_, err := server.Write(input)
		writeDone <- err
	}()

	buffer := make([]byte, len(input))
	observed := NewRecordingConn(client)
	n, err := io.ReadFull(observed, buffer)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(input) || !bytes.Equal(buffer, input) {
		t.Fatalf("recording wrapper changed the read: read %d bytes", n)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if got := observed.SnapshotAndClear(); len(got) != maxCapturedHandshakeBytes || !bytes.Equal(got, input[:maxCapturedHandshakeBytes]) {
		t.Fatalf("unexpected recorded bytes: %d", len(got))
	}
}

func TestFromTLS13RecordsAfterGoHandshake(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer func() { _ = clientRaw.Close() }()
	defer func() { _ = serverRaw.Close() }()

	certificate := makeTestCertificate(t)
	server := tls.Server(serverRaw, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	serverHandshake := make(chan error, 1)
	go func() { serverHandshake <- server.Handshake() }()

	keyLog := &KeyLogCapture{}
	observed := NewRecordingConn(clientRaw)
	client := tls.Client(observed, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec -- local test certificate
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		KeyLogWriter:       keyLog,
	})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverHandshake; err != nil {
		t.Fatal(err)
	}

	state := client.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%04x", state.Version)
	}
	records := observed.SnapshotAndClear()
	secret := keyLog.TakeServerHandshakeSecret()
	defer clear(records)
	defer clear(secret)
	if len(secret) == 0 {
		t.Fatal("expected TLS KeyLogWriter to record the server handshake secret")
	}
	groups, advertised := FromTLS13Records(records, secret, state.CipherSuite)
	if advertised || len(groups) != 0 {
		t.Fatalf("Go TLS server did not advertise supported_groups, got %v", groups)
	}
}

func makeServerRecords(t *testing.T, secret []byte, cipherSuite uint16, groups []uint16) []byte {
	t.Helper()
	var records []byte
	// Add a small cleartext ServerHello handshake message and compatibility CCS.
	serverHello := []byte{2, 0, 0, 1, 0}
	records = append(records, tlsRecord(22, serverHello)...)
	records = append(records, tlsRecord(20, []byte{1})...)

	var extensions []byte
	if groups != nil {
		groupList := make([]byte, len(groups)*2)
		for i, group := range groups {
			binary.BigEndian.PutUint16(groupList[i*2:], group)
		}
		groupData := make([]byte, 2+len(groupList))
		binary.BigEndian.PutUint16(groupData[:2], uint16(len(groupList)))
		copy(groupData[2:], groupList)
		extensions = append(extensions, 0, 10, byte(len(groupData)>>8), byte(len(groupData)))
		extensions = append(extensions, groupData...)
	}
	body := make([]byte, 2+len(extensions))
	binary.BigEndian.PutUint16(body[:2], uint16(len(extensions)))
	copy(body[2:], extensions)
	encryptedExtensions := []byte{8, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	encryptedExtensions = append(encryptedExtensions, body...)
	innerPlaintext := append(encryptedExtensions, 22)
	encryptedRecord := sealTLS13Record(t, secret, cipherSuite, 0, innerPlaintext)
	return append(records, encryptedRecord...)
}

func sealTLS13Record(t *testing.T, secret []byte, cipherSuite uint16, sequence uint64, plaintext []byte) []byte {
	t.Helper()
	newAEAD, hashFunc, keySize, ok := cipherParameters(cipherSuite)
	if !ok {
		t.Fatalf("unsupported test cipher suite 0x%04x", cipherSuite)
	}
	key, iv, ok := trafficKeyAndIV(hashFunc, secret, keySize)
	if !ok {
		t.Fatal("could not derive test traffic key")
	}
	defer clear(key)
	defer clear(iv)
	aead, err := newAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Clone(iv)
	defer clear(nonce)
	var sequenceBytes [8]byte
	binary.BigEndian.PutUint64(sequenceBytes[:], sequence)
	for i := range sequenceBytes {
		nonce[len(nonce)-len(sequenceBytes)+i] ^= sequenceBytes[i]
	}
	contentLength := len(plaintext) + aead.Overhead()
	header := []byte{23, 3, 3, byte(contentLength >> 8), byte(contentLength)}
	ciphertext := aead.Seal(nil, nonce, plaintext, header)
	return append(header, ciphertext...)
}

func tlsRecord(recordType byte, payload []byte) []byte {
	record := []byte{recordType, 3, 3, byte(len(payload) >> 8), byte(len(payload))}
	return append(record, payload...)
}

func makeTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
