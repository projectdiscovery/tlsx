package ctlogs

import (
	"testing"

	ct "github.com/google/certificate-transparency-go"
	boom "github.com/tylertreat/BoomFilters"
)

// TestPrecertificateEntriesAreReported checks the streaming mode against a log
// entry that carries a precertificate instead of a final certificate. Most of
// what a modern log holds are precertificates, and dropping them made -ctl
// report a fraction of the log while the counters showed nothing missing.
func TestPrecertificateEntriesAreReported(t *testing.T) {
	der := certWith(t, "precert.example", 42)

	service := &CTLogsService{deduper: boom.NewInverseBloomFilter(1000)}
	entry := &ct.LogEntry{Precert: &ct.Precertificate{Submitted: ct.ASN1Cert{Data: der}}}
	if err := service.processEntry(&CTLogSource{}, entry, 0); err != nil {
		t.Fatalf("precertificate entry: %s", err)
	}
	if got := service.totalCert.Load(); got != 1 {
		t.Errorf("precertificate entry counted %d certificates, want 1", got)
	}
	if got := service.uniqueCert.Load(); got != 1 {
		t.Errorf("precertificate entry counted %d unique, want 1", got)
	}

	// an entry with neither a certificate nor a precertificate is still skipped
	empty := &ct.LogEntry{}
	if err := service.processEntry(&CTLogSource{}, empty, 1); err != nil {
		t.Fatalf("empty entry: %s", err)
	}
	if got := service.totalCert.Load(); got != 1 {
		t.Errorf("empty entry changed the certificate count to %d", got)
	}
}
