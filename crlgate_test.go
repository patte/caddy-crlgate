package crlgate

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest"
	"go.uber.org/zap/zaptest/observer"
)

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func randomSerial(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	return serial
}

func create(t *testing.T, template, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// newCA creates a self-signed root if parent is nil, else an intermediate.
func newCA(t *testing.T, cn string, parent *testCA) *testCA {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber:          randomSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	parentCert, parentKey := template, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	return &testCA{cert: create(t, template, parentCert, key.Public(), parentKey), key: key}
}

// reissue returns a new certificate for the root ca, with its name and key.
func (ca *testCA) reissue(t *testing.T) *testCA {
	t.Helper()
	template := *ca.cert
	template.SerialNumber = randomSerial(t)
	return &testCA{cert: create(t, &template, &template, ca.key.Public(), ca.key), key: ca.key}
}

func (ca *testCA) issue(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	return ca.issueSerial(t, cn, randomSerial(t))
}

func (ca *testCA) issueSerial(t *testing.T, cn string, serial *big.Int) *x509.Certificate {
	t.Helper()
	key := newKey(t)
	return create(t, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca.cert, key.Public(), ca.key)
}

var crlNumber int64

// crl returns a DER CRL by ca listing revoked.
func (ca *testCA) crl(t *testing.T, nextUpdate time.Time, revoked ...*x509.Certificate) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, cert := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: cert.SerialNumber, RevocationTime: time.Now()})
	}
	return ca.signCRL(t, &x509.RevocationList{
		ThisUpdate:                nextUpdate.Add(-time.Hour),
		NextUpdate:                nextUpdate,
		RevokedCertificateEntries: entries,
	})
}

// signCRL signs template, valid for an hour unless it sets the dates.
func (ca *testCA) signCRL(t *testing.T, template *x509.RevocationList) []byte {
	t.Helper()
	crlNumber++
	template.Number = big.NewInt(crlNumber)
	if template.NextUpdate.IsZero() {
		template.ThisUpdate, template.NextUpdate = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (ca *testCA) writeCRL(t *testing.T, path string, revoked ...*x509.Certificate) {
	t.Helper()
	write(t, path, ca.crl(t, time.Now().Add(time.Hour), revoked...))
}

// write rewrites the file in place, as VaulTLS does.
func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func provision(t *testing.T, paths ...string) *Verifier {
	t.Helper()
	return provisionVerifier(t, &Verifier{CRLFiles: paths})
}

func provisionWatching(t *testing.T, paths ...string) *Verifier {
	t.Helper()
	return provisionVerifier(t, &Verifier{CRLFiles: paths, Watch: true})
}

func provisionVerifier(t *testing.T, v *Verifier) *Verifier {
	t.Helper()
	if err := v.setup(zaptest.NewLogger(t)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := v.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	return v
}

func countReads(t *testing.T) *atomic.Int64 {
	var reads atomic.Int64
	readFile = func(name string) ([]byte, error) {
		reads.Add(1)
		return os.ReadFile(name)
	}
	t.Cleanup(func() { readFile = os.ReadFile })
	return &reads
}

// onNextRead runs fn right after the next read of a CRL file.
func onNextRead(t *testing.T, fn func()) {
	readFile = func(name string) ([]byte, error) {
		readFile = os.ReadFile
		raw, err := os.ReadFile(name)
		fn()
		return raw, err
	}
	t.Cleanup(func() { readFile = os.ReadFile })
}

// observe captures the verifier's rejection logs, still logging them to t.
func observe(v *Verifier) *observer.ObservedLogs {
	core, logs := observer.New(zap.InfoLevel)
	v.logger = zap.New(zapcore.NewTee(v.logger.Core(), core))
	return logs
}

// chains verifies leaf like crypto/tls does for client certificates.
func chains(t *testing.T, leaf *x509.Certificate, roots []*testCA, intermediates ...*testCA) [][]*x509.Certificate {
	t.Helper()
	opts := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	for _, ca := range roots {
		opts.Roots.AddCert(ca.cert)
	}
	for _, ca := range intermediates {
		opts.Intermediates.AddCert(ca.cert)
	}
	chains, err := leaf.Verify(opts)
	if err != nil {
		t.Fatal(err)
	}
	return chains
}

func expect(t *testing.T, v *Verifier, chains [][]*x509.Certificate, wantErr string) {
	t.Helper()
	err := v.VerifyClientCertificate(nil, chains)
	switch {
	case wantErr == "" && err != nil:
		t.Fatalf("want accepted, got %v", err)
	case wantErr != "" && err == nil:
		t.Fatalf("want rejected with %q, got accepted", wantErr)
	case wantErr != "" && !strings.Contains(err.Error(), wantErr):
		t.Fatalf("want error containing %q, got %v", wantErr, err)
	}
}

// eventually is expect for a change the watcher may not have seen yet.
func eventually(t *testing.T, v *Verifier, chains [][]*x509.Certificate, wantErr string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		err := v.VerifyClientCertificate(nil, chains)
		if wantErr == "" && err == nil || wantErr != "" && err != nil && strings.Contains(err.Error(), wantErr) {
			return
		}
	}
	expect(t, v, chains, wantErr)
}

func TestRevocation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crl-1.crl")
	ca := newCA(t, "client CA", nil)
	alice, bob := ca.issue(t, "alice"), ca.issue(t, "bob")
	ca.writeCRL(t, path)
	v := provision(t, path)

	expect(t, v, chains(t, alice, []*testCA{ca}), "")

	ca.writeCRL(t, path, alice)
	expect(t, v, chains(t, alice, []*testCA{ca}), "is revoked")
	expect(t, v, chains(t, bob, []*testCA{ca}), "")

	// the file is the truth, also when it shrinks
	ca.writeCRL(t, path, bob)
	expect(t, v, chains(t, alice, []*testCA{ca}), "")
	expect(t, v, chains(t, bob, []*testCA{ca}), "is revoked")
}

func TestIgnoresNextUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice, bob := ca.issue(t, "alice"), ca.issue(t, "bob")
	write(t, path, ca.crl(t, time.Now().Add(-time.Hour), alice))
	v := provision(t, path)

	expect(t, v, chains(t, alice, []*testCA{ca}), "is revoked")
	expect(t, v, chains(t, bob, []*testCA{ca}), "")
}

func TestPEM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.pem")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	der := ca.crl(t, time.Now().Add(time.Hour), alice)
	write(t, path, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	v := provision(t, path)

	expect(t, v, chains(t, alice, []*testCA{ca}), "is revoked")

	write(t, path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
	expect(t, v, chains(t, alice, []*testCA{ca}), `PEM block is "CERTIFICATE"`)
}

func TestFailsClosedOnUnusableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	v := provision(t, path) // provisioning succeeds without the file

	expect(t, v, chains(t, alice, []*testCA{ca}), "no such file")

	ca.writeCRL(t, path)
	expect(t, v, chains(t, alice, []*testCA{ca}), "")

	// a reader can catch a non-atomic write half done
	write(t, path, nil)
	expect(t, v, chains(t, alice, []*testCA{ca}), "no CRL covers")
	write(t, path, ca.crl(t, time.Now().Add(time.Hour))[:40])
	expect(t, v, chains(t, alice, []*testCA{ca}), "no CRL covers")

	ca.writeCRL(t, path)
	expect(t, v, chains(t, alice, []*testCA{ca}), "")

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	expect(t, v, chains(t, alice, []*testCA{ca}), "no such file")
}

func TestRejectsIssuerWithoutCRL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	ca, other := newCA(t, "client CA", nil), newCA(t, "other CA", nil)
	ca.writeCRL(t, path)
	v := provision(t, path)

	expect(t, v, chains(t, other.issue(t, "mallory"), []*testCA{ca, other}), `issued by "CN=client CA"`)
}

func TestRejectsCRLNotSignedByIssuer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	ca := newCA(t, "client CA", nil)
	impostor := newCA(t, "client CA", nil)
	ca.writeCRL(t, path)
	v := provision(t, path)
	chain := chains(t, ca.issue(t, "alice"), []*testCA{ca})
	expect(t, v, chain, "")

	impostor.writeCRL(t, path)
	expect(t, v, chain, "not signed by the issuer")
	expect(t, v, chain, "not signed by the issuer")
}

// A renewed CA can keep the name of its predecessor.
func TestSameNamedCAs(t *testing.T) {
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "crl-1.crl"), filepath.Join(dir, "crl-2.crl")
	original, renewed := newCA(t, "client CA", nil), newCA(t, "client CA", nil)
	// and its serial numbers
	serial := randomSerial(t)
	alice, bob := original.issueSerial(t, "alice", serial), renewed.issueSerial(t, "bob", serial)
	original.writeCRL(t, oldPath)
	renewed.writeCRL(t, newPath, bob)
	v := provision(t, oldPath, newPath)
	roots := []*testCA{original, renewed}

	expect(t, v, chains(t, alice, roots), "")
	expect(t, v, chains(t, bob, roots), "is revoked")
	expect(t, v, chains(t, alice, roots), "")
}

// A CA re-issued with its key covers its predecessor's certificates too, so
// any of its CRLs can revoke them.
func TestReissuedCA(t *testing.T) {
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "crl-1.crl"), filepath.Join(dir, "crl-2.crl")
	original := newCA(t, "client CA", nil)
	reissued := original.reissue(t)
	alice := original.issue(t, "alice")
	original.writeCRL(t, oldPath)
	reissued.writeCRL(t, newPath, alice)
	v := provision(t, oldPath, newPath)

	expect(t, v, chains(t, alice, []*testCA{original, reissued}), "is revoked")
}

func TestIntermediates(t *testing.T) {
	dir := t.TempDir()
	rootPath, intPath := filepath.Join(dir, "root.crl"), filepath.Join(dir, "int.crl")
	root := newCA(t, "root CA", nil)
	intermediate := newCA(t, "intermediate CA", root)
	alice := intermediate.issue(t, "alice")
	intermediate.writeCRL(t, intPath)
	v := provision(t, intPath, rootPath)
	logs := observe(v)
	chain := chains(t, alice, []*testCA{root}, intermediate)

	expect(t, v, chain, `no CRL covers certificate "CN=intermediate CA"`)

	root.writeCRL(t, rootPath)
	expect(t, v, chain, "")

	root.writeCRL(t, rootPath, intermediate.cert)
	expect(t, v, chain, `certificate "CN=intermediate CA" (serial`)

	// rejections over the intermediate name the client
	rejections := logs.FilterMessageSnippet("rejected").All()
	if len(rejections) != 2 {
		t.Fatalf("want 2 rejections logged, got %d", len(rejections))
	}
	for _, entry := range rejections {
		if client := entry.ContextMap()["client"]; client != "CN=alice" {
			t.Errorf("%q logs client %v, want CN=alice", entry.Message, client)
		}
	}

	// with the intermediate as trust anchor, only the leaf needs a CRL
	expect(t, provision(t, intPath), chains(t, alice, []*testCA{intermediate}), "")
}

func TestRejectsUnsupportedCriticalExtensions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	ca.writeCRL(t, path, alice)
	v := provision(t, path)
	chain := chains(t, alice, []*testCA{ca})
	expect(t, v, chain, "is revoked")

	for _, tc := range []struct {
		name string
		crl  x509.RevocationList
	}{
		{"delta CRL", x509.RevocationList{ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true,
			Value: []byte{0x02, 0x01, 0x01}, // base CRL number 1
		}}}},
		{"CA certificates only", x509.RevocationList{ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true,
			Value: []byte{0x30, 0x03, 0x82, 0x01, 0xff}, // issuing distribution point, onlyContainsCACerts
		}}}},
		{"entry of another issuer", x509.RevocationList{RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(1), RevocationTime: time.Now(),
			ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true,
				Value: []byte{0x30, 0x00}, // certificate issuer
			}},
		}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(t, path, ca.signCRL(t, &tc.crl))
			expect(t, v, chain, "unsupported critical extension")
		})
	}

	write(t, path, ca.signCRL(t, &x509.RevocationList{ExtraExtensions: []pkix.Extension{{
		Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{0x05, 0x00},
	}}}))
	expect(t, v, chain, "")
}

// A trust anchor isn't subject to revocation, so with an intermediate trusted
// too, the chain ending at it suffices.
func TestAlternativeChains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "int.crl")
	root := newCA(t, "root CA", nil)
	intermediate := newCA(t, "intermediate CA", root)
	alice, bob := intermediate.issue(t, "alice"), intermediate.issue(t, "bob")
	intermediate.writeCRL(t, path, bob)
	v := provision(t, path)
	roots := []*testCA{root, intermediate}

	aliceChains := chains(t, alice, roots, intermediate)
	if len(aliceChains) != 2 {
		t.Fatalf("want 2 chains, got %d", len(aliceChains))
	}
	expect(t, v, aliceChains, "")

	// both of bob's chains fail on him, reported once
	bobChains := chains(t, bob, roots, intermediate)
	expect(t, v, bobChains, "is revoked")
	if err := v.VerifyClientCertificate(nil, bobChains); strings.Count(err.Error(), "is revoked") != 1 {
		t.Errorf("want bob's revocation reported once, got %v", err)
	}
}

func TestRequiresVerifiedChains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	newCA(t, "client CA", nil).writeCRL(t, path)

	expect(t, provision(t, path), nil, "no verified certificate chain")
}

func TestProvision(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := (&Verifier{}).Provision(ctx); err == nil {
		t.Fatal("want error without CRL files")
	}
	// a missing file must not fail the config load
	missing := filepath.Join(t.TempDir(), "missing.crl")
	if err := (&Verifier{CRLFiles: []string{missing}}).Provision(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentRewrites(t *testing.T) {
	for _, watch := range []bool{false, true} {
		t.Run(fmt.Sprintf("watch=%v", watch), func(t *testing.T) {
			testConcurrentRewrites(t, watch)
		})
	}
}

func testConcurrentRewrites(t *testing.T, watch bool) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice, bob := ca.issue(t, "alice"), ca.issue(t, "bob")
	empty := ca.crl(t, time.Now().Add(time.Hour))
	revoked := ca.crl(t, time.Now().Add(time.Hour), alice)
	write(t, path, revoked)
	v := provisionVerifier(t, &Verifier{CRLFiles: []string{path}, Watch: watch})
	aliceChains, bobChains := chains(t, alice, []*testCA{ca}), chains(t, bob, []*testCA{ca})

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					_ = v.VerifyClientCertificate(nil, aliceChains)
					_ = v.VerifyClientCertificate(nil, bobChains)
				}
			}
		})
	}
	for i := range 200 {
		if i%2 == 0 {
			write(t, path, empty)
		} else {
			write(t, path, revoked)
		}
	}
	close(stop)
	wg.Wait()

	eventually(t, v, aliceChains, "is revoked")
	eventually(t, v, bobChains, "")
}

func TestWatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	ca.writeCRL(t, path)
	reads := countReads(t)
	v := provisionWatching(t, path)
	chain := chains(t, alice, []*testCA{ca})

	for range 3 {
		expect(t, v, chain, "")
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("want the file read once, at setup, got %d reads", n)
	}

	ca.writeCRL(t, path, alice)
	eventually(t, v, chain, "is revoked")
	ca.writeCRL(t, path)
	eventually(t, v, chain, "")

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	eventually(t, v, chain, "no such file")
	ca.writeCRL(t, path)
	eventually(t, v, chain, "")

	// swapped in by a rename, as some CAs write their CRL
	tmp := filepath.Join(dir, "crl.tmp")
	ca.writeCRL(t, tmp, alice)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	eventually(t, v, chain, "is revoked")
}

// Kubernetes mounts a ConfigMap as symlinks through ..data, which it swaps.
func TestWatchSymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	for _, version := range []string{"v1", "v2"} {
		if err := os.Mkdir(filepath.Join(dir, version), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ca.writeCRL(t, filepath.Join(dir, "v1", "crl.crl"))
	ca.writeCRL(t, filepath.Join(dir, "v2", "crl.crl"), alice)
	for link, target := range map[string]string{"..data": "v1", "crl.crl": "..data/crl.crl"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	v := provisionWatching(t, path)
	chain := chains(t, alice, []*testCA{ca})
	expect(t, v, chain, "")

	if err := os.Symlink("v2", filepath.Join(dir, "..data_tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	eventually(t, v, chain, "is revoked")
}

func TestWatchMissingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "crl")
	path := filepath.Join(dir, "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	v := provisionWatching(t, path) // can't watch, so reads on every handshake
	chain := chains(t, alice, []*testCA{ca})
	expect(t, v, chain, "no such file")

	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ca.writeCRL(t, path, alice)
	expect(t, v, chain, "is revoked")
}

func TestWatchedDirectoryRemoved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "crl")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	ca.writeCRL(t, path)
	v := provisionWatching(t, path)
	chain := chains(t, alice, []*testCA{ca})
	expect(t, v, chain, "")

	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); v.crls[0].watched.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("still trusting the watcher after its directory is gone")
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ca.writeCRL(t, path, alice)
	expect(t, v, chain, "is revoked")
}

func TestWatchChangeDuringSetup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	ca.writeCRL(t, path)
	onNextRead(t, func() { ca.writeCRL(t, path, alice) })
	v := provisionWatching(t, path)

	eventually(t, v, chains(t, alice, []*testCA{ca}), "is revoked")
}

func TestWatchChangeDuringRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	ca := newCA(t, "client CA", nil)
	alice := ca.issue(t, "alice")
	ca.writeCRL(t, path)
	v := provision(t, path)
	chain := chains(t, alice, []*testCA{ca})
	// notified by hand, to land the notification while the file is read
	f := v.crls[0]
	f.watched.Store(true)
	f.changed.Store(true)
	onNextRead(t, func() {
		ca.writeCRL(t, path, alice)
		f.changed.Store(true)
	})

	expect(t, v, chain, "")
	expect(t, v, chain, "is revoked")
}

func TestWatcherError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.crl")
	newCA(t, "client CA", nil).writeCRL(t, path)
	v := provisionWatching(t, path)
	if !v.crls[0].watched.Load() {
		t.Fatal("want the file watched")
	}

	errs, done := make(chan error), make(chan struct{})
	go func() {
		v.handleEvents(nil, errs)
		close(done)
	}()
	errs <- fsnotify.ErrEventOverflow
	close(errs)
	<-done
	if v.crls[0].watched.Load() {
		t.Fatal("still trusting the watcher after it lost events")
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	for _, tc := range []struct {
		input     string
		want      []string
		wantWatch bool
		wantErr   bool
	}{
		{input: `crlgate /a.crl`, want: []string{"/a.crl"}},
		{input: `crlgate /a.crl /b.crl`, want: []string{"/a.crl", "/b.crl"}},
		{input: "crlgate /a.crl {\n\twatch\n}", want: []string{"/a.crl"}, wantWatch: true},
		{input: `crlgate`, wantErr: true},
		{input: "crlgate /a.crl {\n\tfoo\n}", wantErr: true},
		{input: "crlgate /a.crl {\n\twatch now\n}", wantErr: true},
	} {
		var v Verifier
		err := v.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tc.input))
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: want error", tc.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.input, err)
		} else if strings.Join(v.CRLFiles, " ") != strings.Join(tc.want, " ") || v.Watch != tc.wantWatch {
			t.Errorf("%q: got %q, watch %v, want %q, watch %v", tc.input, v.CRLFiles, v.Watch, tc.want, tc.wantWatch)
		}
	}
}

func TestCaddyfileAdapt(t *testing.T) {
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(`
		app.test {
			tls {
				client_auth {
					verifier crlgate /vaultls/crl/crl-1.crl {
						watch
					}
					trust_pool file /vaultls/ca/ca-1.pem
				}
			}
		}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					TLSConnectionPolicies []struct {
						ClientAuthentication struct {
							Verifiers []json.RawMessage `json:"verifiers"`
						} `json:"client_authentication"`
					} `json:"tls_connection_policies"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(adapted, &config); err != nil {
		t.Fatal(err)
	}
	want := `{"crl_files":["/vaultls/crl/crl-1.crl"],"verifier":"crlgate","watch":true}`
	for _, server := range config.Apps.HTTP.Servers {
		for _, policy := range server.TLSConnectionPolicies {
			for _, verifier := range policy.ClientAuthentication.Verifiers {
				if string(verifier) == want {
					return
				}
			}
		}
	}
	t.Fatalf("verifier %s not in adapted config:\n%s", want, adapted)
}
