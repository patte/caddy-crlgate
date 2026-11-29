// Package crlgate provides a Caddy TLS client authentication verifier that
// rejects client certificates listed on CRL files, read from disk on every
// handshake or, when watched, after they change.
package crlgate

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Verifier{})
}

// Verifier rejects client certificates that a CRL file lists as revoked.
// The files are read on every handshake, or with Watch after a change
// notification, so a CA rewriting its CRL takes effect on the next
// connection, without a reload.
//
// A client passes if one of its verified chains does: every certificate in
// it, except the trust anchor, must be covered by one of the CRLs, issued
// under the name of the certificate's issuer and signed by it, and not be
// listed. While the CRL of an issuer is missing, malformed or carries a
// critical extension, none of its certificates is covered.
//
// NextUpdate is ignored: the files are the issuer's live state rather than a
// cached copy, and some CAs (VaulTLS) only rewrite their CRL on revocation.
type Verifier struct {
	// Paths to CRL files, DER or PEM encoded.
	CRLFiles []string `json:"crl_files,omitempty"`

	// Watch reads a CRL file only after a filesystem notification reports a
	// change in its directory, rather than on every handshake. Changes made
	// from another machine, such as over NFS, don't notify.
	Watch bool `json:"watch,omitempty"`

	crls    []*crlFile
	watcher *fsnotify.Watcher
	logger  *zap.Logger
}

// CaddyModule returns the Caddy module information.
func (Verifier) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.client_auth.verifier.crlgate",
		New: func() caddy.Module { return new(Verifier) },
	}
}

// Provision sets up the verifier.
func (v *Verifier) Provision(ctx caddy.Context) error {
	return v.setup(ctx.Logger())
}

func (v *Verifier) setup(logger *zap.Logger) error {
	v.logger = logger
	if len(v.CRLFiles) == 0 {
		return errors.New("at least one CRL file is required")
	}
	v.crls = make([]*crlFile, len(v.CRLFiles))
	for i, path := range v.CRLFiles {
		v.crls[i] = &crlFile{path: path, dir: filepath.Dir(path), logger: v.logger}
	}
	if v.Watch {
		// before the first read, so that no change slips in between
		if err := v.watch(); err != nil {
			v.logger.Warn("can't watch the CRL files, reading them on every handshake", zap.Error(err))
		}
	}
	for _, f := range v.crls {
		// A CRL that doesn't load must not fail the config load, which would
		// take down every site; its certificates are rejected until it loads.
		f.mu.Lock()
		f.refresh()
		f.mu.Unlock()
	}
	return nil
}

func (v *Verifier) watch() error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	for _, f := range v.crls {
		if err := w.Add(f.dir); err != nil {
			w.Close()
			return err
		}
	}
	v.watcher = w
	for _, f := range v.crls {
		f.watched.Store(true)
	}
	go v.handleEvents(w.Events, w.Errors)
	return nil
}

func (v *Verifier) handleEvents(events <-chan fsnotify.Event, errs <-chan error) {
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				return
			}
			for _, f := range v.crls {
				if ev.Name == f.dir && ev.Has(fsnotify.Remove|fsnotify.Rename) {
					v.unwatch(fmt.Errorf("watched directory %s is gone", f.dir))
				}
				// any change in the directory, also to a symlink the path
				// resolves through
				if filepath.Dir(ev.Name) == f.dir {
					f.changed.Store(true)
				}
			}
		case err, ok := <-errs:
			if !ok {
				return
			}
			v.unwatch(err)
		}
	}
}

// unwatch goes back to reading the files on every handshake.
func (v *Verifier) unwatch(reason error) {
	watched := false
	for _, f := range v.crls {
		watched = f.watched.Swap(false) || watched
	}
	if watched {
		v.logger.Error("CRL changes could go unnoticed, reading the CRL files on every handshake",
			zap.Error(reason))
	}
}

// Cleanup stops watching.
func (v *Verifier) Cleanup() error {
	if v.watcher == nil {
		return nil
	}
	// handshakes still in flight read the files themselves
	for _, f := range v.crls {
		f.watched.Store(false)
	}
	return v.watcher.Close()
}

// VerifyClientCertificate implements caddytls.ClientCertificateVerifier.
func (v *Verifier) VerifyClientCertificate(_ [][]byte, chains [][]*x509.Certificate) error {
	// CRL signatures can only be checked against issuers from a verified chain.
	if len(chains) == 0 {
		err := errors.New("crlgate: no verified certificate chain; client_auth needs a trust_pool")
		v.logger.Error("rejected certificate", zap.Error(err))
		return err
	}
	// As in path validation, one passing chain suffices: a trust anchor isn't
	// subject to revocation, so a chain ending at a trusted intermediate needn't
	// pass the root's CRL.
	var errs []error
	for _, chain := range chains {
		err := v.checkChain(chain)
		if err == nil {
			return nil
		}
		// chains share the leaf, so they often fail alike
		if !slices.ContainsFunc(errs, func(e error) bool { return e.Error() == err.Error() }) {
			errs = append(errs, err)
		}
	}
	err := errors.Join(errs...)
	client := zap.String("client", chains[0][0].Subject.String())
	if revoked, ok := errors.AsType[*revokedError](err); ok {
		v.logger.Warn("rejected revoked certificate",
			client,
			zap.String("subject", revoked.cert.Subject.String()),
			zap.String("serial", revoked.cert.SerialNumber.Text(16)),
			zap.String("crl", revoked.crl))
	} else {
		v.logger.Error("rejected certificate", client, zap.Error(err))
	}
	return err
}

func (v *Verifier) checkChain(chain []*x509.Certificate) error {
	for i := 0; i < len(chain)-1; i++ {
		if err := v.check(chain[i], chain[i+1]); err != nil {
			return err
		}
	}
	return nil
}

func (v *Verifier) check(cert, issuer *x509.Certificate) error {
	covered := false
	var reasons []string
	for _, f := range v.crls {
		ok, revoked, reason := f.check(cert, issuer)
		if revoked {
			return &revokedError{cert: cert, crl: f.path}
		}
		if ok {
			covered = true
		} else {
			reasons = append(reasons, f.path+": "+reason)
		}
	}
	if !covered {
		return fmt.Errorf("crlgate: no CRL covers certificate %q issued by %q (%s)",
			cert.Subject, cert.Issuer, strings.Join(reasons, "; "))
	}
	return nil
}

type revokedError struct {
	cert *x509.Certificate
	crl  string
}

func (e *revokedError) Error() string {
	return fmt.Sprintf("crlgate: certificate %q (serial %s) is revoked", e.cert.Subject, e.cert.SerialNumber.Text(16))
}

// UnmarshalCaddyfile sets up the verifier from Caddyfile tokens. Syntax:
//
//	verifier crlgate <crl_files...> {
//		watch
//	}
func (v *Verifier) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // module name
	v.CRLFiles = append(v.CRLFiles, d.RemainingArgs()...)
	if len(v.CRLFiles) == 0 {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "watch":
			if d.NextArg() {
				return d.ArgErr()
			}
			v.Watch = true
		default:
			return d.Errf("unrecognized subdirective %q", d.Val())
		}
	}
	return nil
}

// crlFile is a CRL file whose parsed form is cached by content.
type crlFile struct {
	path    string
	dir     string
	logger  *zap.Logger
	watched atomic.Bool // changes to dir notify
	changed atomic.Bool // set by those notifications

	mu      sync.Mutex
	raw     []byte // content the fields below derive from; nil if unreadable
	err     error
	list    *x509.RevocationList
	revoked map[string]struct{} // decimal serial numbers
	signer  []byte              // raw issuer certificate the signature verified against
}

// check reports whether the CRL covers cert, issued by issuer, and if so
// whether it lists cert as revoked. reason tells why it doesn't cover. A
// watched file is read only after a change notification.
func (f *crlFile) check(cert, issuer *x509.Certificate) (covered, revoked bool, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// cleared before reading, so that a change during the read sets it again
	if f.changed.Swap(false) || !f.watched.Load() {
		f.refresh()
	}
	switch {
	case f.err != nil:
		return false, false, f.err.Error()
	case !bytes.Equal(f.list.RawIssuer, cert.RawIssuer):
		return false, false, fmt.Sprintf("issued by %q", f.list.Issuer)
	case !bytes.Equal(f.signer, issuer.Raw):
		if err := f.list.CheckSignatureFrom(issuer); err != nil {
			return false, false, "not signed by the issuer: " + err.Error()
		}
		f.signer = issuer.Raw
	}
	_, revoked = f.revoked[cert.SerialNumber.String()]
	return true, revoked, ""
}

// refresh reads the file and parses it if its content changed. The caller
// must hold f.mu.
func (f *crlFile) refresh() {
	raw, err := readFile(f.path)
	if err == nil && f.raw != nil && bytes.Equal(raw, f.raw) {
		return
	}
	var list *x509.RevocationList
	if err == nil {
		list, err = parseCRL(raw)
	} else {
		raw = nil
	}
	f.raw, f.list, f.revoked, f.signer = raw, list, nil, nil
	if err != nil {
		if f.err == nil || f.err.Error() != err.Error() {
			f.logger.Error("CRL unusable, rejecting the certificates it would cover",
				zap.String("path", f.path), zap.Error(err))
		}
		f.err = err
		return
	}
	f.err = nil
	f.revoked = make(map[string]struct{}, len(list.RevokedCertificateEntries))
	for _, entry := range list.RevokedCertificateEntries {
		f.revoked[entry.SerialNumber.String()] = struct{}{}
	}
	f.logger.Info("loaded CRL",
		zap.String("path", f.path),
		zap.String("issuer", list.Issuer.String()),
		zap.Stringer("number", list.Number),
		zap.Int("revoked", len(f.revoked)))
}

// readFile is os.ReadFile, swapped in tests to count reads.
var readFile = os.ReadFile

func parseCRL(raw []byte) (*x509.RevocationList, error) {
	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		if block.Type != "X509 CRL" {
			return nil, fmt.Errorf("PEM block is %q, want \"X509 CRL\"", block.Type)
		}
		der = block.Bytes
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, err
	}
	// Critical extensions can narrow what a CRL covers (delta CRLs, issuing
	// distribution points, entries of other issuers), and none is supported.
	for _, ext := range list.Extensions {
		if ext.Critical {
			return nil, fmt.Errorf("unsupported critical extension %v", ext.Id)
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical {
				return nil, fmt.Errorf("unsupported critical extension %v in the entry for serial %s",
					ext.Id, entry.SerialNumber.Text(16))
			}
		}
	}
	return list, nil
}

// Interface guards
var (
	_ caddy.Provisioner                  = (*Verifier)(nil)
	_ caddy.CleanerUpper                 = (*Verifier)(nil)
	_ caddyfile.Unmarshaler              = (*Verifier)(nil)
	_ caddytls.ClientCertificateVerifier = (*Verifier)(nil)
)
