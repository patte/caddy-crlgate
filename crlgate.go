// Package crlgate provides a Caddy TLS client authentication verifier that
// rejects client certificates listed on CRL files, read from disk on every
// handshake.
package crlgate

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Verifier{})
}

// Verifier rejects client certificates that a CRL file lists as revoked.
// The files are read on every handshake, so a CA rewriting its CRL takes
// effect on the next connection, without a reload.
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

	crls   []*crlFile
	logger *zap.Logger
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
		f := &crlFile{path: path, logger: v.logger}
		// A CRL that doesn't load must not fail the config load, which would
		// take down every site; its certificates are rejected until it loads.
		f.mu.Lock()
		f.refresh()
		f.mu.Unlock()
		v.crls[i] = f
	}
	return nil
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
//	verifier crlgate <crl_files...>
func (v *Verifier) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // module name
	v.CRLFiles = append(v.CRLFiles, d.RemainingArgs()...)
	if len(v.CRLFiles) == 0 {
		return d.ArgErr()
	}
	if d.NextBlock(d.Nesting()) {
		return d.Err("crlgate takes no block")
	}
	return nil
}

// crlFile is a CRL file whose parsed form is cached by content.
type crlFile struct {
	path   string
	logger *zap.Logger

	mu      sync.Mutex
	raw     []byte // content the fields below derive from; nil if unreadable
	err     error
	list    *x509.RevocationList
	revoked map[string]struct{} // decimal serial numbers
	signer  []byte              // raw issuer certificate the signature verified against
	idpURIs []string            // distribution point URIs the CRL's IDP extension names
}

// check reports whether the CRL covers cert, issued by issuer, and if so
// whether it lists cert as revoked. reason tells why it doesn't cover.
func (f *crlFile) check(cert, issuer *x509.Certificate) (covered, revoked bool, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refresh()
	switch {
	case f.err != nil:
		return false, false, f.err.Error()
	case !bytes.Equal(f.list.RawIssuer, cert.RawIssuer):
		return false, false, fmt.Sprintf("issued by %q", f.list.Issuer)
	}
	if !bytes.Equal(f.signer, issuer.Raw) {
		if err := f.list.CheckSignatureFrom(issuer); err != nil {
			return false, false, "not signed by the issuer: " + err.Error()
		}
		f.signer = issuer.Raw
	}
	if !f.idpCovers(cert) {
		return false, false, fmt.Sprintf("not covered by the issuing distribution point %q", strings.Join(f.idpURIs, ", "))
	}
	_, revoked = f.revoked[cert.SerialNumber.String()]
	return true, revoked, ""
}

// idpCovers reports whether cert satisfies the CRL's issuing distribution
// point, if it carries one. A CRL with an IDP only covers certificates whose
// own CRL distribution points name one of the IDP's URIs (RFC 5280 6.3.3(b),
// the intersection CryptoAPI enforces); without an IDP the CRL covers all
// certificates of its issuer.
func (f *crlFile) idpCovers(cert *x509.Certificate) bool {
	if len(f.idpURIs) == 0 {
		return true
	}
	for _, uri := range cert.CRLDistributionPoints {
		if slices.Contains(f.idpURIs, uri) {
			return true
		}
	}
	return false
}

// refresh reads the file and parses it if its content changed. The caller
// must hold f.mu.
func (f *crlFile) refresh() {
	raw, err := os.ReadFile(f.path)
	if err == nil && f.raw != nil && bytes.Equal(raw, f.raw) {
		return
	}
	var list *x509.RevocationList
	var idpURIs []string
	if err == nil {
		list, idpURIs, err = parseCRL(raw)
	} else {
		raw = nil
	}
	f.raw, f.list, f.revoked, f.signer, f.idpURIs = raw, list, nil, nil, idpURIs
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

// oidExtensionIssuingDistributionPoint is the issuing distribution point
// extension (RFC 5280 5.2.5), 2.5.29.28.
var oidExtensionIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}

// issuingDistributionPoint mirrors the ASN.1 structure of RFC 5280 5.2.5.
type issuingDistributionPoint struct {
	DistributionPoint          distributionPointName `asn1:"optional,tag:0"`
	OnlyContainsUserCerts      bool                  `asn1:"optional,tag:1"`
	OnlyContainsCACerts        bool                  `asn1:"optional,tag:2"`
	OnlySomeReasons            asn1.BitString        `asn1:"optional,tag:3"`
	IndirectCRL                bool                  `asn1:"optional,tag:4"`
	OnlyContainsAttributeCerts bool                  `asn1:"optional,tag:5"`
}

// distributionPointName is the CHOICE inside an issuing distribution point:
// a fullName (GeneralNames) or a name relative to the CRL issuer. Only the
// fullName form is supported.
type distributionPointName struct {
	FullName     []asn1.RawValue `asn1:"optional,tag:0"`
	RelativeName asn1.RawValue   `asn1:"optional,tag:1"`
}

// parseIDP parses an issuing distribution point extension and returns the
// distribution point URIs it names. An IDP that narrows the CRL in a way
// crlgate does not implement is rejected: any certificate covered by such a
// CRL could escape or be falsely rejected, so the CRL is treated as unusable
// (fail closed).
func parseIDP(ext pkix.Extension) ([]string, error) {
	var idp issuingDistributionPoint
	if rest, err := asn1.Unmarshal(ext.Value, &idp); err != nil {
		return nil, fmt.Errorf("malformed issuing distribution point: %v", err)
	} else if len(rest) > 0 {
		return nil, fmt.Errorf("malformed issuing distribution point: %d trailing bytes", len(rest))
	}
	if idp.OnlyContainsUserCerts || idp.OnlyContainsCACerts || idp.OnlyContainsAttributeCerts {
		return nil, errors.New("issuing distribution point limited to a subset of certificates")
	}
	if idp.OnlySomeReasons.BitLength != 0 {
		return nil, errors.New("issuing distribution point limited to some revocation reasons")
	}
	if idp.IndirectCRL {
		return nil, errors.New("indirect issuing distribution point")
	}
	if len(idp.DistributionPoint.RelativeName.FullBytes) > 0 {
		return nil, errors.New("issuing distribution point relative to the CRL issuer")
	}
	var uris []string
	for _, name := range idp.DistributionPoint.FullName {
		// GeneralName is a CHOICE of context tags 0..8; only the URI form
		// (tag 6, an IMPLICIT IA5 string — the value's content is the
		// string) is consulted.
		if name.Tag != 6 {
			continue
		}
		for _, b := range name.Bytes {
			if b > 0x7f {
				return nil, errors.New("distribution point URI is not IA5")
			}
		}
		if uri := string(name.Bytes); uri != "" {
			uris = append(uris, uri)
		}
	}
	if len(uris) == 0 {
		return nil, errors.New("issuing distribution point without a supported fullName URI")
	}
	return uris, nil
}

func parseCRL(raw []byte) (*x509.RevocationList, []string, error) {
	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		if block.Type != "X509 CRL" {
			return nil, nil, fmt.Errorf("PEM block is %q, want \"X509 CRL\"", block.Type)
		}
		der = block.Bytes
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, nil, err
	}
	// Critical extensions can narrow what a CRL covers (delta CRLs, entry
	// extensions of other issuers), and none is supported. The issuing
	// distribution point is the one narrowing extension crlgate implements:
	// when its shape is supported, coverage is restricted to certificates
	// whose own distribution points intersect it; otherwise the CRL is
	// unusable.
	var idpURIs []string
	for _, ext := range list.Extensions {
		if ext.Id.Equal(oidExtensionIssuingDistributionPoint) {
			uris, err := parseIDP(ext)
			if err != nil {
				return nil, nil, fmt.Errorf("unsupported issuing distribution point: %v", err)
			}
			idpURIs = uris
			continue
		}
		if ext.Critical {
			return nil, nil, fmt.Errorf("unsupported critical extension %v", ext.Id)
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical {
				return nil, nil, fmt.Errorf("unsupported critical extension %v in the entry for serial %s",
					ext.Id, entry.SerialNumber.Text(16))
			}
		}
	}
	return list, idpURIs, nil
}

// Interface guards
var (
	_ caddy.Provisioner                  = (*Verifier)(nil)
	_ caddyfile.Unmarshaler              = (*Verifier)(nil)
	_ caddytls.ClientCertificateVerifier = (*Verifier)(nil)
)
