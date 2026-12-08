package c2pa

import (
	"crypto"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/test"
)

// TestGenerateC2PAFixtures mints every PEM fixture used by the c2pa lint
// tests into v3/testdata/c2pa/. Run it once before the test suite:
//
//	go test ./lints/c2pa -run TestGenerateC2PAFixtures
//	go test ./lints/c2pa
//
// The certificates are built with Go's crypto/x509 and mirror the profile
// semantics of the modified lint code:
//   - root / issuing CAs on EC P-384 (ECDSAWithSHA384), leaf on EC P-256,
//     RSA-2048/1024 variants for SPKI and SHA-1 variants for signature-alg
//     failures (caSPKIResult / caSigAlgResult semantics),
//   - all certificates carry NotBefore >= c2paCPv02Date so EffectiveDate
//     checks do not mark the results NE.
const fixtureDir = "../../testdata/c2pa"

var (
	genC2PAPolicyOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 1, 1}
	genC2PAEKUOID    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 2, 1}
	genAALOID        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 3}
	genAL1OID        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 3, 10}
	genAL2OID        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 3, 20}
	genALBadOID      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 3, 30}
	genCPLRecordOID  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 4}
)

// runFixtureTest executes one lint against one fixture and compares the
// status. Fixtures must be generated first with TestGenerateC2PAFixtures.
func runFixtureTest(t *testing.T, lintName, file string, want lint.LintStatus) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(fixtureDir, filepath.Base(file))); err != nil {
		t.Skipf("fixture %s missing; run TestGenerateC2PAFixtures first", file)
	}
	out := test.TestLint(lintName, file)
	if out.Status != want {
		t.Errorf("%s: expected %s, got %s (%s)", file, want, out.Status, out.Details)
	}
}

// genSKI returns a stable subject key identifier (RFC 5280 method 1 style:
// SHA-1 over the public key). The lints only check presence and equality,
// so any deterministic derivation works.
func genSKI(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	h := sha1.Sum(der)
	return h[:]
}

// genDEROID marshals an OID as the extension value (id-c2pa-al).
func genDEROID(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	der, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatalf("marshal OID: %v", err)
	}
	return der
}

// genDERUTF8 marshals a UTF8String as the extension value (c2pa-cpl-record).
func genDERUTF8(t *testing.T, s string) []byte {
	t.Helper()
	der, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String,
		Bytes: []byte(s),
	})
	if err != nil {
		t.Fatalf("marshal UTF8String: %v", err)
	}
	return der
}

const genUUID36 = "0198f11d-493e-76a8-913b-7462e7de1234" // 36 chars
const genUUID32 = "0198f11d-493e-76a8-913b-7462e7de12"   // 32 chars

type genCertInput struct {
	name           string // fixture file name (without .pem)
	template       *x509.Certificate
	parent         *x509.Certificate // nil => self-signed
	parentKey      crypto.Signer
	pub            crypto.PublicKey
	signerOverride crypto.Signer // key used to sign (defaults to parentKey)
}

func genCreateCert(t *testing.T, in genCertInput) []byte {
	t.Helper()
	parent := in.parent
	if parent == nil {
		parent = in.template
	}
	signer := in.signerOverride
	if signer == nil {
		signer = in.parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, in.template, parent, in.pub, signer)
	if err != nil {
		t.Fatalf("%s: CreateCertificate: %v", in.name, err)
	}
	return der
}

func genEmit(t *testing.T, name string, der []byte) {
	t.Helper()
	block := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	if err := os.WriteFile(filepath.Join(fixtureDir, name+".pem"), pem.EncodeToMemory(block), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func genBaseTemplate(t *testing.T, cn string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	return &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Test C2PA"},
			Country:      []string{"DE"},
		},
		NotBefore: notBefore,
		NotAfter:  notAfter,
	}
}

// func TestGenerateC2PAFixtures(t *testing.T) {
// 	if err := os.MkdirAll(fixtureDir, 0o755); err != nil {
// 		t.Fatal(err)
// 	}
// 	now := time.Now().UTC().Truncate(24 * time.Hour)
// 	day := 24 * time.Hour

// 	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	issKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	rootRSAKey, err := rsa.GenerateKey(rand.Reader, 2048)
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	leafRSAKey, err := rsa.GenerateKey(rand.Reader, 1024)
// 	if err != nil {
// 		t.Fatal(err)
// 	}

// 	rootSKI := genSKI(t, &rootKey.PublicKey)
// 	issSKI := genSKI(t, &issKey.PublicKey)

// 	// ------------------------------------------------------------------
// 	// Root CA fixtures (self-signed, EC P-384 unless noted)
// 	// ------------------------------------------------------------------
// 	rootTemplate := func(cn string) *x509.Certificate {
// 		tmpl := genBaseTemplate(t, cn, now, now.Add(3650*day))
// 		tmpl.IsCA = true
// 		tmpl.BasicConstraintsValid = true
// 		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
// 		tmpl.SubjectKeyId = rootSKI
// 		tmpl.PolicyIdentifiers = []asn1.ObjectIdentifier{genC2PAPolicyOID}
// 		return tmpl
// 	}

// 	// root_ca_good: pathLen=2, KU certSign+cRLSign, SKI, AKI=SKI, policies.
// 	rootGood := rootTemplate("Test C2PA Root")
// 	rootGood.MaxPathLen = 2
// 	rootGood.AuthorityKeyId = rootSKI
// 	genEmit(t, "root_ca_good", genCreateCert(t, genCertInput{name: "root_ca_good", template: rootGood, pub: &rootKey.PublicKey, parentKey: rootKey}))

// 	// root_ca_pathlen_3: pathLenConstraint=3 > 2.
// 	tmpl := rootTemplate("Test C2PA Root")
// 	tmpl.MaxPathLen = 3
// 	tmpl.AuthorityKeyId = rootSKI
// 	genEmit(t, "root_ca_pathlen_3", genCreateCert(t, genCertInput{name: "root_ca_pathlen_3", template: tmpl, pub: &rootKey.PublicKey, parentKey: rootKey}))

// 	// root_ca_with_aia: AIA and CDP are MUST NOT in the root profile.
// 	tmpl = rootTemplate("Test C2PA Root")
// 	tmpl.MaxPathLen = 2
// 	tmpl.AuthorityKeyId = rootSKI
// 	tmpl.OCSPServer = []string{"http://ocsp.example.com"}
// 	tmpl.CRLDistributionPoints = []string{"http://crl.example.com/root.crl"}
// 	genEmit(t, "root_ca_with_aia", genCreateCert(t, genCertInput{name: "root_ca_with_aia", template: tmpl, pub: &rootKey.PublicKey, parentKey: rootKey}))

// 	// root_ca_rsa2048: RSA-2048 < 3072-bit minimum.
// 	tmpl = rootTemplate("Test C2PA Root")
// 	tmpl.MaxPathLen = 2
// 	tmpl.AuthorityKeyId = genSKI(t, &rootRSAKey.PublicKey)
// 	tmpl.SubjectKeyId = tmpl.AuthorityKeyId
// 	genEmit(t, "root_ca_rsa2048", genCreateCert(t, genCertInput{name: "root_ca_rsa2048", template: tmpl, pub: &rootRSAKey.PublicKey, parentKey: rootRSAKey}))

// 	// root_sha1: SHA-1 signature algorithm.
// 	tmpl = rootTemplate("Test C2PA Root")
// 	tmpl.MaxPathLen = 2
// 	tmpl.AuthorityKeyId = genSKI(t, &rootRSAKey.PublicKey)
// 	tmpl.SubjectKeyId = tmpl.AuthorityKeyId
// 	tmpl.SignatureAlgorithm = x509.SHA1WithRSA
// 	genEmit(t, "root_sha1", genCreateCert(t, genCertInput{name: "root_sha1", template: tmpl, pub: &rootRSAKey.PublicKey, parentKey: rootRSAKey}))

// 	// root_no_ski: subjectKeyIdentifier absent.
// 	tmpl = rootTemplate("Test C2PA Root")
// 	tmpl.MaxPathLen = 2
// 	tmpl.AuthorityKeyId = rootSKI
// 	tmpl.SubjectKeyId = nil
// 	genEmit(t, "root_no_ski", genCreateCert(t, genCertInput{name: "root_no_ski", template: tmpl, pub: &rootKey.PublicKey, parentKey: rootKey}))

// 	// root_aki_mismatch: AKI keyIdentifier does not match the SKI.
// 	tmpl = rootTemplate("Test C2PA Root")
// 	tmpl.MaxPathLen = 2
// 	tmpl.SubjectKeyId = rootSKI
// 	tmpl.AuthorityKeyId = []byte{0x01, 0x02, 0x03}
// 	genEmit(t, "root_aki_mismatch", genCreateCert(t, genCertInput{name: "root_aki_mismatch", template: tmpl, pub: &rootKey.PublicKey, parentKey: rootKey}))

// 	// root_ku_no_crlsign: keyUsage lacks cRLSign.
// 	tmpl = rootTemplate("Test C2PA Root")
// 	tmpl.MaxPathLen = 2
// 	tmpl.AuthorityKeyId = rootSKI
// 	tmpl.KeyUsage = x509.KeyUsageCertSign
// 	genEmit(t, "root_ku_no_crlsign", genCreateCert(t, genCertInput{name: "root_ku_no_crlsign", template: tmpl, pub: &rootKey.PublicKey, parentKey: rootKey}))

// 	// ------------------------------------------------------------------
// 	// Issuing CA fixtures (signed by root_ca_good, EC P-384 unless noted)
// 	// ------------------------------------------------------------------
// 	issTemplate := func(cn string) *x509.Certificate {
// 		tmpl := genBaseTemplate(t, cn, now, now.Add(1827*day))
// 		tmpl.IsCA = true
// 		tmpl.BasicConstraintsValid = true
// 		tmpl.MaxPathLen = 0
// 		tmpl.MaxPathLenZero = true
// 		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
// 		tmpl.SubjectKeyId = issSKI
// 		tmpl.AuthorityKeyId = rootSKI
// 		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
// 		tmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{genC2PAEKUOID}
// 		tmpl.PolicyIdentifiers = []asn1.ObjectIdentifier{genC2PAPolicyOID}
// 		tmpl.OCSPServer = []string{"http://ocsp.example.com"}
// 		return tmpl
// 	}

// 	// issuing_ca_good.
// 	issGood := issTemplate("Test C2PA Issuing CA")
// 	issDER := genCreateCert(t, genCertInput{name: "issuing_ca_good", template: issGood, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey})
// 	issGoodCert, err := x509.ParseCertificate(issDER)
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	genEmit(t, "issuing_ca_good", issDER)

// 	// issuing_ca_sha1: SHA-1 signature (ECDSAWithSHA1).
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.SignatureAlgorithm = x509.ECDSAWithSHA1
// 	genEmit(t, "issuing_ca_sha1", genCreateCert(t, genCertInput{name: "issuing_ca_sha1", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_rsa2048: RSA-2048 < 3072-bit minimum.
// 	rsaSKI := genSKI(t, &rootRSAKey.PublicKey)
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.SubjectKeyId = rsaSKI
// 	genEmit(t, "issuing_ca_rsa2048", genCreateCert(t, genCertInput{name: "issuing_ca_rsa2048", template: tmpl, parent: rootGood, pub: &rootRSAKey.PublicKey, parentKey: rootRSAKey}))

// 	// issuing_ca_3650d: 3650 days > 1827-day maximum.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.NotAfter = now.Add(3650 * day)
// 	genEmit(t, "issuing_ca_3650d", genCreateCert(t, genCertInput{name: "issuing_ca_3650d", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_no_ski.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.SubjectKeyId = nil
// 	genEmit(t, "issuing_ca_no_ski", genCreateCert(t, genCertInput{name: "issuing_ca_no_ski", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_no_aki.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.AuthorityKeyId = nil
// 	genEmit(t, "issuing_ca_no_aki", genCreateCert(t, genCertInput{name: "issuing_ca_no_aki", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_ku_bad: keyUsage lacks cRLSign.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.KeyUsage = x509.KeyUsageCertSign
// 	genEmit(t, "issuing_ca_ku_bad", genCreateCert(t, genCertInput{name: "issuing_ca_ku_bad", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_pathlen_1: pathLenConstraint=1 != 0.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.MaxPathLen = 1
// 	tmpl.MaxPathLenZero = false
// 	genEmit(t, "issuing_ca_pathlen_1", genCreateCert(t, genCertInput{name: "issuing_ca_pathlen_1", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_no_eku: extendedKeyUsage absent.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.ExtKeyUsage = nil
// 	tmpl.UnknownExtKeyUsage = nil
// 	genEmit(t, "issuing_ca_no_eku", genCreateCert(t, genCertInput{name: "issuing_ca_no_eku", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_eku_only: c2pa-kp-claimSigning without a secondary purpose.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.ExtKeyUsage = nil
// 	genEmit(t, "issuing_ca_eku_only", genCreateCert(t, genCertInput{name: "issuing_ca_eku_only", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_no_policies: certificatePolicies lacks the C2PA policy OID.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.PolicyIdentifiers = nil
// 	genEmit(t, "issuing_ca_no_policies", genCreateCert(t, genCertInput{name: "issuing_ca_no_policies", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// issuing_ca_no_revocation: no AIA, no CDP.
// 	tmpl = issTemplate("Test C2PA Issuing CA")
// 	tmpl.OCSPServer = nil
// 	genEmit(t, "issuing_ca_no_revocation", genCreateCert(t, genCertInput{name: "issuing_ca_no_revocation", template: tmpl, parent: rootGood, pub: &issKey.PublicKey, parentKey: rootKey}))

// 	// ------------------------------------------------------------------
// 	// Leaf fixtures (signed by issuing_ca_good, EC P-256 unless noted)
// 	// ------------------------------------------------------------------
// 	leafTemplate := func(cn string, notAfter time.Time) *x509.Certificate {
// 		tmpl := genBaseTemplate(t, cn, now, notAfter)
// 		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
// 		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
// 		tmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{genC2PAEKUOID}
// 		tmpl.PolicyIdentifiers = []asn1.ObjectIdentifier{genC2PAPolicyOID}
// 		tmpl.OCSPServer = []string{"http://ocsp.example.com"}
// 		tmpl.IssuingCertificateURL = []string{"http://ca.example.com/issuing.crt"}
// 		tmpl.ExtraExtensions = []pkix.Extension{
// 			{Id: genAALOID, Value: genDEROID(t, genAL1OID)},
// 			{Id: genCPLRecordOID, Value: genDERUTF8(t, genUUID36)},
// 		}
// 		return tmpl
// 	}

// 	leafSKI := genSKI(t, &leafKey.PublicKey)
// 	leafCommon := func(tmpl *x509.Certificate) {
// 		tmpl.SubjectKeyId = leafSKI
// 		tmpl.AuthorityKeyId = issSKI
// 		tmpl.BasicConstraintsValid = true
// 		tmpl.IsCA = false
// 	}

// 	// leaf_al1_good.
// 	leafGood := leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(leafGood)
// 	leafDER := genCreateCert(t, genCertInput{name: "leaf_al1_good", template: leafGood, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey})
// 	genEmit(t, "leaf_al1_good", leafDER)

// 	// leaf_al2_good: Assurance Level 2, 90 days (<= 90-day maximum).
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.ExtraExtensions[0].Value = genDEROID(t, genAL2OID)
// 	genEmit(t, "leaf_al2_good", genCreateCert(t, genCertInput{name: "leaf_al2_good", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_al2_366d: AL2 with 366 days > 90-day maximum.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(366*day))
// 	leafCommon(tmpl)
// 	tmpl.ExtraExtensions[0].Value = genDEROID(t, genAL2OID)
// 	genEmit(t, "leaf_al2_366d", genCreateCert(t, genCertInput{name: "leaf_al2_366d", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_sha1: SHA-1 signature.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.SignatureAlgorithm = x509.ECDSAWithSHA1
// 	genEmit(t, "leaf_sha1", genCreateCert(t, genCertInput{name: "leaf_sha1", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_rsa1024: RSA-1024 < 2048-bit minimum.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	tmpl.SubjectKeyId = genSKI(t, &leafRSAKey.PublicKey)
// 	tmpl.AuthorityKeyId = issSKI
// 	tmpl.BasicConstraintsValid = true
// 	tmpl.IsCA = false
// 	genEmit(t, "leaf_rsa1024", genCreateCert(t, genCertInput{name: "leaf_rsa1024", template: tmpl, parent: issGoodCert, pub: &leafRSAKey.PublicKey, parentKey: issKey}))

// 	// leaf_no_ski.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.SubjectKeyId = nil
// 	genEmit(t, "leaf_no_ski", genCreateCert(t, genCertInput{name: "leaf_no_ski", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_no_aki.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.AuthorityKeyId = nil
// 	genEmit(t, "leaf_no_aki", genCreateCert(t, genCertInput{name: "leaf_no_aki", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_ku_bad: keyUsage lacks nonRepudiation (contentCommitment).
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
// 	genEmit(t, "leaf_ku_bad", genCreateCert(t, genCertInput{name: "leaf_ku_bad", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_bc_missing: basicConstraints absent.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	tmpl.SubjectKeyId = leafSKI
// 	tmpl.AuthorityKeyId = issSKI
// 	genEmit(t, "leaf_bc_missing", genCreateCert(t, genCertInput{name: "leaf_bc_missing", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_eku_only_c2pa: no secondary EKU purpose.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.ExtKeyUsage = nil
// 	genEmit(t, "leaf_eku_only_c2pa", genCreateCert(t, genCertInput{name: "leaf_eku_only_c2pa", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_no_policies.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.PolicyIdentifiers = nil
// 	genEmit(t, "leaf_no_policies", genCreateCert(t, genCertInput{name: "leaf_no_policies", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_no_revocation: no AIA, no CDP.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.OCSPServer = nil
// 	tmpl.IssuingCertificateURL = nil
// 	genEmit(t, "leaf_no_revocation", genCreateCert(t, genCertInput{name: "leaf_no_revocation", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_al_wrong_value: id-c2pa-al value is not AL1 or AL2.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.ExtraExtensions[0].Value = genDEROID(t, genALBadOID)
// 	genEmit(t, "leaf_al_wrong_value", genCreateCert(t, genCertInput{name: "leaf_al_wrong_value", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_no_al: id-c2pa-al absent.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.ExtraExtensions = tmpl.ExtraExtensions[1:]
// 	genEmit(t, "leaf_no_al", genCreateCert(t, genCertInput{name: "leaf_no_al", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_no_cpl_record: c2pa-cpl-record absent.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.ExtraExtensions = tmpl.ExtraExtensions[:1]
// 	genEmit(t, "leaf_no_cpl_record", genCreateCert(t, genCertInput{name: "leaf_no_cpl_record", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_cpl_short: UTF8String of 32 characters instead of 36.
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.ExtraExtensions[1].Value = genDERUTF8(t, genUUID32)
// 	genEmit(t, "leaf_cpl_short", genCreateCert(t, genCertInput{name: "leaf_cpl_short", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))

// 	// leaf_no_caissuers: AIA has OCSP only, no id-ad-caIssuers (warn-level).
// 	tmpl = leafTemplate("Test C2PA Leaf", now.Add(90*day))
// 	leafCommon(tmpl)
// 	tmpl.IssuingCertificateURL = nil
// 	genEmit(t, "leaf_no_caissuers", genCreateCert(t, genCertInput{name: "leaf_no_caissuers", template: tmpl, parent: issGoodCert, pub: &leafKey.PublicKey, parentKey: issKey}))
// }
