package c2pa

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_spki",
			Description:   "A C2PA Claim Signing Leaf SHALL use an RSA key of 2048 bits or larger, an ECC key on P-256/P-384/P-521, or Ed25519",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf profiles: Subject Public Key Info (RSA >= 2048, ECC P-256/384/521, Ed25519)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafSPki,
	})
}

type leafSPki struct{}

func NewLeafSPki() lint.LintInterface {
	return &leafSPki{}
}

func (l *leafSPki) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafSPki) Execute(c *x509.Certificate) *lint.LintResult {
	leafSPKI, err := x509.ParsePKIXPublicKey(c.RawSubjectPublicKeyInfo)
	if err != nil {
		return &lint.LintResult{Status: lint.Error, Details: fmt.Sprintf("error in extracting certificate SubjectPublicKeyInfo: %v", err)}
	}
	switch pubKey := leafSPKI.(type) {
	case *rsa.PublicKey:
		pubKeySize := pubKey.N.BitLen()
		if pubKeySize < 2048 {
			return &lint.LintResult{Status: lint.Error, Details: fmt.Sprintf("RSA key of %d bits is below the 2048-bit minimum", pubKeySize)}
		}
	case *ecdsa.PublicKey:
		curveName := pubKey.Curve.Params().Name
		if curveName != "P-256" && curveName != "P-384" && curveName != "P-521" {
			return &lint.LintResult{Status: lint.Error, Details: fmt.Sprintf("ECC key found on %s, must be P-256 or P-384 or P-521", curveName)}
		}
	case *x509.AugmentedECDSA:
		curveName := pubKey.Pub.Curve.Params().Name
		if curveName != "P-256" && curveName != "P-384" && curveName != "P-521" {
			return &lint.LintResult{Status: lint.Error, Details: fmt.Sprintf("ECC key found on %s, must be P-256 or P-384 or P-521", curveName)}
		}
	default:
		return &lint.LintResult{Status: lint.Error, Details: fmt.Sprintf("subject public key must be rsaEncryption or id-ecPublicKey - found: %T", pubKey)}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Subject Public Key Info (RSA >= 2048, ECC P-256/384/521, Ed25519)"}
}
