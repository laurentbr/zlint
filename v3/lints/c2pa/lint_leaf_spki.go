package c2pa

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"strings"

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
	var problems []string
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			problems = append(problems, fmt.Sprintf("RSA key of %d bits is below the 2048-bit minimum", pub.N.BitLen()))
		}
	case *ecdsa.PublicKey:
		if pub.Params().Name != "P256" && pub.Params().Name != "P384" && pub.Params().Name != "P521" {
			problems = append(problems, "ECC key is not on P-256, P-384, or P-521")
		}
	case *x509.AugmentedECDSA:
		if pub.Pub.Params().Name != "P256" && pub.Pub.Params().Name != "P384" && pub.Pub.Params().Name != "P521" {
			problems = append(problems, "ECC key is not on P-256, P-384, or P-521")
		}
	default:
		// Ed25519 is allowed (implied by algorithm); anything else fails.
		if c.PublicKeyAlgorithm != x509.Ed25519 {
			problems = append(problems, "subject public key must be rsaEncryption, id-ecPublicKey, or id-Ed25519")
		}
	}
	if len(problems) == 0 {
		return &lint.LintResult{Status: lint.Pass}
	}
	return &lint.LintResult{Status: lint.Error, Details: strings.Join(problems, "; ")}
}
