package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_root_ca_spki",
			Description:   "A C2PA Root CA SHALL use an RSA key of 3072 bits or larger, or an ECC key on P-384 or P-521",
			Citation:      "C2PA CP v0.2 § 7.1, rootCA profile: Subject Public Key Info",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewRootCASPki,
	})
}

type rootCASPki struct{}

func NewRootCASPki() lint.LintInterface {
	return &rootCASigAlg{}
}

func (l *rootCASPki) CheckApplies(c *x509.Certificate) bool {
	return IsC2PARootCA(c)
}

func (l *rootCASPki) Execute(c *x509.Certificate) *lint.LintResult {
	return caSigAlgAndKeyResult(c)
}
