package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_root_ca_sig_alg",
			Description:   "A C2PA Root CA SHALL be signed with RSA (PSS or SHA2 variants) or ECDSA (SHA2 variants)",
			Citation:      "C2PA CP v0.2 § 7.1, rootCA profile: Signature Algorithm",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewRootCASigAlg,
	})
}

type rootCASigAlg struct{}

func NewRootCASigAlg() lint.LintInterface {
	return &rootCASigAlg{}
}

func (l *rootCASigAlg) CheckApplies(c *x509.Certificate) bool {
	return IsC2PARootCA(c)
}

func (l *rootCASigAlg) Execute(c *x509.Certificate) *lint.LintResult {
	return caSigAlgAndKeyResult(c)
}
