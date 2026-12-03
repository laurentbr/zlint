package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_root_ca_key_usage",
			Description:   "A C2PA Root CA SHALL have a critical keyUsage extension asserting exactly keyCertSign and cRLSign",
			Citation:      "C2PA CP v0.2 § 7.1, rootCA profile: Key Usage (MUST, critical=TRUE, keyCertSign + cRLSign)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewRootCAKeyUsage,
	})
}

type rootCAKeyUsage struct{}

func NewRootCAKeyUsage() lint.LintInterface {
	return &rootCAKeyUsage{}
}

func (l *rootCAKeyUsage) CheckApplies(c *x509.Certificate) bool {
	return IsC2PARootCA(c)
}

func (l *rootCAKeyUsage) Execute(c *x509.Certificate) *lint.LintResult {
	return caKeyUsageResult(c)
}
