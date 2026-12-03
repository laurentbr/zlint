package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_issuing_ca_key_usage",
			Description:   "A C2PA Claim Signing Issuing CA SHALL have a critical keyUsage extension asserting exactly keyCertSign and cRLSign",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningIssuingCA profile: Key Usage (MUST, critical=TRUE, keyCertSign + cRLSign)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCAKeyUsage,
	})
}

type issuingCAKeyUsage struct{}

func NewIssuingCAKeyUsage() lint.LintInterface {
	return &issuingCAKeyUsage{}
}

func (l *issuingCAKeyUsage) CheckApplies(c *x509.Certificate) bool {
	return IsC2PAIssuingCA(c)
}

func (l *issuingCAKeyUsage) Execute(c *x509.Certificate) *lint.LintResult {
	return caKeyUsageResult(c)
}
