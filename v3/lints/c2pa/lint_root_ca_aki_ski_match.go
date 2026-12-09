package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_root_ca_aki_ski_match",
			Description:   "If a C2PA Root CA contains an authorityKeyIdentifier, its keyIdentifier SHALL match the subjectKeyIdentifier",
			Citation:      "C2PA CP v0.2 § 7.1, rootCA profile: Authority Key Identifier (OPTIONAL; keyIdentifier = SKI)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewRootCAAKISKIMatch,
	})
}

type rootCAAKISKIMatch struct{}

func NewRootCAAKISKIMatch() lint.LintInterface {
	return &rootCAAKISKIMatch{}
}

func (l *rootCAAKISKIMatch) CheckApplies(c *x509.Certificate) bool {
	return IsC2PARootCA(c) && util.IsExtInCert(c, util.AuthkeyOID)
}

func (l *rootCAAKISKIMatch) Execute(c *x509.Certificate) *lint.LintResult {
	if len(c.AuthorityKeyId) == 0 {
		return &lint.LintResult{Status: lint.Error, Details: "authorityKeyIdentifier lacks a keyIdentifier field"}
	}
	if !bytesEqual(c.AuthorityKeyId, c.SubjectKeyId) {
		return &lint.LintResult{Status: lint.Error, Details: "authorityKeyIdentifier keyIdentifier does not match subjectKeyIdentifier"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Authority Key Identifier (OPTIONAL; keyIdentifier = SKI)"}
}
