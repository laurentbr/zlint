package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_issuing_ca_policies",
			Description:   "A C2PA Claim Signing Issuing CA SHALL contain the c2pa-certificate-policy OID (1.3.6.1.4.1.62558.1.1) in a non-critical certificatePolicies extension",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningIssuingCA profile: Certificate Policies (MUST contain 1.3.6.1.4.1.62558.1.1, critical=FALSE)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCAPolicies,
	})
}

type issuingCAPolicies struct{}

func NewIssuingCAPolicies() lint.LintInterface {
	return &issuingCAPolicies{}
}

func (l *issuingCAPolicies) CheckApplies(c *x509.Certificate) bool {
	return IsC2PAIssuingCA(c)
}

func (l *issuingCAPolicies) Execute(c *x509.Certificate) *lint.LintResult {
	if ext := rawExt(c, util.CertPolicyOID); ext != nil && ext.Critical {
		return &lint.LintResult{Status: lint.Error, Details: "certificatePolicies MUST NOT be critical"}
	}
	if !hasCertPolicy(c, OIDC2PAPolicy) {
		return &lint.LintResult{Status: lint.Error, Details: "certificatePolicies does not contain the c2pa-certificate-policy OID 1.3.6.1.4.1.62558.1.1"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Certificate Policies (MUST contain 1.3.6.1.4.1.62558.1.1, critical=FALSE)"}
}
