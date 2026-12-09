package c2pa

import (
	"fmt"

	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_c2pa_al",
			Description:   "A C2PA Claim Signing Leaf SHALL contain the non-critical id-c2pa-al extension (1.3.6.1.4.1.62558.3) whose value encodes c2pa-assuranceLevel-1 or c2pa-assuranceLevel-2",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf.al1/al2 profiles: C2PA Assurance Level (MUST, critical=FALSE, OID 1.3.6.1.4.1.62558.3)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafC2PAAL,
	})
}

type leafC2PAAL struct{}

func NewLeafC2PAAL() lint.LintInterface {
	return &leafC2PAAL{}
}

func (l *leafC2PAAL) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafC2PAAL) Execute(c *x509.Certificate) *lint.LintResult {
	ext := rawExt(c, OIDC2PAAL)
	if ext == nil {
		return &lint.LintResult{Status: lint.Error, Details: "id-c2pa-al extension (1.3.6.1.4.1.62558.3) is absent"}
	}
	if ext.Critical {
		return &lint.LintResult{Status: lint.Error, Details: "id-c2pa-al MUST NOT be critical"}
	}
	var al asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(ext.Value, &al); err != nil {
		return &lint.LintResult{Status: lint.Error, Details: "id-c2pa-al value is not a DER-encoded OID: " + err.Error()}
	}
	if !al.Equal(OIDC2PAAL1) && !al.Equal(OIDC2PAAL2) {
		return &lint.LintResult{
			Status: lint.Error,
			Details: fmt.Sprintf("id-c2pa-al value %s is not c2pa-assuranceLevel-1 (1.3.6.1.4.1.62558.3.10) "+
				"or c2pa-assuranceLevel-2 (1.3.6.1.4.1.62558.3.20)", al),
		}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: C2PA Assurance Level (MUST, critical=FALSE, OID 1.3.6.1.4.1.62558.3)"}
}
