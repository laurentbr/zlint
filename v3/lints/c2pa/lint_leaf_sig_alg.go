package c2pa

import (
	"bytes"
	"fmt"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_sig_alg",
			Description:   "A C2PA Claim Signing Leaf SHALL be signed with RSA (PSS or SHA2 variants), ECDSA (SHA2 variants), or Ed25519",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf profiles: Signature Algorithm",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafSigAlg,
	})
}

type leafSigAlg struct{}

func NewLeafSigAlg() lint.LintInterface {
	return &leafSigAlg{}
}

func (l *leafSigAlg) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafSigAlg) Execute(c *x509.Certificate) *lint.LintResult {
	switch c.SignatureAlgorithm {
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.Ed25519Sig:
		return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: A C2PA Claim Signing Leaf SHALL be signed with RSA (PSS or SHA2 variants), ECDSA (SHA2 variants), or Ed25519"}
	default:
		// potentially catching an RFC4055 conforming implementation of RSASSA-PSS that is not properly recognized
		// via direct byte-wise comparison of the ASN.1 structure
		signatureAlgoID, err := util.GetSignatureAlgorithmInTBSEncoded(c)
		if err != nil {
			return &lint.LintResult{Status: lint.Error, Details: err.Error()}
		}

		for _, encoding := range rfc4055ConformingRSASSAPSSAlgIDtoDER {
			if bytes.Equal(signatureAlgoID, encoding) {
				return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: A C2PA Claim Signing Leaf SHALL be signed with RSA (PSS or SHA2 variants), ECDSA (SHA2 variants), or Ed25519"}
			}
		}
		return &lint.LintResult{
			Status:  lint.Error,
			Details: fmt.Sprintf("signature algorithm %s is not allowed for C2PA claim signing", c.SignatureAlgorithm.String()),
		}
	}
}
