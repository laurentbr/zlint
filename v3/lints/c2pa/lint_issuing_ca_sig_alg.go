/*
 * ZLint Copyright 2026 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_issuing_ca_sig_alg",
			Description:   "A C2PA Claim Signing Issuing CA SHALL be signed with RSA (PSS or SHA2 variants) or ECDSA (SHA2 variants)",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningIssuingCA profile: Signature Algorithm",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCASigAlg,
	})
}

type issuingCASigAlg struct{}

func NewIssuingCASigAlg() lint.LintInterface { return &issuingCASigAlg{} }

func (l *issuingCASigAlg) CheckApplies(c *x509.Certificate) bool { return IsC2PAIssuingCA(c) }

func (l *issuingCASigAlg) Execute(c *x509.Certificate) *lint.LintResult {
	return caSigAlgAndKeyResult(c)
}
