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
			Name:          "e_c2pa_issuing_ca_spki",
			Description:   "A C2PA Claim Signing Issuing CA SHALL use an RSA key of 3072 bits or larger, or an ECC key on P-384 or P-521",
			Citation:      "claimSigningIssuingCA profile: Subject Public Key Info (RSA >= 3072, P-384/P-521)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCASPki,
	})
}

type issuingCASPki struct{}

func NewIssuingCASPki() lint.LintInterface { return &issuingCASigAlg{} }

func (l *issuingCASPki) CheckApplies(c *x509.Certificate) bool { return IsC2PAIssuingCA(c) }

func (l *issuingCASPki) Execute(c *x509.Certificate) *lint.LintResult {
	return caSigAlgAndKeyResult(c)
}
