# ScubaTank offline threat model

## Scope and trust boundaries

ScubaTank reads saved local JSON, constructs a normalized evidence bundle, evaluates six bounded defensive identity correlations using a pinned local OPA process, and writes local reports. Established source tools own collection and graph semantics. Import, validation, assessment and report commands do not authenticate, install dependencies, run collectors or make network calls. Explicit bootstrap and `tools/fetch_sample_data.py` are separate opt-in network operations.

Assets include directory topology, stable identities, role/grant observations, source hashes and paths, policy findings, operator attestations and generated reports. Treat these as sensitive even when they contain no passwords. The source manifest, every source field and every display string are untrusted. An operator's declaration of complete scope is evidence to review, not a proof of global completeness.

## Threats and controls

| Threat | Boundary and mitigation | Remaining limitation |
| --- | --- | --- |
| Resource exhaustion or ambiguous JSON | 16 MiB file cap, bounded nesting and one million JSON values, duplicate-key and malformed-number rejection | Processing time still depends on graph shape; candidate/path budgets produce Unknown |
| Credential retention | Reject credential-bearing string keys and PEM, JWT-shaped or 32-hex NT-hash-like string values before retaining observations | Pattern checks are conservative and cannot identify every secret; operator review remains necessary |
| Cross-domain/tenant false joins | Stable IDs namespaced by declared forest/tenant, explicit domain/domain-SID admission, verified identity links and conflict issues | Wrong operator declarations cannot be independently verified offline |
| Overstated authority | Supported adapter versions and six evaluated edge labels, required qualifiers, dated facts, source re-verification and explicit operator confirmation | Converted raw data is approximate and does not recreate native BloodHound permission derivation |
| Forged or edited normalized facts | Reconstruct normalized records from original hashed manifest/files before assessment | Hashes establish byte identity, not truth or trustworthy collection |
| Output escape or accidental Git exposure | Check symbolic links/reparse points before resolving output; Git-ignore guard unless explicit override; restrictive POSIX file permissions | Windows access follows operator-managed ACLs; explicit override is a conscious publication risk |
| Report injection or formula execution | Escape HTML/imported text, neutralize CSV formula prefixes, use self-contained assets | Opening full reports still discloses sensitive topology to authorized readers |
| Oversharing full observations | Share-safe reports remove raw previews, properties and free text while retaining IDs and hashes | Stable IDs and structural findings can still be sensitive; share-safe is not anonymous |
| Supply-chain substitution | Exact source commits and SHA-256 verification for explicit sample fetches; immutable CI action/scanner pins | Publisher authenticity and future dependency changes still require review |

## Safety and result semantics

Missing, stale, conflicting, unsupported, truncated or unconfirmed evidence remains Unknown. Unknown is not Pass. Tier-zero flags remain source properties; supplemental control-plane proposals require operator confirmation. A path documents a defensive hypothesis and prerequisite evidence, not successful exploitation or MFA bypass. Candidate overflow retains the bounded first set and records Unknown remainder coverage.

No real organization data, employer property, secrets or live tenant access belongs in public fixtures or CI. Private input/output directories remain ignored. The supported workflow makes no directory, tenant or endpoint changes. Deployment, remediation, credential use, collector execution and exploit validation are outside this model.

## Validation boundaries

Synthetic and licensed public sample tests exercise parsing, namespace isolation, output guards, local CLI/PowerShell entry points, report escaping, offline behavior and bounded scale. They do not validate live collection, every possible secret format, effective ACLs, native BloodHound conversion equivalence or production security. Record platform-specific checks and skipped tests in the review delivery.
