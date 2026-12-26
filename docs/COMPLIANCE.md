# Compliance evidence and policy configuration

Reviewed against the sources below on **29 October 2026**. `auditweaver` creates structured evidence that applications can use in privacy and security workflows. It does not determine which laws apply or certify that an application complies with them. `COMPLIANCE_PROFILES` is a dated reference catalogue, not an executable legal-rules engine. Recheck the sources when adopting or updating a deployment policy.

## What the package records

Events can identify the actor, subject, affected resource, action, outcome, application, tenant, timestamp and request context. Compliance metadata records selected jurisdictions, a purpose code and reviewed basis hints. Retention metadata records the chosen policy key, expiry, legal hold and optional policy version. Consent, access, security, administrative, privacy-request and breach helpers classify evidence; they do not carry out the underlying business process.

Select jurisdictions explicitly. A jurisdiction name is the application's assertion of relevance. It does not establish territorial scope, an exemption, a valid legal basis or an international-transfer mechanism. All built-in basis hints say `review_required`. In particular, recording a consent change does not mean that consent is the correct legal basis for retaining the resulting audit event.

## European Union GDPR

Article 5 addresses minimization, purpose limitation, storage limitation and accountability; Articles 25 and 32 address safeguards. Article 7 concerns demonstrating consent where it is relied on. Article 30 records of processing activities describe processing operations and are not replaced by this package's event stream. Article 33 includes breach documentation obligations. [Official GDPR text](https://eur-lex.europa.eu/eli/reg/2016/679/oj).

There is no single GDPR audit-log retention period. Define and justify periods for the processing purpose, considering applicable obligations and claims. The EDPB discusses the tension between retaining evidence of a rights response and deleting unnecessary personal information. [EDPB coordinated enforcement report on access rights](https://www.edpb.europa.eu/system/files/2025-01/edpb_cef-report-2024_20250116_rightofaccess_en.pdf).

For an application design, record references to notices, policy versions and evidence documents rather than duplicating those documents or the underlying personal data in every event. The organization's processing inventory, access controls, rights workflows and legal assessments remain separate deliverables.

## California CCPA, including CPRA amendments

Section 7101 requires applicable consumer-request and response records for at least 24 months, with reasonable security. Required details include request date, nature and submission channel; response date and nature; and reasons for whole or partial denial. Use and sharing of these records are restricted. Section 7102 requires specified annual request metrics for businesses meeting its threshold, currently involving 10 million consumers, and disclosure by July 1. Newer provisions in the regulations have staged requirements; their overall January 2026 effective date does not make every deadline immediate. [California regulations effective January 1, 2026, sections 7101–7102](https://www.cppa.ca.gov/regulations/pdf/ccpa_statute_eff_20260101.pdf), [CPPA regulations FAQ](https://www.cppa.ca.gov/faq.html).

The `consumer_request` default of 24 calendar months is a sample policy inspired by that specific request-record obligation. It is not a retention rule for all website activity. Configure retention triggers so the complete request and response evidence remains available for the required period; independently expiring an intake event before its related response can leave incomplete evidence. The package does not automatically extend related events.

### Request evidence example

Use a non-personal correlation identifier shared by intake and response events. Include tenant and service scope consistently. Prefer controlled codes for denial reasons instead of free-text explanations containing personal data.

```js
await audit.logDataSubjectRequest({
  eventType: 'privacy.delete.responded',
  tenantId: 'tenant-42',
  subject: { type: 'user', id: 'internal-reference-123' },
  consumerRequest: {
    type: 'delete',
    phase: 'responded',
    correlationId: 'case-2026-1002',
    channel: 'privacy_portal',
    requestedAt: '2026-10-01T10:00:00.000Z',
    respondedAt: '2026-10-03T10:00:00.000Z',
    decision: 'partial',
    denialReason: 'statutory_recordkeeping_exception'
  },
  compliance: {
    jurisdictions: ['ccpa'],
    purposeCode: 'privacy_request_recordkeeping',
    basisHints: { ccpa: 'applicability_review_record_2026_04' }
  },
  retention: {
    duration: { months: 24 },
    policyVersion: 'privacy-records-2026.2'
  }
});
```

This is a shape example, not a legal determination that a particular denial or retention period is justified.

### Metrics semantics

`summarizeConsumerRequestMetrics(events)` operates on the supplied snapshot. Records are grouped by tenant, service, request type and correlation ID, with `eventId` as a fallback. Distinct events without a shared correlation ID cannot be paired. The earliest intake and latest response determine each case; stable tie-breaking makes input ordering irrelevant.

- `received` counts cases with an actual intake event.
- `compliedInWholeOrPart` counts latest responses marked `fulfilled` or `partial`.
- `denied` counts latest responses marked `denied`; a missing decision is not treated as denial.
- Response times use paired, nonnegative elapsed times in 24-hour days. Response-only cases do not fabricate an intake or duration.

A response-only snapshot can therefore have more completed responses than received cases. Supply all relevant events across reporting-period boundaries and all query pages. Decide whether a report uses intake date, response date or another approved rule; the helper does not infer the statutory reporting population, apply business-day calendars, adjudicate deadlines or publish a disclosure. Use a dedicated reporting process for large datasets and reconcile totals against the system of record.

## India DPDPA and DPDP Rules

The DPDP Act commencement notification separates immediate, one-year and eighteen-month cohorts. Core business obligations are not yet commenced as of this review. The final Rules' Rule 1 follows phased commencement: Rule 4 starts one year after publication; Rules 3, 5–16, 22 and 23 eighteen months after publication, scheduled in May 2027. The December corrigendum adjusts publication wording. [Act commencement notification](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf), [final Rules](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf), [corrigendum](https://www.meity.gov.in/static/uploads/2025/12/3c7ebbae0e5456f493f486e6845df86b.pdf).

Rules 6(1)(c)–(e) address access visibility, monitoring and one-year retention of relevant security logs/data. Rule 8(3) requires retention of processing data, associated traffic data and logs for a minimum year for the specified purposes, followed by erasure unless further retention is legally required. These provisions must be assessed with their scope and commencement. The package's operational 90-day examples do not implement them. [Final Rules, pages 26–27](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf).

Do not infer that collecting every request body meets these provisions. Determine the required evidence categories with the deployment's policy owner, then implement appropriate collection, storage and deletion controls. The library does not serve as a registered Consent Manager, deliver breach notices or implement the Data Principal grievance process.

## Configure retention deliberately

Built-in policies are operational examples except the explicitly labeled sample CCPA request-record policy. Jurisdiction profiles do not automatically override them. There is no universally safe rule that simply selects the longest period across every jurisdiction.

```js
const { createAuditLogger } = require('auditweaver');

const audit = createAuditLogger({
  transport,
  integrityKey,
  serviceName: 'customer-api',
  jurisdictions: ['gdpr'],
  retentionPolicies: {
    data_access: {
      days: 60,
      note: 'Example approved internal policy reference; replace with your actual policy.',
      policyVersion: 'access-evidence-2026.1'
    }
  }
});
```

The 60-day period above is illustrative. Set a policy based on the purpose, applicable laws and the organization's documented assessment.

Durations must be positive finite numbers; calendar months and years must be integers. Calendar addition clamps month ends: January 31 plus one month becomes the last day of February. Days and hours are elapsed UTC durations. Explicit `retainUntil` must be a valid future UTC timestamp. Choose either an explicit expiry or a duration. Invalid policy keys, negative durations, malformed timestamps and string values such as `legalHold: 'false'` are rejected.

Expiry metadata does not itself delete records. Schedule explicit maintenance using authorized application infrastructure, with separate database roles where possible. Confirm behavior for replicas, backups, exports and downstream consumers. Legal holds exclude records from ordinary expiry deletion. A hold is a controlled organizational decision; setting a boolean does not create a legal entitlement to retain data. Updating holds on already signed events requires an authorized external workflow that preserves original evidence and explains any verification impact.

## Responsibilities beyond this library

| Area | Deployment responsibility |
| --- | --- |
| Applicability and policy | Determine jurisdictions, purposes, lawful bases, exceptions, deadlines and retention conflicts. |
| Data minimization | Use approved schemas and opaque internal identifiers; inspect free text and custom fields. Key-name redaction cannot recognize every personal datum or secret. |
| Identifiers | HMAC pseudonymization is not anonymization. Treat linkable identifiers and logs as potentially personal data. |
| Access and exports | Authenticate callers; authorize tenant-scoped queries and downloads; audit administrative access to evidence. |
| Delivery | Await critical writes or implement a transactional outbox. HTTP completion evidence does not prove a business transaction committed. |
| Storage | Configure encryption, restricted credentials, residency, backups, recovery, deletion and monitoring. Database adapters do not establish these controls. |
| Integrity | Protect and rotate keys, verify records and retain trusted checkpoints outside the writer's control. HMAC is not immutable storage or a public-key signature. |
| Governance | Maintain notices, processing inventories, processor contracts, rights procedures and incident-response processes. |

Before a production release, have the organization review the selected policies and confirm the current official text and effective dates. Maintain that review as a versioned deployment artifact. Adding support for another regional law requires its own applicability and control mapping; a new jurisdiction label alone would not supply it.

## Versioned technical evidence

The root export `CONTROL_CATALOG` contains the 9 December 2026 mapping revision, primary sources, applicability conditions, commencement references, implemented mechanisms, evidence expectations and limitations for two initial controls. The `legalReview` field records that professional legal review was not performed. The owner accepts internal technical testing as the release gate. The initial catalog covers GDPR minimization and India access visibility. California reference material above remains separate. The tenant-bound control reporter links technical evidence to the exact policy content hash. [Report API](CLI_AND_EXPORT.md)

### Tenant-scoped privacy request events

`context.bindDsrWriter(logger,{authorize})` creates a case-scoped writer. A host callback receives the active identity, opaque case ID, request type and phase. It must approve the case access. Call the writer with `{caseId,type,phase:'received'}`, optionally append status events such as `{caseId,type,phase:'status',status:'reviewing',evidenceRef:'review-7'}`, then record a response with its decision. Request metrics use intake and response events. Status changes have a separate classification. Host workflows own case-state transitions, identity verification, source data retrieval, source deletion and statutory filings. Use references to authorized evidence rather than attaching documents.

### Event-specific retention

The optional logger `retentionSchedule` selects from named `retentionPolicies` using a version, fallback key, and bounded rules for event type and/or operation data category. Higher priority wins. Potential overlaps with the same priority and different keys are rejected, including two data categories that could occur together. An event can request a creation-time hold while a configured schedule controls duration. The resulting envelope includes the selected key, schedule version and computed expiry. Durations apply only to audit evidence. Source personal-data retention and backup expiry have separate owners.


### Project technical review on 9 December 2026

| Catalog entry | Source check | Executed evidence |
| --- | --- | --- |
| `gdpr.minimisation` | Article 5(1)(c) ties minimization to the processing purpose. The catalog maps only the technical act of projecting approved fields. [EU regulation](https://eur-lex.europa.eu/eli/reg/2016/679) | Tenant-bound reporting requires the configured policy hash, jurisdiction and a recorded projection decision. |
| `india.access_visibility` | Rules 1(4) and 6(1)(c) identify the commencement group and access visibility control. The project checked the Act commencement notification and December corrigendum alongside the Rules. [Rules](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf) · [Commencement](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf) · [Corrigendum](https://www.meity.gov.in/static/uploads/2025/12/3c7ebbae0e5456f493f486e6845df86b.pdf) | A signed, successful read statement on a monitored path provides evidence for the configured policy. Monitoring, response and remediation require host processes. |

The catalog records professional legal review as `not_performed`. Each operator determines the applicable controls and evidence for their deployment.

## Transactional evidence review on 21 December 2026

The [registered event contract](TRANSACTIONAL.md) requires the application to select jurisdictions and a purpose. The built-in catalogue retains its original dated review. This narrower source check concerns the technical mapping only.

* Retain opaque references and a definition revision for consent changes. Document the actual notice and withdrawal process outside the audit store. Review minimization and consent against [GDPR Articles 5 and 7](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/).
* For covered California requests and responses, [11 CCR section 7101](https://cppa.ca.gov/regulations/pdf/ccpa_statute_eff_20260101.pdf#page=73) specifies at least 24 months. The sample uses calendar months. Assess applicability, retention start, access limits, permitted uses and additional evidence such as intake method separately. A code and timestamp alone may be insufficient.
* Keep India's staged commencement separate from the selection of `dpdpa`. Check the [commencement notification](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf), [rules](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf) and [corrigendum](https://www.meity.gov.in/static/uploads/2025/12/3c7ebbae0e5456f493f486e6845df86b.pdf) for affected activities and dates before configuring durations.

No rule here selects a lawful basis, proves validity of consent, certifies compliance or schedules deletion. Review the obligations for source records, backups, prepared data and exports separately.
