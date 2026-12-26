import {computeAuditPseudonym, type AuditPseudonymOptions} from 'auditweaver';
declare const key: Buffer;
const tenant: AuditPseudonymOptions = {pseudonymizationKey:key, pseudonymScope:'tenant', tenantId:'t', privacyKeyId:'v1', purpose:'subject'};
const subjectId: string = computeAuditPseudonym('id', tenant);
computeAuditPseudonym('id', {integrityKey:key,purpose:'actor',hashPrefix:'hmac'});
// @ts-expect-error a tenant ID needs a tenant scope and key ID
computeAuditPseudonym('id', {integrityKey:key,purpose:'actor',tenantId:'a'});
// @ts-expect-error only one key source
computeAuditPseudonym('id', {...tenant,integrityKey:key});
// @ts-expect-error policy hashes have a different derivation
computeAuditPseudonym('id', {integrityKey:key,purpose:'policy'});
void subjectId;
