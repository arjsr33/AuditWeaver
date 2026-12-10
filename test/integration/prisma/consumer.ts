import { PrismaClient, Prisma } from './node_modules/.auditweaver-prisma-client';
import { createPrismaAuditExtension } from '../../../types/index.js';

const client = new PrismaClient().$extends(createPrismaAuditExtension(async () => {}, {
  clientVersion: Prisma.prismaVersion.client,
  models: ['Account'], excludedModels: ['AuditEvent', 'AuditOutbox'], onAuditError() {}
}));
const operation = client.account.create({ data: { id: 'typed', label: 'label', secret: 'synthetic-type-only' } });
void operation.then((row) => {
  const secret: string = row.secret;
  void secret;
  // @ts-expect-error returned source fields retain the generated model shape
  void row.notAField;
});
// @ts-expect-error source model data still requires secret
void client.account.create({ data: { id: 'invalid', label: 'label' } });
// @ts-expect-error unknown model operations are not introduced by the extension
void client.account.notAnOperation();

const common = {clientVersion:Prisma.prismaVersion.client,models:['Account'],excludedModels:['AuditEvent'],onAuditError() {}};
createPrismaAuditExtension(async () => {}, {...common,captureReads:true,readSensitivity:'restricted'});
// @ts-expect-error read capture requires an explicit sensitivity
createPrismaAuditExtension(async () => {}, {...common,captureReads:true});
// @ts-expect-error sensitivity only applies when reads are enabled
createPrismaAuditExtension(async () => {}, {...common,readSensitivity:'confidential'});
