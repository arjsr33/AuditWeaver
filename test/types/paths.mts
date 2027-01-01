import {createAuditTestHarness, assertEventRecorded, assertNoSensitiveLeak} from 'auditweaver/testing';
import {createFetchAuditHandler} from 'auditweaver/http';
import {createAuditLogger} from 'auditweaver/core';
import {createPostgresOutbox} from 'auditweaver/postgres';
import {createExpressAuditMiddleware} from 'auditweaver/express';
import {registerFastifyAudit} from 'auditweaver/fastify';
import {createNestAuditInterceptor} from 'auditweaver/nest';
import {createPrismaAuditExtension} from 'auditweaver/prisma';
void [createAuditLogger,createPostgresOutbox,createExpressAuditMiddleware,registerFastifyAudit,createNestAuditInterceptor,createPrismaAuditExtension];
const h = createAuditTestHarness();
const http = createFetchAuditHandler({
  route:'/documents/:id',
  resolveIdentity:() => ({tenantId:'workspace',actor:{type:'user',id:'person'},correlationId:'request'}),
  async handler(request: Request) { return new Response(request.method); },
  record:(identity,event) => h.logger.log({...identity,...event}),
  onError:() => {}
});
const response: Promise<Response> = http.handle(new Request('https://example.invalid'));
void response;
assertEventRecorded(h.events(), {eventType:'http.handler.returned',result:'success'});
assertNoSensitiveLeak(h.events(),'canary');
