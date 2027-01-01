import {appendFile} from 'node:fs/promises';
import {createFetchAuditHandler} from 'auditweaver/http';

// Synthetic authenticated sessions only. The application owns authentication.
const sessions = new Map(['alpha','beta'].map(tenantId => ['fixture-' + tenantId, {
  tenantId, correlationId:'test-' + tenantId, actor:{type:'user',id:'u-' + tenantId}
}]));
const lookup = request => sessions.get(request.headers.get('authorization'));
const log = value => appendFile(process.env.AUDIT_FIXTURE_FILE, JSON.stringify(value) + '\n');
export const observer = createFetchAuditHandler({
  route:'/audit', resolveIdentity:lookup,
  handler(request) {
    if (!lookup(request)) return new Response(null, {status:401});
    if (request.headers.has('x-redirect')) return Response.redirect(new URL('/done', request.url), 307);
    return new Response(new ReadableStream({start(controller) {
      controller.enqueue(new TextEncoder().encode('streamed'));
      controller.close();
    }}));
  },
  async record(identity, event) { await log({identity, event}); },
  onError:code => log({code})
});
