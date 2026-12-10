import { inspectAdapter, MemoryAuditTransport } from 'auditweaver';

const metadata = inspectAdapter(new MemoryAuditTransport(), 'storage');
console.log(metadata.name, metadata.capabilities.acknowledgement);
