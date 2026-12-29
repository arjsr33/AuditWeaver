'use strict';
const {createAuditLogger,PostgresAuditTransport}=require('auditweaver');

// Preserve the operation error even if close reports the failed append again.
// Surface a shutdown-only failure. No raw driver error goes to the HTTP client.
async function withAuditLogger(logger, work) {
  let result;
  try { result = await work(logger); }
  catch (error) {
    try { await logger.close(); } catch { /* preserve the original failure */ }
    throw error;
  }
  await logger.close();
  return result;
}

// The application owns the client. Only pass a trusted identity and preauthored
// business function. Never forward a request object or database result as facts.
async function transact({pool,denialPool,schemaName,identity,signing,work}) {
  const {tenantId,actor,correlationId}=identity;
  const log=async(client,eventType,result)=>{
    const transport=new PostgresAuditTransport({client,schemaName});
    const logger=createAuditLogger({...signing,transport});
    return withAuditLogger(logger,writer=>writer.log({
      tenantId,actor,correlationId,eventType,classification:'security',outcome:{result}
    }));
  };
  const client=await pool.connect();
  let begun=false,commitSent=false,destroy=false;
  try {
    if ((await client.query('BEGIN')).command!=='BEGIN') throw new Error();
    begun=true;
    const decision=await work(client);
    if (decision==='denied') {
      if ((await client.query('ROLLBACK')).command!=='ROLLBACK') throw new Error();
      begun=false;
    } else {
      if (decision!=='allowed') throw new Error();
      const event=await log(client,'record.changed','success');
      commitSent=true;
      if ((await client.query('COMMIT')).command!=='COMMIT') throw new Error();
      return {status:'committed',event};
    }
  } catch {
    destroy=true;
    if (begun && !commitSent) {
      try {
        if ((await client.query('ROLLBACK')).command==='ROLLBACK') return {status:'rolled_back'};
      } catch { /* connection outcome remains unresolved */ }
    }
    return {status:'unknown'};
  } finally {client.release(destroy);}
  // Only the positively acknowledged denial rollback reaches this point.
  // Use an independent autocommit writer pool. Do not also emit a route denial.
  const event=await log(denialPool,'record.denied','denied');
  return {status:'denied',event};
}

// Install after express.json() and all routes. The host supplies an authorized
// recorder for this deployment's HTTP outcome mapping. Never log the error body.
function installHttpFailures(app,record) {
  const respond=async(res,status)=>{
    const outcome=status===404?'denied':status>=500?'error':'failure';
    await record({status,outcome});
    res.sendStatus(status);
  };
  app.use((_req,res)=>{respond(res,404).catch(()=>res.sendStatus(503));});
  app.use((err,_req,res,next)=>{
    if(res.headersSent) return next(err);
    const status=err.type==='entity.parse.failed'?400:err.type==='entity.too.large'?413:500;
    respond(res,status).catch(next);
  });
}
module.exports={transact,installHttpFailures,withAuditLogger};
