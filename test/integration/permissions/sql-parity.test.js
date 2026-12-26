'use strict';

const test=require('node:test');
const {sqlPermissions}=require('./sql-parity');
const enabled=process.env.AUDIT_INTEGRATION==='1'&&process.env.AUDIT_PERMISSIONS==='1';
const selected=process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
for(const engine of ['mysql','mariadb','mssql']) {
  const skip=!enabled||!!selected&&!selected.includes(engine);
  test(engine+': writer, auditor, producer, delivery, policy and lifecycle role separation',{skip,timeout:120000},async()=>{
    const ms=engine==='mssql',mysql=engine==='mysql';
    const driver=require(ms?'mssql':mysql?'mysql2/promise':'mariadb');
    const password=process.env.AUDIT_TEST_DB_PASSWORD;
    const port=Number(process.env['AUDIT_'+engine.toUpperCase()+'_PORT']);
    if(mysql)require('node:dns').setDefaultResultOrder('ipv4first');
    const rootOptions=ms?
      {server:'127.0.0.1',port,user:'sa',password,database:'master',options:{encrypt:true,trustServerCertificate:true,useUTC:true}}:
      {host:mysql?(process.env.AUDIT_MYSQL_HOST||'localhost'):'127.0.0.1',port,user:'root',password,timezone:'Z',connectionLimit:2,
        ...(mysql?{ssl:{ca:require('node:fs').readFileSync(process.env.AUDIT_MYSQL_CA_FILE,'utf8'),verifyIdentity:true,rejectUnauthorized:true}}:{})};
    const pool=ms?await new driver.ConnectionPool(rootOptions).connect():driver.createPool(rootOptions);
    try {await sqlPermissions(engine,{pool,sql:ms?driver:undefined,rootOptions});}
    finally {await (ms?pool.close():pool.end());}
  });
}
