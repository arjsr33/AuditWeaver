'use strict';

const {sqlDate}=require('../transports/shared');
const {qualify}=require('./sql-driver');
const {quote,lockName}=require('./sql-schema');

const payloadLimits={intent_json:4096,prepared_json:131072};
const operators={lt:'<',lte:'<=',gt:'>',gte:'>=',ne:'<>'};
function integer(value) {
  const n=Number(value);
  if(!Number.isSafeInteger(n)) throw new Error('Invalid SQL integer');
  return n;
}
function decode(type,value) {
  if(value===null)return null;
  if(type==='int')return integer(value);
  if(type==='date') {
    const d=value instanceof Date?value:new Date(String(value).slice(0,23).replace(' ','T')+'Z');
    if(!Number.isFinite(+d))throw new Error('Invalid SQL timestamp');
    return d;
  }
  if(type==='bool') {
    if(![0,1,true,false].includes(value))throw new Error('Invalid SQL flag');
    return Boolean(value);
  }
  return value;
}
function busy() {
  return Object.assign(new Error('Audit transaction lock unavailable'),{code:'AUDIT_STORE_BUSY'});
}

function statements(execute,defs,{ms,maria,schema,lockTimeoutMs,external}) {
  const table=name=>qualify(name,schema,ms);
  const q=k=>quote(k,ms);
  // A host transaction may already have established an older snapshot.
  // All external admission reads must see the latest source state after
  // acquiring the capture mutex, including the retained-capacity aggregate.
  const current=ms?' WITH (READCOMMITTEDLOCK)':' LOCK IN SHARE MODE';
  const stamp=key=>ms?key:"DATE_FORMAT("+key+",'%Y-%m-%d %H:%i:%s.%f')";
  // Only identifiers belonging to the storage contract may be used. Each
  // query owns its parameter list, including keyset cursor comparisons.
  function statement(entity) {
    if(!Object.hasOwn(defs,entity))throw new TypeError('Unknown audit table');
    const {columns,name,key}=defs[entity];
    const values=[],types=[];
    const run=text=>execute(text,values,types);
    function kind(k) {
      if(!Object.hasOwn(columns,k))throw new TypeError('Unknown audit column');
      return columns[k].replace(/\?$/u,'');
    }
    const col=k=>{kind(k);return q(k);};
    function bind(k,v) {
      const type=kind(k);
      if(v===undefined)throw new TypeError('Missing SQL value');
      if(v!==null) {
        if(type==='int'&&!Number.isSafeInteger(v))throw new TypeError('Invalid SQL integer');
        if(type==='date'&&!ms)v=sqlDate(v);
        if(type==='bool'&&!ms)v=Number(v);
        if(type.startsWith('str')&&(typeof v!=='string'||v.length>Number(type.slice(3))))throw new TypeError('Invalid SQL text');
      }
      values.push(v);
      types.push(type);
      return ms?'@p'+(values.length-1):'?';
    }
    function filter(where,order=[],after) {
      const terms=[];
      for(const [k,v] of Object.entries(where)) {
        const column=col(k);
        if(v===null)terms.push(column+' IS NULL');
        else if(Array.isArray(v))terms.push(v.length?column+' IN ('+v.map(x=>bind(k,x)).join(',')+')':'1=0');
        else if(typeof v==='object'&&!(v instanceof Date)) {
          if(!Object.keys(v).length)throw new TypeError('Missing comparison');
          for(const [op,x] of Object.entries(v)) {
            if(!Object.hasOwn(operators,op))throw new TypeError('Invalid comparison');
            terms.push(x===null&&op==='ne'?column+' IS NOT NULL':column+operators[op]+bind(k,x));
          }
        } else terms.push(column+'='+bind(k,v));
      }
      if(after) {
        if(!order.length||order.length!==after.length)throw new TypeError('Invalid SQL cursor');
        terms.push('('+order.map((_,i)=>'('+order.slice(0,i+1).map(({k,desc},j)=>
          col(k)+(i===j?(desc?'<':'>'):'=')+bind(k,after[j])).join(' AND ')+')').join(' OR ')+')');
      }
      return terms.length?' WHERE '+terms.join(' AND '):'';
    }
    return {target:table(name),columns,key,col,kind,bind,filter,run};
  }
  async function find(entity,where={},options={}) {
    const {order=[],after,limit=100,lock,skipLocked,maxEventBytes,nowait}=options;
    if(!Number.isSafeInteger(limit)||limit<1)throw new TypeError('Invalid SQL page size');
    const {target,columns,col,kind,filter,run}=statement(entity);
    const sort=order.map(s=>({k:s.replace(/^-/u,''),desc:s.startsWith('-')}));
    const by=sort.length?' ORDER BY '+sort.map(({k,desc})=>col(k)+(desc?' DESC':' ASC')).join(','):'';
    const fields=Object.keys(columns).map(k=>{
      if(Object.hasOwn(payloadLimits,k)) {
        // Bound transfer even for malformed stored data. A non-JSON marker
        // must never be confused with a missing (nullable) preparation.
        const limit=payloadLimits[k];
        return 'CASE WHEN '+(ms?'DATALENGTH('+k+')>'+limit*2:'OCTET_LENGTH('+k+')>'+limit)+
          " THEN '!' ELSE "+col(k)+' END AS '+col(k);
      }
      if(k==='event_json'&&maxEventBytes!==undefined) {
        const n=integer(maxEventBytes);
        return 'CASE WHEN '+(ms?'DATALENGTH(event_json)<='+n*2:'OCTET_LENGTH(event_json)<='+n)+' THEN event_json END AS event_json';
      }
      return !ms&&kind(k)==='date'?stamp(col(k))+' AS '+col(k):col(k);
    });
    // Immutable source rows need only a shared lock against compaction.
    const share=entity==='outbox';
    // Repair confirms absent identities through their unique indexes. A
    // scan on a tiny table could instead wait on an unrelated locked row.
    const probe=Object.keys(where).length?' WITH (NOWAIT, FORCESEEK)':' WITH (NOWAIT)';
    const hints=ms&&external&&share?current:ms&&lock?' WITH ('+(share?'REPEATABLEREAD':'UPDLOCK')+', ROWLOCK'+(skipLocked?', READPAST':'')+')':
      ms&&nowait?probe:ms&&skipLocked?' WITH (READPAST, ROWLOCK)':'';
    const locking=!ms&&external&&share?current:!ms&&lock?(share&&!maria?' FOR SHARE':' FOR UPDATE')+(skipLocked?' SKIP LOCKED':''):'';
    const {rows}=await run('SELECT '+(ms?'TOP ('+limit+') ':'')+fields.join(',')+' FROM '+target+hints+
      filter(where,sort,after)+by+(ms?'':' LIMIT '+limit)+locking);
    for(const row of rows) {
      for(const k of Object.keys(columns))row[k]=decode(kind(k),row[k]);
      for(const [k,max] of Object.entries(payloadLimits)) {
        if(row[k]&&(row[k]==='!'||Buffer.byteLength(row[k])>max))throw new Error('Stored SQL payload exceeds limits');
      }
      if(maxEventBytes!==undefined&&row.event_json&&Buffer.byteLength(row.event_json)>maxEventBytes)row.event_json=null;
    }
    return rows;
  }
  async function insert(entity,input) {
    const rows=Array.isArray(input)?input:[input];
    if(!rows.length)return;
    const fields=Object.keys(rows[0]);
    const size=Math.floor(2000/fields.length);
    if(!size||!Number.isFinite(size))throw new TypeError('Invalid SQL record');
    for(let i=0;i<rows.length;i+=size) {
      const {target,col,bind,run}=statement(entity);
      const group=rows.slice(i,i+size);
      const values=group.map(row=>'('+fields.map(k=>bind(k,row[k])).join(',')+')');
      const result=await run('INSERT INTO '+target+' ('+fields.map(col).join(',')+') VALUES '+values.join(','));
      if(result.rowCount!==group.length)throw new Error('Audit insert not acknowledged');
    }
  }
  async function update(entity,where,patch) {
    const {target,col,bind,filter,run}=statement(entity);
    const sets=Object.keys(patch).map(k=>col(k)+'='+bind(k,patch[k]));
    return (await run('UPDATE '+target+' SET '+sets.join(',')+filter(where))).rowCount;
  }
  async function remove(entity,where) {
    const {target,filter,run}=statement(entity);
    return (await run('DELETE FROM '+target+filter(where))).rowCount;
  }
  // Caller has locked each progress row and checked its lease token. Never
  // use an upsert here; a missing lease must roll back the whole group.
  async function replaceMany(entity,rows) {
    if(entity!=='progress'||rows.length>64)throw new TypeError('Invalid progress batch');
    if(!rows.length)return 0;
    const {target,key,columns,col,bind,filter,run}=statement(entity);
    const fields=Object.keys(columns), mutable=fields.filter(k=>k!==key);
    if(ms) {
      const tuples=rows.map(row=>'('+fields.map(k=>bind(k,row[k])).join(',')+')');
      const sets=mutable.map(k=>col(k)+'=v.'+col(k));
      return (await run('UPDATE t SET '+sets.join(',')+' FROM '+target+' AS t JOIN (VALUES '+tuples.join(',')+
        ') AS v ('+fields.map(col).join(',')+') ON t.'+col(key)+'=v.'+col(key))).rowCount;
    }
    const sets=mutable.map(k=>col(k)+'=CASE '+col(key)+rows.map(r=>
      ' WHEN '+bind(key,r[key])+' THEN '+bind(k,r[k])).join('')+' ELSE '+col(k)+' END');
    return (await run('UPDATE '+target+' SET '+sets.join(',')+filter({[key]:rows.map(r=>r[key])}))).rowCount;
  }
  async function lock(name) {
    const target=table(lockName(defs,name));
    const result=ms?
      await execute("DECLARE @r int; EXEC @r=sys.sp_getapplock @Resource=@p0, @LockMode='Exclusive', "+
        "@LockOwner='Transaction', @LockTimeout=@p1; SELECT @r AS acquired",[target,lockTimeoutMs??30000],['str255','small']):
      await execute('SELECT id AS acquired FROM '+target+' WHERE id=1 FOR UPDATE');
    const status=Number(result.rows[0]?.acquired);
    if(!Number.isInteger(status)||(ms?status<0:status!==1))throw busy();
  }
  async function now() {
    const {rows}=await execute('SELECT '+(ms?'CAST(SYSUTCDATETIME() AS DATETIME2(3))':stamp('UTC_TIMESTAMP(3)'))+' AS instant');
    return decode('date',rows[0].instant);
  }
  async function enqueue(row) {
    await insert('outbox',row);
    const {target,bind,run}=statement('queue');
    const at=bind('available_at',new Date(0));
    const result=await run('INSERT INTO '+target+' (delivery_id,capture_order,available_at) '+
      'SELECT delivery_id,capture_order,'+at+' FROM '+table(defs.outbox.name)+' WHERE delivery_id='+bind('delivery_id',row.delivery_id));
    if(result.rowCount!==1)throw new Error('Audit enqueue not acknowledged');
  }
  async function totals() {
    const {rows}=await execute('SELECT '+(ms?'COUNT_BIG':'COUNT')+'(*) AS tally,COALESCE(SUM(intent_bytes),0) AS size_bytes FROM '+table(defs.outbox.name)+(external?current:''));
    return {events:integer(rows[0].tally),bytes:integer(rows[0].size_bytes)};
  }
  return {find,insert,update,replaceMany,remove,now,lock,totals,enqueue,business:execute};
}
module.exports={statements,busy};
