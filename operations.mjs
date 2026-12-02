import {createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
const key=()=>{
  if(!/^[a-f0-9]{64}$/i.test(process.env.VAULT_KEY||'')) throw Object.assign(Error('Configure VAULT_KEY before using encrypted documents'),{status:503});
  return Buffer.from(process.env.VAULT_KEY,'hex');
};
const metadata=({data,...row})=>({...row,data:{Title:data.Title,Owner:data.Owner,Created:data.Created}});
const transaction=(db,callback)=>{
  db.exec('BEGIN IMMEDIATE');
  try {const result=callback(); db.exec('COMMIT'); return result;}
  catch(error){db.exec('ROLLBACK');throw error;}
};
const lookup=(ctx,ownerOnly=false)=>{
  const {input,db,name,role,decode,fail}=ctx;
  if(!Number.isSafeInteger(input.id)||input.id<=0)fail('Invalid document ID');
  if(ownerOnly&&role!=='admin')fail('Administrator access required',403);
  const row=db.prepare("SELECT * FROM records WHERE id=? AND kind='documents' AND sample=0").get(input.id);
  if(!row)fail('Document unavailable',404);
  if(row.owner!==name&&(ownerOnly||!db.prepare("SELECT 1 FROM grants WHERE document=? AND recipient=?").get(row.id,name)))fail('Document unavailable',404);
  return decode(row);
};
const fields=(ctx)=>{
  if(ctx.role!=='admin')ctx.fail('Administrator access required',403);
  const {Title,Content}=ctx.input.data||{};
  if(typeof Title!=='string'||!Title.trim()||Title.length>160||typeof Content!=='string'||!Content.trim()||Content.length>40000)ctx.fail('Enter a title and document content within the allowed limits');
  return [Title.trim(),Content];
};
const now=()=>new Date().toISOString();
export const actions={
  state({db,name,records,decode}){
    const shared=db.prepare("SELECT records.* FROM records JOIN grants ON grants.document=records.id WHERE recipient=? AND kind='documents' ORDER BY id DESC LIMIT 1000").all(name).map(decode);
    const grants=db.prepare("SELECT records.id,records.data,recipient,granted FROM records JOIN grants ON grants.document=records.id WHERE owner=? AND kind='documents' ORDER BY granted DESC LIMIT 1000").all(name);
    return {
      documents:[...records('documents',name),...shared].map(metadata),
      grants:[...records('grants',name),...grants.map(row=>({id:row.id,data:{Document:JSON.parse(row.data).Title,Recipient:row.recipient,Granted:row.granted}}))]
    };
  },
  create(ctx){
    const [Title,content]=fields(ctx);
    const {db,name,insert,audit}=ctx;
    const nonce=randomBytes(12);
    const cipher=createCipheriv('aes-256-gcm',key(),nonce);
    const ciphertext=Buffer.concat([cipher.update(content,'utf8'),cipher.final()]).toString('base64');
    return transaction(db,()=>{
      const id=insert('documents',name,{Title,Owner:name,Created:now(),nonce:nonce.toString('hex'),ciphertext,tag:cipher.getAuthTag().toString('hex')});
      audit(name,'Encrypt','Document '+id);
      return {message:'Document encrypted and stored'};
    });
  },
  read(ctx){
    const row=lookup(ctx);
    const decrypt=createDecipheriv('aes-256-gcm',key(),Buffer.from(row.data.nonce,'hex'));
    decrypt.setAuthTag(Buffer.from(row.data.tag,'hex'));
    const document=Buffer.concat([decrypt.update(Buffer.from(row.data.ciphertext,'base64')),decrypt.final()]).toString('utf8');
    return transaction(ctx.db,()=>{
      ctx.audit(row.owner,'Read',ctx.name+' opened document '+row.id);
      return {document};
    });
  },
  share(ctx){
    const row=lookup(ctx,true);
    const recipient=ctx.input.data?.Recipient;
    if(typeof recipient!=='string'||recipient.length>40||recipient===ctx.name||!ctx.user(recipient))ctx.fail('Choose another existing account');
    return transaction(ctx.db,()=>{
      const result=ctx.db.prepare('INSERT OR IGNORE INTO grants VALUES(?,?,?)').run(row.id,recipient,now());
      if(result.changes)ctx.audit(ctx.name,'Share','Document '+row.id+' to '+recipient);
      return {message:'Read access granted'};
    });
  },
  revoke(ctx){
    const row=lookup(ctx,true);
    const recipient=ctx.input.data?.Recipient;
    if(typeof recipient!=='string'||recipient.length>40)ctx.fail('Enter an account name');
    return transaction(ctx.db,()=>{
      const result=ctx.db.prepare('DELETE FROM grants WHERE document=? AND recipient=?').run(row.id,recipient);
      if(result.changes)ctx.audit(ctx.name,'Revoke','Document '+row.id+' from '+recipient);
      return {message:result.changes?'Read access revoked':'No active grant for that account'};
    });
  },
  remove(ctx){
    const row=lookup(ctx,true);
    if(ctx.input.data?.['Title confirmation']!==row.data.Title)ctx.fail('Enter the exact title to confirm deletion');
    return transaction(ctx.db,()=>{
      ctx.db.prepare('DELETE FROM grants WHERE document=?').run(row.id);
      ctx.db.prepare('DELETE FROM records WHERE id=?').run(row.id);
      ctx.audit(ctx.name,'Delete','Document '+row.id);
      return {message:'Document and its grants deleted'};
    });
  }
};
