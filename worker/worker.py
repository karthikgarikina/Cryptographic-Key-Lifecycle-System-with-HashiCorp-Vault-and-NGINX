import base64, json, os, secrets, time
from datetime import datetime, timezone
import psycopg2
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DB=os.environ['DATABASE_URL']; VAULT=os.getenv('VAULT_ADDR','http://vault:8200').rstrip('/'); TOKEN=os.getenv('VAULT_TOKEN','root')
MOUNT=os.getenv('VAULT_TRANSIT_MOUNT','transit'); KEY=os.getenv('VAULT_KEY_NAME','property-key'); BATCH=int(os.getenv('WORKER_BATCH_SIZE','10')); POLL=float(os.getenv('WORKER_POLL_SECONDS','1'))
def audit(operation, key_version=None, property_id=None, **extra): print(json.dumps({'timestamp':datetime.now(timezone.utc).isoformat(),'operation':operation,'key_version':key_version,'property_id':property_id,**extra}),flush=True)
def db(): return psycopg2.connect(DB)
def ctx(pid): return base64.b64encode(('property:'+str(pid)).encode()).decode()
def vault(path, payload):
 r=requests.post(VAULT+'/v1/'+path,headers={'X-Vault-Token':TOKEN},json=payload,timeout=12)
 if r.status_code>=400: raise RuntimeError(r.text)
 return r.json()['data']
def unwrap(value,pid): return base64.b64decode(vault(MOUNT+'/decrypt/'+KEY,{'ciphertext':value,'context':ctx(pid)})['plaintext'])
def wrap(value,pid,version): return vault(MOUNT+'/encrypt/'+KEY,{'plaintext':base64.b64encode(value).decode(),'context':ctx(pid),'key_version':version})['ciphertext']
def open_value(value,dek,pid):
 b=base64.b64decode(value); return AESGCM(dek).decrypt(b[:12],b[12:],('property:'+str(pid)).encode()).decode()
def seal(value,dek,pid):
 n=secrets.token_bytes(12); return base64.b64encode(n+AESGCM(dek).encrypt(n,value.encode(),('property:'+str(pid)).encode())).decode()
def claim_job():
 c=db()
 try:
  with c:
   with c.cursor() as q:
    q.execute("SELECT id,target_key_version FROM migration_jobs WHERE status='pending' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1")
    job=q.fetchone()
    if job: q.execute("UPDATE migration_jobs SET status='running',started_at=NOW() WHERE id=%s",(job[0],))
  return job
 finally: c.close()
def migrate(job):
 job_id,target=job; batch_no=0; audit('migration_started',target,None,job_id=job_id)
 while True:
  c=db(); c.autocommit=False
  try:
   with c.cursor() as q:
    q.execute('SELECT id,owner_contact_encrypted,agent_email_encrypted,dek,key_version FROM properties WHERE key_version < %s ORDER BY id FOR UPDATE SKIP LOCKED LIMIT %s',(target,BATCH))
    rows=q.fetchall()
    if not rows:
     c.commit(); break
    batch_no+=1; audit('migration_batch',target,None,job_id=job_id,batch=batch_no,count=len(rows))
    for pid,owner,agent,wrapped,old_version in rows:
     old_dek=unwrap(wrapped,pid); owner_plain=open_value(owner,old_dek,pid); agent_plain=open_value(agent,old_dek,pid)
     new_dek=secrets.token_bytes(32)
     q.execute('UPDATE properties SET owner_contact_encrypted=%s,agent_email_encrypted=%s,dek=%s,key_version=%s,updated_at=NOW() WHERE id=%s AND key_version < %s',(seal(owner_plain,new_dek,pid),seal(agent_plain,new_dek,pid),wrap(new_dek,pid,target),target,pid,target))
     audit('reencrypt',target,pid,previous_key_version=old_version)
   c.commit()
  except Exception as e:
   c.rollback(); audit('migration_error',target,None,job_id=job_id,error=str(e)); raise
  finally: c.close()
 c=db()
 try:
  with c:
   with c.cursor() as q:q.execute("UPDATE migration_jobs SET status='completed',completed_at=NOW() WHERE id=%s",(job_id,))
 finally:c.close()
 audit('migration_completed',target,None,job_id=job_id,batches=batch_no)
def main():
 while True:
  open('/tmp/worker-healthy','w').write(str(time.time()))
  try:
   job=claim_job()
   if job:migrate(job)
  except Exception as e:audit('worker_error',error=str(e)); time.sleep(2)
  time.sleep(POLL)
if __name__=='__main__': main()
