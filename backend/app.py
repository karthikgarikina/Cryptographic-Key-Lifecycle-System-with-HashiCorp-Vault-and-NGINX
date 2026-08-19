import base64, json, os, secrets, time
from datetime import datetime, timezone
import psycopg2
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify

DB = os.environ['DATABASE_URL']
VAULT = os.getenv('VAULT_ADDR', 'http://vault:8200').rstrip('/')
TOKEN = os.getenv('VAULT_TOKEN', 'root')
MOUNT = os.getenv('VAULT_TRANSIT_MOUNT', 'transit')
KEY = os.getenv('VAULT_KEY_NAME', 'property-key')
app = Flask(__name__)

def audit(operation, key_version=None, property_id=None, **extra):
    print(json.dumps({'timestamp': datetime.now(timezone.utc).isoformat(), 'operation': operation,
                      'key_version': key_version, 'property_id': property_id, **extra}), flush=True)

def db(): return psycopg2.connect(DB)
def context(property_id): return base64.b64encode(('property:' + str(property_id)).encode()).decode()
def vault(method, path, payload=None):
    response = requests.request(method, VAULT + '/v1/' + path, headers={'X-Vault-Token': TOKEN}, json=payload, timeout=12)
    if response.status_code >= 400: raise RuntimeError('Vault %s %s: %s' % (method, path, response.text))
    return response.json() if response.content else {}
def initialize_vault():
    try: vault('POST', 'sys/mounts/' + MOUNT, {'type': 'transit'})
    except RuntimeError as e:
        if 'path is already in use' not in str(e): raise
    try: vault('POST', MOUNT + '/keys/' + KEY, {'type': 'aes256-gcm96', 'derived': True, 'convergent_encryption': True})
    except RuntimeError as e:
        if 'already exists' not in str(e): raise
def latest_version(): return vault('GET', MOUNT + '/keys/' + KEY)['data']['latest_version']
def wrap_dek(dek, property_id, key_version):
    out = vault('POST', MOUNT + '/encrypt/' + KEY, {'plaintext': base64.b64encode(dek).decode(), 'context': context(property_id), 'key_version': key_version})
    return out['data']['ciphertext']
def unwrap_dek(wrapped, property_id):
    out = vault('POST', MOUNT + '/decrypt/' + KEY, {'ciphertext': wrapped, 'context': context(property_id)})
    return base64.b64decode(out['data']['plaintext'])
def seal(value, dek, property_id):
    nonce = secrets.token_bytes(12)
    encrypted = AESGCM(dek).encrypt(nonce, value.encode(), ('property:' + str(property_id)).encode())
    return base64.b64encode(nonce + encrypted).decode()
def unseal(value, dek, property_id):
    blob = base64.b64decode(value)
    return AESGCM(dek).decrypt(blob[:12], blob[12:], ('property:' + str(property_id)).encode()).decode()
def bootstrap_seed():
    conn = db(); conn.autocommit = False
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM properties WHERE dek = 'pending-vault-encryption' FOR UPDATE")
            for (pid,) in cur.fetchall():
                dek = secrets.token_bytes(32)
                cur.execute('UPDATE properties SET owner_contact_encrypted=%s, agent_email_encrypted=%s, dek=%s, key_version=1, updated_at=NOW() WHERE id=%s',
                            (seal('Owner %s contact +1-555-%04d' % (pid, pid), dek, pid), seal('agent%s@example.com' % pid, dek, pid), wrap_dek(dek, pid, 1), pid))
                audit('encrypt', 1, pid, event='seeded')
        conn.commit()
    except Exception:
        conn.rollback(); raise
    finally: conn.close()
@app.before_request
def setup_once():
    if not getattr(app, '_ready', False):
        initialize_vault(); bootstrap_seed(); app._ready = True; audit('service_ready')
@app.get('/api/health')
def health(): return jsonify(status='healthy')
@app.get('/api/properties/<int:property_id>')
def get_property(property_id):
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT id,address,owner_contact_encrypted,agent_email_encrypted,dek,key_version FROM properties WHERE id=%s', (property_id,))
            row = cur.fetchone()
        if not row: return jsonify(error='Property not found'), 404
        dek = unwrap_dek(row[4], row[0])
        audit('decrypt', row[5], row[0])
        return jsonify(id=row[0], address=row[1], owner_contact=unseal(row[2], dek, row[0]), agent_email=unseal(row[3], dek, row[0]))
    except Exception as e:
        audit('decrypt_error', property_id=property_id, error=str(e)); return jsonify(error='Unable to decrypt property'), 500
    finally: conn.close()
@app.post('/admin/rotate-key')
def rotate_key():
    try:
        vault('POST', MOUNT + '/keys/' + KEY + '/rotate')
        version = latest_version()
        conn = db()
        with conn:
            with conn.cursor() as cur: cur.execute('INSERT INTO migration_jobs (target_key_version) VALUES (%s)', (version,))
        conn.close(); audit('rotate_key', version)
        return jsonify(message='Key rotation process started.', new_key_version=version), 202
    except Exception as e:
        audit('rotate_key_error', error=str(e)); return jsonify(error='Key rotation failed'), 500
