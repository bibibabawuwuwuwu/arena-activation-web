"""A small activation-only WSGI service. All persistent state is on the records branch."""
import base64
import hashlib
from http import HTTPStatus
import json
import logging
import os
import re
import threading
import time
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from arena_relay import registry
from arena_relay.repository import Github


def derive_keys(secret):
    if not isinstance(secret,bytes) or len(secret)<32:
        raise ValueError('Missing server seed')
    def derive(purpose):
        return HKDF(algorithm=hashes.SHA256(),length=32,salt=b'arena/activation/v2',info=purpose).derive(secret)
    ssh=ed25519.Ed25519PrivateKey.from_private_bytes(derive(b'github/records'))
    for i in range(8):
        try:
            signing=ec.derive_private_key(int.from_bytes(derive(b'receipt/p256/'+bytes([i])),'big'),ec.SECP256R1())
            return signing,ssh
        except ValueError:
            continue
    raise ValueError('Unable to initialize signing key')


class App:
    def __init__(self,secret,repo=None):
        self.signing,ssh=derive_keys(secret)
        self.repo=repo if repo is not None else Github(ssh)
        ser=serialization
        pub=self.signing.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)
        self.key_id=hashlib.sha256(pub).hexdigest()
        self.info={'version':2,'receipt':base64.b64encode(pub).decode('ascii'),
                   'deploy':ssh.public_key().public_bytes(ser.Encoding.OpenSSH,ser.PublicFormat.OpenSSH).decode('ascii')}
        self.lock=threading.Lock()
        self.health_seen=False
        self.prepared=None
        self.prepare_after=0.0
        self.recent=None
        self.until=0.0
        self.limit=threading.Lock()
        self.tokens=48
        self.stamp=time.monotonic()
    def allowed(self):
        with self.limit:
            now=time.monotonic()
            self.tokens=min(48,self.tokens+(now-self.stamp)*1.5)
            self.stamp=now
            if self.tokens<1:
                return False
            self.tokens-=1
            return True
    def prepare(self):
        """Speculatively fetch a branch revision once. No binding or signing here."""
        if not self.lock.acquire(blocking=False):
            return
        now=time.monotonic()
        if now<self.prepare_after:
            self.lock.release()
            return
        self.prepare_after=now+45
        def worker():
            try:
                revision,records=self.repo.read()
                self.snapshot(revision,records)
            except Exception:
                self.prepared=None
            finally:
                self.lock.release()
        try:
            threading.Thread(target=worker,daemon=True).start()
        except RuntimeError:
            self.lock.release()
    def snapshot(self,revision,records):
        # Only unbound entries can take the fast path. A client still needs a confirmed push.
        now=time.monotonic()
        self.prepared=(now+180,revision,records.copy())
        self.prepare_after=now+45
    def read(self):
        rev,records=self.repo.read()
        self.snapshot(rev,records)
        self.recent=frozenset(records)
        self.until=time.monotonic()+5
        return rev,records
    def write(self,revision,records,message):
        # A failed or ambiguous push must never make a speculative revision usable.
        self.prepared=None
        confirmed=self.repo.write(revision,records,message)
        if confirmed is not None:
            self.snapshot(confirmed,records)
        return confirmed
    def activate(self,data):
        if (not isinstance(data,dict) or set(data)!={'proof','device','key'}
                or not all(registry.valid_hash(v) for v in data.values())):
            return 400,'invalid'
        if data['key']!=self.key_id:
            return 412,'key_changed'
        if not self.allowed():
            return 429,'busy'
        digest=registry.code_id(data['proof'])
        device=data['device']
        if not self.lock.acquire(timeout=22):
            return 503,'busy'
        try:
            # Reuse only an unbound snapshot for a fast-forward write. Never sign a cached binding.
            now=time.monotonic()
            cached=self.prepared
            first=None
            if cached and now<cached[0] and digest in cached[2] and cached[2][digest] is None:
                first=(cached[1],cached[2])
                self.prepared=None
            elif self.recent is not None and now<self.until and digest not in self.recent:
                return 404,'unknown'
            status=registry.bind(self,digest,device,first=first)
        finally:
            self.lock.release()
        if status!=200:
            return status,{404:'unknown',409:'occupied'}.get(status,'invalid')
        message='JY2.'+digest+'.'+device
        signature=self.signing.sign(message.encode('ascii'),ec.ECDSA(hashes.SHA256()))
        return 200,message+'.'+base64.urlsafe_b64encode(signature).decode('ascii').rstrip('=')
    def handle(self,env):
        # Ordinary health checks never access the registry. A foreground client may opt in to one read.
        method=env['REQUEST_METHOD']
        path=env['PATH_INFO']
        if env.get('QUERY_STRING'):
            return 400,'invalid'
        if method in ('GET','HEAD') and path in ('/','/v1/health'):
            if not self.health_seen:
                self.health_seen=True
                print('Readiness check reached activation service',flush=True)
            if path=='/v1/health' and method=='GET' and env.get('HTTP_X_ARENA_PREPARE')=='1':
                self.prepare()
            return 200,{'service':'arena-activation','version':2}
        if method=='GET' and path=='/v1/public':
            return 200,self.info
        if method!='POST' or path!='/v1/activate':
            return 404,'not_found'
        if env.get('CONTENT_TYPE','').split(';')[0].strip().lower()!='application/json':
            return 415,'invalid'
        size=env.get('CONTENT_LENGTH','')
        if not re.fullmatch('[0-9]{1,4}',size) or not 1<=int(size)<=1024:
            return 400,'invalid'
        try:
            payload=env['wsgi.input'].read(int(size))
            if len(payload)!=int(size):
                return 400,'invalid'
            data=json.loads(payload.decode('ascii'),object_pairs_hook=registry.unique_fields)
        except (UnicodeError,ValueError,RecursionError):
            return 400,'invalid'
        return self.activate(data)
    def __call__(self,env,start_response):
        try:
            status,value=self.handle(env)
        except Exception:
            # Never echo request data, SSH output or paths to logs or to the caller.
            status,value=503,'unavailable'
        if status==200 and isinstance(value,str):
            body=value.encode('ascii')
            kind='text/plain'
        else:
            body=json.dumps(value if isinstance(value,dict) else {'error':value},separators=(',',':')).encode('ascii')
            kind='application/json'
        start_response(str(status)+' '+HTTPStatus(status).phrase,[
            ('Content-Type',kind),('Content-Length',str(len(body))),('Cache-Control','no-store'),
            ('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer')])
        return [] if env['REQUEST_METHOD']=='HEAD' else [body]


def main():
    from waitress import serve
    logging.basicConfig(level=logging.ERROR)
    secret=os.environ.pop('ARENA_ROOT_SECRET','').encode('utf8')
    app=App(secret)
    print('Activation service initialized',flush=True)
    app.prepare()
    serve(app,host='0.0.0.0',port=int(os.environ.get('PORT','10000')),threads=8,
          max_request_body_size=1024,max_request_header_size=16384,connection_limit=72,
          channel_timeout=45,expose_tracebacks=False,clear_untrusted_proxy_headers=True)


if __name__=='__main__':
    main()
