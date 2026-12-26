"""Shared schema and single-winner logic. No plaintext codes or Android IDs here."""
import hashlib
import os
import hmac
import json
import re
import time

REPO = os.environ['REGISTRY_REPOSITORY']
if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}',REPO) or REPO.split('/')[1] in ('.','..'):
    raise ValueError('Invalid registry name')
BRANCH = 'records'
FILE = 'registry.json'
MAX_BYTES = 930000
HEX = re.compile('[0-9a-f]{64}')


class InvalidRegistry(ValueError):
    pass


class Busy(RuntimeError):
    pass


class Conflict(Exception):
    """The branch moved. Re-read and re-evaluate eligibility before trying again."""


def valid_hash(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def unique_fields(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise InvalidRegistry('duplicate key')
    return result


def validate(codes):
    if not isinstance(codes,dict):
        raise InvalidRegistry('codes')
    for key,binding in codes.items():
        if not valid_hash(key):
            raise InvalidRegistry('code digest')
        if binding is None:
            continue
        if (not isinstance(binding,dict) or set(binding) != {'device','bound'}
                or not valid_hash(binding['device']) or type(binding['bound']) is not int
                or not 0 < binding['bound'] < 4102444800):
            raise InvalidRegistry('binding')
    return codes


def decode(raw):
    if len(raw)>MAX_BYTES:
        raise InvalidRegistry('oversize')
    data = json.loads(raw,object_pairs_hook=unique_fields)
    if (not isinstance(data,dict) or set(data) != {'version','codes'}
            or type(data['version']) is not int or data['version'] != 1):
        raise InvalidRegistry('schema')
    return validate(data['codes'])


def encode(codes):
    raw = (json.dumps({'version':1,'codes':validate(codes)},sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
    if len(raw)>MAX_BYTES:
        raise InvalidRegistry('oversize')
    return raw


def code_id(proof):
    if not valid_hash(proof):
        raise ValueError('invalid proof')
    return hashlib.sha256(('arena-key:1:'+proof).encode('ascii')).hexdigest()


def bind(repo, digest, device, *, first=None):
    """Return success only after a confirmed commit or a match in the remote branch."""
    if not valid_hash(digest) or not valid_hash(device):
        return 400
    for attempt in range(5):
        if (attempt==0 and first is not None and digest in first[1] and first[1][digest] is None):
            revision, records = first[0],first[1].copy()
        else:
            revision, records = repo.read()
        if digest not in records:
            return 404
        existing = records[digest]
        if existing is not None:
            return 200 if hmac.compare_digest(existing['device'],device) else 409
        records[digest] = {'device':device,'bound':int(time.time())}
        try:
            repo.write(revision, records, 'Bind one activation code')
            return 200
        except Conflict:
            if attempt<4:
                time.sleep(0.08 * (attempt+1))
    raise Busy('retry')


def register(repo, new, existing):
    """Add pending digests without clearing other issuances or previous bindings."""
    validate(new)
    for attempt in range(5):
        revision, records = repo.read()
        if not set(existing).issubset(records):
            raise InvalidRegistry('registered code disappeared')
        changed = False
        for key,binding in new.items():
            if key not in records:
                records[key] = binding
                changed = True
            elif binding is not None and records[key]!=binding:
                raise InvalidRegistry('different prior binding')
        if not changed:
            return records
        try:
            repo.write(revision, records, 'Register activation digests')
        except Conflict:
            continue
        # A timeout here leaves the local batch pending. It is safe to retry.
        _,verified = repo.read()
        if set(records).issubset(verified):
            return verified
    raise Busy('retry')
