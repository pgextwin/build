"""Offline producer input. No authority to promote or close a slot."""
import hashlib
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

HERE = Path(__file__).parent


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def read(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique)


schema = read(HERE / 'schema.json')
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)


def emit(run, recipe, verification, package):
    # Independent observations captured at consumption, verification and upload.
    context = {k: run[k] for k in ('slot', 'runId', 'attempt', 'job', 'head')}
    package = package.copy()
    if any(c != context for c in (recipe['context'], verification['context'], package.pop('context'))):
        raise ValueError('mixed builds')
    if verification['zipSha256'] != package['zipSha256']:
        raise ValueError('different verified ZIP')
    row = dict(run, recipeSha256=recipe['recipeSha256'],
               licenseSetSha256=verification['licenseSetSha256'],
               upstreamResult=verification['upstreamResult'], **package)
    validator.validate(row)
    ext, pg = row['slot'].split('|')
    if row['artifactName'] != f'{ext}-pg{pg}-windows-x64':
        raise ValueError('artifact slot')
    return row


def check(receipt, expected, inner):
    validator.validate(receipt)
    if receipt != emit(**expected):
        raise ValueError('independent evidence mismatch')
    if hashlib.sha256(inner).hexdigest() != receipt['zipSha256']:
        raise ValueError('inner ZIP mismatch')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'emit':
        print(json.dumps(emit(**read(sys.argv[2])), sort_keys=True))
    elif len(sys.argv) == 5 and sys.argv[1] == 'check':
        check(read(sys.argv[2]), read(sys.argv[3]), Path(sys.argv[4]).read_bytes())
        print('Consistent inputs only. No formal credit.')
    else:
        sys.exit('receipt.py emit observations.json | check receipt.json expected.json inner.zip')
