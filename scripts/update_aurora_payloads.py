#!/usr/bin/env python3
"""Sync the two owner-supplied payloads and their SHA-256 manifest."""
from pathlib import Path
import argparse,hashlib,json,shutil
parser=argparse.ArgumentParser()
parser.add_argument('source',nargs='?',type=Path,default=Path('/root/file'))
args=parser.parse_args()
dest=Path(__file__).resolve().parent.parent/'file'
files={}
payloads={}
for name in ['Assembly-CSharp-patch.bytes','localConfig.json']:
    data=(args.source/name).read_bytes()
    if not data: raise SystemExit(name+' is empty')
    if name.endswith('.json') and not isinstance(json.loads(data),dict): raise SystemExit('localConfig.json must contain a JSON object')
    payloads[name]=data
    files[name]=hashlib.sha256(data).hexdigest()
dest.mkdir(exist_ok=True)
for name,data in payloads.items(): (dest/name).write_bytes(data)
(dest/'manifest.json').write_text(json.dumps({'files':files},indent=2)+'\n')
print('Updated both AURORA payloads and manifest.')
