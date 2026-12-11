#!/usr/bin/env python3
"""Decode the supplied local BPF profile using sing-box's documented wire layout.
Origin: SagerNet/sing-box v1.14.8 experimental/libbox/profile_import.go.
"""
from pathlib import Path
import gzip,io,struct,json,hashlib,argparse
LIMIT=1024*1024

def jsonc(text):
    result=[];i=0;quoted=False;escaped=False
    while i<len(text):
        c=text[i]
        if quoted:
            result.append(c)
            if escaped:escaped=False
            elif c=='\\':escaped=True
            elif c=='"':quoted=False
            i+=1;continue
        if c=='"':quoted=True;result.append(c);i+=1;continue
        if text[i:i+2]=='//':
            while i<len(text) and text[i]!='\n':i+=1
            continue
        if text[i:i+2]=='/*':
            end=text.find('*/',i+2)
            if end<0:raise ValueError('Unclosed JSONC comment')
            result.extend('\n' for c in text[i:end+2] if c=='\n');i=end+2;continue
        if c==',':
            following=i+1
            while following<len(text) and text[following].isspace():following+=1
            if following<len(text) and text[following] in '}]':i+=1;continue
        result.append(c);i+=1
    if quoted:raise ValueError('Unclosed JSONC string')
    return json.loads(''.join(result))

def decode(raw):
    if raw[:2]!=b'\x03\x01':raise ValueError('Expected a version-1 BPF profile-content message')
    body=gzip.GzipFile(fileobj=io.BytesIO(raw[2:])).read(LIMIT+1)
    if len(body)>LIMIT:raise ValueError('Profile exceeds 1 MiB decoded limit')
    offset=0
    def string():
        nonlocal offset
        length=0
        for shift in range(0,64,7):
            if offset>=len(body):raise ValueError('Truncated BPF string length')
            value=body[offset];offset+=1;length|=(value&127)<<shift
            if not value&128:break
        else:raise ValueError('Invalid BPF string length')
        if length>LIMIT or offset+length>len(body):raise ValueError('Truncated or oversized BPF string')
        value=body[offset:offset+length].decode('utf8');offset+=length
        return value
    name=string()
    if offset+4>len(body):raise ValueError('Truncated profile type')
    kind=struct.unpack('>i',body[offset:offset+4])[0];offset+=4
    if kind!=0:raise ValueError('This integration accepts local profiles only')
    configuration=string()
    if offset!=len(body):raise ValueError('Unexpected trailing profile content')
    parsed=jsonc(configuration)
    if not isinstance(parsed,dict):raise ValueError('Configuration must be an object')
    return name,parsed

def normalize(configuration):
    changes=[]
    # The supplied profile has an unused legacy block outbound. New cores use
    # route action=reject instead. Keep every original routing/DNS rule intact.
    nodes=configuration.get('outbounds',[])
    retained=[]
    for node in nodes:
        if node.get('type')=='block':
            tag=node.get('tag')
            rest={k:v for k,v in configuration.items() if k!='outbounds'}
            other=[v for v in nodes if v is not node]
            def refers(v):
                if isinstance(v,dict):return any(refers(x) for x in v.values())
                if isinstance(v,list):return any(refers(x) for x in v)
                return v==tag
            if refers(rest) or refers(other):raise ValueError('Referenced legacy block outbound requires an explicit migration')
            changes.append('Removed unreferenced legacy block outbound: '+str(tag))
        else:retained.append(node)
    configuration['outbounds']=retained
    return configuration,changes

def main():
    root=Path(__file__).resolve().parent.parent
    parser=argparse.ArgumentParser();parser.add_argument('source',nargs='?',type=Path,default=root/'VPN/Tubebong.bpf')
    args=parser.parse_args();raw=args.source.read_bytes()
    name,config=decode(raw);config,changes=normalize(config)
    data=(json.dumps(config,indent=2,ensure_ascii=False)+'\n').encode()
    (root/'VPN/config.json').write_bytes(data)
    manifest={'name':'AURORA BYPASS','source_name':name,'source_sha256':hashlib.sha256(raw).hexdigest(),'configuration_sha256':hashlib.sha256(data).hexdigest(),'source_format':'BPF profile-content version 1, local profile','normalizations':changes,'core_version':'1.14.8'}
    (root/'VPN/manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print('Prepared local profile:',name,'; original DNS/routing rules retained.')
if __name__=='__main__':main()
