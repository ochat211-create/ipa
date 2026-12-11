from pathlib import Path
import hashlib, json, plistlib, re
import struct
root=Path(__file__).resolve().parent.parent
src=root/'ThreeOneOSSix'
project=(root/'ThreeOneOSSix.xcodeproj/project.pbxproj').read_text()
languages=['en','id','pt','vi','tr','ar','hi','th','km','ms']
expected=None
for language in languages:
    path=src/(language+'.lproj')/'Aurora.strings'
    pairs=[]
    for line in path.read_text().splitlines():
        if line.startswith('//') or not line.strip(): continue
        match=re.fullmatch(r'("(?:[^"\\]|\\.)*")\s*=\s*("(?:[^"\\]|\\.)*");',line)
        assert match,(path,line)
        pairs.append(tuple(json.loads(item) for item in match.groups()))
    table=dict(pairs)
    assert len(table)==len(pairs),'duplicate translations'
    assert all(table.values()),'empty translation'
    expected=expected or set(table)
    assert set(table)==expected,(language,'translation key mismatch')
    assert f'path = {language}.lproj/Aurora.strings;' in project
    assert re.search(r'^\s*'+language+r',\s*$',project,re.M),language+' is not a known region'
for name in ['AuroraLicenseTrust.swift','AuroraLicenseReceipt.swift','AuroraRemotePolicy.swift','AuroraRemotePolicyStore.swift','AuroraFileTransaction.swift','AuroraModels.swift','AuroraLicenseClient.swift','AuroraSession.swift','AuroraPatchService.swift','AuroraLanguage.swift','AuroraEmbeddedResources.swift','AuroraCredentialStore.swift','AuroraVPNAccess.swift','AuroraVPNPreferences.swift','AuroraVPNManager.swift','AuroraVPNConfiguration.swift']:
    ref=re.search(r'(\w+) /\* '+re.escape(name)+r' \*/ = \{isa = PBXFileReference;',project).group(1)
    build=re.search(r'(\w+) /\* '+re.escape(name)+r' in Sources \*/ = \{isa = PBXBuildFile; fileRef = '+ref+r';',project).group(1)
    assert len(re.findall(r'^\s*'+ref+r' /\* '+re.escape(name)+r' \*/,',project,re.M))==1,name+' missing helper group reference'
    sources=project.split('/* Begin PBXSourcesBuildPhase section */')[1].split('/* End PBXSourcesBuildPhase section */')[0]
    assert re.search(r'^\s*'+build+r',',sources,re.M),name+' missing build entry'
assert 'banner-' not in project and 'freefiremax' not in project
assert 'RoboTheme' not in (src/'ContentView.swift').read_text()
assert not list(src.glob('banner-*.mov'))
info=plistlib.loads((src/'Info.plist').read_bytes())
assert info['CFBundleDisplayName']=='AURORA' and info['CFBundleIdentifier']=='com.aurora.ios'
assert set(info['CFBundleLocalizations'])==set(languages)
assert 'PRODUCT_NAME = Aurora;' in project and 'path = "Aurora.app"' in project
manifest=json.loads((root/'file/manifest.json').read_text())['files']
assert set(manifest)=={'Assembly-CSharp-patch.bytes','localConfig.json'}
for name,digest in manifest.items():
    assert hashlib.sha256((root/'file'/name).read_bytes()).hexdigest()==digest,name+' does not match its manifest'
assert isinstance(json.loads((root/'file/localConfig.json').read_bytes()),dict)
for name in ['LICENSE','NOTICE.md']:
    assert (root/'Legal'/name).read_bytes()==(root/name).read_bytes(),name+' embedded input must retain the original notice'
print(f'PASS: {len(languages)} languages, {len(expected)} keys, source/resource registration, AURORA identity and payload hashes')

artwork=json.loads((root/'Tests/game-artwork.json').read_text())
assert set(artwork)=={'freefire-global','freefire-india','freefire-vn'}
for name, expected_art in artwork.items():
    folder=src/'Assets.xcassets'/(name+'.imageset')
    catalog=json.loads((folder/'Contents.json').read_text())
    files=[item['filename'] for item in catalog['images'] if 'filename' in item]
    assert files==['icon.png'], (name,'missing image registration')
    data=(folder/files[0]).read_bytes()
    assert data[:8]==b'\x89PNG\r\n\x1a\n',name+' is not PNG'
    assert struct.unpack('>II',data[16:24])==(expected_art['width'],expected_art['height'])
    assert hashlib.sha256(data).hexdigest()==expected_art['png_sha256'],name+' artwork hash mismatch'
    assert f'return "{name}"' in (src/'helpers/AuroraModels.swift').read_text(),name+' game mapping missing'
print('PASS: all three supplied game icons have valid PNG data, catalog registration, dimensions and hashes')

for path in (src/'helpers').glob('Aurora*.swift'):
    text=path.read_text()
    for forbidden in ['SandboxAccess','DevicePatchService','ContainerStore','KernelExploit.run']:
        assert forbidden not in text,(path,forbidden)
