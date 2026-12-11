# Status perlindungan IPA 1.1

Keputusan pemilik: kekalkan sideload dan re-sign, tanpa satu Apple Developer Team tetap.
Kawalan di bawah tidak mendakwa IPA kebal terhadap patch binari atau instrumentasi.
App Attest kini disediakan sebagai klien; verifier server masih diperlukan. Pengesahan App Attest sebenar memerlukan App ID berdaftar
dan verifier server yang memeriksa bukti Apple, bukan keputusan Boolean daripada klien.
[Dokumentasi Apple](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity),
[verifikasi server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server).

| # | Kawalan diminta | Status sebenar |
|---|---|---|
| 1 | VM obfuscation | Polisi lesen/entitlement berjalan sebagai bytecode sebenar dalam `Protection/Guard/Aurora.zvm` (interpreter C `ZGVM.c`, opcode dipermutasi ikut seed, bytecode + const pool disegel dua kunci berasingan). `AuroraVerdictVM` yang lama kekal untuk polisi verdict Swift; bukan VM seluruh binary. |
| 2 | Control-flow flattening | `authorize()` ialah state machine; `-fla` untuk C/ObjC melalui toolchain. |
| 3 | Opaque predicates | Helper runtime `AuroraBuildDiversification.opaqueTrue()`. |
| 4 | Instruction substitution | Skrip toolchain disediakan. |
| 5 | MBA obfuscation | `mbaAdd()` dipakai dalam gelung VM; `-sub` untuk C/ObjC. |
| 6 | Indirect-call obfuscation | Jadual dispatch `indirect()`. |
| 7 | Function splitting/merging | Skrip toolchain disediakan. |
| 8 | Obfuscation nama | `strip -x`, private extern; `--swift` untuk SwiftShield. |
| 9 | String encryption | Payload sudah dalam `__TEXT`; `seal_assets.py` untuk fail sensitif. |
| 10 | Numeric encoding | MBA/seed helper; bukan penyamaran menyeluruh. |
| 11 | Debug symbol stripping | Sedia ada dan diperkukuh oleh `harden_ipa.sh`. |
| 12 | Restricted exports | Sedia ada; `__RESTRICT` ditambah pada link. |
| 13 | Runtime metadata removal | Metadata Swift yang diperlukan dikekalkan. |
| 14 | Per-build diversification | `AuroraBuildSalt` rawak setiap pakej + seed terbitan. |
| 15 | Mach-O integrity | Runtime hash `__TEXT,__text` terhadap baseline dalam Info.plist. |
| 16 | Signing identity lock | Pin Team ID + SHA-256 sijil; diaktifkan dengan `--team-id`/`--cert`. |
| 17 | Signed asset manifest | Sedia ada; runtime melaporkan keputusan `AuroraEmbeddedResources`. |
| 18 | Bundled asset encryption | AES-256-GCM melalui `--seal-assets`; opt-in. |
| 19 | Anti-debugging | Probe `P_TRACED` pasif; tidak menamatkan app. |
| 20 | Pengesahan lesen | Ed25519 + SHA-512 dalam C (`ZGCrypto.c`), bukan `Curve25519.Signing` Swift. JWS diperiksa dalam `ZGLicense.c`, keputusan dibuat oleh bytecode. Tetingkap grace 14 hari untuk luar talian. |
| 20 | Hook detection | Imbasan imej luar bundle (Substrate, Frida, Substitute, libhooker, ElleKit). |
| 21 | Jailbreak detection | Probe laluan + `JailbreakDetector`; verdict sahaja. |
| 22 | Debug entitlements | `harden_ipa.sh` membuang `get-task-allow` selepas tandatangan. |
| 23 | Debug logs | Sedia ada, disemak `check_release_security.py`. |
| 24 | Per-copy watermark | `AuroraWatermark` per pakej + build digest. |
| 25 | Apple App Attest | Klien disediakan; entitlement production; verifier server diperlukan. |
| 26 | Server premium checks | Gate klien `AuroraPremiumGate`; endpoint server belum dibina. |
| 27 | Signed expiring license tokens | Sedia ada untuk resit; `AuroraLicenseToken` untuk lease 15 minit. |
| 28 | Secure Enclave binding | `AuroraDeviceKey` P-256 Enclave, fallback Keychain. |
| 29 | ThisDeviceOnly Keychain | Kunci peranti dan key ID Attest guna ThisDeviceOnly. |
| 30 | Single-use nonces | Sedia ada di server; klien menjana nonce lease. |
| 31 | Server revocation | Sedia ada untuk sesi; lease belum menggunakan `/revoke`. |
| 32 | Active-device limits | Sedia ada satu HWID per key di server. |
| 33 | StoreKit 2 | Klien `AuroraStoreKit`; product IDs dan re-verifikasi server diperlukan. |
| 34 | Rollback protection | `minimum_version` server melalui lease; klien menolak operasi premium. |
| 35 | Server algorithms | Lesen/nonce/resit di server; `/protection/execute` belum dibina. |

## Protokol lesen 2

`/api/v1/ipa/v2/license/challenge` mengeluarkan nonce bagi satu operasi tepat.
Activate/validate/heartbeat mesti menghantar nonce itu; ia terikat pada release,
versi, platform, HWID, jenis operasi dan credential sesi/key yang dihash.
Konsumsi nonce mempunyai transaksi autocommit sendiri supaya penolakan lesen
tidak menghidupkan semula nonce. Dua permintaan serentak hanya membenarkan satu konsumsi.

Resit JWS ditandatangani dengan private key server. Klien memeriksa public key
yang dipin, issuer/audience, signature, expiry, token, HWID, release dan nonce semasa.
Expiry JWS dibulatkan naik kepada saat; tarikh sesi tepat yang turut ditandatangani
tetap diperiksa secara berasingan. Sesi protokol 2 tidak boleh menggunakan endpoint
protokol 1. Klien lama masih menggunakan protokol 1 untuk kompatibiliti.
Pengguna yang memiliki token/key sah masih boleh meminta nonce baharu; mekanisme
ini bukan App Attest dan bukan bukti bahawa klien tidak diubah suai.

## Key dan deployment

Private key sebenar berada di `AuroraManager/secrets/license-signing.pem`, mode 0600,
di luar repository. Hanya `Config/license-public-key.json`, public pin Swift dan
manifest bertandatangan dihantar ke source/CI. CI menjana key sintetik berasingan.
Simpan private key dan `.env` secara selamat: salinan database sahaja tidak mencukupi.
Deploy script membuat backup key yang disulitkan menggunakan encryption secret
server sedia ada; simpan `.env` berasingan untuk pemulihan backup tersebut.
`scripts/restore-license-signing.js` memulihkan backup yang disulitkan hanya apabila
key tiada dan public key sepadan dengan pin; ia menolak overwrite key sedia ada.
Pakej source ZIP mengecualikan direktori `secrets` serta backup.

Sebelum menggunakan IPA baharu, jalankan pada host yang mempunyai akses database:

```bash
cd /root/AuroraManager
bash scripts/apply-ipa-management.sh
```

Ini mengesahkan key/pin, membuat backup, mengaplikasikan migration 005, restart PM2,
dan memeriksa status protokol 2. Jika memindahkan server, pindahkan private key secara
selamat; jangan jana pengganti secara senyap kerana IPA sedia ada mempin public key asal.
Perubahan aset kritikal memerlukan owner menandatangani semula manifest:

```bash
node scripts/sign_aurora_assets.js /root/AuroraManager/secrets/license-signing.pem
python3 scripts/build_aurora_assets.py
```

Peta pelaksanaan penuh dan kontrak server ada di `docs/protection.md`.

## Verifikasi

CI mesti menjalankan policy tests, fixture resit/nonce/integriti, suite database
terasing dan build Release. Ujian fixture tidak membuktikan Secure Enclave, App Attest,
entitlement selepas re-sign, atau runtime iPhone sebenar. Hasil sebenar dicatat pada
run GitHub Actions bagi revision yang dibina.
