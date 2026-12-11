# Sealed assets

Files in this directory are encrypted by `scripts/harden_ipa.sh --seal-assets`
and read at runtime through `AuroraSealedAsset.load("<relative path>")`. The
folder is copied into the bundle as `sealed/`.

Keep only data that the app reads deliberately. Do not move `.strings` files
here: `NSLocalizedString` cannot read a sealed blob.
