# Vendored code

`noble-secp256k1.js` is [noble-secp256k1](https://github.com/paulmillr/noble-secp256k1) 3.2.0, the `index.js` of the npm package `@noble/secp256k1@3.2.0`, unmodified (npm integrity `sha512-Z3ZAWOTxJ0EuTuZTi7Y69iK7GgrLHh8sgm45lVDhg/b3Nk1TpAiKhick2KkZisHuupeepSkyIydN/J459SdX1w==`). It is MIT licensed; see `noble-secp256k1.LICENSE`. The dashboard's NIP-46 signer (`../signer.js`) uses it for Schnorr signatures and ECDH, and torii serves the two together as `/assets/signer.js`.

To update it, replace the file with the new release's `index.js`, check the integrity hash against the npm registry, and run the black-box suite (`signer.rs` covers it).
