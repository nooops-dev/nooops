# OpenFace witness preview

This independent preview runs on Linux x86-64 with Docker Engine and Node.js 22. It includes an OpenFace CLI with external signing support. Hosted NoOops is invite-only and under active development. Self-hosting requires a server with compatible pairing and signing support.

## Before you run it

Verify the archive against its signed preview metadata before extracting it. Follow the verification instructions for the exact version you downloaded. Stop if verification fails. The `BUILD.txt` file lists the sources and tool versions used for this build.

## Run a signing test

1. Use a dedicated Linux account with an unlocked system keyring (Linux secret-tool) or the matching NoOops daemon with OpenFace support. Use a non-root account with access to the local Docker socket.
2. In your Vault, choose **Add → Signing key → OpenFace Witness**. Enter your witness ID. Enable **OpenFace compatibility (v1 + v2)**. OpenFace requires both signatures. The v1 signature covers only the digest, so generate or import a dedicated witness key. This setting is permanent. Existing keys marked compatible can be reused. Keep an existing backup until you have tested the setup.
3. From the unpacked directory, run `docker build --no-cache -t nooops-witness:compat-local .`.
4. Open the signing key and copy the Key ID. Run the pair command below with your Vault URL. Confirm the phrase, key, folder and expiry. Choose Developer. The session belongs to this Linux account.
5. Run the test command below with your witness ID and public key. If approval is required, approve the signature in your Vault. This streams about 363 MB and prints a signed result locally. Retry with the same pairing while the grant is valid.

The commands have this form. Replace the uppercase fields with the values from the Vault.

```sh
NOOOPS_URL=https://vault.example.org node witness.mjs pair KEY_ID
node witness.mjs test KEY_ID WITNESS_ID PUBLIC_KEY hexgrad/Kokoro-82M
```

After [OpenFace approves your public key](https://github.com/openface-ai/openface/blob/main/docs/become-a-witness.md), use `submit` in place of `test` to publish an attestation. To stop signing, revoke the witness device in NoOops.

## Restoring a witness

For a backup made before signature settings were recorded, select **Confirm OpenFace compatibility** in the restore form to keep both signatures. Review the keys first. Newer backups preserve each key's settings. If a key says v2 only, create a dedicated compatible key and register its public key before submitting.

## What runs where

Docker checks the files. Its only host mount is a temporary directory containing a Unix socket. The host checks the requested model and witness, then asks the NoOops CLI for a signature. The Vault holds the signing key. OpenFace independently checks the public key and both signatures. A compromised checker could request a signature for a false digest, so use a dedicated key and restrict the device grant. The container uses normal Docker networking.

## Build from source

The archive includes source for both binaries in src. Use the tool versions in BUILD.txt. From the unpacked directory, set OUT to a fresh absolute staging directory. Copy Dockerfile, .dockerignore, sign and witness.mjs into OUT.

From src/openface, run `CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$OUT/openface" ./cmd/openface`. From src/nooops, run `npm ci` and `(cd cli && ../node_modules/.bin/esbuild src/index.ts --bundle --platform=node --format=esm --outfile="$OUT/cli.mjs")`. Build the image from OUT.
