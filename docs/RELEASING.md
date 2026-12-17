# Releasing StolasEDR

Releases are signed with one ECDSA P-256 key that never leaves the owner's
machine. CI builds the archives but cannot publish a release that installers
and agents would accept.

| Who | Trusts |
|---|---|
| `get.sh` (one-command installer) | `SHA256SUMS.sig`, checked with `openssl dgst -verify` and the key embedded in `get.sh` |
| Agent self-update (`stolas update`, `[updates] mode = "auto"`) | the same signature, checked with the key compiled into the agent (`crates/stolasedr-core/src/release.rs`) |

This key is separate from the feed signing key (`cloud/tools/sign-feed.mjs`):
losing one does not compromise the other.

## Once: create the release key

On your own computer (Linux, macOS, WSL or Git Bash on Windows; never on a
server, never in CI):

```bash
openssl ecparam -genkey -name prime256v1 -noout -out stolasedr-release.key
openssl ec -in stolasedr-release.key -pubout -out stolasedr-release.pub
# For the agent: the public point as hex (130 characters, starts with 04)
openssl ec -in stolasedr-release.key -pubout -outform DER | tail -c 65 | od -An -v -tx1 | tr -d ' \n'; echo
```

Keep `stolasedr-release.key` offline with a backup (an encrypted USB stick,
a password manager). Then put the public half into the code:

- `crates/stolasedr-core/src/release.rs`: `RELEASE_PUBLIC_KEY_HEX` = the hex;
- `packaging/get.sh`: `RELEASE_PUBLIC_KEY` = the contents of
  `stolasedr-release.pub` (three lines, BEGIN/END included).

Check that both hold the same key: `bash packaging/check-release-key.sh`.
Until both are set, the installer and self-update refuse to install
anything, and the `Release` workflow stops before building (it runs the
same check and `cargo test -- --ignored keys_are_set`, which also requires
the feed key).

## Each release

1. Update the version in `Cargo.toml` (`[workspace.package] version`) and
   `CHANGELOG.md` (`## X.Y.Z`), commit.
2. `git tag vX.Y.Z && git push origin vX.Y.Z`. The `Release` workflow tests,
   builds `stolasedr-X.Y.Z-x86_64.tar.gz` and `-aarch64.tar.gz`, writes
   `SHA256SUMS` (archives and `get.sh`), attests build provenance and creates
   a **draft** release.
3. On your computer, download and check what CI built, then sign:

   ```bash
   gh release download vX.Y.Z -p 'SHA256SUMS' -p '*.tar.gz' -p get.sh -D rel && cd rel
   sha256sum -c SHA256SUMS
   gh attestation verify stolasedr-X.Y.Z-x86_64.tar.gz -R hadeshound/StolasEDR
   openssl dgst -sha256 -sign ~/stolasedr-release.key -out SHA256SUMS.sig SHA256SUMS
   openssl dgst -sha256 -verify ~/stolasedr-release.pub -signature SHA256SUMS.sig SHA256SUMS
   gh release upload vX.Y.Z SHA256SUMS.sig
   ```

4. Publish the draft on GitHub (or `gh release edit vX.Y.Z --draft=false`).
   From this moment `releases/latest/download/...` serves the new version:
   new installs get it, and agents with `[updates] mode = "auto"` install it
   within `check_interval_hours` (agents in `notify` mode send an alert).

Signing a release means vouching for it: check the diff since the previous
tag and the CI log before step 3, not after.

## If something goes wrong

- **Bad release published.** Agents that installed it and could not start
  roll back by themselves within 5 minutes and never retry that version
  automatically. Mark the release as a pre-release or delete it so
  `latest` points at the previous one again, then release a fixed `X.Y.Z+1`.
  Agents never install a version lower than their own.
- **Key lost.** Create a new key and ship it in a release signed with the
  old key, if you still have it. Without the old key, agents cannot update
  themselves to the new key; they keep running, and admins reinstall with
  the new `get.sh`.
- **Key stolen.** Treat it as an incident: anyone with it can push code to
  every agent with auto-update. Publish a warning, rotate the key in a
  release signed with it as quickly as possible, and ask admins to switch
  `[updates] mode` to `notify` until they have updated.
