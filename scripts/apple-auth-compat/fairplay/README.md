# FairPlay and Store compatibility

These sources come from `GIT-LINCC/nx789j-hakios-ios26`, commit
`2399474bf91ca7bde0b535b628e609440dfd3cf6`. The reference repository licenses
its original code under MPL-2.0; see `LICENSE` in this directory.

## Components

- `redwood_fpdec.c` and `redwood_fpdec.h` are the userland FairPlay `cryptid=1`
  offline decoder. UniXNU defaults credentials to
  `/private/var/db/unixnu-auth/fairplay` and the signing tool to
  `/usr/libexec/ldid`. There is no `/dev/hakios_fp` device, so `AUTO` mode falls
  back to offline userland page decryption. The decoder contains no Apple ID
  credentials. `build.py` produces `bin/unixnu-fpdec`, which the addon mounts
  at `/usr/libexec/unixnu-fpdec`.
- `inject_fp26.c` is the process-gated MobileInstallation and FileProvider shim.
  It handles `MIInstallableBundle` `finalizeInstallationWithError:` and
  `MIExecutableBundle` `validateSinfWithError:`, then sends the installed bundle
  path to the loopback Anisette daemon at
  `http://127.0.0.1:6969/v1/fairplay/decrypt`. If that request cannot be sent,
  it falls back to a request file that the daemon also watches. Decryption
  requires `unixnu-fpdec`, `ldid`, and a credential file.
- `inject_store26.m` carries the reference Store, AMS, and account compatibility
  handlers, including the App Store download and install handlers and the optional
  loopback `sapd` signing fallback. UniXNU changes its configuration directory
  to `/private/var/db/unixnu-auth`, includes
  `../anisetted/unixnu_anisette_util.h`, and makes the loopback Anisette relay
  default on. When `/private/var/db/unixnu-auth/disable_auth_compat` exists,
  the relay URL is disabled. `sapd` is not part of UniXNU; if the daemon is
  absent, the reference fallback behavior applies.

`build.py` builds `inject_fp26.c` as `lib/libunixnu_fairplay_fp.dylib` and
`inject_store26.m` as `lib/libunixnu_fairplay_store.dylib` for iOS and iPadOS
targets. Both are ad-hoc signed and staged in the existing Apple Auth addon,
which mounts `lib/` at `/usr/lib` and `bin/` at `/usr/libexec`.

## Loading, configuration, and verification

The shared kernel patch `owner-compat-inject.patch` loads the store dylib into
`AppStore` and `appstored`, and the FP dylib into `installd`,
`installcoordinationd`, `fileproviderd`, and
`com.apple.MobileInstallationHelperService`. The boot argument
`ios-fairplay-compat` defaults to enabled; `ios-fairplay-compat=0` disables
these rules without disabling the rest of Apple Auth compatibility.

The Anisette daemon starts `unixnu-fpdec --scan-installed` when a credential is
present. Credential files stay outside the repository. Anisette relay
overrides use `/private/var/db/unixnu-auth/anisette_url.txt`, with `off`
disabling the relay as described in the parent README.

Offline builds and signatures have been checked for iOS 27 arm64e. Runtime
behavior on the device has not been verified.
