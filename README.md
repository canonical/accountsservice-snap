# accountsservice snap

AccountsService (org.freedesktop.Accounts) system D-Bus daemon as a
provider snap for Ubuntu Core Desktop. Staged from the resolute
`accountsservice` deb; base core26-desktop. Companion to the snapd fork's
`accountsservice` interface (slot policy) and the gnome gadget's static
connections. Build with `./go-build` (runs snapcraft pack as the copilot
build user).

## CreateUser helpers: adduser + perl-base (staged here, not in the base)

The daemon execs its compiled-in `/usr/sbin/adduser` for CreateUser — a
perl script — plus `/usr/sbin/usermod` for group membership. The base
(core26-desktop) does not carry adduser/perl: the base must not ship perl;
dependencies belong to the consumer and are staged as proper archive debs:

- `adduser` + `perl-base` via stage-packages (adduser needs nothing beyond
  perl-base: Fcntl/Getopt::Long/parent/Exporter ship in perl-base, and the
  `Debian::Adduser*.pm` modules ship inside the adduser deb itself).
- `patches/adduser-extrausers-usermod.patch` is applied at build time to
  the staged archive adduser. This is exactly the patch the fat base
  carried (byte-checked: the patched result must md5-match the fat-chain
  script `430f8d1d23c460e795eb7181c4503365`); it comes from the Ubuntu
  Core Desktop adduser work (the local ucd-ppa repo's
  adduser 3.153ubuntu1+ucd1 build took a different, stricter approach —
  not what the fat base shipped). The archive deb needs it in
  USE_EXTRAUSERS mode:
  1. AddUserToGroup would exec `usermod --extrausers`, but usermod has no
     such flag (usage text, exit 2); plain usermod is correct because the
     archive shadow build is extrausers-aware on its own.
  2. `ch_comment` would `log_fatal` in extrausers mode — and the daemon
     always passes `--gecos <fullname>`, so this runs on EVERY CreateUser;
     refusing silently dropped the real name set by the first-boot wizard.
- `conf/adduser.conf` (the live-validated fat-base config) ships at
  `etc/adduser.conf` in the snap: the daemon execs adduser WITHOUT
  `--extrausers` (compiled-in argv: `adduser --quiet --disabled-password
  --gecos <fullname> <name>`), so `USE_EXTRAUSERS=1` in the config is what
  routes accounts into `/var/lib/extrausers`. The deb's stock config (no
  USE_EXTRAUSERS) is excluded from staging.
- Layouts serve all of it at the daemon's compiled-in absolute paths
  inside its mount namespace (`/usr/sbin/adduser`, `/usr/bin/perl`,
  `/usr/lib/<triplet>/perl-base` (via `$CRAFT_ARCH_TRIPLET_BUILD_FOR`,
  expanded at pack time), `/usr/share/perl5`,
  `/etc/adduser.conf` — bind-file/bind layouts; snap-update-ns creates
  missing mountpoints, including files, over the read-only base).
  Paths stay identical to what the fork's slot policy grants, so no
  snapd policy change was needed.
- `usermod` resolves from the variant base: the archive build is
  extrausers-aware (it edits `/var/lib/extrausers/{passwd,group}` for
  extrausers users). `chpasswd` is not taken from the base: the snap
  builds the 1017-patched binary at snap build time (see the guard
  section below).

## SetPassword chpasswd guard

The staged daemon execs its compiled-in `/usr/sbin/chpasswd -e` and pipes
exactly one `"user:crypt\n"` record to it, taking the crypt string verbatim
from the D-Bus caller. It performs no separator validation, so a caller
supplying `"hash\notheruser:otherhash"` made chpasswd process a second
record and change another extrausers account (SetPassword record injection,
final review security finding). The daemon binary cannot be patched, so the
snap ships a validating shim:

- `chpasswd/chpasswd-guard.c` is compiled to `usr/sbin/chpasswd` inside the
  snap, and a layout (`/usr/sbin/chpasswd: bind-file: $SNAP/usr/sbin/chpasswd`)
  puts it at the daemon's compiled-in helper path in its mount namespace.
- The guard accepts ONLY `chpasswd -e` (the daemon's sole invocation shape)
  and exactly one `username:$<scheme>$salt$hash` record (any modular-crypt
  scheme — the real wizard caller uses glibc yescrypt `$y$`; single line, newline
  terminated, no CR, valid SHA-512 crypt shape). Anything else is rejected
  with exit 2 and a message on stderr; the daemon surfaces chpasswd
  failures to the D-Bus caller. Valid input is re-fed to the real chpasswd
  unchanged with the original argv and the child's exit status propagated.
- The real chpasswd ships as `usr/sbin/chpasswd.real`: the 1017
  extrausers-fallback binary, built at snap build time from the archive
  shadow source (native per architecture; no ELF is checked into git).
  The patch is `chpasswd/1017_extrausers_chpasswd.patch`. This preserves
  the proven SetPassword chain (`chpasswd -e` → /etc lock failure on the
  RO base → 1017 fallback → writes `/var/lib/extrausers/shadow`),
  because the layout shadows the base's `/usr/sbin/chpasswd` inside the
  namespace. The first source build reproduced the previously vendored
  amd64 binary byte-for-byte (md5
  `91b60d39a7ff16ce2fa2a34da7440ff6`), so the runtime behaviour is
  unchanged.
- The hash stays on stdin: do not replace the exec target with
  `usermod -p`. accountsservice upstream replaced `usermod -p` with
  `chpasswd -e` in 23.11.69 because `-p` exposes the encrypted password
  in `/proc/<pid>/cmdline` (CVE-2012-6655); see
  `issues/20261108-investigate-accountsservice-security-issue.md`.
- No snapd policy change was needed: the fork's slot rule
  `/{,usr/}sbin/chpasswd ixr` matches the guard's namespace exec path, and
  the base template's exec grant on the snap's own install directory
  (`@{INSTALL_DIR}/<snap>/<rev>/** mrklix`) covers `chpasswd.real`.
