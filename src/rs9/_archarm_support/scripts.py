"""Guest scripts: ported installer (+ guest-account stage) and the drop-only preamble.

The installer body is the qualified ``INSTALL_SCRIPT`` with the namespace
transforms recorded in ``origin.py``. The ``account`` stage follows every
package/hook/file-capability validation. Only the admitted OpenSSL transition
profile selects the inventory guards from the later key-free probe.

The preamble performs no privilege transition. It only verifies, using bash
builtins reading its own ``/proc/self/status``, that real/effective/saved/fs
UID and GID equal the verified runner values, supplementary groups are empty
or only the primary GID, inheritable/permitted/effective/ambient capabilities
are zero, the bounding set is the closed role value and NoNewPrivs is 1, and
only then ``exec``s the requested argv.
"""
from __future__ import annotations

import re

from rs9._archarm_support.pins import ROOT_NAMES
from rs9._archarm_support.refusal import SdkRefusal, require
from rs9._archarm_support.rootfs import FINGERPRINT
from rs9._archarm_support.successor_20261120 import PACKAGE_COUNT as TRANSITION_PACKAGE_COUNT

INPUTS_TARGET = "/run/rs9-inputs"
GUEST_KEYRING = "/var/lib/rs9-archarm-sdk-gnupg"
GUEST_ACCOUNT = "rs9builder"
GUEST_HOME = "/tmp/home"
MAX_ID = 2147483647
_PLACEHOLDER_RE = re.compile(r"@[A-Z]+@")

# Public pacman configuration: no repositories, signatures required.
PACMAN_CONF = f"""[options]
RootDir = /
DBPath = /var/lib/pacman/
CacheDir = /var/cache/pacman/pkg/
LogFile = /var/log/pacman.log
GPGDir = {GUEST_KEYRING}/
HookDir = /etc/pacman.d/hooks/
Architecture = aarch64
SigLevel = Required DatabaseRequired
LocalFileSigLevel = Required
RemoteFileSigLevel = Required
"""

INSTALL_STAGES = ("inputs", "keyring", "pacman", "delta", "hooks", "ptpcaps", "account", "done")
INSTALL_FAILURES = ("identity", "inputs", "keyring", "pacman_query", "chroot", "pacman_exit",
                    "pacman_error", "base_changed", "delta", "hooks_schemas",
                    "hooks_pixbuf", "hooks_immodules", "hooks_mime", "hooks_icons",
                    "hooks_fonts", "ptpcaps", "account_uid_collision", "account_gid_collision",
                    "account_name_collision", "account_create", "account_verify")
INSTALL_PREFIX = "RSI"
# Live profile: a full upgrade changes the base by design, so the delta stage
# becomes a result check against the host-verified plan.
LIVE_INSTALL_STAGES = ("inputs", "keyring", "pacman", "result", "hooks", "ptpcaps", "account",
                       "done")
LIVE_INSTALL_FAILURES = (*INSTALL_FAILURES, "result")
LIVE_MAX_COUNT = 512

_LIVE_RESULT_VERIFY = r'''test -f "$I/plan.txt" || fail result
LC_ALL=C sort "$I/plan.txt" > "$T/plan" || fail result
test "$(wc -l < "$T/plan")" -eq @COUNT@ || fail result
test -z "$(LC_ALL=C comm -23 "$T/plan" "$T/after")" || fail result
test -f "$I/removals.txt" || fail result
awk '{print $1}' "$T/before" | LC_ALL=C sort > "$T/before-names" || fail result
awk '{print $1}' "$T/after" | LC_ALL=C sort > "$T/after-names" || fail result
LC_ALL=C sort "$I/removals.txt" > "$T/removals" || fail result
test -z "$(LC_ALL=C comm -23 "$T/before-names" "$T/after-names" | LC_ALL=C comm -23 - "$T/removals")" || fail result
pacman --config "$C" -Qk @ROOTS@ || fail result
rm -f /var/lib/pacman/sync/*.db /var/lib/pacman/sync/*.db.sig /var/lib/pacman/sync/*.files || fail result
if test -d /var/cache/pacman/pkg; then find /var/cache/pacman/pkg -mindepth 1 -delete || fail result; fi'''

_NO_UPGRADE_VERIFY = r'''test -z "$(LC_ALL=C comm -23 "$T/before" "$T/after")" || fail base_changed
test "$(LC_ALL=C comm -13 "$T/before" "$T/after" | wc -l)" -eq @COUNT@ || fail delta'''

# From the key-free probe at 32f9f4e29f735507446e1f3df74557df1496d54e.
_OPENSSL_INVENTORY_FUNCTIONS = r'''plan_inventory() {
  test "$(wc -l < "$T/selected")" -eq 141 || fail delta
  grep -Fxq 'openssl 3.6.3-1' "$T/before" || fail base_changed
  grep -Fxq 'openssl 4.1.0-1' "$T/selected" || fail delta
  grep -Fxq 'openssl-3 3.5.9-2' "$T/selected" || fail delta
  awk '{print $1}' "$T/before" | LC_ALL=C sort > "$T/base-names" || fail base_changed
  awk '{print $1}' "$T/selected" | LC_ALL=C sort > "$T/selected-names" || fail delta
  test "$(LC_ALL=C comm -12 "$T/base-names" "$T/selected-names")" = openssl || fail base_changed
  test "$(LC_ALL=C sort -u "$T/selected-names" | wc -l)" -eq 141 || fail delta
  { awk '$1 != "openssl"' "$T/before"; cat "$T/selected"; } | LC_ALL=C sort > "$T/expected" || fail delta
}
check_inventory() {
  cmp -s "$T/expected" "$T/after" || fail base_changed
}
'''
_OPENSSL_INVENTORY_PLAN = r'''pacman --config "$C" -Qp "$@" | LC_ALL=C sort > "$T/selected" || fail pacman_query
plan_inventory
'''
_OPENSSL_INVENTORY_CLEANUP = ' "$T/selected" "$T/base-names" "$T/selected-names" "$T/expected"'

_INSTALL_TEMPLATE = r'''set -euo pipefail
exec 3>&1 >/dev/null 2>&1
umask 022
export LANG=C LC_ALL=C PATH=/usr/bin:/bin HOME=/root
I=@INPUTS@
C=@INPUTS@/pacman.conf
K=@INPUTS@/key/archlinuxarm-builder-public.gpg
G=@KEYRING@
T=/var/tmp/rs9-archarm-sdk-install
FPR=@FPR@
U=@UID@
V=@GID@
N=@ACCOUNT@
H=@HOME@
mark() { printf 'RSI %s\n' "$1" >&3; }
fail() { printf 'RSI fail %s\n' "$1" >&3; exit 1; }
@FUNCTIONS@test "$(id -u):$(id -g)" = 0:0 || fail identity
test "$(uname -m)" = aarch64 || fail identity
test ! -e "$G" || fail inputs
test ! -e "$T" || fail inputs
test -f "$C" || fail inputs
test -f "$K" || fail inputs
set -- "$I"/pkg/[0-9][0-9][0-9].pkg.tar.xz
test "$#" -eq @COUNT@ || fail inputs
for p in "$@"; do
  test -f "$p" || fail inputs
  test -f "$p.sig" || fail inputs
done
test "$(ls -A "$I/pkg" | wc -l)" -eq @ENTRIES@ || fail inputs
mark inputs
mkdir -m 0700 "$G" "$T"
: > "$G/common.conf"
gpg --no-options --no-autostart --batch --homedir "$G" --import "$K" || fail keyring
printf '%s:6:\n' "$FPR" | gpg --no-options --no-autostart --batch --homedir "$G" --import-ownertrust || fail keyring
gpg --no-options --no-autostart --batch --homedir "$G" --check-trustdb || fail keyring
gpg --no-options --no-autostart --batch --homedir "$G" --with-colons --list-keys > "$T/keys" || fail keyring
test "$(grep -c '^pub:' "$T/keys")" -eq 1 || fail keyring
test "$(awk -F: '$1 == "pub" { print $2 }' "$T/keys")" = u || fail keyring
test "$(awk -F: '$1 == "fpr" { print $10; exit }' "$T/keys")" = "$FPR" || fail keyring
mark keyring
pacman --config "$C" -Q | LC_ALL=C sort > "$T/before" || fail pacman_query
@PLAN@rc=0
pacman --config "$C" -U --noconfirm --noprogressbar@ASK@ "$@" > "$T/pacman.out" 2>&1 || rc=$?
if grep -q 'could not change the root directory' "$T/pacman.out"; then fail chroot; fi
test "$rc" -eq 0 || fail pacman_exit
if grep -Eq '^error:|command failed to execute correctly' "$T/pacman.out"; then fail pacman_error; fi
mark pacman
pacman --config "$C" -Q | LC_ALL=C sort > "$T/after" || fail pacman_query
@VERIFY@
pacman --config "$C" -Q @ROOTS@ || fail @CHECK@
mark @CHECK@
test -s /usr/share/glib-2.0/schemas/gschemas.compiled || fail hooks_schemas
if compgen -G '/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/*.so' >/dev/null; then
  test -s /usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache || fail hooks_pixbuf
else
  test ! -e /usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache || fail hooks_pixbuf
fi
test -s /usr/lib/gtk-3.0/3.0.0/immodules.cache || fail hooks_immodules
test -s /usr/share/mime/mime.cache || fail hooks_mime
test -s /usr/share/icons/hicolor/icon-theme.cache || fail hooks_icons
test -n "$(ls -A /var/cache/fontconfig)" || fail hooks_fonts
mark hooks
case "$(getcap /usr/lib/gstreamer-1.0/gst-ptp-helper)" in
  *' cap_net_bind_service,cap_net_admin=ep') ;;
  *) fail ptpcaps ;;
esac
mark ptpcaps
has_id() { awk -F: -v want="$2" '$3 == want { found = 1 } END { exit found ? 0 : 1 }' "$1"; }
has_name() { awk -F: -v want="$2" '$1 == want { found = 1 } END { exit found ? 0 : 1 }' "$1"; }
test -f /etc/passwd || fail account_verify
test -f /etc/group || fail account_verify
test -f /etc/shadow || fail account_verify
if has_id /etc/passwd "$U"; then fail account_uid_collision; fi
if has_id /etc/group "$V"; then fail account_gid_collision; fi
for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow; do
  if test -e "$f" && has_name "$f" "$N"; then fail account_name_collision; fi
done
test ! -e "$H" || fail account_create
groupadd --gid "$V" "$N" || fail account_create
useradd --no-log-init --no-create-home --no-user-group --uid "$U" --gid "$V" --home-dir "$H" "$N" || fail account_create
test "$(awk -F: -v n="$N" '$1 == n { print $3 ":" $4 ":" $6 }' /etc/passwd)" = "$U:$V:$H" || fail account_verify
test "$(awk -F: -v n="$N" '$1 == n { print $3 }' /etc/group)" = "$V" || fail account_verify
test -z "$(awk -F: -v n="$N" '$1 == n { print $4 }' /etc/group)" || fail account_verify
test "$(awk -F: -v want="$U" '$3 == want' /etc/passwd | wc -l)" -eq 1 || fail account_verify
test "$(awk -F: -v want="$V" '$3 == want' /etc/group | wc -l)" -eq 1 || fail account_verify
case "$(awk -F: -v n="$N" '$1 == n { print $2 }' /etc/shadow)" in
  '!'*) ;;
  *) fail account_verify ;;
esac
test ! -e "$H" || fail account_verify
mark account
rm -f -- "$T/keys" "$T/before" "$T/after" "$T/pacman.out"@CLEANUP@
rmdir -- "$T"
mark done
'''


def valid_id(value):
    return type(value) is int and 1 <= value <= MAX_ID


def _live_roots():
    from rs9._archarm_support.live import ROOT_NAMES as LIVE_ROOT_NAMES
    return LIVE_ROOT_NAMES


# Live only: on a pacman failure, send the host a bounded, sanitized excerpt of
# pacman's output (context around each error) before the failure token.
LIVE_DIAG_LINES = 24
LIVE_DIAG_WIDTH = 200
_LIVE_DIAG_FUNCTION = r'''pacman_diag() {
  { grep -E -B4 '^error:|^warning:|failed to execute|could not' "$T/pacman.out" || true; } \
    | grep -v '^--$' | tail -n @DIAGLINES@ | LC_ALL=C tr -c 'A-Za-z0-9 ._:/+@=()\n-' '?' \
    | cut -c1-@DIAGWIDTH@ | sed 's/^/RSI diag /' >&3 || true
}
'''
_PINNED_PACMAN_CHECKS = ('''test "$rc" -eq 0 || fail pacman_exit
if grep -Eq '^error:|command failed to execute correctly' "$T/pacman.out"; then fail pacman_error; fi
''')
_LIVE_PACMAN_CHECKS = ('''test "$rc" -eq 0 || { pacman_diag; fail pacman_exit; }
if grep -Eq '^error:|command failed to execute correctly' "$T/pacman.out"; then pacman_diag; fail pacman_error; fi
''')


def _masked_hooks():
    from rs9._archarm_support.live import HOOK_NAME_RE, MASKED_HOOKS
    require(all(HOOK_NAME_RE.fullmatch(name) for name in MASKED_HOOKS), "INSTALL_SCRIPT")
    return MASKED_HOOKS


_LIVE_MASK = r'''mkdir -p -m 0755 /etc/pacman.d/hooks || fail inputs
for h in @MASKED@; do
  test ! -e "/etc/pacman.d/hooks/$h" && test ! -L "/etc/pacman.d/hooks/$h" || fail inputs
  ln -s /dev/null "/etc/pacman.d/hooks/$h" || fail inputs
done
'''
_LIVE_UNMASK = r'''for h in @MASKED@; do
  test "$(readlink "/etc/pacman.d/hooks/$h")" = /dev/null || fail pacman_error
  rm -f -- "/etc/pacman.d/hooks/$h" || fail pacman_error
done
'''


def render_install_script(*, count, uid, gid, openssl_transition=False, live=False):
    require(type(live) is bool, "INSTALL_SCRIPT")
    require(type(count) is int and 0 < count <= (LIVE_MAX_COUNT if live else 256),
            "INSTALL_SCRIPT")
    require(valid_id(uid) and valid_id(gid), "RUNNER_IDENTITY")
    require(type(openssl_transition) is bool
            and (not openssl_transition or count == TRANSITION_PACKAGE_COUNT), "INSTALL_SCRIPT")
    require(not (live and openssl_transition), "INSTALL_SCRIPT")
    if live:
        verify = _LIVE_RESULT_VERIFY
        cleanup = ' "$T/plan" "$T/before-names" "$T/after-names" "$T/removals"'
    elif openssl_transition:
        verify, cleanup = "check_inventory", _OPENSSL_INVENTORY_CLEANUP
    else:
        verify, cleanup = _NO_UPGRADE_VERIFY, ""
    text = _INSTALL_TEMPLATE
    for key, value in (("@FUNCTIONS@", _OPENSSL_INVENTORY_FUNCTIONS if openssl_transition else ""),
                       ("@PLAN@", _OPENSSL_INVENTORY_PLAN if openssl_transition else ""),
                       ("@VERIFY@", verify), ("@CHECK@", "result" if live else "delta"),
                       # Live only: answer pacman's "remove conflicting package?"
                       # with yes; the result stage bounds what may disappear.
                       ("@ASK@", " --ask 4" if live else ""),
                       ("@CLEANUP@", cleanup),
                       ("@INPUTS@", INPUTS_TARGET), ("@KEYRING@", GUEST_KEYRING),
                       ("@FPR@", FINGERPRINT), ("@UID@", str(uid)), ("@GID@", str(gid)),
                       ("@ACCOUNT@", GUEST_ACCOUNT), ("@HOME@", GUEST_HOME),
                       ("@COUNT@", str(count)), ("@ENTRIES@", str(2 * count)),
                       ("@ROOTS@", " ".join(_live_roots() if live else ROOT_NAMES))):
        text = text.replace(key, value)
    if live:
        require(text.count(_PINNED_PACMAN_CHECKS) == 1 and text.count("\nmark inputs\n") == 1,
                "INSTALL_SCRIPT")
        text = text.replace(_PINNED_PACMAN_CHECKS, _LIVE_PACMAN_CHECKS)
        diag = (_LIVE_DIAG_FUNCTION.replace("@DIAGLINES@", str(LIVE_DIAG_LINES))
                .replace("@DIAGWIDTH@", str(LIVE_DIAG_WIDTH)))
        text = text.replace("\nmark inputs\n", "\nmark inputs\n" + diag)
        masked = " ".join(_masked_hooks())
        require(text.count("\nrc=0\npacman --config") == 1 and text.count("\nmark pacman\n") == 1,
                "INSTALL_SCRIPT")
        text = text.replace("\nrc=0\npacman --config",
                            "\n" + _LIVE_MASK.replace("@MASKED@", masked) + "rc=0\npacman --config")
        text = text.replace("\nmark pacman\n",
                            "\n" + _LIVE_UNMASK.replace("@MASKED@", masked) + "mark pacman\n")
    require(_PLACEHOLDER_RE.search(text) is None, "INSTALL_SCRIPT")
    return text


def installer_cmd(*, count, uid, gid, openssl_transition=False, live=False):
    return ("/usr/bin/bash", "-c", render_install_script(
        count=count, uid=uid, gid=gid, openssl_transition=openssl_transition, live=live))


# ----------------------------------------------------------------------- preamble

PREAMBLE_OK = b"RS9-ARCHARM-PREAMBLE-OK\n"
PREAMBLE_EXIT = 213
PREAMBLE_ARG0 = "rs9-preamble"
ZERO_CAPS = "0000000000000000"
# CHOWN(0) DAC_OVERRIDE(1) FOWNER(3) FSETID(4) SETGID(6) SETUID(7) SETFCAP(31)
SEVEN_CAPS_MASK = "%016x" % sum(1 << bit for bit in (0, 1, 3, 4, 6, 7, 31))

_PREAMBLE_TEMPLATE = r'''set -u
fail() { exit @EXIT@; }
test "$#" -gt 0 || fail
uid= gid= grp=unset ci= cp= ce= cb= ca= nnp=
while IFS=$'\t' read -r key value; do
  case "$key" in
    Uid:) uid=$value ;;
    Gid:) gid=$value ;;
    Groups:) grp=$value ;;
    CapInh:) ci=$value ;;
    CapPrm:) cp=$value ;;
    CapEff:) ce=$value ;;
    CapBnd:) cb=$value ;;
    CapAmb:) ca=$value ;;
    NoNewPrivs:) nnp=$value ;;
  esac
done < /proc/self/status
test "$uid" = "$(printf '@UID@\t@UID@\t@UID@\t@UID@')" || fail
test "$gid" = "$(printf '@GID@\t@GID@\t@GID@\t@GID@')" || fail
grp=${grp% }
case "$grp" in
  ''|@GID@) ;;
  *) fail ;;
esac
for v in "$ci" "$cp" "$ce" "$ca"; do
  test "$v" = @ZERO@ || fail
done
test "$cb" = @BOUNDING@ || fail
test "$nnp" = 1 || fail
umask @UMASK@
export HOME=@HOME@ TMPDIR=/tmp
if test -e "$HOME" || test -L "$HOME"; then
  test -d "$HOME" && ! test -L "$HOME" && test -O "$HOME" || fail
else
  mkdir -m 0700 -- "$HOME" || fail
fi
@OK@
exec "$@"
'''


def render_preamble(*, uid, gid, bounding, umask, attest):
    require(valid_id(uid) and valid_id(gid), "RUNNER_IDENTITY")
    require(bounding in (ZERO_CAPS, SEVEN_CAPS_MASK) and umask in ("022", "077"), "PREAMBLE")
    text = _PREAMBLE_TEMPLATE
    ok = "printf 'RS9-ARCHARM-PREAMBLE-OK\\n' >&2" if attest else ":"
    for key, value in (("@EXIT@", str(PREAMBLE_EXIT)), ("@UID@", str(uid)), ("@GID@", str(gid)),
                       ("@ZERO@", ZERO_CAPS), ("@BOUNDING@", bounding), ("@UMASK@", umask),
                       ("@HOME@", GUEST_HOME), ("@OK@", ok)):
        text = text.replace(key, value)
    require(_PLACEHOLDER_RE.search(text) is None, "PREAMBLE")
    return text


def preamble_argv(argv, **kwargs):
    return ["/usr/bin/bash", "-c", render_preamble(**kwargs), PREAMBLE_ARG0, *argv]


def strip_attestation(exit_code, stderr):
    """Return stderr without the positive token; a missing token means the preamble refused."""
    if isinstance(stderr, bytes) and stderr.startswith(PREAMBLE_OK):
        return stderr[len(PREAMBLE_OK):]
    raise SdkRefusal("PREAMBLE_IDENTITY")


# ----------------------------------------------------------------------- tokens

_DIAG_LINE_RE = re.compile(r"[A-Za-z0-9 ._:/+@=()?-]{0,%d}" % 200)


def parse_live_tokens(output, prefix, stages, failures, label):
    """``parse_tokens`` plus at most LIVE_DIAG_LINES ``diag`` lines.

    Diagnostic lines are accepted only as one contiguous block directly before
    the failure token, which must then be the last line.
    """
    try:
        text = output.decode("ascii", "strict")
    except UnicodeDecodeError:
        raise SdkRefusal(label) from None
    require(text == "" or text.endswith("\n"), label)
    lines = text.splitlines()
    marker = prefix + " diag"
    is_diag = [line == marker or line.startswith(marker + " ") for line in lines]
    diagnostics = []
    if any(is_diag):
        first = is_diag.index(True)
        last = len(is_diag) - 1 - is_diag[::-1].index(True)
        require(all(is_diag[first:last + 1]) and last == len(lines) - 2
                and last - first + 1 <= LIVE_DIAG_LINES
                and lines[-1].startswith(prefix + " fail "), label)
        for line in lines[first:last + 1]:
            body = line[len(marker) + 1:]
            require(_DIAG_LINE_RE.fullmatch(body) is not None, label)
            diagnostics.append(body)
        lines = lines[:first] + lines[last + 1:]
    done, failure = parse_tokens("".join(l + "\n" for l in lines).encode("ascii"), prefix,
                                 stages, failures, label)
    return done, failure, tuple(diagnostics)


def parse_tokens(output, prefix, stages, failures, label):
    """Accept only fixed in-order stage tokens and at most one closed failure token."""
    try:
        text = output.decode("ascii", "strict")
    except UnicodeDecodeError:
        raise SdkRefusal(label) from None
    require(text == "" or text.endswith("\n"), label)
    lines = text.splitlines()
    require(len(lines) <= len(stages) + 1, label)
    done, failure = [], None
    for line in lines:
        parts = line.split(" ")
        require(failure is None and len(parts) in (2, 3) and parts[0] == prefix, label)
        if len(parts) == 3:
            require(parts[1] == "fail" and parts[2] in failures, label)
            failure = parts[2]
        else:
            require(len(done) < len(stages) and parts[1] == stages[len(done)], label)
            done.append(parts[1])
    return done, failure
