#!/bin/bash
# nginx-manager — ModSecurity v3 (WAF) for nginx, installed on each nginx server.
#
#   nm-modsecurity.sh install     libmodsecurity + the nginx connector module + OWASP CRS + event forwarder,
#                                 and a package-manager hook that keeps the module in step with nginx upgrades
#   nm-modsecurity.sh hook        (run by apt/dnf after a transaction) rebuild the module if nginx changed version
#   nm-modsecurity.sh rebuild     rebuild the module for the installed nginx now
#   nm-modsecurity.sh status      what is installed
#   nm-modsecurity.sh uninstall   remove it all again (refuses while the nginx config still uses ModSecurity)
#
# Installing changes nothing about how nginx handles traffic: the module is loaded but stays inert until
# nginx-manager deploys a ModSecurity config and turns it on for a site.
#
# The connector module must match the installed nginx version exactly. Where the distribution ships a
# module package for its own nginx (Debian/Ubuntu libnginx-mod-http-modsecurity, EPEL nginx-mod-modsecurity)
# that package is used and the package manager keeps it matched. Otherwise (nginx.org packages, or no
# package) the module is compiled against the installed nginx with --with-compat, and the hook recompiles
# it whenever nginx is upgraded. Debian/Ubuntu and RHEL/Rocky/Alma/Oracle 8+ / Amazon Linux 2023.
set -euo pipefail

CONNECTOR_VER=1.0.4
CONNECTOR_SHA256=6bdc7570911be884c1e43aaf85046137f9fde0cfa0dd4a55b853c81c45a13313
LIBMODSEC_VER=3.0.17
LIBMODSEC_SHA256=f283b33d5c21130fd3a15c84a93a1abe12bd1949edaf44288b12af571b671a50
# yajl (JSON body parsing + JSON audit log) — built only where no package exists (EL10, Amazon Linux):
# upstream 2.1.0 plus Fedora's security/leak fixes (CVE-2017-16516, CVE-2022-24795), pinned to a dist-git commit
YAJL_SHA256=3fb73364a5a30efe615046d07e6db9d09fd2b41c763c5f7d3bfb121cd5c5ac5a
YAJL_PATCH_BASE=https://src.fedoraproject.org/rpms/yajl/raw/ace9a63c34f56b5f7c6f9ebf3a32d3281880c695/f
YAJL_PATCHES="0005-Fix-for-CVE-2017-16516.patch=b5eb60178071e2df0088856939fabbd45864d836259b611260fc498a34154614
0006-Fix-CVE-2022-24795.patch=a58f51871a9ebd80849c8bc7418df6f58d66f8fe701f5e11a6429fd0f32d9ecf
0007-yajl-fix-memory-leak-problem.patch=8c97c2dd6248f331f71b422e52bc8ffb39eecbaf3cdd5f98740155e2d8b9ef13
0008-fix-memory-leaks.patch=adc3f18c45bd8735170672a9c289c7aaddc8bedfcbab0774955f4e1b80858f6e
0009-Allow-cmake-4.0.patch=727183fbeef5d17e59f8755110f13bbc76352a8b25cd034ede86353885a733fc"
CRS_VER=4.31.0
CRS_SHA256=70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5

SELF=/usr/local/lib/nginx-manager/nm-modsecurity.sh
FORWARDER=/usr/local/lib/nginx-manager/nm-waf.py
SHARE=/usr/local/share/nginx-manager/modsec          # CRS lives in $SHARE/crs (symlink to crs-<version>)
STATE_DIR=/var/lib/nginx-manager
STATE=$STATE_DIR/modsecurity.state
LOG_DIR=/var/log/nginx-manager                         # ModSecurity audit log (read by the forwarder)
BUILD_DIR=/var/cache/nginx-manager/modsec-build
LIBMODSEC_PREFIX=/usr/local/modsecurity                # only when libmodsecurity had to be built from source
LOAD_CONF_NAME=50-nm-modsecurity.conf
MODULE=ngx_http_modsecurity_module.so

log()  { echo "nm-modsecurity: $*"; }
warn() { echo "nm-modsecurity: WARNING: $*" >&2; command -v logger >/dev/null && logger -t nginx-manager-modsec "WARNING: $*" || true; }
die()  {
  local m="$*"
  [ -n "${NM_HOOK:-}" ] && m="$m — nginx keeps running, but will NOT start again until the module is rebuilt: $SELF rebuild"
  echo "nm-modsecurity: ERROR: $m" >&2; command -v logger >/dev/null && logger -t nginx-manager-modsec "ERROR: $m" || true
  # read by the nginx-manager-waf forwarder and shown on the WAF tab
  { install -d -m 755 "$STATE_DIR" && printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$m" > "$STATE_DIR/modsecurity.error"; } 2>/dev/null || true
  exit 1
}

[ "$(id -u)" = 0 ] || die "run as root"

# ── package manager ────────────────────────────────────────────────────────────
if command -v apt-get >/dev/null; then PM=apt
elif command -v dnf >/dev/null; then PM=dnf
elif command -v yum >/dev/null; then PM=yum
else die "no apt-get, dnf or yum found"; fi

apt_updated=
pkg_install() {   # pkg_install <packages…>
  case $PM in
    apt) [ -n "$apt_updated" ] || { apt-get update -q >/dev/null; apt_updated=1; }
         DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$@" >/dev/null ;;
    *)   $PM install -y -q "$@" >/dev/null ;;
  esac
}
pkg_available() {  # is there an installable (or installed) package of this name?
  case $PM in
    apt) [ -n "$apt_updated" ] || { apt-get update -q >/dev/null; apt_updated=1; }
         [ -n "$(apt-cache policy "$1" 2>/dev/null | sed -n 's/^ *Candidate: //p' | grep -v '(none)')" ] ;;
    *)   $PM -q list --available "$1" >/dev/null 2>&1 || rpm -q "$1" >/dev/null 2>&1 ;;
  esac
}
pkg_installed() { case $PM in apt) dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed' ;; *) rpm -q "$1" >/dev/null 2>&1 ;; esac; }

. /etc/os-release
EL_MAJOR=${VERSION_ID%%.*}

# EPEL carries libmodsecurity for EL 8/9 (and CRB/PowerTools has its build dependencies)
enable_epel() {
  [ "$PM" = apt ] && return 1
  [ "${ID:-}" = amzn ] && return 1
  if ! rpm -q epel-release >/dev/null 2>&1; then
    log "enabling EPEL (Extra Packages for Enterprise Linux)"
    $PM install -y -q epel-release >/dev/null 2>&1 \
      || $PM install -y -q "https://dl.fedoraproject.org/pub/epel/epel-release-latest-${EL_MAJOR}.noarch.rpm" >/dev/null 2>&1 \
      || { warn "could not enable EPEL"; return 1; }
  fi
  if command -v crb >/dev/null; then crb enable >/dev/null 2>&1 || true
  elif [ "$EL_MAJOR" = 8 ]; then $PM config-manager --set-enabled powertools >/dev/null 2>&1 || true
  else $PM config-manager --set-enabled crb >/dev/null 2>&1 || true; fi
  if [ "${ID:-}" = rhel ] && command -v subscription-manager >/dev/null; then
    subscription-manager repos --enable "codeready-builder-for-rhel-${EL_MAJOR}-$(arch)-rpms" >/dev/null 2>&1 || true
  fi
}

# ── nginx facts ───────────────────────────────────────────────────────────────
command -v nginx >/dev/null || die "nginx is not installed"
NGINX_BIN=$(readlink -f "$(command -v nginx)")
nginx_version() { nginx -v 2>&1 | sed -n 's|^nginx version: [^/]*/\([0-9][0-9.]*\).*|\1|p'; }
nginx_opt() { nginx -V 2>&1 | tr ' ' '\n' | sed -n "s|^--$1=||p" | head -1; }
NGINX_VER=$(nginx_version)
[ -n "$NGINX_VER" ] || die "can't read the nginx version"
CONF_PATH=$(nginx_opt conf-path); CONF_PATH=${CONF_PATH:-/etc/nginx/nginx.conf}
NGINX_DIR=$(dirname "$CONF_PATH")
MODULES_PATH=$(nginx_opt modules-path)
if [ -z "$MODULES_PATH" ]; then p=$(nginx_opt prefix); MODULES_PATH=${p:-/usr/local/nginx}/modules; fi

# nginx.org packages (maintainer "NGINX Packaging <nginx-packaging@f5.com>") vs the distribution's own
nginx_origin() {
  local who=
  if [ "$PM" = apt ]; then
    local pkg; pkg=$(dpkg -S "$NGINX_BIN" 2>/dev/null | head -1 | cut -d: -f1)
    [ -n "$pkg" ] && who=$(dpkg-query -W -f='${Maintainer}' "$pkg" 2>/dev/null)
  else
    who=$(rpm -qf --qf '%{VENDOR} %{PACKAGER}' "$NGINX_BIN" 2>/dev/null || true)
  fi
  if [ -z "$who" ] || echo "$who" | grep -q 'is not owned\|no path'; then echo source
  elif echo "$who" | grep -qiE 'nginx-packaging|nginx packaging|f5\.com'; then echo nginx.org
  else echo distro; fi
}

state_get() { [ -f "$STATE" ] && sed -n "s/^$1=//p" "$STATE" | head -1 || true; }
state_write() {
  install -d -m 755 "$STATE_DIR"
  rm -f "$STATE_DIR/modsecurity.error"
  cat > "$STATE" <<EOF
method=$1
nginx_version=$NGINX_VER
module=$2
libmodsecurity=$3
connector=$CONNECTOR_VER
crs=$CRS_VER
installed=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
}

fetch() {  # fetch <url> <file> <sha256|"">
  curl -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
  if [ -n "$3" ]; then echo "$3  $2" | sha256sum -c --quiet - || die "checksum mismatch: $1"; fi
}

# ── is the module already loaded by the config? ──────────────────────────────
module_loaded_in_config() { nginx -T 2>/dev/null | grep -E '^\s*load_module\s+[^;]*ngx_http_modsecurity_module\.so' >/dev/null; }

# directory whose *.conf files nginx.conf includes at the top level (modules-enabled style), if any
module_include_dir() {
  local inc
  inc=$(grep -E '^\s*include\s+[^;]*modules[^;]*\*\.conf\s*;' "$CONF_PATH" | head -1 | sed -E 's/^\s*include\s+([^;]*)\/\*\.conf\s*;.*/\1/')
  echo "$inc"
}

# ── libmodsecurity ────────────────────────────────────────────────────────────
LIB_SOURCE=
libmodsecurity_dev() {
  if [ "$PM" = apt ]; then
    pkg_install libmodsecurity-dev && { LIB_SOURCE="package $(dpkg-query -W -f='${Version}' libmodsecurity-dev)"; return; }
    die "libmodsecurity-dev is not available from the configured apt repositories"
  fi
  if pkg_available libmodsecurity-devel || { enable_epel && pkg_available libmodsecurity-devel; }; then
    pkg_install libmodsecurity libmodsecurity-devel && { LIB_SOURCE="package $(rpm -q --qf '%{VERSION}' libmodsecurity)"; return; }
  fi
  build_libmodsecurity
}

build_libmodsecurity() {
  if [ -f "$LIBMODSEC_PREFIX/lib/libmodsecurity.so" ] && grep -q "^$LIBMODSEC_VER yajl\$" "$LIBMODSEC_PREFIX/.nm-version" 2>/dev/null; then
    LIB_SOURCE="source $LIBMODSEC_VER ($LIBMODSEC_PREFIX)"; return
  fi
  log "no libmodsecurity package here — building libmodsecurity $LIBMODSEC_VER from source (takes a few minutes)"
  pkg_install gcc gcc-c++ make automake autoconf libtool pkgconf-pkg-config pcre2-devel libxml2-devel libcurl-devel zlib-devel tar gzip \
    || die "could not install the build dependencies for libmodsecurity"
  local yajl_opt=--with-yajl
  if ! pkg_install yajl-devel >/dev/null 2>&1; then build_yajl; yajl_opt=--with-yajl=$LIBMODSEC_PREFIX; fi
  local d=$BUILD_DIR/libmodsecurity
  rm -rf "$d"; install -d "$d"
  fetch "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v$LIBMODSEC_VER/modsecurity-v$LIBMODSEC_VER.tar.gz" "$d/src.tar.gz" "$LIBMODSEC_SHA256"
  tar xzf "$d/src.tar.gz" -C "$d"
  ( cd "$d/modsecurity-v$LIBMODSEC_VER" \
    && PKG_CONFIG_PATH="$LIBMODSEC_PREFIX/lib/pkgconfig:$LIBMODSEC_PREFIX/share/pkgconfig" \
       ./configure --prefix="$LIBMODSEC_PREFIX" --with-pcre2 "$yajl_opt" --without-lua --without-maxmind --without-ssdeep --without-lmdb \
         --disable-doxygen-doc --disable-examples >"$d/configure.log" 2>&1 \
    && make -j"$(nproc)" >"$d/make.log" 2>&1 \
    && make install >"$d/install.log" 2>&1 ) || die "libmodsecurity build failed — see $d/*.log"
  echo "$LIBMODSEC_PREFIX/lib" > /etc/ld.so.conf.d/nm-modsecurity.conf
  ldconfig
  ldd "$LIBMODSEC_PREFIX/lib/libmodsecurity.so" | grep yajl >/dev/null || die "libmodsecurity was built without yajl — see $d/configure.log"
  echo "$LIBMODSEC_VER yajl" > "$LIBMODSEC_PREFIX/.nm-version"
  rm -rf "$d/modsecurity-v$LIBMODSEC_VER"
  LIB_SOURCE="source $LIBMODSEC_VER ($LIBMODSEC_PREFIX)"
}

# JSON support for libmodsecurity: without yajl, JSON request bodies go uninspected and the JSON audit log is broken
build_yajl() {
  if [ -f "$LIBMODSEC_PREFIX/include/yajl/yajl_parse.h" ]; then return; fi
  log "no yajl package here — building yajl 2.1.0 (with Fedora's security fixes)"
  pkg_install cmake gcc make patch || die "could not install the build dependencies for yajl"
  local d=$BUILD_DIR/yajl
  rm -rf "$d"; install -d "$d"
  fetch https://github.com/lloyd/yajl/archive/refs/tags/2.1.0.tar.gz "$d/yajl.tar.gz" "$YAJL_SHA256"
  tar xzf "$d/yajl.tar.gz" -C "$d"
  local line
  while read -r line; do
    fetch "$YAJL_PATCH_BASE/${line%%=*}" "$d/${line%%=*}" "${line#*=}"
    patch -d "$d/yajl-2.1.0" -p1 -s < "$d/${line%%=*}" || die "yajl patch ${line%%=*} failed"
  done <<< "$YAJL_PATCHES"
  ( cd "$d/yajl-2.1.0" && cmake -S . -B build -DCMAKE_INSTALL_PREFIX="$LIBMODSEC_PREFIX" -DCMAKE_BUILD_TYPE=Release >"$d/cmake.log" 2>&1 \
    && cmake --build build -j"$(nproc)" >"$d/make.log" 2>&1 && cmake --install build >"$d/install.log" 2>&1 ) \
    || die "yajl build failed — see $d/*.log"
  install -d "$LIBMODSEC_PREFIX/lib"
  # the CMake build installs the headers under include/yajl and the library as libyajl.so
  [ -d "$LIBMODSEC_PREFIX/lib64" ] && cp -a "$LIBMODSEC_PREFIX"/lib64/libyajl* "$LIBMODSEC_PREFIX/lib/" 2>/dev/null || true
  echo "$LIBMODSEC_PREFIX/lib" > /etc/ld.so.conf.d/nm-modsecurity.conf
  ldconfig
  rm -rf "$d/yajl-2.1.0"
}

# ── connector module ──────────────────────────────────────────────────────────
build_module() {
  nginx -V 2>&1 | grep -- '--with-compat' >/dev/null || die "this nginx was built without --with-compat, so no dynamic module can be built for it"
  if [ -n "${NM_HOOK:-}" ]; then
    # inside apt's DPkg::Post-Invoke the dpkg lock is still held: no package installs here — the tools
    # were installed by "install" and are kept
    for t in cc make curl tar; do command -v $t >/dev/null || die "$t is missing — run: $SELF rebuild"; done
  elif [ "$PM" = apt ]; then pkg_install build-essential libpcre2-dev zlib1g-dev libssl-dev curl ca-certificates tar \
    || die "could not install the build tools"
  else pkg_install gcc make pcre2-devel zlib-devel openssl-devel curl tar gzip || die "could not install the build tools"; fi
  local d=$BUILD_DIR/module-$NGINX_VER
  rm -rf "$d"; install -d "$d"
  log "building $MODULE for nginx $NGINX_VER (ModSecurity-nginx $CONNECTOR_VER)"
  fetch "https://nginx.org/download/nginx-$NGINX_VER.tar.gz" "$d/nginx.tar.gz" ""
  fetch "https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/download/v$CONNECTOR_VER/ModSecurity-nginx-v$CONNECTOR_VER.tar.gz" \
    "$d/connector.tar.gz" "$CONNECTOR_SHA256"
  tar xzf "$d/nginx.tar.gz" -C "$d"; tar xzf "$d/connector.tar.gz" -C "$d"
  local env=()
  if [ -f "$LIBMODSEC_PREFIX/lib/libmodsecurity.so" ] && ! pkg_installed libmodsecurity-devel && ! pkg_installed libmodsecurity-dev; then
    env=(MODSECURITY_INC="$LIBMODSEC_PREFIX/include" MODSECURITY_LIB="$LIBMODSEC_PREFIX/lib")
  fi
  ( cd "$d/nginx-$NGINX_VER" \
    && env "${env[@]}" ./configure --with-compat --add-dynamic-module="$d/ModSecurity-nginx-v$CONNECTOR_VER" >"$d/configure.log" 2>&1 \
    && make modules -j"$(nproc)" >"$d/make.log" 2>&1 ) || die "module build failed — see $d/configure.log and $d/make.log"
  install -d -m 755 "$MODULES_PATH"
  install -m 644 "$d/nginx-$NGINX_VER/objs/$MODULE" "$MODULES_PATH/$MODULE.new"
  mv -f "$MODULES_PATH/$MODULE.new" "$MODULES_PATH/$MODULE"
  command -v restorecon >/dev/null && restorecon "$MODULES_PATH/$MODULE" 2>/dev/null || true
  rm -rf "$d/nginx-$NGINX_VER" "$d/ModSecurity-nginx-v$CONNECTOR_VER" "$d"/*.tar.gz
  find "$BUILD_DIR" -maxdepth 1 -name 'module-*' ! -name "module-$NGINX_VER" -exec rm -rf {} + 2>/dev/null || true
}

# load_module through a modules-enabled style include; nginx.org's nginx.conf has none, so add one
write_load_conf() {
  module_loaded_in_config && { log "module already loaded by the nginx config"; return; }
  local dir; dir=$(module_include_dir)
  if [ -z "$dir" ]; then
    dir=$NGINX_DIR/modules-enabled
    cp -p "$CONF_PATH" "$CONF_PATH.nm-modsec.bak"
    # top level, before the events {} block (load_module must precede it)
    awk -v inc="include $dir/*.conf;" '
      !done && /^[[:space:]]*(events|http|stream|mail)[[:space:]]*\{/ { print inc; print ""; done=1 }
      { print }
      END { if (!done) print inc }' "$CONF_PATH.nm-modsec.bak" > "$CONF_PATH"
    log "added 'include $dir/*.conf;' to $CONF_PATH (backup: $CONF_PATH.nm-modsec.bak)"
  fi
  install -d -m 755 "$dir"
  echo "load_module $MODULES_PATH/$MODULE;   # nginx-manager: ModSecurity (inert until a site turns it on)" > "$dir/$LOAD_CONF_NAME"
}

nginx_test_or_revert() {
  if ! nginx -t >/dev/null 2>&1; then
    local err; err=$(nginx -t 2>&1 | tail -3)
    for d in "$NGINX_DIR/modules-enabled" "$(module_include_dir)"; do rm -f "$d/$LOAD_CONF_NAME" 2>/dev/null || true; done
    [ -f "$CONF_PATH.nm-modsec.bak" ] && mv -f "$CONF_PATH.nm-modsec.bak" "$CONF_PATH"
    die "nginx -t failed after loading the module — reverted. nginx said: $err"
  fi
}

# ── OWASP Core Rule Set ───────────────────────────────────────────────────────
install_crs() {
  if [ -f "$SHARE/crs-$CRS_VER/rules/REQUEST-901-INITIALIZATION.conf" ]; then ln -sfn "crs-$CRS_VER" "$SHARE/crs"; return; fi
  log "installing OWASP CRS $CRS_VER"
  install -d -m 755 "$SHARE"
  local t; t=$(mktemp -d)
  fetch "https://github.com/coreruleset/coreruleset/releases/download/v$CRS_VER/coreruleset-$CRS_VER-minimal.tar.gz" "$t/crs.tar.gz" "$CRS_SHA256"
  tar xzf "$t/crs.tar.gz" -C "$t"
  rm -rf "$SHARE/crs-$CRS_VER"; mv "$t/coreruleset-$CRS_VER" "$SHARE/crs-$CRS_VER"; rm -rf "$t"
  chmod -R u=rwX,go=rX "$SHARE/crs-$CRS_VER"
  ln -sfn "crs-$CRS_VER" "$SHARE/crs"
  find "$SHARE" -maxdepth 1 -name 'crs-*' ! -name "crs-$CRS_VER" -exec rm -rf {} + 2>/dev/null || true
  command -v restorecon >/dev/null && restorecon -R "$SHARE" 2>/dev/null || true
}

# ── package-manager hooks: rebuild after nginx upgrades ──────────────────────
install_hooks() {
  if [ "$PM" = apt ]; then
    cat > /etc/apt/apt.conf.d/99nginx-manager-modsecurity <<EOF
// nginx-manager: rebuild the ModSecurity module when nginx is upgraded (no-op otherwise)
DPkg::Post-Invoke { "if [ -x $SELF ]; then $SELF hook || true; fi"; };
EOF
  elif dnf --version 2>/dev/null | head -1 | grep -i dnf5 >/dev/null; then
    pkg_install libdnf5-plugin-actions || warn "libdnf5-plugin-actions not available: rebuild by hand after nginx upgrades ($SELF hook)"
    install -d /etc/dnf/libdnf5-plugins/actions.d
    echo "post_transaction:nginx*:in::$SELF hook" > /etc/dnf/libdnf5-plugins/actions.d/nginx-manager-modsecurity.actions
  else
    pkg_install python3-dnf-plugin-post-transaction-actions 2>/dev/null || pkg_install dnf-plugin-post-transaction-actions 2>/dev/null \
      || warn "post-transaction-actions plugin not available: rebuild by hand after nginx upgrades ($SELF hook)"
    install -d /etc/dnf/plugins/post-transaction-actions.d
    echo "nginx*:in:$SELF hook" > /etc/dnf/plugins/post-transaction-actions.d/nginx-manager-modsecurity.action
  fi
}
remove_hooks() {
  rm -f /etc/apt/apt.conf.d/99nginx-manager-modsecurity /etc/dnf/libdnf5-plugins/actions.d/nginx-manager-modsecurity.actions \
        /etc/dnf/plugins/post-transaction-actions.d/nginx-manager-modsecurity.action
}

# ── event forwarder (audit log → nginx-manager) ──────────────────────────────
install_forwarder() {
  command -v python3 >/dev/null || { if [ "$PM" = apt ]; then pkg_install python3-minimal; else pkg_install python3; fi; }
  install -d -m 750 "$LOG_DIR"
  cat > /etc/logrotate.d/nginx-manager-modsecurity <<EOF
$LOG_DIR/modsec_audit.log {
    daily
    rotate 7
    maxsize 50M
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF
  if [ -f "$(dirname "$0")/nm-waf.py" ] && [ "$(readlink -f "$(dirname "$0")/nm-waf.py")" != "$FORWARDER" ]; then
    install -m 755 "$(dirname "$0")/nm-waf.py" "$FORWARDER"
  fi
  [ -f "$FORWARDER" ] || { warn "$FORWARDER missing — WAF events won't reach nginx-manager"; return; }
  cat > /etc/systemd/system/nginx-manager-waf.service <<EOF
[Unit]
Description=nginx-manager WAF event forwarder (ModSecurity audit log)
After=network-online.target nginx.service
Wants=network-online.target

[Service]
ExecStart=/usr/bin/env python3 $FORWARDER $NGINX_DIR/nginx-manager/modsec/forwarder.json
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now nginx-manager-waf.service >/dev/null 2>&1 || warn "could not start nginx-manager-waf.service"
  systemctl restart nginx-manager-waf.service >/dev/null 2>&1 || true
}

# ── graceful switch to a new nginx binary / module (no dropped connections) ──
reload_nginx_after_rebuild() {
  local pidfile pid exe
  pidfile=$(nginx_opt pid-path); pidfile=${pidfile:-/run/nginx.pid}
  [ -s "$pidfile" ] || { log "nginx is not running — nothing to reload"; return; }
  pid=$(cat "$pidfile")
  nginx -t >/dev/null 2>&1 || { warn "nginx -t fails after the rebuild — nginx left running as it was:"; nginx -t 2>&1 | tail -3 >&2; return; }
  exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true)
  if [[ "$exe" == *"(deleted)"* ]] || [ "$exe" != "$NGINX_BIN" ]; then
    # running binary was replaced by the upgrade: nginx's own binary upgrade (USR2, then QUIT the old master)
    kill -USR2 "$pid"
    for _ in $(seq 1 50); do [ -s "$pidfile.oldbin" ] && [ -s "$pidfile" ] && [ "$(cat "$pidfile")" != "$pid" ] && break; sleep 0.2; done
    if [ -s "$pidfile.oldbin" ]; then kill -QUIT "$pid"; log "nginx switched to the new binary ($NGINX_VER)"
    else warn "nginx binary upgrade did not start — restart nginx when convenient (systemctl restart nginx)"; fi
  else
    # a reload that fails (e.g. the running master still maps an older glibc than the new module needs)
    # leaves the old workers running and only says so in the error log — check that workers were replaced
    local before after errlog
    before=$(pgrep -P "$pid" | sort | tr '\n' ' ')
    kill -HUP "$pid"
    for _ in $(seq 1 50); do
      sleep 0.2
      after=$(pgrep -P "$pid" | sort | tr '\n' ' ')
      # new workers = the reload took (old ones may keep draining long-lived connections for a while)
      [ -n "$(comm -13 <(tr ' ' '\n' <<< "$before" | grep . | sort) <(tr ' ' '\n' <<< "$after" | grep . | sort))" ] && { log "nginx reloaded"; return; }
    done
    errlog=$(nginx_opt error-log-path); errlog=${errlog:-/var/log/nginx/error.log}
    warn "nginx did not take the reload — it keeps running with its previous configuration. Last error:"
    grep '\[emerg\]' "$errlog" 2>/dev/null | tail -1 >&2 || true
    warn "restart nginx to finish (fail the VIP over first on a load balancer): systemctl restart nginx"
  fi
}

# ── commands ─────────────────────────────────────────────────────────────────
cmd_install() {
  local origin method lib=
  if [ "$(readlink -f "$0")" != "$SELF" ]; then install -d -m 755 "$(dirname "$SELF")"; install -m 755 "$0" "$SELF"; fi
  origin=$(nginx_origin)
  log "nginx $NGINX_VER ($origin), modules in $MODULES_PATH, config $CONF_PATH"
  method=
  if [ "$origin" = distro ]; then
    if [ "$PM" = apt ] && pkg_available libnginx-mod-http-modsecurity; then
      pkg_install libnginx-mod-http-modsecurity && method=package:libnginx-mod-http-modsecurity
    elif [ "$PM" != apt ] && { pkg_available nginx-mod-modsecurity || { enable_epel && pkg_available nginx-mod-modsecurity; }; }; then
      pkg_install nginx-mod-modsecurity && method=package:nginx-mod-modsecurity || log "nginx-mod-modsecurity doesn't fit this nginx — building instead"
    fi
  fi
  if [ -n "$method" ]; then
    if [ "$PM" = apt ]; then lib="package $(dpkg-query -W -f='${Version}\n' 'libmodsecurity3*' 2>/dev/null | grep -m1 . || true)"
    else lib="package $(rpm -q --qf '%{VERSION}' libmodsecurity 2>/dev/null || true)"; fi
    module_loaded_in_config || write_load_conf
  else
    libmodsecurity_dev; lib=$LIB_SOURCE
    build_module
    write_load_conf
    method=build
  fi
  nginx_test_or_revert
  install_crs
  install_hooks
  install_forwarder
  state_write "$method" "$MODULES_PATH/$MODULE" "$lib"
  reload_nginx_after_rebuild
  log "done — ModSecurity is installed but inactive. Turn it on in nginx-manager: WAF tab → Enable & apply."
  cmd_status
}

cmd_hook() {
  [ -f "$STATE" ] || exit 0
  NGINX_VER=$(nginx_version)
  [ "$(state_get method)" = build ] || exit 0
  [ "$(state_get nginx_version)" = "$NGINX_VER" ] && [ -f "$MODULES_PATH/$MODULE" ] && exit 0
  log "nginx is now $NGINX_VER (module was built for $(state_get nginx_version)) — rebuilding the ModSecurity module"
  NM_HOOK=1 cmd_rebuild
}

cmd_rebuild() {
  [ -f "$STATE" ] || die "not installed — run: $0 install"
  [ "$(state_get method)" = build ] || { log "module comes from a distribution package ($(state_get method)) — nothing to build"; return; }
  build_module
  state_write build "$MODULES_PATH/$MODULE" "$(state_get libmodsecurity)"
  reload_nginx_after_rebuild
}

cmd_status() {
  echo "nginx:          $NGINX_VER ($(nginx_origin))"
  if [ -f "$STATE" ]; then
    echo "method:         $(state_get method)"
    echo "module:         $(state_get module) (built for nginx $(state_get nginx_version))"
    echo "libmodsecurity: $(state_get libmodsecurity)"
    echo "connector:      $(state_get connector)"
    echo "CRS:            $(readlink "$SHARE/crs" 2>/dev/null || echo missing)"
    [ "$(state_get method)" = build ] && [ "$(state_get nginx_version)" != "$NGINX_VER" ] && echo "!! module does not match nginx $NGINX_VER — run: $SELF rebuild"
  else
    echo "ModSecurity:    not installed by nginx-manager"
  fi
  module_loaded_in_config && echo "loaded:         yes (load_module in the nginx config)" || echo "loaded:         no"
  echo "forwarder:      $(systemctl is-active nginx-manager-waf.service 2>/dev/null || true)"
}

cmd_uninstall() {
  if nginx -T 2>/dev/null | grep -E '^\s*modsecurity(_rules_file|_rules)?\s' >/dev/null; then
    [ "${1:-}" = --force ] || die "the nginx config still uses ModSecurity — turn it off in nginx-manager first (or pass --force)"
  fi
  systemctl disable --now nginx-manager-waf.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/nginx-manager-waf.service /etc/logrotate.d/nginx-manager-modsecurity
  systemctl daemon-reload || true
  remove_hooks
  local m; m=$(state_get method)
  for d in "$NGINX_DIR/modules-enabled" "$(module_include_dir)"; do rm -f "$d/$LOAD_CONF_NAME" 2>/dev/null || true; done
  case $m in
    package:*) log "leaving the distribution package ${m#package:} installed (remove it with your package manager if unwanted)" ;;
    build) rm -f "$MODULES_PATH/$MODULE" ;;
  esac
  rm -rf "$SHARE" "$BUILD_DIR" "$STATE"
  nginx -t >/dev/null 2>&1 && { pid=$(cat "$(nginx_opt pid-path || echo /run/nginx.pid)" 2>/dev/null || true); [ -n "$pid" ] && kill -HUP "$pid"; } || warn "nginx -t fails now — check the config"
  log "removed. libmodsecurity packages and $LOG_DIR were left in place."
}

exec 9>/run/nm-modsecurity.lock
flock -w 1800 9 || die "another nm-modsecurity.sh is running"
case "${1:-}" in
  install)   cmd_install ;;
  hook)      cmd_hook ;;
  rebuild)   cmd_rebuild ;;
  status)    cmd_status ;;
  uninstall) cmd_uninstall "${2:-}" ;;
  *) echo "usage: $0 install|hook|rebuild|status|uninstall [--force]" >&2; exit 2 ;;
esac
