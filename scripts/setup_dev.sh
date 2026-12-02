#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

VENV_DIR="${1:-.venv}"

echo "==> Environment checks"

# Kernel version
kver="$(uname -r)"
kmaj="$(echo "$kver" | cut -d. -f1)"
kmin="$(echo "$kver" | cut -d. -f2)"
if [ "${kmaj:-0}" -gt 5 ] || { [ "${kmaj:-0}" -eq 5 ] && [ "${kmin:-0}" -ge 13 ]; }; then
  echo "  kernel: ok ($kver)"
else
  echo "  kernel: too old ($kver; need >= 5.13 for Landlock)"
fi

# cgroup v2
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  echo "  cgroup v2: ok"
else
  echo "  cgroup v2: missing (/sys/fs/cgroup/cgroup.controllers not found)"
fi

# Landlock ABI (syscall 444 on x86_64/arm64 with LANDLOCK_CREATE_RULESET_VERSION=1)
if command -v python3 >/dev/null 2>&1; then
  ll_abi="$(python3 -c 'import ctypes; libc=ctypes.CDLL(None); print(libc.syscall(444, 0, 0, 1))' 2>/dev/null || echo -1)"
  if [ "${ll_abi:- -1}" -ge 1 ] 2>/dev/null; then
    echo "  landlock ABI: ok (ABI v$ll_abi)"
  else
    echo "  landlock ABI: missing (syscall returned $ll_abi)"
  fi
else
  echo "  landlock ABI: missing (python3 not found to query syscall)"
fi

# BTF
if [ -r /sys/kernel/btf/vmlinux ]; then
  echo "  BTF (/sys/kernel/btf/vmlinux): ok"
else
  echo "  BTF (/sys/kernel/btf/vmlinux): missing"
fi

# Python >= 3.12
if command -v python3 >/dev/null 2>&1; then
  py_ver="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
  py_ok="$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 12) else 0)')"
  if [ "$py_ok" = "1" ]; then
    echo "  python: ok ($py_ver)"
  else
    echo "  python: too old ($py_ver; need >= 3.12)"
  fi
else
  echo "  python: missing"
fi

# Node >= 22
if command -v node >/dev/null 2>&1; then
  node_ver="$(node -v | sed 's/^v//')"
  node_maj="${node_ver%%.*}"
  if [ "${node_maj:-0}" -ge 22 ]; then
    echo "  node: ok (v$node_ver)"
  else
    echo "  node: too old (v$node_ver; need >= 22)"
  fi
else
  echo "  node: missing"
fi

# clang
if command -v clang >/dev/null 2>&1; then
  echo "  clang: ok ($(clang --version | head -n1))"
else
  echo "  clang: missing"
fi

# bpftool
if command -v bpftool >/dev/null 2>&1; then
  echo "  bpftool: ok ($(bpftool version 2>/dev/null | head -n1 || echo present))"
else
  echo "  bpftool: missing"
fi

echo "==> Python venv ($VENV_DIR)"
if [ ! -x "$VENV_DIR/bin/python" ]; then
  python3 -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/pip" install --upgrade pip >/dev/null
"$VENV_DIR/bin/pip" install -r demo/security_monitor/requirements.txt -r demo/security_monitor/requirements-ui-test.txt

echo "==> Build OS helpers"
make -C demo/security_monitor/app/governance/os_layer

has_libbpf=0
if [ -f /usr/include/bpf/libbpf.h ] || pkg-config --exists libbpf 2>/dev/null; then
  has_libbpf=1
fi

if command -v clang >/dev/null 2>&1 && [ "$has_libbpf" = "1" ]; then
  echo "==> Build eBPF loader"
  make -C demo/security_monitor/app/governance/os_layer/ebpf
else
  echo "==> Skipping eBPF loader build (clang or libbpf headers missing)"
fi

echo "==> Build Governance Console"
(
  cd demo/security_monitor/app/dashboard_v2
  npm ci
  npm run build
)

echo "==> Smoke check"
for helper in landlock_enforcer seccomp_filter sensor broker_connect; do
  if [ ! -x "demo/security_monitor/app/governance/os_layer/$helper" ]; then
    echo "ERROR: missing OS helper $helper" >&2
    exit 1
  fi
done
echo "  OS helpers: ok"

if [ ! -f demo/security_monitor/app/dashboard_v2/dist/index.html ]; then
  echo "ERROR: missing console build dist/index.html" >&2
  exit 1
fi
echo "  Console dist: ok"

timeout 60 "$VENV_DIR/bin/python" -m pytest -q \
  demo/security_monitor/tests/test_policy_sim.py \
  demo/security_monitor/tests/test_rate_limit.py

echo ""
echo "==> Root steps still needed (not run by this script):"
missing_apt=()
command -v gcc >/dev/null 2>&1 || missing_apt+=(gcc)
[ -f /usr/include/seccomp.h ] || missing_apt+=(libseccomp-dev)
command -v clang >/dev/null 2>&1 || missing_apt+=(clang)
command -v bpftool >/dev/null 2>&1 || missing_apt+=(linux-tools-common)
[ "$has_libbpf" = "1" ] || missing_apt+=(libbpf-dev)

if [ "${#missing_apt[@]}" -gt 0 ]; then
  echo "  1. Install missing system packages (needed to build C/eBPF OS helpers):"
  echo "     sudo apt-get update && sudo apt-get install -y ${missing_apt[*]}"
else
  echo "  1. System packages: none missing."
fi

echo "  2. Grant BPF capabilities to the eBPF sensor (allows eBPF telemetry without running tests as root):"
echo "     sudo setcap cap_bpf,cap_perfmon+ep $REPO_ROOT/demo/security_monitor/app/governance/os_layer/ebpf/ebpf_sensor"
