# Shared toolchain and cross-execution helper for Sapphire test scripts.
# Supports running both native AArch64 tests (directly on aarch64 hosts or via
# aarch64-linux-gnu-* + qemu-aarch64 on x86_64 hosts) and native x86-64 tests.

HOST_ARCH="$(uname -m)"

_ky_probe_clang() {
    local tmp_o
    tmp_o="$(mktemp "${TMPDIR:-/tmp}/ky_clang_probe.XXXXXX")"
    if clang -x c -c /dev/null -o "$tmp_o" 2>/dev/null; then
        CLANG="clang"
        CLANG_FLAGS=""
    else
        CLANG="clang --no-default-config"
        CLANG_FLAGS="--no-default-config"
    fi
    rm -f "$tmp_o"
}
_ky_probe_clang

A64_CAN_RUN=0
A64_SYSROOT=""
A64_QEMU=""

if [ "$HOST_ARCH" = "aarch64" ]; then
    A64_CC="gcc"
    A64_CLANG="$CLANG"
    A64_AS="as"
    A64_OBJCOPY="objcopy"
    A64_CAN_RUN=1
else
    A64_CC="$(command -v aarch64-linux-gnu-gcc || true)"
    A64_AS="$(command -v aarch64-linux-gnu-as || true)"
    A64_OBJCOPY="$(command -v aarch64-linux-gnu-objcopy || command -v llvm-objcopy || command -v objcopy || true)"
    A64_QEMU="$(command -v qemu-aarch64 || command -v qemu-aarch64-static || true)"

    if [ -n "$A64_CC" ]; then
        _sr="$("$A64_CC" -print-sysroot 2>/dev/null || true)"
        if [ -n "$_sr" ] && [ -d "$_sr" ]; then
            A64_SYSROOT="$_sr"
        elif [ -d /usr/aarch64-linux-gnu/lib ]; then
            A64_SYSROOT="/usr/aarch64-linux-gnu"
        fi
    fi

    if [ -n "$A64_SYSROOT" ] && command -v clang >/dev/null 2>&1; then
        A64_CLANG="$CLANG --target=aarch64-linux-gnu --sysroot=$A64_SYSROOT"
    elif command -v clang >/dev/null 2>&1; then
        A64_CLANG="$CLANG --target=aarch64-linux-gnu"
    else
        A64_CLANG=""
    fi

    if [ -n "$A64_CC" ] && [ -n "$A64_QEMU" ] && [ -n "$A64_SYSROOT" ]; then
        A64_CAN_RUN=1
    fi
fi

run_a64() {
    if [ "$HOST_ARCH" = "aarch64" ]; then
        "$@"
    elif [ -n "$A64_QEMU" ] && [ -n "$A64_SYSROOT" ]; then
        "$A64_QEMU" -L "$A64_SYSROOT" "$@"
    elif [ -n "$A64_QEMU" ]; then
        "$A64_QEMU" "$@"
    else
        "$@"
    fi
}

X64_CAN_RUN=0
X64_QEMU=""

if [ "$HOST_ARCH" = "x86_64" ]; then
    X64_CAN_RUN=1
else
    X64_QEMU="$(command -v qemu-x86_64 || command -v qemu-x86_64-static || ([ -x /usr/local/bin/qemu-x86_64 ] && echo /usr/local/bin/qemu-x86_64) || true)"
    if [ -n "$X64_QEMU" ]; then
        X64_CAN_RUN=1
    fi
fi

run_x64() {
    if [ "$HOST_ARCH" = "x86_64" ]; then
        "$@"
    elif [ -n "$X64_QEMU" ]; then
        "$X64_QEMU" "$@"
    else
        "$@"
    fi
}

# Lazy WSL2 Windows interop detector (called by Win32/PE suites).
# Sets WIN64_X64_CAN_RUN (1 on x86_64 or Windows 11 ARM64 Prism) and
# WIN64_A64_CAN_RUN (1 on ARM64 Windows WSL2), plus WIN64_TEMP_UNIX.
WIN64_X64_CAN_RUN=0
WIN64_A64_CAN_RUN=0
WIN64_TEMP_UNIX=""

win64_detect() {
    WIN64_X64_CAN_RUN=0
    WIN64_A64_CAN_RUN=0
    WIN64_TEMP_UNIX=""
    if [ -r /proc/version ] && grep -qi microsoft /proc/version 2>/dev/null; then
        if [ -e /proc/sys/fs/binfmt_misc/WSLInterop ] || [ -e /proc/sys/fs/binfmt_misc/WSLInterop-late ]; then
            if command -v wslpath >/dev/null 2>&1 && command -v cmd.exe >/dev/null 2>&1; then
                local wtmp
                wtmp="$(cmd.exe /c 'echo %TEMP%' 2>/dev/null | tr -d '\r\n' || true)"
                if [ -n "$wtmp" ]; then
                    WIN64_TEMP_UNIX="$(wslpath -u "$wtmp" 2>/dev/null || true)"
                fi
                if [ -z "$WIN64_TEMP_UNIX" ] || [ ! -d "$WIN64_TEMP_UNIX" ]; then
                    if [ -d /mnt/c/Users/Public ]; then
                        WIN64_TEMP_UNIX="/mnt/c/Users/Public"
                    fi
                fi
                if [ -n "$WIN64_TEMP_UNIX" ] && [ -d "$WIN64_TEMP_UNIX" ]; then
                    WIN64_X64_CAN_RUN=1
                    if [ "$HOST_ARCH" = "aarch64" ]; then
                        WIN64_A64_CAN_RUN=1
                    fi
                fi
            fi
        fi
    fi
}

win64_mktemp_dir() {
    local pfx="${1:-sapphire_win}"
    local base="${WIN64_TEMP_UNIX:-/tmp/opencode}"
    mktemp -d "${base}/${pfx}.XXXXXX"
}
