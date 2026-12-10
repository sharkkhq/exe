#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/tests/test_common.sh"

KY="${SAPPHIRE:-$ROOT/sapphire}"

TMP="$(mktemp -d /tmp/opencode/test_std_exe_sig0.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

echo "=== 1. Zero-Byte-on-Import Verification (exe/abi/exe.asm, exe/exe.asm, exe/signer.asm) ==="
cat > "$TMP/imp_abi.asm" <<'EOF'
import "exe/abi/exe.asm" as exe
EOF
for tgt in sysv_x64 aapcs64 win64_x64 win64_a64 darwin_x64 darwin_a64; do
	"$KY" build --target "$tgt" "$TMP/imp_abi.asm" -o "$TMP/z_abi_${tgt}.bin"
	test "$(wc -c < "$TMP/z_abi_${tgt}.bin")" -eq 0
done

cat > "$TMP/imp_sig0.asm" <<'EOF'
import "exe/abi/exe.asm" as exe
import "exe/exe.asm" as exefmt
import "exe/signer.asm" as gsign
EOF
for tgt in sysv_x64 aapcs64; do
	"$KY" build --target "$tgt" "$TMP/imp_sig0.asm" -o "$TMP/z_sig0_${tgt}.bin"
	test "$(wc -c < "$TMP/z_sig0_${tgt}.bin")" -eq 0
done
echo "PASS: exe/abi/exe.asm (6 targets), exe/exe.asm, and exe/signer.asm (sysv_x64/aapcs64) emit 0 bytes on import."

echo "=== 2. Contracts, --no-simd, --pin-safe, Pinned r15/x28 & Formatting Gates (sysv_x64 & aapcs64) ==="
cat > "$TMP/chk_pin.asm" <<'EOF'
pin rt @ sysv_x64:r15, aapcs64:x28
import "std/hash/crc32c.asm" as crc
import "std/crypto/blake3.asm" as blake3
import "std/crypto/fe25519.asm" as fe
import "std/crypto/sha512.asm" as s512
import "std/crypto/ed25519.asm" as ed
import "exe/exe.asm" as exefmt
import "exe/signer.asm" as gsign
org 0x400000
emit crc.rodata
emit s512.rodata
emit ed.rodata
emit crc.text
emit blake3.text
emit fe.text
emit s512.text
emit ed.text
emit exefmt.text
emit exefmt.text_dep0
emit exefmt.text_sig0
emit gsign.text
EOF
OUT_PIN=$("$KY" check --no-simd --target sysv_x64,aapcs64 --contracts "$TMP/chk_pin.asm" 2>&1)
if printf '%s\n' "$OUT_PIN" | grep -qE '^\[(VIOLATED|UNPROVEN)'; then
	printf '%s\n' "$OUT_PIN"
	echo "FAIL: contracts under pin rt had VIOLATED or UNPROVEN"
	exit 1
fi
OK_PIN=$(printf '%s\n' "$OUT_PIN" | grep -c 'proven, 0 violated, 0 unproven, 0 findings' || true)
if [ "$OK_PIN" -ne 2 ]; then
	printf '%s\n' "$OUT_PIN"
	echo "FAIL: expected 0 violated/unproven/findings under pin rt on both sysv_x64 & aapcs64"
	exit 1
fi

tail -n +2 "$TMP/chk_pin.asm" > "$TMP/chk_pinsafe.asm"
OUT_PS=$("$KY" check --no-simd --pin-safe --target sysv_x64,aapcs64 --contracts "$TMP/chk_pinsafe.asm" 2>&1)
OK_PS=$(printf '%s\n' "$OUT_PS" | grep -c 'proven, 0 violated, 0 unproven, 0 findings' || true)
if [ "$OK_PS" -ne 2 ]; then
	printf '%s\n' "$OUT_PS"
	echo "FAIL: expected 0 violated/unproven/findings under --pin-safe on both sysv_x64 & aapcs64"
	exit 1
fi

OUT_LINT=$("$KY" check --no-simd --lint --fmt --pin-safe --target sysv_x64,aapcs64 "$ROOT/signer.asm" 2>&1)
OK_LINT=$(printf '%s\n' "$OUT_LINT" | grep -c '0 violated, 0 unproven, 0 findings' || true)
if [ "$OK_LINT" -ne 2 ]; then
	printf '%s\n' "$OUT_LINT"
	echo "FAIL: exe/signer.asm failed --lint --fmt --pin-safe"
	exit 1
fi

for f in "$ROOT/abi/exe.asm" "$ROOT/exe.asm"; do
	OUT_FMT=$("$KY" check --fmt --pin-safe --no-lint --target sysv_x64,aapcs64 "$f" 2>&1)
	OK_FMT=$(printf '%s\n' "$OUT_FMT" | grep -c '0 violated, 0 unproven, 0 findings' || true)
	if [ "$OK_FMT" -ne 2 ]; then
		printf '%s\n' "$OUT_FMT"
		echo "FAIL: $f failed --fmt --pin-safe"
		exit 1
	fi
done

# Static aapcs64 disassembly audit (guards against x0 alias self-clobber bugs)
"$KY" build --target aapcs64 "$TMP/chk_pinsafe.asm" -o "$TMP/sig0_a64.bin"
"$KY" disasm --target aarch64 --org 0x400000 "$TMP/sig0_a64.bin" > "$TMP/sig0_a64.dis"
if grep -qE '\b(cmp\s+[xw]0,\s*[xw]0|add\s+x0,\s*x0,\s*x0|sub\s+x0,\s*x0,\s*x0)\b' "$TMP/sig0_a64.dis"; then
	grep -nE '\b(cmp\s+[xw]0,\s*[xw]0|add\s+x0,\s*x0,\s*x0|sub\s+x0,\s*x0,\s*x0)\b' "$TMP/sig0_a64.dis"
	echo "FAIL: aapcs64 disassembly contains x0 self-clobber instruction!"
	exit 1
fi
echo "PASS: All contracts PROVEN (0 violated, 0 unproven, 0 findings) under --no-simd, --pin-safe, pin r15/x28, --fmt, and aapcs64 disassembly audit."

echo "=== 3. Build Dual-Arch W^X ELF64 SIG0/DEP0 Runtime Test Harness (sysv_x64 & aapcs64) ==="
cat > "$TMP/exe_sig0_cli.asm" <<'EOF'
import "std/elf64_exe.asm" as elf_exe
import "std/abi/linux.asm" as sys
import "exe/abi/exe.asm" as exe
import "std/hash/crc32c.asm" as crc
import "std/crypto/blake3.asm" as blake3
import "std/crypto/fe25519.asm" as fe
import "std/crypto/sha512.asm" as s512
import "std/crypto/ed25519.asm" as ed
import "exe/exe.asm" as exefmt
import "exe/signer.asm" as gsign

org 0x400000

emit elf_exe.wx(entry=_start, text_end=text_end, mem_end=mem_end)

emit crc.rodata
emit s512.rodata
emit ed.rodata
emit crc.text
emit blake3.text
emit fe.text
emit s512.text
emit ed.text
emit exefmt.text
emit exefmt.text_dep0
emit exefmt.text_sig0
emit gsign.text

contract sys_exit_group
	inputs    abi.arg0
	outputs   none
	clobbers  abi.syscall_clobbers, flags
	stack_max 0
	noreturn
end

contract read_file
	inputs    abi.arg0, abi.arg1, abi.arg2
	outputs   abi.ret0
	clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
	stack_max 64
	stack_net 0
end

contract write_file
	inputs    abi.arg0, abi.arg1, abi.arg2
	outputs   abi.ret0
	clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
	stack_max 64
	stack_net 0
end

contract parse_hex32
	inputs    abi.arg0, abi.arg1
	outputs   abi.ret0
	clobbers  abi.volatile_gp, flags
	stack_max 0
	stack_net 0
end

sys_exit_group:
	do
		sys_trap sys.SYS_EXIT_GROUP
	end

// read_file(arg0=path_cstr, arg1=buf, arg2=cap) -> ret0=bytes_read_or_neg
read_file:
	do
		let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
		let r0 @ abi.ret0
		let buf_s @ abi.s0, cap_s @ abi.s1, fd_s @ abi.s2, tot_s @ abi.s3

		frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
			buf_s = a1
			cap_s = a2
			a1 = a0
			movi @a0, sys.AT_FDCWD
			a2 = sys.O_RDONLY
			if_arch x86
				xor r10d, r10d
			elseif_arch aarch64
				mov @a3, 0
			end
			sys_trap sys.SYS_OPENAT
			if r0 <s 0 then
				goto .rf_done
			end
			fd_s = r0
			tot_s = 0
			while tot_s <u cap_s do
				a0 = fd_s
				a1 = buf_s
				a1 += tot_s
				a2 = cap_s
				a2 -= tot_s
				sys_trap sys.SYS_READ
				if r0 <=s 0 then
					break
				end
				tot_s += r0
			end
			a0 = fd_s
			sys_trap sys.SYS_CLOSE
			r0 = tot_s
			.rf_done:
		end
		ret
	end

// write_file(arg0=path_cstr, arg1=buf, arg2=len) -> ret0=0_or_neg
write_file:
	do
		let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
		let r0 @ abi.ret0
		let buf_s @ abi.s0, len_s @ abi.s1, fd_s @ abi.s2, off_s @ abi.s3

		frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
			buf_s = a1
			len_s = a2
			a1 = a0
			movi @a0, sys.AT_FDCWD
			movi @a2, sys.O_WRONLY | sys.O_CREAT | sys.O_TRUNC
			if_arch x86
				mov r10d, 0x1a4
			elseif_arch aarch64
				mov @a3, 0x1a4
			end
			sys_trap sys.SYS_OPENAT
			if r0 <s 0 then
				goto .wf_done
			end
			fd_s = r0
			off_s = 0
			while off_s <u len_s do
				a0 = fd_s
				a1 = buf_s
				a1 += off_s
				a2 = len_s
				a2 -= off_s
				sys_trap sys.SYS_WRITE
				if r0 <=s 0 then
					a0 = fd_s
					sys_trap sys.SYS_CLOSE
					movi @r0, -1
					goto .wf_done
				end
				off_s += r0
			end
			a0 = fd_s
			sys_trap sys.SYS_CLOSE
			r0 = 0
			.wf_done:
		end
		ret
	end

// parse_hex32(arg0=hex64_cstr, arg1=out32) -> ret0=0_ok_or_1_err
parse_hex32:
	do
		let src @ abi.arg0, dst @ abi.arg1, idx @ abi.arg2, hi @ abi.arg3, lo @ abi.arg4
		let r0 @ abi.ret0, t0 @ abi.t0
		idx = 0
		while idx <u 32 do
			t0 = idx
			t0 <<= 1
			hi = mem8[src + t0]
			if hi >=u '0' then
				if hi <=u '9' then
					hi -= '0'
					goto .ph_hi_ok
				end
			end
			if hi >=u 'a' then
				if hi <=u 'f' then
					hi -= 'a'
					hi += 10
					goto .ph_hi_ok
				end
			end
			if hi >=u 'A' then
				if hi <=u 'F' then
					hi -= 'A'
					hi += 10
					goto .ph_hi_ok
				end
			end
			r0 = 1
			ret
			.ph_hi_ok:
			t0 += 1
			lo = mem8[src + t0]
			if lo >=u '0' then
				if lo <=u '9' then
					lo -= '0'
					goto .ph_lo_ok
				end
			end
			if lo >=u 'a' then
				if lo <=u 'f' then
					lo -= 'a'
					lo += 10
					goto .ph_lo_ok
				end
			end
			if lo >=u 'A' then
				if lo <=u 'F' then
					lo -= 'A'
					lo += 10
					goto .ph_lo_ok
				end
			end
			r0 = 1
			ret
			.ph_lo_ok:
			hi <<= 4
			hi |= lo
			mem8[dst + idx] = hi
			idx += 1
		end
		r0 = 0
		ret
	end

// Subcommands (argv[1] first char):
//   'p' <seed_hex64> <out_pub32>
//   'd' <in_exe> <out_digest32>
//   's' <in_exe> <out_exe> <seed_hex64> <trust_digit>         (sign out-of-place)
//   'i' <in_exe> <out_exe> <seed_hex64> <trust_digit>         (sign in-place: out_buf == in_buf)
//   'v' <in_exe> <pub_hex64> <req_trust_digit>                (exit = trust_tier on ok, 100-err on err)
//   'e' <in_exe>                                              (validate + validate_dep0 on EXE1)
//   'r' <raw_dep0>                                            (validate_dep0 directly on raw buffer)
_start:
	do
		let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
		let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
		let sp_s @ abi.s0, cmd_s @ abi.s1, inlen_s @ abi.s2, exp_sz @ abi.s3, tier_s @ abi.s4

		if_arch x86
			mov @sp_s, rsp
		elseif_arch aarch64
			mov @sp_s, sp
		end

		frame locals(key32: u8[32], out32: u8[32], info: exefmt.ExeInfo), align 16
			t0 = mem64[sp_s]
			if t0 <u 3 then
				a0 = 99
				invoke sys_exit_group
			end
			a0 = mem64[sp_s + 16]
			cmd_s = mem8[a0]

			// 'p': pubkey <seed_hex64> <out_pub32>
			if cmd_s == 'p' then
				a0 = mem64[sp_s + 24]
				addr_stack @a1, frame.key32
				invoke parse_hex32
				if r0 ~= 0 then
					a0 = 97
					invoke sys_exit_group
				end
				addr_stack @a0, frame.out32
				addr_stack @a1, frame.key32
				invoke ed.pubkey
				a0 = mem64[sp_s + 32]
				addr_stack @a1, frame.out32
				a2 = 32
				invoke write_file
				if r0 ~= 0 then
					a0 = 96
					invoke sys_exit_group
				end
				a0 = 0
				invoke sys_exit_group
			end

			// 'd': digest <in_exe> <out_digest32>
			if cmd_s == 'd' then
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_in
				movi @a2, 262144
				invoke read_file
				if r0 <s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				inlen_s = r0
				addr.near @a0, rw_in
				a1 = inlen_s
				addr_stack @a2, frame.out32
				invoke exefmt.compute_sig0_digest
				if r0 ~= 0 then
					t0 = 100
					t0 -= r0
					a0 = t0
					invoke sys_exit_group
				end
				a0 = mem64[sp_s + 32]
				addr_stack @a1, frame.out32
				a2 = 32
				invoke write_file
				a0 = 0
				invoke sys_exit_group
			end

			// 's' / 'i': sign <in_exe> <out_exe> <seed_hex64> <trust_digit>
			if cmd_s == 's' then
				goto .do_sign
			end
			if cmd_s == 'i' then
				.do_sign:
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_in
				movi @a2, 262144
				invoke read_file
				if r0 <s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				inlen_s = r0

				a0 = mem64[sp_s + 40]
				addr_stack @a1, frame.key32
				invoke parse_hex32
				if r0 ~= 0 then
					a0 = 97
					invoke sys_exit_group
				end

				a0 = mem64[sp_s + 48]
				tier_s = mem8[a0]
				tier_s -= '0'

				// Query exact sign_size first
				addr.near @a0, rw_in
				a1 = inlen_s
				invoke gsign.sign_size
				if r1 ~= 0 then
					t0 = 100
					t0 -= r1
					a0 = t0
					invoke sys_exit_group
				end
				exp_sz = r0

				addr.near @a0, rw_in
				a1 = inlen_s
				if cmd_s == 'i' then
					addr.near @a2, rw_in
				else
					addr.near @a2, rw_out
				end
				movi @a3, 262144
				addr_stack @a4, frame.key32
				a5 = tier_s
				invoke gsign.sign
				if r1 ~= 0 then
					t0 = 100
					t0 -= r1
					a0 = t0
					invoke sys_exit_group
				end
				if r0 ~= exp_sz then
					a0 = 95
					invoke sys_exit_group
				end

				a0 = mem64[sp_s + 32]
				if cmd_s == 'i' then
					addr.near @a1, rw_in
				else
					addr.near @a1, rw_out
				end
				a2 = exp_sz
				invoke write_file
				if r0 ~= 0 then
					a0 = 96
					invoke sys_exit_group
				end
				a0 = 0
				invoke sys_exit_group
			end

			// 'v': verify <in_exe> <pub_hex64> <req_trust_digit>
			if cmd_s == 'v' then
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_in
				movi @a2, 262144
				invoke read_file
				if r0 <s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				inlen_s = r0

				a0 = mem64[sp_s + 32]
				addr_stack @a1, frame.key32
				invoke parse_hex32
				if r0 ~= 0 then
					a0 = 97
					invoke sys_exit_group
				end

				a0 = mem64[sp_s + 40]
				tier_s = mem8[a0]
				tier_s -= '0'

				addr.near @a0, rw_in
				a1 = inlen_s
				addr_stack @a2, frame.key32
				a3 = tier_s
				invoke exefmt.verify_sig0
				if r0 == 0 then
					a0 = r1
					invoke sys_exit_group
				end
				// On failure, trust_tier (r1) MUST be 0 (fail-closed!)
				if r1 ~= 0 then
					a0 = 94
					invoke sys_exit_group
				end
				t0 = 100
				t0 -= r0
				a0 = t0
				invoke sys_exit_group
			end

			// 'e': validate EXE1 + embedded DEP0
			if cmd_s == 'e' then
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_in
				movi @a2, 262144
				invoke read_file
				if r0 <s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				inlen_s = r0

				addr.near @a0, rw_in
				a1 = inlen_s
				a2 = 0
				addr_stack @a3, frame.info
				invoke exefmt.validate
				if r0 ~= 0 then
					t0 = 100
					t0 -= r0
					a0 = t0
					invoke sys_exit_group
				end
				addr_stack @t1, frame.info
				a2:32 = mem32[t1 + exefmt.ExeInfo.dep0_off]
				a3:32 = mem32[t1 + exefmt.ExeInfo.dep0_size]
				addr.near @a0, rw_in
				a1 = inlen_s
				invoke exefmt.validate_dep0
				if r0 == 0 then
					a0 = 0
					invoke sys_exit_group
				end
				t0 = 100
				t0 -= r0
				a0 = t0
				invoke sys_exit_group
			end

			// 'r': validate_dep0 directly on raw DEP0 buffer
			if cmd_s == 'r' then
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_in
				movi @a2, 262144
				invoke read_file
				if r0 <s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				inlen_s = r0

				addr.near @a0, rw_in
				a1 = inlen_s
				a2 = 0
				a3 = inlen_s
				invoke exefmt.validate_dep0
				if r0 == 0 then
					a0 = 0
					invoke sys_exit_group
				end
				t0 = 100
				t0 -= r0
				a0 = t0
				invoke sys_exit_group
			end

			a0 = 93
			invoke sys_exit_group
		end
	end

align 0x1000
text_end:
rw_in   = text_end
rw_out  = rw_in + 262144
mem_end = rw_out + 262144
EOF

"$KY" build --target sysv_x64 "$TMP/exe_sig0_cli.asm" -o "$TMP/sig0_x64"
"$KY" build --target aapcs64  "$TMP/exe_sig0_cli.asm" -o "$TMP/sig0_a64"
chmod +x "$TMP/sig0_x64" "$TMP/sig0_a64"
echo "PASS: Built dual-arch W^X ELF64 SIG0/DEP0 harnesses (sysv_x64 & aapcs64)."

echo "=== 4. Dual-Arch End-to-End SIG0 Signing, Verification, Tamper Rejection & DEP0 Tests ==="
run_sig0_suite() {
	local runner_cmd="$1"
	local label="$2"
	local out_dir="$3"
	mkdir -p "$out_dir"
	python3 - "$runner_cmd" "$out_dir" "$label" <<'PYEOF'
import os, shlex, struct, subprocess, sys

runner = shlex.split(sys.argv[1])
out_dir = sys.argv[2]
label = sys.argv[3]

def run_cli(*args):
    r = subprocess.run(runner + list(args))
    return r.returncode

def crc32c(data):
    c = 0xffffffff
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ (0x82f63b78 if (c & 1) else 0)
    return c ^ 0xffffffff

def fix_crc(buf):
    scnt, ecnt = buf[7], buf[8]
    mend = 64 + scnt * 32 + ecnt * 16
    buf[60:64] = b"\x00\x00\x00\x00"
    struct.pack_into("<I", buf, 60, crc32c(buf[:mend]))

def align8(n):
    return (n + 7) & ~7

# Independent pure-Python BLAKE3-256 reference (RFC/official spec) & RFC 8032 Ed25519 verifier
# Guards against self-consistent domain-string or wire-format bugs between signer & verifier!
_B3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
_B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

def _rotr32(x, n):
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF

def _b3_g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 7)

def _b3_compress(cv, block, ctr, blen, flags):
    m = list(struct.unpack("<16I", block))
    s = list(cv) + _B3_IV[:4] + [ctr & 0xFFFFFFFF, (ctr >> 32) & 0xFFFFFFFF, blen, flags]
    for r in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1]); _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5]); _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9]); _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13]); _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s

def ref_blake3(data):
    data = bytes(data)
    stack = []
    pos = 0
    chunk_ctr = 0
    while True:
        chunk = data[pos:pos + 1024]
        pos += len(chunk)
        is_last = (pos >= len(data))
        cv = list(_B3_IV)
        if len(chunk) == 0:
            blk = bytes(64)
            if is_last and not stack:
                out = _b3_compress(cv, blk, chunk_ctr, 0, 1 | 2 | 8)
                return struct.pack("<8I", *out[:8])
            out = _b3_compress(cv, blk, chunk_ctr, 0, 1 | 2)
            cv = out[:8]
        else:
            bpos = 0
            while bpos < len(chunk):
                b = chunk[bpos:bpos + 64]
                fl = (1 if bpos == 0 else 0) | (2 if bpos + 64 >= len(chunk) else 0)
                blk = b + bytes(64 - len(b))
                if is_last and not stack and (fl & 2):
                    out = _b3_compress(cv, blk, chunk_ctr, len(b), fl | 8)
                    return struct.pack("<8I", *out[:8])
                out = _b3_compress(cv, blk, chunk_ctr, len(b), fl)
                cv = out[:8]
                bpos += 64
        if is_last:
            while len(stack) > 1:
                left = stack.pop()
                cv = _b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4)[:8]
            left = stack.pop()
            out = _b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4 | 8)
            return struct.pack("<8I", *out[:8])
        total_chunks = chunk_ctr + 1
        while (total_chunks & 1) == 0:
            left = stack.pop()
            cv = _b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4)[:8]
            total_chunks >>= 1
        stack.append(cv)
        chunk_ctr += 1

def ref_ed25519_verify_openssl(pub32, msg, sig64, workdir):
    # Wrap raw 32B Ed25519 pubkey in SubjectPublicKeyInfo DER (12B prefix + 32B pubkey)
    spki = bytes.fromhex("302a300506032b6570032100") + pub32
    pub_p = os.path.join(workdir, "_ossl_pub.der")
    msg_p = os.path.join(workdir, "_ossl_msg.bin")
    sig_p = os.path.join(workdir, "_ossl_sig.bin")
    open(pub_p, "wb").write(spki)
    open(msg_p, "wb").write(msg)
    open(sig_p, "wb").write(sig64)
    r = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", pub_p,
         "-rawin", "-in", msg_p, "-sigfile", sig_p],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    return r.returncode == 0

def build_dep0(inputs, defines=None, capsule=None, version=1, arch=1, flags=0):
    defines = defines or []
    strings = bytearray()
    def add_str(s):
        b = s.encode("utf-8") if isinstance(s, str) else s
        off = len(strings)
        strings.extend(b)
        return off, len(b)

    in_recs = []
    for path, kind, iflags in inputs:
        poff, plen = add_str(path)
        in_recs.append((poff, plen, kind, iflags))

    def_recs = []
    for name, has_val, val in defines:
        noff, nlen = add_str(name)
        def_recs.append((noff, nlen, has_val, val))

    off = 272  # Dep0Header.SIZE
    inputs_off = off if in_recs else 0
    off += len(in_recs) * 48
    off = align8(off)
    defines_off = off if def_recs else 0
    off += len(def_recs) * 16
    strings_off = off if strings else 0
    off += len(strings)
    off = align8(off)
    cap_off = 0
    cap_len = 0
    if capsule is not None:
        flags |= (1 << 5)  # DEP0_F_HAS_SRC_CAPSULE
        cap_off = off
        cap_len = len(capsule)
        off += cap_len

    buf = bytearray(off)
    # Dep0Header (272 bytes)
    struct.pack_into("<HBBI", buf, 0x00, version, arch, 1, flags)
    struct.pack_into("<HHHH", buf, 0x08, 0, 9, 0, 0)  # sapphire_ver
    struct.pack_into("<HHHH", buf, 0x10, 0, 1, 0, 0)  # hydro_ver
    buf[0x18:0x18+7] = b"cbe347b"
    struct.pack_into("<QIIQ", buf, 0x78, 0x400000, 65536, 1, 0)
    struct.pack_into("<IIIIIIII", buf, 0xF0,
        len(in_recs), len(def_recs),
        inputs_off, defines_off,
        strings_off, len(strings),
        cap_off, cap_len)

    for idx, (poff, plen, kind, iflags) in enumerate(in_recs):
        eoff = inputs_off + idx * 48
        struct.pack_into("<IHBB", buf, eoff, poff, plen, kind, iflags)
        struct.pack_into("<HHHH", buf, eoff + 8, 1, 0, 0, 0)
        buf[eoff + 16:eoff + 48] = bytes([(idx + i) & 0xff for i in range(32)])

    for idx, (noff, nlen, has_val, val) in enumerate(def_recs):
        eoff = defines_off + idx * 16
        struct.pack_into("<IHHq", buf, eoff, noff, nlen, has_val, val)

    if strings:
        buf[strings_off:strings_off + len(strings)] = strings
    if capsule is not None:
        buf[cap_off:cap_off + cap_len] = capsule
    return buf

def build_exe_with_exts(ext_items, rx_payload=None, ro_payload=None):
    # ext_items: list of (tag, flags, payload_bytes) sorted ascending by tag
    rx_bytes = rx_payload if rx_payload is not None else bytes([0x90] * 128 + [0xc3] + [0] * (4096 - 129))
    ro_bytes = ro_payload if ro_payload is not None else (b"Groudon-EXE1-RODATA\x00" + bytes(4096 - 20))
    segs = [
        (0x0000, 4096, 4096, 4096, 1, 0),  # SEG_RX
        (0x1000, 4096, 8192, 4096, 2, 0),  # SEG_RO
    ]
    seg_end = 12288
    tail = bytearray()
    ext_descs = []
    for tag, eflags, payload in ext_items:
        while (seg_end + len(tail)) & 7:
            tail.append(0)
        fo = seg_end + len(tail)
        tail.extend(payload)
        ext_descs.append((tag, eflags, fo, len(payload)))
    total = seg_end + len(tail)
    buf = bytearray(total)
    struct.pack_into("<I", buf, 0, 0x31455845)  # "EXE1"
    buf[4], buf[5], buf[6], buf[7], buf[8] = 1, 2, 12, len(segs), len(ext_descs)
    struct.pack_into("<II", buf, 12, 2, 0x00010000)  # EXE_F_PIC, ABI v1.0
    struct.pack_into("<QQQQ", buf, 24, 0, 0, 8192, total)
    off = 64
    for va, msz, fo, fsz, sk, sf in segs:
        struct.pack_into("<QQQIBBH", buf, off, va, msz, fo, fsz, sk, sf, 0)
        off += 32
    for tag, ef, efo, esz in ext_descs:
        struct.pack_into("<IIII", buf, off, tag, ef, efo, esz)
        off += 16
    buf[4096:8192] = rx_bytes
    buf[8192:12288] = ro_bytes
    buf[seg_end:seg_end + len(tail)] = tail
    fix_crc(buf)
    return buf, ext_descs

TAG_ISA0 = 0x30415349
TAG_DBG0 = 0x30474244
TAG_SIG0 = 0x30474953
TAG_DEP0 = 0x30504544

# 1. Build valid EXE1 with ISA0, DBG0 (distinctive build_id), and DEP0 (sorted inputs + define + GRD1 capsule)
isa0_payload = struct.pack("<QQ", 0x1, 0x3)
build_id = bytes(range(0xA0, 0xC0))
dbg0_name = b"test_prog.defogger"
dbg0_payload = build_id + struct.pack("<HHI", len(dbg0_name), 1, 0) + dbg0_name
capsule_blob = struct.pack("<IIII", 0x31445247, 1, 12, 8) + b"CAPSDATA"
dep0_payload = build_dep0(
    inputs=[
        ("app/main.asm", 3, 1),
        ("exe/abi/exe.asm", 1, 1),
        ("exe/exe.asm", 1, 1),
    ],
    defines=[("BUILD_MODE", 1, 42)],
    capsule=capsule_blob,
    flags=0x0F,
)

unsigned_buf, orig_exts = build_exe_with_exts([
    (TAG_ISA0, 0, isa0_payload),
    (TAG_DBG0, 0, dbg0_payload),
    (TAG_DEP0, 0, dep0_payload),
])
unsigned_path = os.path.join(out_dir, "unsigned.exe")
open(unsigned_path, "wb").write(unsigned_buf)

# Verify embedded DEP0 passes on unsigned EXE1
assert run_cli("e", unsigned_path) == 0, f"[{label}] valid embedded DEP0 failed"

# Compute unsigned canonical digest
dig_unsigned_path = os.path.join(out_dir, "dig_unsigned.bin")
assert run_cli("d", unsigned_path, dig_unsigned_path) == 0
dig_unsigned = open(dig_unsigned_path, "rb").read()
assert len(dig_unsigned) == 32

# Derive two distinct RFC 8032 Ed25519 keypairs
seed_vendor = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
seed_local  = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
pub_vendor_path = os.path.join(out_dir, "pub_vendor.bin")
pub_local_path  = os.path.join(out_dir, "pub_local.bin")
assert run_cli("p", seed_vendor, pub_vendor_path) == 0
assert run_cli("p", seed_local,  pub_local_path)  == 0
pub_vendor_hex = open(pub_vendor_path, "rb").read().hex()
pub_local_hex  = open(pub_local_path,  "rb").read().hex()
# RFC 8032 test vector #1 & #2 pubkey sanity check!
assert pub_vendor_hex == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
assert pub_local_hex  == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"

# 2. Sign with SIG0_TRUST_VENDOR (1) and SIG0_TRUST_LOCAL_REBUILD (2)
vendor_path = os.path.join(out_dir, "signed_vendor.exe")
local_path  = os.path.join(out_dir, "signed_local.exe")
assert run_cli("s", unsigned_path, vendor_path, seed_vendor, "1") == 0
assert run_cli("s", unsigned_path, local_path,  seed_local,  "2") == 0

vendor_buf = bytearray(open(vendor_path, "rb").read())
local_buf  = bytearray(open(local_path,  "rb").read())

# Verify strict ascending tag order [ISA0, DBG0, SIG0, DEP0], DBG0.build_id preserved verbatim, non-SIG0 file_offs unchanged
scnt, ecnt = vendor_buf[7], vendor_buf[8]
assert scnt == 2 and ecnt == 4
signed_exts = [struct.unpack_from("<IIII", vendor_buf, 64 + scnt * 32 + i * 16) for i in range(ecnt)]
assert [e[0] for e in signed_exts] == [TAG_ISA0, TAG_DBG0, TAG_SIG0, TAG_DEP0]
assert signed_exts[0] == orig_exts[0], "ISA0 descriptor changed by signing!"
assert signed_exts[1] == orig_exts[1], "DBG0 descriptor changed by signing!"
assert signed_exts[3] == orig_exts[2], "DEP0 descriptor changed by signing!"
dbg_off = signed_exts[1][2]
assert bytes(vendor_buf[dbg_off:dbg_off + 32]) == build_id, "DBG0.build_id not preserved verbatim!"
sig0_off, sig0_sz = signed_exts[2][2], signed_exts[2][3]
assert sig0_sz == 136 and (sig0_off & 7) == 0

# Verify canonical digest matches unsigned bit-for-bit!
dig_signed_path = os.path.join(out_dir, "dig_signed.bin")
assert run_cli("d", vendor_path, dig_signed_path) == 0
assert open(dig_signed_path, "rb").read() == dig_unsigned, "signed vs unsigned digest mismatch!"
assert bytes(vendor_buf[sig0_off + 0x28:sig0_off + 0x48]) == dig_unsigned

# Independent oracle check: verify Sig0Payload key_id, canonical BLAKE3 digest, and OpenSSL Ed25519 signature!
sig0_ver, sig0_tier, sig0_alg, sig0_pad = struct.unpack_from("<HHHH", vendor_buf, sig0_off)
assert (sig0_ver, sig0_tier, sig0_alg, sig0_pad) == (1, 1, 1, 0)
sig0_key_id = bytes(vendor_buf[sig0_off + 0x08:sig0_off + 0x28])
sig0_digest = bytes(vendor_buf[sig0_off + 0x28:sig0_off + 0x48])
sig0_sig64  = bytes(vendor_buf[sig0_off + 0x48:sig0_off + 0x88])
pub_vendor_bytes = bytes.fromhex(pub_vendor_hex)
assert sig0_key_id == ref_blake3(pub_vendor_bytes), "key_id != reference BLAKE3(pubkey32)!"

# Independently reconstruct canonical signing envelope from unsigned_buf
norm_hdr = bytearray(unsigned_buf[:64])
norm_hdr[60:64] = b"\x00\x00\x00\x00"
canon_end = max([12288] + [e[2] + e[3] for e in orig_exts if (e[1] & 2) == 0])
struct.pack_into("<Q", norm_hdr, 48, canon_end)
env = bytearray()
env.extend(norm_hdr)
env.extend(unsigned_buf[64:64 + scnt * 32])
for e_tag, e_fl, e_fo, e_sz in orig_exts:
    env.extend(struct.pack("<IIII", e_tag, e_fl, e_fo, e_sz))
    env.extend(unsigned_buf[e_fo:e_fo + e_sz])
env.extend(unsigned_buf[4096:12288])
assert sig0_digest == ref_blake3(env), "content_digest != reference BLAKE3(canonical envelope)!"

sign_msg86 = b"GROUDON-EXE1-SIG0-V1" + struct.pack("<H", 1) + sig0_key_id + sig0_digest
assert len(sign_msg86) == 86
assert ref_ed25519_verify_openssl(pub_vendor_bytes, sign_msg86, sig0_sig64, out_dir), \
    "OpenSSL Ed25519 rejected Sig0Payload signature over 86-byte wire message!"
assert not ref_ed25519_verify_openssl(pub_vendor_bytes, sign_msg86[:-1] + bytes([sign_msg86[-1] ^ 1]), sig0_sig64, out_dir), \
    "OpenSSL Ed25519 accepted mutated message!"

# Verify validate + embedded DEP0 still pass on signed image
assert run_cli("e", vendor_path) == 0

# Verify verify_sig0 succeeds with exact trust tier
assert run_cli("v", vendor_path, pub_vendor_hex, "0") == 1
assert run_cli("v", vendor_path, pub_vendor_hex, "1") == 1
assert run_cli("v", local_path,  pub_local_hex,  "0") == 2
assert run_cli("v", local_path,  pub_local_hex,  "2") == 2

# 3. req_trust mismatch MUST fail closed -> EXE_ERR_ACCESS (-3 -> 103)
assert run_cli("v", vendor_path, pub_vendor_hex, "2") == 103
assert run_cli("v", local_path,  pub_local_hex,  "1") == 103

# 4. Wrong pubkey & unsigned binary MUST fail closed -> EXE_ERR_ACCESS (103)
assert run_cli("v", vendor_path, pub_local_hex,  "0") == 103
assert run_cli("v", unsigned_path, pub_vendor_hex, "0") == 103

# 5. Single-byte tamper mutations (ALL must fail closed!)
def check_tamper(base, fn, exp_rc, mlabel):
    b = bytearray(base)
    fn(b)
    p = os.path.join(out_dir, f"tamper_{mlabel}.exe")
    open(p, "wb").write(b)
    rc = run_cli("v", p, pub_vendor_hex, "0")
    assert rc == exp_rc, f"FAIL [{label}] tamper {mlabel}: got rc={rc}, exp={exp_rc}"

# (a1) Flip 1 byte in ExeHeader without fixing CRC -> EXE_ERR_INVAL (101)
check_tamper(vendor_buf, lambda b: b.__setitem__(32, b[32] ^ 1), 101, "hdr_nocrc")
# (a2) Flip 1 byte in ExeHeader WITH attacker recomputing CRC32C -> EXE_ERR_ACCESS (103)
check_tamper(vendor_buf, lambda b: (b.__setitem__(32, b[32] ^ 1), fix_crc(b)), 103, "hdr_re_crc")
# (b) Flip 1 byte in SEG_RX payload -> EXE_ERR_ACCESS (103)
check_tamper(vendor_buf, lambda b: b.__setitem__(4096 + 17, b[4096 + 17] ^ 0x80), 103, "seg_rx")
# (c) Flip 1 byte in ISA0 payload -> EXE_ERR_ACCESS (103)
isa_off = signed_exts[0][2]
check_tamper(vendor_buf, lambda b: b.__setitem__(isa_off + 8, b[isa_off + 8] ^ 1), 103, "isa0")
# (d) Flip 1 byte in DEP0 payload -> EXE_ERR_ACCESS (103)
dep_off = signed_exts[3][2]
check_tamper(vendor_buf, lambda b: b.__setitem__(dep_off + 24, b[dep_off + 24] ^ 1), 103, "dep0")
# (e) Flip 1 byte in SIG0 signature -> EXE_ERR_ACCESS (103)
check_tamper(vendor_buf, lambda b: b.__setitem__(sig0_off + 0x48 + 7, b[sig0_off + 0x48 + 7] ^ 1), 103, "sig_byte")
# (f) Flip SIG0 trust_tier (1 -> 2 downgrade/upgrade tamper) -> EXE_ERR_ACCESS (103)
check_tamper(vendor_buf, lambda b: struct.pack_into("<H", b, sig0_off + 2, 2), 103, "trust_tier_tamper")
# (g) Nonzero SIG0 _pad -> EXE_ERR_INVAL (101)
check_tamper(vendor_buf, lambda b: struct.pack_into("<H", b, sig0_off + 6, 1), 101, "sig0_pad")
# (h) Unsupported SIG0 version -> EXE_ERR_UNSUPPORTED (116)
check_tamper(vendor_buf, lambda b: struct.pack_into("<H", b, sig0_off + 0, 2), 116, "sig0_ver")
# (i) Unsupported SIG0 alg_id -> EXE_ERR_UNSUPPORTED (116)
check_tamper(vendor_buf, lambda b: struct.pack_into("<H", b, sig0_off + 4, 2), 116, "sig0_alg")

# 6. Re-sign already-signed VENDOR image -> LOCAL_REBUILD (and test in-place signing!)
resigned_path = os.path.join(out_dir, "resigned_local.exe")
assert run_cli("s", vendor_path, resigned_path, seed_local, "2") == 0
resigned_buf = open(resigned_path, "rb").read()
assert len(resigned_buf) == len(vendor_buf), "re-signing changed file length!"
assert resigned_buf == bytes(local_buf), "re-signed VENDOR->LOCAL_REBUILD must be byte-identical to direct LOCAL_REBUILD signing!"
assert resigned_buf[dbg_off:dbg_off + 32] == build_id
assert run_cli("v", resigned_path, pub_local_hex, "2") == 2
assert run_cli("v", resigned_path, pub_vendor_hex, "0") == 103

inplace_path = os.path.join(out_dir, "signed_inplace.exe")
assert run_cli("i", unsigned_path, inplace_path, seed_vendor, "1") == 0
assert open(inplace_path, "rb").read() == bytes(vendor_buf), "in-place sign differed from out-of-place sign!"

# 7. Exhaustive validate_dep0 positive & negative tests
def check_dep0_raw(blob, exp_rc, dlabel):
    p = os.path.join(out_dir, f"dep0_{dlabel}.bin")
    open(p, "wb").write(blob)
    rc = run_cli("r", p)
    assert rc == exp_rc, f"FAIL [{label}] dep0 {dlabel}: got rc={rc}, exp={exp_rc}"

check_dep0_raw(dep0_payload, 0, "valid_full")
check_dep0_raw(build_dep0([]), 0, "valid_empty")
check_dep0_raw(build_dep0([("a.asm", 1, 0), ("a.asm.inc", 5, 0), ("b.asm", 2, 1)]), 0, "valid_prefix_sorted")

# Negative DEP0 cases (all must return EXE_ERR_INVAL = 101)
check_dep0_raw(build_dep0([("b.asm", 1, 0), ("a.asm", 1, 0)]), 101, "unsorted")
check_dep0_raw(build_dep0([("a.asm", 1, 0), ("a.asm", 1, 0)]), 101, "duplicate")
check_dep0_raw(build_dep0([("a.asm.inc", 1, 0), ("a.asm", 1, 0)]), 101, "reverse_prefix")
check_dep0_raw(build_dep0([("/etc/passwd", 3, 0)]), 101, "abs_path")
check_dep0_raw(build_dep0([(b"a\x00b", 3, 0)]), 101, "nul_in_path")
check_dep0_raw(build_dep0([("", 3, 0)]), 101, "empty_path")
check_dep0_raw(build_dep0([("a.asm", 0, 0)]), 101, "bad_kind_0")
check_dep0_raw(build_dep0([("lib:math", 6, 0)]), 0, "exe_lib_kind_6")
check_dep0_raw(build_dep0([("a.asm", 7, 0)]), 101, "bad_kind_7")
check_dep0_raw(build_dep0([("a.asm", 1, 2)]), 101, "bad_in_flags")
check_dep0_raw(build_dep0([("a.asm", 1, 0)], version=2), 101, "bad_ver")
check_dep0_raw(build_dep0([("a.asm", 1, 0)], flags=0x40), 101, "bad_hdr_flags")

bad_oob_in = bytearray(dep0_payload)
struct.pack_into("<I", bad_oob_in, 0xF8, len(bad_oob_in) - 16)  # inputs_off OOB
check_dep0_raw(bad_oob_in, 101, "oob_inputs_off")

bad_oob_str = bytearray(dep0_payload)
struct.pack_into("<I", bad_oob_str, 0x104, len(bad_oob_str) + 1)  # strings_len OOB
check_dep0_raw(bad_oob_str, 101, "oob_strings_len")

bad_cap_magic = bytearray(dep0_payload)
cap_off = struct.unpack_from("<I", bad_cap_magic, 0x108)[0]
bad_cap_magic[cap_off] ^= 0xff
check_dep0_raw(bad_cap_magic, 101, "bad_capsule_magic")

bad_align_def = bytearray(build_dep0([("a.asm", 1, 0)], defines=[("X", 1, 1)]))
struct.pack_into("<I", bad_align_def, 0xFC, 272 + 48 + 4)  # defines_off misaligned (4 mod 8)
check_dep0_raw(bad_align_def, 101, "misaligned_defines_off")

print(f"PASS [{label}]: SIG0 sign/verify/re-sign/in-place, all tamper checks, and all DEP0 positive/negative checks passed!")
PYEOF
}

RAN_X64=0
RAN_A64=0
if [ "$X64_CAN_RUN" -eq 1 ]; then
	if [ "$HOST_ARCH" = "x86_64" ]; then
		run_sig0_suite "$TMP/sig0_x64" "native-x86_64" "$TMP/out_x64"
	else
		run_sig0_suite "$X64_QEMU $TMP/sig0_x64" "qemu-x86_64" "$TMP/out_x64"
	fi
	RAN_X64=1
fi
if [ "$HOST_ARCH" = "aarch64" ]; then
	run_sig0_suite "$TMP/sig0_a64" "native-aarch64" "$TMP/out_a64"
	RAN_A64=1
elif [ -n "$A64_QEMU" ]; then
	run_sig0_suite "$A64_QEMU $TMP/sig0_a64" "qemu-aarch64" "$TMP/out_a64"
	RAN_A64=1
fi

if [ "$RAN_X64" -eq 0 ] && [ "$RAN_A64" -eq 0 ]; then
	echo "FAIL: neither x86_64 nor aarch64 runtime harness could execute!"
	exit 1
fi

if [ "$RAN_X64" -eq 1 ] && [ "$RAN_A64" -eq 1 ]; then
	cmp -s "$TMP/out_x64/signed_vendor.exe" "$TMP/out_a64/signed_vendor.exe"
	cmp -s "$TMP/out_x64/signed_local.exe"  "$TMP/out_a64/signed_local.exe"
	cmp -s "$TMP/out_x64/resigned_local.exe" "$TMP/out_a64/resigned_local.exe"
	echo "PASS: x86_64 and aarch64 produced BYTE-FOR-BYTE IDENTICAL signed EXE1 images!"
fi

echo "=== ALL STD EXE SIG0 & DEP0 (#91, #94, #95) TESTS PASSED ==="
