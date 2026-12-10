#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/tests/test_common.sh"

KY="${SAPPHIRE:-$ROOT/sapphire}"

TMP="$(mktemp -d /tmp/opencode/test_std_exe_load.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

echo "=== 1. Zero-Byte-on-Import Verification (exe/loader.asm) ==="
cat > "$TMP/imp_load.asm" <<'EOF'
import "exe/abi/exe.asm" as exe
import "std/abi/version.asm" as ver
import "exe/exe.asm" as exefmt
import "exe/loader.asm" as gload
EOF
for tgt in sysv_x64 aapcs64; do
	"$KY" build --target "$tgt" "$TMP/imp_load.asm" -o "$TMP/z_load_${tgt}.bin"
	test "$(wc -c < "$TMP/z_load_${tgt}.bin")" -eq 0
done
echo "PASS: exe/loader.asm emits 0 bytes on import (sysv_x64 & aapcs64)."

echo "=== 2. Contracts, --no-simd, --pin-safe, Pinned r15/x28 & Formatting Gates (sysv_x64 & aapcs64) ==="
cat > "$TMP/chk_pin.asm" <<'EOF'
pin rt @ sysv_x64:r15, aapcs64:x28
import "std/hash/crc32c.asm" as crc
import "exe/exe.asm" as exefmt
import "exe/loader.asm" as gload
org 0x400000
emit crc.rodata
emit crc.text
emit exefmt.text
emit gload.text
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

OUT_LINT=$("$KY" check --no-simd --lint --fmt --pin-safe --target sysv_x64,aapcs64 "$ROOT/loader.asm" 2>&1)
OK_LINT=$(printf '%s\n' "$OUT_LINT" | grep -c '0 violated, 0 unproven, 0 findings' || true)
if [ "$OK_LINT" -ne 2 ]; then
	printf '%s\n' "$OUT_LINT"
	echo "FAIL: exe/loader.asm failed --lint --fmt --pin-safe"
	exit 1
fi

# Static aapcs64 disassembly audit (guards against x0 alias self-clobber bugs)
"$KY" build --target aapcs64 "$TMP/chk_pinsafe.asm" -o "$TMP/gload_a64.bin"
"$KY" disasm --target aarch64 --org 0x400000 "$TMP/gload_a64.bin" > "$TMP/gload_a64.dis"
if grep -qE '\b(cmp\s+[xw]0,\s*[xw]0|add\s+x0,\s*x0,\s*x0|sub\s+x0,\s*x0,\s*x0)\b' "$TMP/gload_a64.dis"; then
	grep -nE '\b(cmp\s+[xw]0,\s*[xw]0|add\s+x0,\s*x0,\s*x0|sub\s+x0,\s*x0,\s*x0)\b' "$TMP/gload_a64.dis"
	echo "FAIL: aapcs64 disassembly contains x0 self-clobber instruction!"
	exit 1
fi
echo "PASS: All contracts PROVEN (0 violated, 0 unproven, 0 findings) under --no-simd, --pin-safe, pin r15/x28, --lint, --fmt, and aapcs64 disassembly audit."

echo "=== 3. Assemble Real Dual-Arch Library Machine Code Stubs (v1.0.0: x+1, v1.0.1: x+2, v2.0.0: x+10) ==="
cat > "$TMP/stub_add1.asm" <<'EOF'
org 0x0
add_one:
	do
		let x @ abi.arg0, r0 @ abi.ret0
		r0 := x
		r0 += 1
		ret
	end
EOF
cat > "$TMP/stub_add2.asm" <<'EOF'
org 0x0
add_one:
	do
		let x @ abi.arg0, r0 @ abi.ret0
		r0 := x
		r0 += 2
		ret
	end
EOF
cat > "$TMP/stub_add10.asm" <<'EOF'
org 0x0
add_one:
	do
		let x @ abi.arg0, r0 @ abi.ret0
		r0 := x
		r0 += 10
		ret
	end
EOF
for tgt in sysv_x64 aapcs64; do
	"$KY" build --target "$tgt" "$TMP/stub_add1.asm"  -o "$TMP/add1_${tgt}.bin"
	"$KY" build --target "$tgt" "$TMP/stub_add2.asm"  -o "$TMP/add2_${tgt}.bin"
	"$KY" build --target "$tgt" "$TMP/stub_add10.asm" -o "$TMP/add10_${tgt}.bin"
done
echo "PASS: Assembled real dual-arch SEG_RX machine code stubs."

echo "=== 4. Build Dual-Arch W^X ELF64 Binder/Loader Runtime Test Harness (sysv_x64 & aapcs64) ==="
cat > "$TMP/exe_load_cli.asm" <<'EOF'
import "std/elf64_exe.asm" as elf_exe
import "std/abi/linux.asm" as sys
import "exe/abi/exe.asm" as exe
import "std/abi/version.asm" as ver
import "std/hash/crc32c.asm" as crc
import "exe/exe.asm" as exefmt
import "exe/loader.asm" as gload
import "std/os/vm.asm" as vm

org 0x400000

emit elf_exe.wx(entry=_start, text_end=text_end, mem_end=mem_end)

emit crc.rodata
emit crc.text
emit exefmt.text
emit gload.text
emit vm.text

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

contract cstr_len
	inputs    abi.arg0
	outputs   abi.ret0
	clobbers  abi.t0, abi.t1, flags
	stack_max 0
	stack_net 0
end

contract map_exe_image
	inputs    abi.arg0, abi.arg1
	outputs   abi.ret0, abi.ret1
	clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
	stack_max 256
	stack_net 0
end

sys_exit_group:
	do
		sys_trap sys.SYS_EXIT_GROUP
	end

// cstr_len(arg0=cstr) -> ret0=len
cstr_len:
	do
		let p @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
		t0 = 0
		while t0 <u 4095 do
			t1 = mem8[p + t0]
			if t1 == 0 then
				break
			end
			t0 += 1
		end
		r0 = t0
		ret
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

// map_exe_image(arg0=exe_buf, arg1=apply_rx_ro_wx) -> (ret0=mapped_base_or_0, ret1=rorel_va_or_0)
// Maps image_span via vm.alloc_rw, copies file-backed segments, and when apply_rx_ro_wx != 0
// enforces W^X via vm.protect (SEG_RX -> PROT_READ|PROT_EXEC, SEG_RO -> PROT_READ).
// Never creates RWX pages. Leaves SEG_RO_REL writable until caller seals PROT_READ post-bind.
map_exe_image:
	do
		let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
		let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
		let buf_s @ abi.s0, base_s @ abi.s1, idx_s @ abi.s2, scnt_s @ abi.s3, wx_s @ abi.s4

		frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(rorel_va: u64, seg_p: u64), align 16
			buf_s = a0
			wx_s = a1
			t0 = 0
			mem64[stack + frame.rorel_va] = t0

			// Basic guard: need at least ExeHeader magic & image_span
			t0:32 = mem32[buf_s + exe.ExeHeader.magic]
			movi @t1:32, exe.EXE_MAGIC
			if t0:32 ~= t1:32 then
				r0 = 0
				r1 = 0
				goto .mg_done
			end
			a0 = mem64[buf_s + exe.ExeHeader.image_span]
			if a0 == 0 then
				r0 = 0
				r1 = 0
				goto .mg_done
			end
			invoke vm.alloc_rw
			if r0 == 0 then
				r1 = 0
				goto .mg_done
			end
			base_s = r0

			scnt_s = mem8[buf_s + exe.ExeHeader.seg_count]
			if scnt_s >u exe.EXE_MAX_SEGS then
				scnt_s = exe.EXE_MAX_SEGS
			end
			idx_s = 0
			while idx_s <u scnt_s do
				t0 = idx_s
				t0 <<= 5
				t0 += buf_s
				t0 += exe.ExeHeader.SIZE
				mem64[stack + frame.seg_p] = t0

				// Copy file_size bytes from file_off to base_s + vaddr_rva
				a0 = mem64[t0 + exe.ExeSegment.vaddr_rva]
				a0 += base_s
				a1 = mem64[t0 + exe.ExeSegment.file_off]
				a1 += buf_s
				a2:32 = mem32[t0 + exe.ExeSegment.file_size]
				t1 = 0
				while t1 <u a2 do
					a3 = mem8[a1 + t1]
					mem8[a0 + t1] = a3
					t1 += 1
				end

				t0 = mem64[stack + frame.seg_p]
				t1 = mem8[t0 + exe.ExeSegment.kind]
				if t1 == exe.SEG_RO_REL then
					a0 = mem64[t0 + exe.ExeSegment.vaddr_rva]
					a0 += base_s
					mem64[stack + frame.rorel_va] = a0
				end

				if wx_s ~= 0 then
					if t1 == exe.SEG_RX then
						a0 = mem64[t0 + exe.ExeSegment.vaddr_rva]
						a0 += base_s
						a1 = mem64[t0 + exe.ExeSegment.mem_size]
						a2 = sys.PROT_READ | sys.PROT_EXEC
						invoke vm.protect
					elseif t1 == exe.SEG_RO then
						a0 = mem64[t0 + exe.ExeSegment.vaddr_rva]
						a0 += base_s
						a1 = mem64[t0 + exe.ExeSegment.mem_size]
						a2 = sys.PROT_READ
						invoke vm.protect
					end
				end

				idx_s += 1
			end

			r0 = base_s
			r1 = mem64[stack + frame.rorel_va]
			.mg_done:
		end
		ret
	end

// Subcommands (argv[1][0]):
//   'v' <semver_vec_file>                                     (each 17B record: lib_ver(8) + req_ver(8) + exp(1))
//   's' <exe_file>                                            (exefmt.validate + gload.validate_sym0)
//   'l' <lib_exe> <sym_name> <out_export24_file>              (gload.lookup_export)
//   'b' <app_exe> <arg_byte> <lib0_exe> [lib1_exe]            (map W^X, bind_imports, seal SEG_RO_REL PROT_READ, call slot0)
//   'w' <app_exe> <lib0_exe>                                  (bind, seal SEG_RO_REL PROT_READ, then write to sealed slot -> expects SIGSEGV!)
//   'z' <app_exe>                                             (bind with 0 libs for no-SYM0 / 0-import checks)
_start:
	do
		let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
		let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
		let sp_s @ abi.s0, cmd_s @ abi.s1, app_len @ abi.s2, app_base @ abi.s3, rorel_va @ abi.s4

		if_arch x86
			mov @sp_s, rsp
		elseif_arch aarch64
			mov @sp_s, sp
		end

		frame locals(info: exefmt.ExeInfo, exp_out: exe.Sym0Export, libs: gload.LoadedLib[2], lcnt: u64, argc: u64, call_x: u64, rorel_sz: u64, slot0_rva: u64), align 16
			t0 = mem64[sp_s]
			mem64[stack + frame.argc] = t0
			if t0 <u 3 then
				a0 = 99
				invoke sys_exit_group
			end
			a0 = mem64[sp_s + 16]
			cmd_s = mem8[a0]

			// 'v': semver_matches vector batch
			if cmd_s == 'v' then
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_app
				movi @a2, 65536
				invoke read_file
				if r0 <=s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				app_len = r0
				app_base = 0
				while app_base <u app_len do
					t0 = app_base
					t0 += 17
					if t0 >u app_len then
						a0 = 97
						invoke sys_exit_group
					end
					addr.near @a0, rw_app
					a0 += app_base
					a1 = a0
					a1 += 8
					invoke gload.semver_matches
					addr.near @t0, rw_app
					t0 += app_base
					t1 = mem8[t0 + 16]
					if r0 ~= t1 then
						a0 = 90
						invoke sys_exit_group
					end
					app_base += 17
				end
				a0 = 0
				invoke sys_exit_group
			end

			// 's': exefmt.validate + gload.validate_sym0
			if cmd_s == 's' then
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_app
				movi @a2, 65536
				invoke read_file
				if r0 <=s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				app_len = r0

				addr.near @a0, rw_app
				a1 = app_len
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
				a2:32 = mem32[t1 + exefmt.ExeInfo.sym0_off]
				a3:32 = mem32[t1 + exefmt.ExeInfo.sym0_size]
				addr.near @a0, rw_app
				a1 = app_len
				invoke gload.validate_sym0
				if r0 == gload.LOAD_OK then
					a0 = 0
					invoke sys_exit_group
				end
				t0 = 100
				t0 -= r0
				a0 = t0
				invoke sys_exit_group
			end

			// 'l': lookup_export <lib_exe> <sym_name> <out_export24>
			if cmd_s == 'l' then
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_lib0
				movi @a2, 65536
				invoke read_file
				if r0 <=s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				app_len = r0

				a0 = mem64[sp_s + 32]
				invoke cstr_len
				a3 = r0
				addr.near @a0, rw_lib0
				a1 = app_len
				a2 = mem64[sp_s + 32]
				addr_stack @a4, frame.exp_out
				invoke gload.lookup_export
				if r0 ~= gload.LOAD_OK then
					t0 = 100
					t0 -= r0
					a0 = t0
					invoke sys_exit_group
				end
				a0 = mem64[sp_s + 40]
				addr_stack @a1, frame.exp_out
				a2 = exe.Sym0Export.SIZE
				invoke write_file
				if r0 ~= 0 then
					a0 = 96
					invoke sys_exit_group
				end
				a0 = 0
				invoke sys_exit_group
			end

			// 'z': bind_imports with 0 libs (e.g. consumer without SYM0)
			if cmd_s == 'z' then
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_app
				movi @a2, 65536
				invoke read_file
				if r0 <=s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				app_len = r0

				addr.near @a0, rw_app
				a1 = app_len
				a2 = 0
				a3 = 0
				a4 = 0
				invoke gload.bind_imports
				if r0 ~= gload.LOAD_OK then
					t0 = 100
					t0 -= r0
					a0 = t0
					invoke sys_exit_group
				end
				if r1 ~= 0 then
					a0 = 94
					invoke sys_exit_group
				end
				a0 = 0
				invoke sys_exit_group
			end

			// 'b' / 'w': full W^X map + bind_imports + seal SEG_RO_REL PROT_READ + execute/fault
			if cmd_s == 'b' then
				goto .do_bind
			end
			if cmd_s == 'w' then
				.do_bind:
				// Read app EXE
				a0 = mem64[sp_s + 24]
				addr.near @a1, rw_app
				movi @a2, 65536
				invoke read_file
				if r0 <=s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				app_len = r0

				if cmd_s == 'b' then
					a0 = mem64[sp_s + 32]
					t0 = mem8[a0]
					mem64[stack + frame.call_x] = t0
					// Read lib0 from argv[4]
					a0 = mem64[sp_s + 40]
				else
					t0 = 41
					mem64[stack + frame.call_x] = t0
					// Read lib0 from argv[3]
					a0 = mem64[sp_s + 32]
				end

				addr.near @a1, rw_lib0
				movi @a2, 65536
				invoke read_file
				if r0 <=s 0 then
					a0 = 98
					invoke sys_exit_group
				end
				addr_stack @t0, frame.libs
				addr.near @t1, rw_lib0
				mem64[t0 + gload.LoadedLib.file_buf] = t1
				mem64[t0 + gload.LoadedLib.file_len] = r0
				t1 = 0
				mem64[t0 + gload.LoadedLib.mapped_base] = t1
				t1 = 1
				mem64[stack + frame.lcnt] = t1

				// Map lib0 W^X (SEG_RX -> PROT_READ|PROT_EXEC, zero RWX)
				addr.near @a0, rw_lib0
				a1 = 1
				invoke map_exe_image
				addr_stack @t0, frame.libs
				mem64[t0 + gload.LoadedLib.mapped_base] = r0

				// Optional second library argv[5] for 'b'
				if cmd_s == 'b' then
					t0 = mem64[stack + frame.argc]
					if t0 >=u 6 then
						a0 = mem64[sp_s + 48]
						addr.near @a1, rw_lib1
						movi @a2, 65536
						invoke read_file
						if r0 <=s 0 then
							a0 = 98
							invoke sys_exit_group
						end
						addr_stack @t0, frame.libs
						t0 += gload.LoadedLib.SIZE
						addr.near @t1, rw_lib1
						mem64[t0 + gload.LoadedLib.file_buf] = t1
						mem64[t0 + gload.LoadedLib.file_len] = r0
						t1 = 0
						mem64[t0 + gload.LoadedLib.mapped_base] = t1
						t1 = 2
						mem64[stack + frame.lcnt] = t1

						addr.near @a0, rw_lib1
						a1 = 1
						invoke map_exe_image
						addr_stack @t0, frame.libs
						t0 += gload.LoadedLib.SIZE
						mem64[t0 + gload.LoadedLib.mapped_base] = r0
					end
				end

				// Map app image (SEG_RO_REL stays RW pre-bind)
				addr.near @a0, rw_app
				a1 = 0
				invoke map_exe_image
				app_base = r0
				rorel_va = r1

				// Record SEG_RO_REL size and write sentinel into first slot to test atomic fail-closed behavior
				t0 = 0
				mem64[stack + frame.rorel_sz] = t0
				mem64[stack + frame.slot0_rva] = t0
				if rorel_va ~= 0 then
					movi @t0, 0xdeadbeefcafebabe
					mem64[rorel_va] = t0
					// Find SEG_RO_REL segment size in app header
					addr.near @a0, rw_app
					a1 = mem8[a0 + exe.ExeHeader.seg_count]
					a2 = 0
					while a2 <u a1 do
						t0 = a2
						t0 <<= 5
						t0 += a0
						t0 += exe.ExeHeader.SIZE
						t1 = mem8[t0 + exe.ExeSegment.kind]
						if t1 == exe.SEG_RO_REL then
							t1 = mem64[t0 + exe.ExeSegment.mem_size]
							mem64[stack + frame.rorel_sz] = t1
							break
						end
						a2 += 1
					end
				end

				// Perform eager 2-level binding!
				addr.near @a0, rw_app
				a1 = app_len
				a2 = app_base
				addr_stack @a3, frame.libs
				a4 = mem64[stack + frame.lcnt]
				invoke gload.bind_imports
				if r0 ~= gload.LOAD_OK then
					// Must be fail-closed: bound_count == 0 AND sentinel untouched!
					if r1 ~= 0 then
						a0 = 94
						invoke sys_exit_group
					end
					if rorel_va ~= 0 then
						t0 = mem64[rorel_va]
						movi @t1, 0xdeadbeefcafebabe
						if t0 ~= t1 then
							a0 = 92
							invoke sys_exit_group
						end
					end
					t0 = 100
					t0 -= r0
					a0 = t0
					invoke sys_exit_group
				end

				// Seal SEG_RO_REL read-only (PROT_READ) BEFORE instruction 0!
				if rorel_va ~= 0 then
					a0 = rorel_va
					a1 = mem64[stack + frame.rorel_sz]
					a2 = sys.PROT_READ
					invoke vm.protect
					if r0 ~= 0 then
						a0 = 91
						invoke sys_exit_group
					end
				end

				// 'w': prove OS MMU enforces PROT_READ by attempting a write to the sealed slot (must SIGSEGV!)
				if cmd_s == 'w' then
					t0 = 0x1234
					mem64[rorel_va] = t0
					a0 = 88
					invoke sys_exit_group
				end

				// Read slot_rva of import 0 from app SYM0 and call through the SEALED SEG_RO_REL slot!
				addr.near @a0, rw_app
				a1 = app_len
				movi @a2:32, exe.EXE_EXT_SYM0
				invoke exefmt.find_ext
				if r1 == 0 then
					a0 = 0
					invoke sys_exit_group
				end
				t0:32 = mem32[r0 + exe.ExeExt.file_off]
				addr.near @a1, rw_app
				t0 += a1                            // app_sym0
				t1:32 = mem32[t0 + exe.Sym0Header.imports_off]
				t0 += t1                            // imp[0]
				t1 = mem64[t0 + exe.Sym0Import.slot_rva]
				t1 += app_base
				t0 = mem64[t1]                      // bound fn pointer inside sealed SEG_RO_REL!

				a0 = mem64[stack + frame.call_x]
				invoke_ind @t0
				a0 := r0
				invoke sys_exit_group
			end

			a0 = 93
			invoke sys_exit_group
		end
	end

align 0x1000
text_end:
rw_app  = text_end
rw_lib0 = rw_app + 65536
rw_lib1 = rw_lib0 + 65536
mem_end = rw_lib1 + 65536
EOF

"$KY" build --target sysv_x64 "$TMP/exe_load_cli.asm" -o "$TMP/gload_x64"
"$KY" build --target aapcs64  "$TMP/exe_load_cli.asm" -o "$TMP/gload_a64"
chmod +x "$TMP/gload_x64" "$TMP/gload_a64"
echo "PASS: Built dual-arch W^X ELF64 binder/loader harnesses (sysv_x64 & aapcs64)."

echo "=== 5. Dual-Arch End-to-End 2-Level Binder, Hot-Swap, SemVer, Contract-Hash & W^X Security Tests ==="
run_load_suite() {
	local runner_cmd="$1"
	local label="$2"
	local arch_id="$3"
	local tgt_name="$4"
	local out_dir="$5"
	mkdir -p "$out_dir"
	python3 - "$runner_cmd" "$out_dir" "$label" "$arch_id" "$TMP/add1_${tgt_name}.bin" "$TMP/add2_${tgt_name}.bin" "$TMP/add10_${tgt_name}.bin" <<'PYEOF'
import os, shlex, signal, struct, subprocess, sys

runner = shlex.split(sys.argv[1])
out_dir = sys.argv[2]
label = sys.argv[3]
arch_id = int(sys.argv[4])
code_add1 = open(sys.argv[5], "rb").read()
code_add2 = open(sys.argv[6], "rb").read()
code_add10 = open(sys.argv[7], "rb").read()

EXE_MAGIC = 0x31455845
EXE_ABI_V1 = 0x00010000
EXE_KIND_USER = 2
EXE_KIND_LIB = 3
EXE_F_PIC = 1 << 1
SEG_RX = 1
SEG_RO = 2
SEG_RO_REL = 3
SEG_RW = 4
EXE_EXT_SYM0 = 0x304D5953
SYM0_VERSION = 1

LOAD_OK = 0
LOAD_ERR_INVALID_EXE = -1
LOAD_ERR_NOT_LIB = -2
LOAD_ERR_BAD_SYM0 = -3
LOAD_ERR_LIB_NOT_FOUND = -4
LOAD_ERR_SYM_NOT_FOUND = -5
LOAD_ERR_VERSION_MISMATCH = -6
LOAD_ERR_CONTRACT_MISMATCH = -7
LOAD_ERR_BAD_EXPORT = -8
LOAD_ERR_BAD_SLOT = -9

def err_rc(err):
    return 100 - err

def run_cli(*args, quiet=False):
    r = subprocess.run(runner + list(args), stderr=subprocess.DEVNULL if quiet else None)
    return r.returncode

def crc32c(data):
    c = 0xffffffff
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ (0x82f63b78 if (c & 1) else 0)
    return c ^ 0xffffffff

def align_up(n, a):
    return (n + a - 1) & ~(a - 1)

def pack_semver(major, minor, patch, pre=0):
    return struct.pack("<HHHH", major, minor, patch, pre)

def build_sym0(lib_id="", lib_ver=(0, 0, 0, 0), exports=None, imports=None,
               version=SYM0_VERSION, flags=0, pad0=0, pad1=0,
               bad_exports_off=None, bad_imports_off=None):
    exports = exports or []
    imports = imports or []
    strings = bytearray()
    def add_str(s):
        b = s.encode("utf-8") if isinstance(s, str) else bytes(s)
        off = len(strings)
        strings.extend(b)
        return off, len(b)

    lib_id_off, lib_id_len = add_str(lib_id) if lib_id else (0, 0)

    exp_recs = []
    for name, seg_kind, vaddr_rva, chash, epad in exports:
        noff, nlen = add_str(name)
        exp_recs.append(struct.pack("<IHBBQQ", noff, nlen, seg_kind, epad, vaddr_rva, chash))

    imp_recs = []
    for ilib, iname, req_ver, slot_rva, chash, ipad in imports:
        loff, llen = add_str(ilib)
        noff, nlen = add_str(iname)
        imp_recs.append(
            struct.pack("<IIHHI", loff, noff, llen, nlen, ipad) +
            pack_semver(*req_ver) +
            struct.pack("<QQ", slot_rva, chash)
        )

    cur = 48  # Sym0Header.SIZE
    exports_off = cur if exp_recs else 0
    exp_blob = b"".join(exp_recs)
    cur += len(exp_blob)

    imports_off = cur if imp_recs else 0
    imp_blob = b"".join(imp_recs)
    cur += len(imp_blob)

    strings_off = cur if strings else 0
    strings_len = len(strings)

    if bad_exports_off is not None:
        exports_off = bad_exports_off
    if bad_imports_off is not None:
        imports_off = bad_imports_off

    hdr = (
        struct.pack("<HHIHH", version, flags, lib_id_off, lib_id_len, pad0) +
        pack_semver(*lib_ver) +
        struct.pack("<IIIIIII", len(exp_recs), len(imp_recs), exports_off, imports_off, strings_off, strings_len, pad1)
    )
    assert len(hdr) == 48
    return bytes(hdr + exp_blob + imp_blob + strings)

def build_exe(kind, segments, sym0_payload=None, entry_rva=0):
    # segments: list of (vaddr_rva, mem_size, kind, payload_bytes)
    pg = 4096
    exts = []
    seg_descs = []
    body = bytearray()
    file_off = pg
    max_va = 0
    for vaddr_rva, mem_size, skind, data in segments:
        data = bytes(data)
        if skind != SEG_RW:
            # SEG_RX / SEG_RO / SEG_RO_REL require file_size == mem_size
            padded = data + bytes(mem_size - len(data))
            fsize = mem_size
            foff = file_off
            body.extend(padded)
            file_off += align_up(fsize, pg)
        else:
            if len(data) == 0:
                foff = 0
                fsize = 0
            else:
                fsize = len(data)
                foff = file_off
                body.extend(data + bytes(align_up(fsize, pg) - fsize))
                file_off += align_up(fsize, pg)
        seg_descs.append(struct.pack("<QQQIBBH", vaddr_rva, mem_size, foff, fsize, skind, 0, 0))
        if vaddr_rva + mem_size > max_va:
            max_va = vaddr_rva + mem_size

    ext_descs = []
    ext_blob = bytearray()
    if sym0_payload is not None:
        sym0_off = align_up(file_off, 8)
        if sym0_off > file_off:
            ext_blob.extend(bytes(sym0_off - file_off))
        ext_descs.append(struct.pack("<IIII", EXE_EXT_SYM0, 0, sym0_off, len(sym0_payload)))
        ext_blob.extend(sym0_payload)
        total_bytes = sym0_off + len(sym0_payload)
    else:
        total_bytes = file_off

    hdr = struct.pack(
        "<IBBBBB3sIIIQQQQII",
        EXE_MAGIC, arch_id, kind, 12, len(seg_descs), len(ext_descs), b"\x00\x00\x00",
        EXE_F_PIC, EXE_ABI_V1, 0, 0, entry_rva, max_va, total_bytes, 0, 0
    )
    assert len(hdr) == 64
    meta = bytearray(hdr + b"".join(seg_descs) + b"".join(ext_descs))
    crc = crc32c(meta)
    struct.pack_into("<I", meta, 60, crc)
    page0 = bytes(meta) + bytes(pg - len(meta))
    out = page0 + bytes(body) + bytes(ext_blob)
    assert len(out) == total_bytes
    return out

def write_bin(name, data):
    p = os.path.join(out_dir, name)
    open(p, "wb").write(data)
    return p

# ---------------------------------------------------------------------------
# Test A: SemVer caret matching unit vectors (all boundary & prerelease cases)
# ---------------------------------------------------------------------------
semver_cases = [
    # req.major > 0
    ((1, 0, 0, 0), (1, 0, 0, 0), 1),
    ((1, 0, 1, 0), (1, 0, 0, 0), 1),
    ((1, 5, 0, 0), (1, 0, 0, 0), 1),
    ((1, 2, 0, 0), (1, 1, 9, 0), 1),
    ((1, 1, 9, 0), (1, 1, 9, 0), 1),
    ((1, 1, 8, 0), (1, 1, 9, 0), 0),
    ((1, 0, 9, 0), (1, 1, 0, 0), 0),
    ((2, 0, 0, 0), (1, 0, 0, 0), 0),  # breaking major bump MUST fail
    ((0, 9, 9, 0), (1, 0, 0, 0), 0),
    # req.major == 0 && req.minor > 0
    ((0, 2, 1, 0), (0, 2, 1, 0), 1),
    ((0, 2, 5, 0), (0, 2, 1, 0), 1),
    ((0, 2, 0, 0), (0, 2, 1, 0), 0),
    ((0, 3, 0, 0), (0, 2, 1, 0), 0),  # 0.x minor bump is breaking!
    ((1, 0, 0, 0), (0, 2, 1, 0), 0),
    # req.major == 0 && req.minor == 0
    ((0, 0, 3, 0), (0, 0, 3, 0), 1),
    ((0, 0, 4, 0), (0, 0, 3, 0), 0),  # 0.0.x exact patch only!
    ((0, 0, 2, 0), (0, 0, 3, 0), 0),
    ((0, 1, 0, 0), (0, 0, 3, 0), 0),
    # prerelease guardrails
    ((1, 0, 0, 1), (1, 0, 0, 0), 0),  # prerelease cannot satisfy stable req
    ((1, 0, 0, 0), (1, 0, 0, 1), 1),  # stable satisfies prerelease req
    ((1, 0, 0, 2), (1, 0, 0, 1), 1),
    ((1, 0, 0, 1), (1, 0, 0, 2), 0),
    ((1, 1, 0, 1), (1, 0, 0, 1), 0),  # prerelease on different minor rejected
]
vec_blob = b"".join(pack_semver(*lv) + pack_semver(*rv) + bytes([exp]) for lv, rv, exp in semver_cases)
vec_p = write_bin("semver_vecs.bin", vec_blob)
rc = run_cli("v", vec_p)
assert rc == 0, f"{label}: semver_matches vector suite failed rc={rc}"
print(f"  [{label}] PASS: semver_matches ({len(semver_cases)} caret & prerelease vectors)")

# ---------------------------------------------------------------------------
# Synthesize libraries & consumer
# ---------------------------------------------------------------------------
CONTRACT_ADD_ONE = 0x9E3779B97F4A7C15
CONTRACT_WRONG   = 0x1111222233334444

# libmath v1.0.0: SEG_RX at RVA 0x1000 with add_one(x) = x + 1 at RVA 0x1000
lib_v100 = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add1)],
    build_sym0(
        lib_id="libmath",
        lib_ver=(1, 0, 0, 0),
        exports=[("add_one", SEG_RX, 0x1000, CONTRACT_ADD_ONE, 0)],
    ),
)
lib_v100_p = write_bin("libmath_1_0_0.exe", lib_v100)

# libmath v1.0.1: SEG_RX at RVA 0x1000 with add_one(x) = x + 2 at RVA 0x1040 (shifted RVA too!)
code_v101_shifted = bytes(0x40) + code_add2
lib_v101 = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_v101_shifted)],
    build_sym0(
        lib_id="libmath",
        lib_ver=(1, 0, 1, 0),
        exports=[("add_one", SEG_RX, 0x1040, CONTRACT_ADD_ONE, 0)],
    ),
)
lib_v101_p = write_bin("libmath_1_0_1.exe", lib_v101)

# libmath v2.0.0 (breaking major bump!)
lib_v200 = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add10)],
    build_sym0(
        lib_id="libmath",
        lib_ver=(2, 0, 0, 0),
        exports=[("add_one", SEG_RX, 0x1000, CONTRACT_ADD_ONE, 0)],
    ),
)
lib_v200_p = write_bin("libmath_2_0_0.exe", lib_v200)

# libother v1.0.0 (same symbol name "add_one", different lib_id -> proves 2-level isolation!)
lib_other = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add10)],
    build_sym0(
        lib_id="libother",
        lib_ver=(1, 0, 0, 0),
        exports=[("add_one", SEG_RX, 0x1000, CONTRACT_ADD_ONE, 0)],
    ),
)
lib_other_p = write_bin("libother_1_0_0.exe", lib_other)

# Valid EXE_KIND_USER consumer: SEG_RX (0x1000) + SEG_RO_REL (0x2000) + SEG_RW (0x3000)
# Imports ("libmath", "add_one", ^1.0.0, CONTRACT_ADD_ONE) -> slot_rva 0x2000
app_valid = build_exe(
    EXE_KIND_USER,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RO_REL, bytes(0x1000)),
        (0x3000, 0x1000, SEG_RW, b""),
    ],
    build_sym0(
        imports=[("libmath", "add_one", (1, 0, 0, 0), 0x2000, CONTRACT_ADD_ONE, 0)],
    ),
    entry_rva=0x1000,
)
app_valid_p = write_bin("app_valid.exe", app_valid)

# ---------------------------------------------------------------------------
# Test B: lookup_export positive & negative checks
# ---------------------------------------------------------------------------
exp_out_p = os.path.join(out_dir, "exp_out.bin")
rc = run_cli("l", lib_v101_p, "add_one", exp_out_p)
assert rc == 0, f"{label}: lookup_export(add_one) failed rc={rc}"
exp_raw = open(exp_out_p, "rb").read()
noff, nlen, skind, epad, vrva, chash = struct.unpack("<IHBBQQ", exp_raw)
assert skind == SEG_RX and vrva == 0x1040 and chash == CONTRACT_ADD_ONE, f"{label}: unexpected Sym0Export {vrva:#x} {chash:#x}"

rc = run_cli("l", lib_v101_p, "nonexistent", exp_out_p)
assert rc == err_rc(LOAD_ERR_SYM_NOT_FOUND), f"{label}: expected SYM_NOT_FOUND, got rc={rc}"

rc = run_cli("l", app_valid_p, "add_one", exp_out_p)
assert rc == err_rc(LOAD_ERR_NOT_LIB), f"{label}: lookup_export on USER image expected NOT_LIB, got rc={rc}"
print(f"  [{label}] PASS: lookup_export (found RVA=0x1040 + SYM_NOT_FOUND + NOT_LIB)")

# ---------------------------------------------------------------------------
# Test C: Eager W^X bind + seal SEG_RO_REL PROT_READ + execute v1.0.0 (41 -> 42)
# ---------------------------------------------------------------------------
# Pass ASCII ')' (41) as arg byte!
rc = run_cli("b", app_valid_p, chr(41), lib_v100_p)
assert rc == 42, f"{label}: expected 41+1=42 through sealed SEG_RO_REL with libmath v1.0.0, got {rc}"
print(f"  [{label}] PASS: Eager bind + PROT_READ seal + execute v1.0.0 -> add_one(41) == 42")

# ---------------------------------------------------------------------------
# Test D: Hot-swap to libmath v1.0.1 WITHOUT recompiling consumer (41 -> 43!)
# ---------------------------------------------------------------------------
rc = run_cli("b", app_valid_p, chr(41), lib_v101_p)
assert rc == 43, f"{label}: expected 41+2=43 after swapping to v1.0.1 without recompiling consumer, got {rc}"
print(f"  [{label}] PASS: Hot-swap v1.0.0 -> v1.0.1 (unchanged consumer!) -> add_one(41) == 43")

# Side-by-side multi-version process: [libmath v2.0.0, libmath v1.0.1] binds to v1.0.1 cleanly!
rc = run_cli("b", app_valid_p, chr(41), lib_v200_p, lib_v101_p)
assert rc == 43, f"{label}: side-by-side [v2.0.0, v1.0.1] expected 43, got {rc}"
print(f"  [{label}] PASS: Side-by-side [v2.0.0, v1.0.1] cleanly resolves ^1.0 to v1.0.1 (43)")

# ---------------------------------------------------------------------------
# Test E: Hardware/OS MMU verification that SEG_RO_REL is genuinely PROT_READ (SIGSEGV on write)
# ---------------------------------------------------------------------------
rc = run_cli("w", app_valid_p, lib_v100_p, quiet=True)
assert rc == -signal.SIGSEGV or rc == (128 + signal.SIGSEGV), f"{label}: writing sealed SEG_RO_REL expected SIGSEGV, got rc={rc}"
print(f"  [{label}] PASS: Writing sealed SEG_RO_REL traps with SIGSEGV (0 writable code pointers at runtime!)")

# ---------------------------------------------------------------------------
# Test F: Breaking major version v2.0.0 -> LOAD_ERR_VERSION_MISMATCH (-6)
# ---------------------------------------------------------------------------
rc = run_cli("b", app_valid_p, chr(41), lib_v200_p)
assert rc == err_rc(LOAD_ERR_VERSION_MISMATCH), f"{label}: v2.0.0 against ^1.0 expected VERSION_MISMATCH, got rc={rc}"
print(f"  [{label}] PASS: v2.0.0 against ^1.0 fails closed with LOAD_ERR_VERSION_MISMATCH")

# ---------------------------------------------------------------------------
# Test G: Contract fingerprint mismatch -> LOAD_ERR_CONTRACT_MISMATCH (-7)
# ---------------------------------------------------------------------------
app_bad_hash = build_exe(
    EXE_KIND_USER,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RO_REL, bytes(0x1000)),
    ],
    build_sym0(
        imports=[("libmath", "add_one", (1, 0, 0, 0), 0x2000, CONTRACT_WRONG, 0)],
    ),
    entry_rva=0x1000,
)
app_bad_hash_p = write_bin("app_bad_hash.exe", app_bad_hash)
rc = run_cli("b", app_bad_hash_p, chr(41), lib_v100_p)
assert rc == err_rc(LOAD_ERR_CONTRACT_MISMATCH), f"{label}: contract mismatch expected CONTRACT_MISMATCH, got rc={rc}"
print(f"  [{label}] PASS: Contract-hash mismatch fails closed with LOAD_ERR_CONTRACT_MISMATCH")

# Atomic fail-closed check: import 0 valid + import 1 bad hash -> slot 0 sentinel MUST stay untouched!
app_atomic = build_exe(
    EXE_KIND_USER,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RO_REL, bytes(0x1000)),
    ],
    build_sym0(
        imports=[
            ("libmath", "add_one", (1, 0, 0, 0), 0x2000, CONTRACT_ADD_ONE, 0),
            ("libmath", "add_one", (1, 0, 0, 0), 0x2008, CONTRACT_WRONG, 0),
        ],
    ),
    entry_rva=0x1000,
)
app_atomic_p = write_bin("app_atomic.exe", app_atomic)
rc = run_cli("b", app_atomic_p, chr(41), lib_v100_p)
assert rc == err_rc(LOAD_ERR_CONTRACT_MISMATCH), f"{label}: atomic fail-closed test failed rc={rc}"
print(f"  [{label}] PASS: Atomic fail-closed check (2nd import mismatch leaves slot 0 untouched)")

# ---------------------------------------------------------------------------
# Test H: Bad slot_rva (outside SEG_RO_REL, pointing to SEG_RW, or unaligned) -> LOAD_ERR_BAD_SLOT (-9)
# ---------------------------------------------------------------------------
# 1. slot_rva inside SEG_RW (0x3000)
app_slot_rw = build_exe(
    EXE_KIND_USER,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RO_REL, bytes(0x1000)),
        (0x3000, 0x1000, SEG_RW, b""),
    ],
    build_sym0(imports=[("libmath", "add_one", (1, 0, 0, 0), 0x3000, CONTRACT_ADD_ONE, 0)]),
    entry_rva=0x1000,
)
rc = run_cli("b", write_bin("app_slot_rw.exe", app_slot_rw), chr(41), lib_v100_p)
assert rc == err_rc(LOAD_ERR_BAD_SLOT), f"{label}: slot in SEG_RW expected BAD_SLOT, got rc={rc}"

# 2. slot_rva unaligned inside SEG_RO_REL (0x2004)
app_slot_unaligned = build_exe(
    EXE_KIND_USER,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RO_REL, bytes(0x1000)),
    ],
    build_sym0(imports=[("libmath", "add_one", (1, 0, 0, 0), 0x2004, CONTRACT_ADD_ONE, 0)]),
    entry_rva=0x1000,
)
rc = run_cli("b", write_bin("app_slot_unaligned.exe", app_slot_unaligned), chr(41), lib_v100_p)
assert rc == err_rc(LOAD_ERR_BAD_SLOT), f"{label}: unaligned slot expected BAD_SLOT, got rc={rc}"

# 3. slot_rva straddling end of SEG_RO_REL (0x2FFC + 8 > 0x3000 -> also unaligned; test 0x3000 OOB)
app_slot_oob = build_exe(
    EXE_KIND_USER,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RO_REL, bytes(0x1000)),
    ],
    build_sym0(imports=[("libmath", "add_one", (1, 0, 0, 0), 0x3000, CONTRACT_ADD_ONE, 0)]),
    entry_rva=0x1000,
)
rc = run_cli("b", write_bin("app_slot_oob.exe", app_slot_oob), chr(41), lib_v100_p)
assert rc == err_rc(LOAD_ERR_BAD_SLOT), f"{label}: OOB slot expected BAD_SLOT, got rc={rc}"
print(f"  [{label}] PASS: Bad slot_rva (SEG_RW, unaligned, OOB) fails closed with LOAD_ERR_BAD_SLOT")

# ---------------------------------------------------------------------------
# Test I: Bad export.vaddr_rva (SEG_RW or OOB) -> LOAD_ERR_BAD_EXPORT (-8)
# ---------------------------------------------------------------------------
# 1. export claiming SEG_RW
lib_exp_rw = build_exe(
    EXE_KIND_LIB,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RW, bytes(0x100)),
    ],
    build_sym0(
        lib_id="libmath",
        lib_ver=(1, 0, 0, 0),
        exports=[("add_one", SEG_RW, 0x2000, CONTRACT_ADD_ONE, 0)],
    ),
)
lib_exp_rw_p = write_bin("lib_exp_rw.exe", lib_exp_rw)
rc = run_cli("b", app_valid_p, chr(41), lib_exp_rw_p)
assert rc == err_rc(LOAD_ERR_BAD_EXPORT), f"{label}: export in SEG_RW expected BAD_EXPORT, got rc={rc}"
rc = run_cli("s", lib_exp_rw_p)
assert rc == err_rc(LOAD_ERR_BAD_EXPORT), f"{label}: validate_sym0 export in SEG_RW expected BAD_EXPORT, got rc={rc}"

# 2. export claiming SEG_RX but pointing into SEG_RW (kind mismatch)
lib_exp_wrong_seg = build_exe(
    EXE_KIND_LIB,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RW, bytes(0x100)),
    ],
    build_sym0(
        lib_id="libmath",
        lib_ver=(1, 0, 0, 0),
        exports=[("add_one", SEG_RX, 0x2000, CONTRACT_ADD_ONE, 0)],
    ),
)
rc = run_cli("b", app_valid_p, chr(41), write_bin("lib_exp_wrong_seg.exe", lib_exp_wrong_seg))
assert rc == err_rc(LOAD_ERR_BAD_EXPORT), f"{label}: export RVA in SEG_RW with seg_kind=RX expected BAD_EXPORT, got rc={rc}"

# 3. export pointing out-of-bounds of SEG_RX (0x2000 when SEG_RX is [0x1000..0x2000))
lib_exp_oob = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add1)],
    build_sym0(
        lib_id="libmath",
        lib_ver=(1, 0, 0, 0),
        exports=[("add_one", SEG_RX, 0x2000, CONTRACT_ADD_ONE, 0)],
    ),
)
rc = run_cli("b", app_valid_p, chr(41), write_bin("lib_exp_oob.exe", lib_exp_oob))
assert rc == err_rc(LOAD_ERR_BAD_EXPORT), f"{label}: OOB export expected BAD_EXPORT, got rc={rc}"
print(f"  [{label}] PASS: Bad export.vaddr_rva (SEG_RW, mismatched seg_kind, OOB) fails closed with LOAD_ERR_BAD_EXPORT")

# ---------------------------------------------------------------------------
# Test J: Strict 2-level isolation (no flat global namespace / no interposition) & other guardrails
# ---------------------------------------------------------------------------
# Only libother loaded (exports "add_one"!), app asks for ("libmath", "add_one") -> LIB_NOT_FOUND!
rc = run_cli("b", app_valid_p, chr(41), lib_other_p)
assert rc == err_rc(LOAD_ERR_LIB_NOT_FOUND), f"{label}: 2-level isolation expected LIB_NOT_FOUND, got rc={rc}"

# App asks for ("libmath", "missing_fn") with both libmath & libother loaded -> SYM_NOT_FOUND!
app_missing_sym = build_exe(
    EXE_KIND_USER,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RO_REL, bytes(0x1000)),
    ],
    build_sym0(imports=[("libmath", "missing_fn", (1, 0, 0, 0), 0x2000, CONTRACT_ADD_ONE, 0)]),
    entry_rva=0x1000,
)
rc = run_cli("b", write_bin("app_missing_sym.exe", app_missing_sym), chr(41), lib_v100_p, lib_other_p)
assert rc == err_rc(LOAD_ERR_SYM_NOT_FOUND), f"{label}: missing symbol expected SYM_NOT_FOUND, got rc={rc}"

# Passing a EXE_KIND_USER image in libs[] -> LOAD_ERR_NOT_LIB
rc = run_cli("b", app_valid_p, chr(41), app_valid_p)
assert rc == err_rc(LOAD_ERR_NOT_LIB), f"{label}: USER image passed as lib expected NOT_LIB, got rc={rc}"

# Consumer with NO SYM0 extension -> (LOAD_OK, 0)
app_no_sym0 = build_exe(
    EXE_KIND_USER,
    [(0x1000, 0x1000, SEG_RX, code_add1)],
    sym0_payload=None,
    entry_rva=0x1000,
)
rc = run_cli("z", write_bin("app_no_sym0.exe", app_no_sym0))
assert rc == 0, f"{label}: consumer without SYM0 expected (LOAD_OK, 0), got rc={rc}"

# Bad SYM0 version -> LOAD_ERR_BAD_SYM0
lib_bad_ver = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add1)],
    build_sym0(lib_id="libmath", lib_ver=(1, 0, 0, 0), version=99),
)
rc = run_cli("s", write_bin("lib_bad_ver.exe", lib_bad_ver))
assert rc == err_rc(LOAD_ERR_BAD_SYM0), f"{label}: bad SYM0 version expected BAD_SYM0, got rc={rc}"

# EXE_KIND_LIB with empty lib_id -> LOAD_ERR_BAD_SYM0
lib_empty_id = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add1)],
    build_sym0(lib_id="", lib_ver=(1, 0, 0, 0)),
)
rc = run_cli("s", write_bin("lib_empty_id.exe", lib_empty_id))
assert rc == err_rc(LOAD_ERR_BAD_SYM0), f"{label}: LIB with empty lib_id expected BAD_SYM0, got rc={rc}"

# Unaligned exports_off -> LOAD_ERR_BAD_SYM0
lib_unaligned_exp = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add1)],
    build_sym0(
        lib_id="libmath",
        lib_ver=(1, 0, 0, 0),
        exports=[("add_one", SEG_RX, 0x1000, CONTRACT_ADD_ONE, 0)],
        bad_exports_off=49,
    ),
)
rc = run_cli("s", write_bin("lib_unaligned_exp.exe", lib_unaligned_exp))
assert rc == err_rc(LOAD_ERR_BAD_SYM0), f"{label}: unaligned exports_off expected BAD_SYM0, got rc={rc}"

# Embedded NUL in export name -> LOAD_ERR_BAD_SYM0
lib_nul_name = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add1)],
    build_sym0(
        lib_id="libmath",
        lib_ver=(1, 0, 0, 0),
        exports=[(b"add\x00one", SEG_RX, 0x1000, CONTRACT_ADD_ONE, 0)],
    ),
)
rc = run_cli("s", write_bin("lib_nul_name.exe", lib_nul_name))
assert rc == err_rc(LOAD_ERR_BAD_SYM0), f"{label}: embedded NUL in export name expected BAD_SYM0, got rc={rc}"

# Non-zero Sym0Export._pad -> LOAD_ERR_BAD_SYM0
lib_bad_pad = build_exe(
    EXE_KIND_LIB,
    [(0x1000, 0x1000, SEG_RX, code_add1)],
    build_sym0(
        lib_id="libmath",
        lib_ver=(1, 0, 0, 0),
        exports=[("add_one", SEG_RX, 0x1000, CONTRACT_ADD_ONE, 1)],
    ),
)
rc = run_cli("s", write_bin("lib_bad_pad.exe", lib_bad_pad))
assert rc == err_rc(LOAD_ERR_BAD_SYM0), f"{label}: non-zero Sym0Export._pad expected BAD_SYM0, got rc={rc}"

# Valid SEG_RO data export succeeds in lookup_export
lib_ro_exp = build_exe(
    EXE_KIND_LIB,
    [
        (0x1000, 0x1000, SEG_RX, code_add1),
        (0x2000, 0x1000, SEG_RO, b"CONST_TABLE\x00"),
    ],
    build_sym0(
        lib_id="libconst",
        lib_ver=(1, 0, 0, 0),
        exports=[("k_table", SEG_RO, 0x2000, 0xCAFEBABE12345678, 0)],
    ),
)
rc = run_cli("l", write_bin("lib_ro_exp.exe", lib_ro_exp), "k_table", exp_out_p)
assert rc == 0, f"{label}: valid SEG_RO export lookup_export failed rc={rc}"
noff, nlen, skind, epad, vrva, chash = struct.unpack("<IHBBQQ", open(exp_out_p, "rb").read())
assert skind == SEG_RO and vrva == 0x2000 and chash == 0xCAFEBABE12345678, f"{label}: unexpected SEG_RO export"

print(f"  [{label}] PASS: 2-level isolation, SYM_NOT_FOUND, NOT_LIB, no-SYM0, SEG_RO export, and BAD_SYM0 guardrails verified.")
PYEOF
}

RAN=0
if [ "$X64_CAN_RUN" -eq 1 ]; then
	if [ "$HOST_ARCH" = "x86_64" ]; then
		run_load_suite "$TMP/gload_x64" "native-x86_64" 1 "sysv_x64" "$TMP/run_x64"
	else
		run_load_suite "$X64_QEMU $TMP/gload_x64" "qemu-x86_64" 1 "sysv_x64" "$TMP/run_x64"
	fi
	RAN=$((RAN + 1))
fi

if [ "$A64_CAN_RUN" -eq 1 ] || [ -n "$A64_QEMU" ]; then
	if [ "$HOST_ARCH" = "aarch64" ]; then
		run_load_suite "$TMP/gload_a64" "native-aarch64" 2 "aapcs64" "$TMP/run_a64"
	elif [ -n "$A64_SYSROOT" ]; then
		run_load_suite "$A64_QEMU -L $A64_SYSROOT $TMP/gload_a64" "qemu-aarch64" 2 "aapcs64" "$TMP/run_a64"
	else
		run_load_suite "$A64_QEMU $TMP/gload_a64" "qemu-aarch64" 2 "aapcs64" "$TMP/run_a64"
	fi
	RAN=$((RAN + 1))
fi

if [ "$RAN" -eq 0 ]; then
	echo "FAIL: neither x86_64 nor aarch64 runner available!"
	exit 1
fi

echo "PASS: test_std_exe_load.sh completed cleanly across $RAN architecture(s)!"
