// exe/loader.asm — Layer 1: Freestanding Integer-Only (no_simd) EXE_KIND_LIB & SYM0 2-Level Eager Binder
// Normative specification: Issue #95 (eager 2-level (lib_id, symbol) binding, SemVer caret matching,
// contract-hash pinning, strict SEG_RO_REL + W^X bounds; zero flat global namespace, zero lazy PLT).
// Dependencies: Layer 0 (exe/abi/exe.asm, std/abi/version.asm), Layer 1 (exe/exe.asm).
// Zero heap allocations, zero hidden mutable globals, 0 bytes emitted on import,
// 100% --no-simd + --contracts PROVEN + pin-safe (r15/x28) on both sysv_x64 and aapcs64.
// Callers emitting exe_load.text must also emit crc.rodata, crc.text, exefmt.text.

module_version 1, 0, 0

import "abi/exe.asm" as exe
import "std/abi/version.asm" as ver
import "exe.asm" as exefmt

// ---- Binder / Loader Error Codes ----
LOAD_OK                    = 0
LOAD_ERR_INVALID_EXE       = -1
LOAD_ERR_NOT_LIB           = -2
LOAD_ERR_BAD_SYM0          = -3
LOAD_ERR_LIB_NOT_FOUND     = -4
LOAD_ERR_SYM_NOT_FOUND     = -5
LOAD_ERR_VERSION_MISMATCH  = -6
LOAD_ERR_CONTRACT_MISMATCH = -7
LOAD_ERR_BAD_EXPORT        = -8
LOAD_ERR_BAD_SLOT          = -9

// ---- Mapped Library Descriptor (24 bytes) ----
struct LoadedLib, layout=c
	file_buf:    u64            // +0x00  raw EXE_KIND_LIB bytes
	file_len:    u64            // +0x08  raw EXE_KIND_LIB byte length
	mapped_base: u64            // +0x10  runtime virtual base where library image is mapped
end
assert LoadedLib.SIZE == 24
assert LoadedLib.file_buf == 0
assert LoadedLib.file_len == 8
assert LoadedLib.mapped_base == 16

if_abi none
else

	// ============================================================================
	// Machine-Checkable Contracts (--no-simd, pin-safe r15/x28)
	// ============================================================================

	contract _bytes_eq
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.t0, abi.t1, flags
		stack_max 0
		stack_net 0
	end

	contract _check_str
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.t0, abi.t1, flags
		stack_max 0
		stack_net 0
	end

	contract _ranges_overlap
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, flags
		stack_max 0
		stack_net 0
	end

	contract _find_export_in_sym0
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.volatile_gp, flags
		stack_max 96
		stack_net 0
	end

	contract _resolve_import
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0, abi.ret1
		clobbers  abi.volatile_gp, flags
		stack_max 224
		stack_net 0
	end

	// hydro: function semver_matches(lib_ver: *const ver.SemVer, req_ver: *const ver.SemVer): u64
	contract semver_matches
		inputs    abi.arg0, abi.arg1
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.t0, abi.t1, flags
		stack_max 0
		stack_net 0
	end

	// hydro: function validate_sym0(buf: *const u8, buf_len: usize, sym0_off: usize, sym0_size: usize): i64
	contract validate_sym0
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.volatile_gp, flags
		stack_max 192
		stack_net 0
	end

	// hydro: function lookup_export(lib_buf: *const u8, lib_len: usize, sym_name: *const u8, sym_len: usize, out_export: *exe.Sym0Export): i64
	contract lookup_export
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
		outputs   abi.ret0
		clobbers  abi.volatile_gp, flags
		stack_max 1152
		stack_net 0
	end

	// hydro: function bind_imports(app_buf: *const u8, app_len: usize, app_mapped_base: u64, libs: *const LoadedLib, lib_count: usize): (i64, usize)
	contract bind_imports
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
		outputs   abi.ret0, abi.ret1
		clobbers  abi.volatile_gp, flags
		stack_max 1280
		stack_net 0
	end

	// ============================================================================
	// Implementation (region text, align=16)
	// ============================================================================

	region text, align=16

	// _bytes_eq(arg0=p1, arg1=l1, arg2=p2, arg3=l2) -> ret0=1_equal/0_diff
	_bytes_eq:
		do
			let p1 @ abi.arg0, l1 @ abi.arg1, p2 @ abi.arg2, l2 @ abi.arg3
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

			if l1 ~= l2 then
				r0 = 0
				ret
			end
			l2 = 0
			while l2 <u l1 do
				t0 = mem8[p1 + l2]
				t1 = mem8[p2 + l2]
				if t0 ~= t1 then
					r0 = 0
					ret
				end
				l2 += 1
			end
			r0 = 1
			ret
		end

	// _check_str(arg0=str_base, arg1=str_len, arg2=off, arg3=len) -> ret0=1_valid/0_bad
	// Validates non-empty string slice [off, off+len) inside str_base[0..str_len) with no embedded NUL.
	_check_str:
		do
			let base @ abi.arg0, slen @ abi.arg1, off @ abi.arg2, nlen @ abi.arg3
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

			if nlen == 0 then
				r0 = 0
				ret
			end
			t0 = off
			t0 += nlen
			if t0 <u off then
				r0 = 0
				ret
			end
			if t0 >u slen then
				r0 = 0
				ret
			end
			t0 = base
			t0 += off
			off = 0
			while off <u nlen do
				t1 = mem8[t0 + off]
				if t1 == 0 then
					r0 = 0
					ret
				end
				off += 1
			end
			r0 = 1
			ret
		end

	// _ranges_overlap(arg0=start1, arg1=end1, arg2=start2, arg3=end2) -> ret0=1_overlap/0_disjoint
	_ranges_overlap:
		do
			let start1 @ abi.arg0, end1 @ abi.arg1, start2 @ abi.arg2, end2 @ abi.arg3
			let r0 @ abi.ret0

			if start1 == end1 then
				r0 = 0
				ret
			end
			if start2 == end2 then
				r0 = 0
				ret
			end
			if start1 <u end2 then
				if start2 <u end1 then
					r0 = 1
					ret
				end
			end
			r0 = 0
			ret
		end

	// semver_matches(arg0=lib_ver_ptr, arg1=req_ver_ptr) -> ret0=1_match/0_mismatch
	// Enforces exact SemVer caret rules:
	//   req.major > 0:                lib.major == req.major && (lib.minor > req.minor || (lib.minor == req.minor && lib.patch >= req.patch))
	//   req.major == 0 && minor > 0:  lib.major == 0 && lib.minor == req.minor && lib.patch >= req.patch
	//   req.major == 0 && minor == 0: lib.major == 0 && lib.minor == 0 && lib.patch == req.patch
	semver_matches:
		do
			let lib_p @ abi.arg0, req_p @ abi.arg1
			let lv @ abi.arg2, rv @ abi.arg3
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

			if lib_p == 0 then
				r0 = 0
				ret
			end
			if req_p == 0 then
				r0 = 0
				ret
			end

			lv = mem16[lib_p + ver.SemVer.major]
			rv = mem16[req_p + ver.SemVer.major]
			if lv ~= rv then
				r0 = 0
				ret
			end

			t0 = mem16[lib_p + ver.SemVer.pre]
			t1 = mem16[req_p + ver.SemVer.pre]
			if t0 ~= ver.SEMVER_PRE_NONE then
				if t1 == ver.SEMVER_PRE_NONE then
					r0 = 0
					ret
				end
				if t0 <u t1 then
					r0 = 0
					ret
				end
				lv = mem16[lib_p + ver.SemVer.minor]
				rv = mem16[req_p + ver.SemVer.minor]
				if lv ~= rv then
					r0 = 0
					ret
				end
				lv = mem16[lib_p + ver.SemVer.patch]
				rv = mem16[req_p + ver.SemVer.patch]
				if lv ~= rv then
					r0 = 0
					ret
				end
				r0 = 1
				ret
			end

			t0 = lv
			lv = mem16[lib_p + ver.SemVer.minor]
			rv = mem16[req_p + ver.SemVer.minor]
			if t0 ~= 0 then
				if lv >u rv then
					r0 = 1
					ret
				end
				if lv <u rv then
					r0 = 0
					ret
				end
				lv = mem16[lib_p + ver.SemVer.patch]
				rv = mem16[req_p + ver.SemVer.patch]
				if lv >=u rv then
					r0 = 1
					ret
				end
				r0 = 0
				ret
			end

			if lv ~= rv then
				r0 = 0
				ret
			end
			if rv ~= 0 then
				lv = mem16[lib_p + ver.SemVer.patch]
				rv = mem16[req_p + ver.SemVer.patch]
				if lv >=u rv then
					r0 = 1
					ret
				end
				r0 = 0
				ret
			end

			lv = mem16[lib_p + ver.SemVer.patch]
			rv = mem16[req_p + ver.SemVer.patch]
			if lv == rv then
				r0 = 1
				ret
			end
			r0 = 0
			ret
		end

	// validate_sym0(arg0=buf, arg1=buf_len, arg2=sym0_off, arg3=sym0_size) -> ret0=LOAD_OK / LOAD_ERR_*
	validate_sym0:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
			let buf_s @ abi.s0, sym_s @ abi.s1, ssz_s @ abi.s2, str_s @ abi.s3, idx_s @ abi.s4

			if a0 == 0 then
				movi @r0, LOAD_ERR_BAD_SYM0
				ret
			end
			if a1 <u exe.ExeHeader.SIZE then
				movi @r0, LOAD_ERR_INVALID_EXE
				ret
			end
			t0:32 = mem32[a0 + exe.ExeHeader.magic]
			movi @t1:32, exe.EXE_MAGIC
			if t0:32 ~= t1:32 then
				movi @r0, LOAD_ERR_INVALID_EXE
				ret
			end
			t0 = mem8[a0 + exe.ExeHeader.seg_count]
			if t0 == 0 then
				movi @r0, LOAD_ERR_INVALID_EXE
				ret
			end
			if t0 >u exe.EXE_MAX_SEGS then
				movi @r0, LOAD_ERR_INVALID_EXE
				ret
			end
			t0 <<= 5
			t0 += exe.ExeHeader.SIZE
			if t0 >u a1 then
				movi @r0, LOAD_ERR_INVALID_EXE
				ret
			end

			// Validate SYM0 slice alignment and bounds
			t0 = a2
			t0 &= 7
			if t0 ~= 0 then
				movi @r0, LOAD_ERR_BAD_SYM0
				ret
			end
			if a3 <u exe.Sym0Header.SIZE then
				movi @r0, LOAD_ERR_BAD_SYM0
				ret
			end
			movi @t0, exe.EXE_CAP_SYM0
			if a3 >u t0 then
				movi @r0, LOAD_ERR_BAD_SYM0
				ret
			end
			t0 = a2
			t0 += a3
			if t0 <u a2 then
				movi @r0, LOAD_ERR_BAD_SYM0
				ret
			end
			if t0 >u a1 then
				movi @r0, LOAD_ERR_BAD_SYM0
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(scnt: u64, slen: u64, exp_s: u64, exp_e: u64, imp_s: u64, imp_e: u64, str_off: u64, str_e: u64, cnt: u64, tbl: u64, cur: u64), align 16
				buf_s = a0
				sym_s = a0
				sym_s += a2
				ssz_s = a3
				t0 = mem8[buf_s + exe.ExeHeader.seg_count]
				mem64[stack + frame.scnt] = t0

				// 1. Validate Sym0Header version, flags, and zero padding
				t0 = mem16[sym_s + exe.Sym0Header.version]
				if t0 ~= exe.SYM0_VERSION then
					movi @r0, LOAD_ERR_BAD_SYM0
					goto .vs_done
				end
				t0 = mem16[sym_s + exe.Sym0Header.flags]
				t1 = mem16[sym_s + exe.Sym0Header._pad0]
				t0 |= t1
				t1:32 = mem32[sym_s + exe.Sym0Header._pad1]
				t0 |= t1
				if t0 ~= 0 then
					movi @r0, LOAD_ERR_BAD_SYM0
					goto .vs_done
				end

				// 2. Validate string table bounds
				a4:32 = mem32[sym_s + exe.Sym0Header.strings_off]
				a5:32 = mem32[sym_s + exe.Sym0Header.strings_len]
				if a5 ~= 0 then
					if a4 <u exe.Sym0Header.SIZE then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					t0 = a4
					t0 += a5
					if t0 <u a4 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					if t0 >u ssz_s then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					mem64[stack + frame.str_off] = a4
					mem64[stack + frame.str_e] = t0
				else
					if a4 >u ssz_s then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					mem64[stack + frame.str_off] = a4
					mem64[stack + frame.str_e] = a4
				end
				str_s = sym_s
				str_s += a4
				mem64[stack + frame.slen] = a5

				// 3. Validate lib_id (mandatory non-empty for EXE_KIND_LIB)
				a2:32 = mem32[sym_s + exe.Sym0Header.lib_id_off]
				a3 = mem16[sym_s + exe.Sym0Header.lib_id_len]
				t0 = mem8[buf_s + exe.ExeHeader.kind]
				if t0 == exe.EXE_KIND_LIB then
					if a3 == 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
				end
				if a3 ~= 0 then
					a0 = str_s
					a1 = mem64[stack + frame.slen]
					invoke _check_str
					if r0 == 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
				else
					t1 = mem64[stack + frame.slen]
					if a2 >u t1 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
				end

				// 4. Validate exports table bounds and natural 8-byte alignment
				a4:32 = mem32[sym_s + exe.Sym0Header.exports_off]
				a5:32 = mem32[sym_s + exe.Sym0Header.export_count]
				if a5 ~= 0 then
					movi @t0, 0x10000
					if a5 >u t0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					if a4 <u exe.Sym0Header.SIZE then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					t0 = a4
					t0 &= 7
					if t0 ~= 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					// export_bytes = export_count * 24
					t0 = a5
					t0 <<= 4
					t1 = a5
					t1 <<= 3
					t0 += t1
					t0 += a4
					if t0 <u a4 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					if t0 >u ssz_s then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					mem64[stack + frame.exp_s] = a4
					mem64[stack + frame.exp_e] = t0
				else
					if a4 >u ssz_s then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					mem64[stack + frame.exp_s] = a4
					mem64[stack + frame.exp_e] = a4
				end

				// 5. Validate imports table bounds and natural 8-byte alignment
				a4:32 = mem32[sym_s + exe.Sym0Header.imports_off]
				a5:32 = mem32[sym_s + exe.Sym0Header.import_count]
				if a5 ~= 0 then
					movi @t0, 0x10000
					if a5 >u t0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					if a4 <u exe.Sym0Header.SIZE then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					t0 = a4
					t0 &= 7
					if t0 ~= 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					// import_bytes = import_count * 40
					t0 = a5
					t0 <<= 5
					t1 = a5
					t1 <<= 3
					t0 += t1
					t0 += a4
					if t0 <u a4 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					if t0 >u ssz_s then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					mem64[stack + frame.imp_s] = a4
					mem64[stack + frame.imp_e] = t0
				else
					if a4 >u ssz_s then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end
					mem64[stack + frame.imp_s] = a4
					mem64[stack + frame.imp_e] = a4
				end

				// 6. Verify exports, imports, and strings sub-ranges do not overlap
				a0 = mem64[stack + frame.exp_s]
				a1 = mem64[stack + frame.exp_e]
				a2 = mem64[stack + frame.imp_s]
				a3 = mem64[stack + frame.imp_e]
				invoke _ranges_overlap
				if r0 ~= 0 then
					movi @r0, LOAD_ERR_BAD_SYM0
					goto .vs_done
				end
				a0 = mem64[stack + frame.exp_s]
				a1 = mem64[stack + frame.exp_e]
				a2 = mem64[stack + frame.str_off]
				a3 = mem64[stack + frame.str_e]
				invoke _ranges_overlap
				if r0 ~= 0 then
					movi @r0, LOAD_ERR_BAD_SYM0
					goto .vs_done
				end
				a0 = mem64[stack + frame.imp_s]
				a1 = mem64[stack + frame.imp_e]
				a2 = mem64[stack + frame.str_off]
				a3 = mem64[stack + frame.str_e]
				invoke _ranges_overlap
				if r0 ~= 0 then
					movi @r0, LOAD_ERR_BAD_SYM0
					goto .vs_done
				end

				// 7. Validate every Sym0Export entry (name, zero pad, strict SEG_RX|SEG_RO bounds)
				a5:32 = mem32[sym_s + exe.Sym0Header.export_count]
				mem64[stack + frame.cnt] = a5
				t0 = mem64[stack + frame.exp_s]
				t0 += sym_s
				mem64[stack + frame.tbl] = t0
				idx_s = 0
				while idx_s <u a5 do
					t0 = idx_s
					t0 <<= 4
					t1 = idx_s
					t1 <<= 3
					t0 += t1
					t1 = mem64[stack + frame.tbl]
					t0 += t1
					mem64[stack + frame.cur] = t0

					t1 = mem8[t0 + exe.Sym0Export._pad]
					if t1 ~= 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end

					a0 = str_s
					a1 = mem64[stack + frame.slen]
					a2:32 = mem32[t0 + exe.Sym0Export.name_off]
					a3 = mem16[t0 + exe.Sym0Export.name_len]
					invoke _check_str
					if r0 == 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end

					// seg_kind must be SEG_RX or SEG_RO, and vaddr_rva must lie inside a matching segment
					a0 = mem64[stack + frame.cur]
					a1 = mem8[a0 + exe.Sym0Export.seg_kind]
					if a1 ~= exe.SEG_RX then
						if a1 ~= exe.SEG_RO then
							movi @r0, LOAD_ERR_BAD_EXPORT
							goto .vs_done
						end
					end
					a2 = mem64[a0 + exe.Sym0Export.vaddr_rva]
					a3 = mem64[stack + frame.scnt]
					a4 = 0
					a5 = 0                          // matched flag
					while a4 <u a3 do
						t0 = a4
						t0 <<= 5
						t0 += buf_s
						t0 += exe.ExeHeader.SIZE
						t1 = mem8[t0 + exe.ExeSegment.kind]
						if t1 == a1 then
							t1 = mem64[t0 + exe.ExeSegment.vaddr_rva]
							if a2 >=u t1 then
								a0 = mem64[t0 + exe.ExeSegment.mem_size]
								t0:32 = mem32[t0 + exe.ExeSegment.file_size]
								if t0 <u a0 then
									a0 = t0         // min(mem_size, file_size)
								end
								a0 += t1
								if a0 >=u t1 then
									if a2 <u a0 then
										a5 = 1
										break
									end
								end
							end
						end
						a4 += 1
					end
					if a5 == 0 then
						movi @r0, LOAD_ERR_BAD_EXPORT
						goto .vs_done
					end

					idx_s += 1
					a5 = mem64[stack + frame.cnt]
				end

				// 8. Validate every Sym0Import entry (lib/name strings, zero pad, 8B-aligned slot_rva inside SEG_RO_REL)
				a5:32 = mem32[sym_s + exe.Sym0Header.import_count]
				mem64[stack + frame.cnt] = a5
				t0 = mem64[stack + frame.imp_s]
				t0 += sym_s
				mem64[stack + frame.tbl] = t0
				idx_s = 0
				while idx_s <u a5 do
					t0 = idx_s
					t0 <<= 5
					t1 = idx_s
					t1 <<= 3
					t0 += t1
					t1 = mem64[stack + frame.tbl]
					t0 += t1
					mem64[stack + frame.cur] = t0

					t1:32 = mem32[t0 + exe.Sym0Import._pad]
					if t1:32 ~= 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end

					a0 = str_s
					a1 = mem64[stack + frame.slen]
					a2:32 = mem32[t0 + exe.Sym0Import.lib_off]
					a3 = mem16[t0 + exe.Sym0Import.lib_len]
					invoke _check_str
					if r0 == 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end

					t0 = mem64[stack + frame.cur]
					a0 = str_s
					a1 = mem64[stack + frame.slen]
					a2:32 = mem32[t0 + exe.Sym0Import.name_off]
					a3 = mem16[t0 + exe.Sym0Import.name_len]
					invoke _check_str
					if r0 == 0 then
						movi @r0, LOAD_ERR_BAD_SYM0
						goto .vs_done
					end

					// slot_rva must be 8-byte aligned and [slot_rva, slot_rva + 8) strictly inside a SEG_RO_REL segment
					a0 = mem64[stack + frame.cur]
					a1 = mem64[a0 + exe.Sym0Import.slot_rva]
					t0 = a1
					t0 &= 7
					if t0 ~= 0 then
						movi @r0, LOAD_ERR_BAD_SLOT
						goto .vs_done
					end
					a2 = a1
					a2 += 8
					if a2 <u a1 then
						movi @r0, LOAD_ERR_BAD_SLOT
						goto .vs_done
					end
					a3 = mem64[stack + frame.scnt]
					a4 = 0
					a5 = 0                          // matched flag
					while a4 <u a3 do
						t0 = a4
						t0 <<= 5
						t0 += buf_s
						t0 += exe.ExeHeader.SIZE
						t1 = mem8[t0 + exe.ExeSegment.kind]
						if t1 == exe.SEG_RO_REL then
							t1 = mem64[t0 + exe.ExeSegment.vaddr_rva]
							if a1 >=u t1 then
								a0 = mem64[t0 + exe.ExeSegment.mem_size]
								a0 += t1
								if a0 >=u t1 then
									if a2 <=u a0 then
										a5 = 1
										break
									end
								end
							end
						end
						a4 += 1
					end
					if a5 == 0 then
						movi @r0, LOAD_ERR_BAD_SLOT
						goto .vs_done
					end

					idx_s += 1
					a5 = mem64[stack + frame.cnt]
				end

				r0 = LOAD_OK
				.vs_done:
			end
			ret
		end

	// _find_export_in_sym0(arg0=sym0_base, arg1=sym_name, arg2=sym_len, arg3=out_export_or_0) -> ret0=1_found/0_not
	_find_export_in_sym0:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
			let str_s @ abi.s0, exp_s @ abi.s1, name_s @ abi.s2, nlen_s @ abi.s3, idx_s @ abi.s4

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(ecnt: u64, out_p: u64, cur_p: u64), align 16
				t0:32 = mem32[a0 + exe.Sym0Header.strings_off]
				str_s = a0
				str_s += t0
				t0:32 = mem32[a0 + exe.Sym0Header.exports_off]
				exp_s = a0
				exp_s += t0
				t0:32 = mem32[a0 + exe.Sym0Header.export_count]
				mem64[stack + frame.ecnt] = t0
				name_s = a1
				nlen_s = a2
				mem64[stack + frame.out_p] = a3

				idx_s = 0
				t0 = mem64[stack + frame.ecnt]
				while idx_s <u t0 do
					t0 = idx_s
					t0 <<= 4
					t1 = idx_s
					t1 <<= 3
					t0 += t1
					t0 += exp_s
					mem64[stack + frame.cur_p] = t0

					t1:32 = mem32[t0 + exe.Sym0Export.name_off]
					a0 = str_s
					a0 += t1
					a1 = mem16[t0 + exe.Sym0Export.name_len]
					a2 = name_s
					a3 = nlen_s
					invoke _bytes_eq
					if r0 ~= 0 then
						a0 = mem64[stack + frame.out_p]
						if a0 ~= 0 then
							a1 = mem64[stack + frame.cur_p]
							t0 = mem64[a1 + 0]
							mem64[a0 + 0] = t0
							t0 = mem64[a1 + 8]
							mem64[a0 + 8] = t0
							t0 = mem64[a1 + 16]
							mem64[a0 + 16] = t0
						end
						r0 = 1
						goto .fe_done
					end
					idx_s += 1
					t0 = mem64[stack + frame.ecnt]
				end
				r0 = 0
				.fe_done:
			end
			ret
		end

	// lookup_export(arg0=lib_buf, arg1=lib_len, arg2=sym_name, arg3=sym_len, arg4=out_export_or_0) -> ret0=LOAD_OK / LOAD_ERR_*
	lookup_export:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
			let r0 @ abi.ret0, t0 @ abi.t0
			let buf_s @ abi.s0, len_s @ abi.s1, name_s @ abi.s2, nlen_s @ abi.s3, out_s @ abi.s4

			if a0 == 0 then
				movi @r0, LOAD_ERR_INVALID_EXE
				ret
			end
			if a2 == 0 then
				movi @r0, LOAD_ERR_SYM_NOT_FOUND
				ret
			end
			if a3 == 0 then
				movi @r0, LOAD_ERR_SYM_NOT_FOUND
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(info: exefmt.ExeInfo), align 16
				buf_s = a0
				len_s = a1
				name_s = a2
				nlen_s = a3
				out_s = a4

				a0 = buf_s
				a1 = len_s
				a2 = 0
				addr_stack @a3, frame.info
				invoke exefmt.validate
				if r0 ~= 0 then
					movi @r0, LOAD_ERR_INVALID_EXE
					goto .le_done
				end

				addr_stack @a0, frame.info
				t0 = mem8[a0 + exefmt.ExeInfo.kind]
				if t0 ~= exe.EXE_KIND_LIB then
					movi @r0, LOAD_ERR_NOT_LIB
					goto .le_done
				end
				a2:32 = mem32[a0 + exefmt.ExeInfo.sym0_off]
				a3:32 = mem32[a0 + exefmt.ExeInfo.sym0_size]
				if a2 == 0 then
					movi @r0, LOAD_ERR_BAD_SYM0
					goto .le_done
				end

				a0 = buf_s
				a1 = len_s
				invoke validate_sym0
				if r0 ~= LOAD_OK then
					goto .le_done
				end

				addr_stack @a1, frame.info
				a0:32 = mem32[a1 + exefmt.ExeInfo.sym0_off]
				a0 += buf_s
				a1 = name_s
				a2 = nlen_s
				a3 = out_s
				invoke _find_export_in_sym0
				if r0 == 0 then
					movi @r0, LOAD_ERR_SYM_NOT_FOUND
					goto .le_done
				end
				r0 = LOAD_OK
				.le_done:
			end
			ret
		end

	// _resolve_import(arg0=app_sym0, arg1=imp_ptr, arg2=libs, arg3=lib_count) -> (ret0=err, ret1=resolved_va)
	_resolve_import:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
			let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
			let app_str @ abi.s0, imp_s @ abi.s1, libs_s @ abi.s2, lcnt_s @ abi.s3, li_s @ abi.s4

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(exp_copy: exe.Sym0Export, saw_lib: u64, lib_sym0: u64, lib_base: u64, err_loc: i64, va_loc: u64), align 16
				t0:32 = mem32[a0 + exe.Sym0Header.strings_off]
				app_str = a0
				app_str += t0
				imp_s = a1
				libs_s = a2
				lcnt_s = a3

				t0 = 0
				mem64[stack + frame.saw_lib] = t0
				mem64[stack + frame.va_loc] = t0
				movi @t0, LOAD_ERR_LIB_NOT_FOUND
				mem64[stack + frame.err_loc] = t0

				li_s = 0
				while li_s <u lcnt_s do
					// lib_entry = libs_s + li_s * 24
					t0 = li_s
					t0 <<= 4
					t1 = li_s
					t1 <<= 3
					t0 += t1
					t0 += libs_s
					a0 = mem64[t0 + LoadedLib.file_buf]
					a1 = mem64[t0 + LoadedLib.file_len]
					t1 = mem64[t0 + LoadedLib.mapped_base]
					mem64[stack + frame.lib_base] = t1

					movi @a2:32, exe.EXE_EXT_SYM0
					invoke exefmt.find_ext
					if r1 == 0 then
						movi @t0, LOAD_ERR_BAD_SYM0
						mem64[stack + frame.err_loc] = t0
						goto .ri_done
					end
					a2 = r0
					t0 = li_s
					t0 <<= 4
					t1 = li_s
					t1 <<= 3
					t0 += t1
					t0 += libs_s
					t1 = mem64[t0 + LoadedLib.file_buf]
					a0:32 = mem32[a2 + exe.ExeExt.file_off]
					a0 += t1
					mem64[stack + frame.lib_sym0] = a0

					// Strict 2-level library_id match
					t0:32 = mem32[a0 + exe.Sym0Header.strings_off]
					t1:32 = mem32[a0 + exe.Sym0Header.lib_id_off]
					a1 = mem16[a0 + exe.Sym0Header.lib_id_len]
					a0 += t0
					a0 += t1
					t0:32 = mem32[imp_s + exe.Sym0Import.lib_off]
					a2 = app_str
					a2 += t0
					a3 = mem16[imp_s + exe.Sym0Import.lib_len]
					invoke _bytes_eq
					if r0 == 0 then
						li_s += 1
						continue
					end

					// Library ID matched; verify SemVer caret compatibility
					t0 = 1
					mem64[stack + frame.saw_lib] = t0
					a0 = mem64[stack + frame.lib_sym0]
					a0 += exe.Sym0Header.lib_ver
					a1 = imp_s
					a1 += exe.Sym0Import.req_ver
					invoke semver_matches
					if r0 == 0 then
						li_s += 1
						continue
					end

					// Compatible library found: resolve symbol strictly inside THIS library
					a0 = mem64[stack + frame.lib_sym0]
					t0:32 = mem32[imp_s + exe.Sym0Import.name_off]
					a1 = app_str
					a1 += t0
					a2 = mem16[imp_s + exe.Sym0Import.name_len]
					addr_stack @a3, frame.exp_copy
					invoke _find_export_in_sym0
					if r0 == 0 then
						movi @t0, LOAD_ERR_SYM_NOT_FOUND
						mem64[stack + frame.err_loc] = t0
						goto .ri_done
					end

					// Strict contract fingerprint match
					addr_stack @a0, frame.exp_copy
					t0 = mem64[a0 + exe.Sym0Export.contract_hash]
					t1 = mem64[imp_s + exe.Sym0Import.contract_hash]
					if t0 ~= t1 then
						movi @t0, LOAD_ERR_CONTRACT_MISMATCH
						mem64[stack + frame.err_loc] = t0
						goto .ri_done
					end

					// Compute resolved VA = lib.mapped_base + exp.vaddr_rva (overflow-safe)
					t0 = mem64[stack + frame.lib_base]
					t1 = mem64[a0 + exe.Sym0Export.vaddr_rva]
					t0 += t1
					if t0 <u t1 then
						movi @t0, LOAD_ERR_BAD_EXPORT
						mem64[stack + frame.err_loc] = t0
						goto .ri_done
					end
					mem64[stack + frame.va_loc] = t0
					t0 = LOAD_OK
					mem64[stack + frame.err_loc] = t0
					goto .ri_done
				end

				t0 = mem64[stack + frame.saw_lib]
				if t0 ~= 0 then
					movi @t0, LOAD_ERR_VERSION_MISMATCH
					mem64[stack + frame.err_loc] = t0
				end

				.ri_done:
				r0 = mem64[stack + frame.err_loc]
				r1 = mem64[stack + frame.va_loc]
			end
			ret
		end

	// bind_imports(arg0=app_buf, arg1=app_len, arg2=app_mapped_base, arg3=libs, arg4=lib_count) -> (ret0=err, ret1=bound_count)
	bind_imports:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
			let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
			let app_s @ abi.s0, base_s @ abi.s1, libs_s @ abi.s2, lcnt_s @ abi.s3, idx_s @ abi.s4

			if a0 == 0 then
				movi @r0, LOAD_ERR_INVALID_EXE
				r1 = 0
				ret
			end
			if a4 ~= 0 then
				if a3 == 0 then
					movi @r0, LOAD_ERR_INVALID_EXE
					r1 = 0
					ret
				end
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(app_info: exefmt.ExeInfo, lib_info: exefmt.ExeInfo, app_len: u64, app_sym0: u64, imp_tbl: u64, imp_cnt: u64, err_loc: i64, bound_loc: u64), align 16
				app_s = a0
				mem64[stack + frame.app_len] = a1
				base_s = a2
				libs_s = a3
				lcnt_s = a4
				t0 = 0
				mem64[stack + frame.bound_loc] = t0
				movi @t0, LOAD_ERR_INVALID_EXE
				mem64[stack + frame.err_loc] = t0

				// 1. Validate consumer EXE1 image
				a0 = app_s
				a1 = mem64[stack + frame.app_len]
				a2 = 0
				addr_stack @a3, frame.app_info
				invoke exefmt.validate
				if r0 ~= 0 then
					movi @t0, LOAD_ERR_INVALID_EXE
					mem64[stack + frame.err_loc] = t0
					goto .bi_done
				end

				// If no SYM0 extension on consumer, succeed cleanly with 0 bound imports
				addr_stack @a0, frame.app_info
				a2:32 = mem32[a0 + exefmt.ExeInfo.sym0_off]
				a3:32 = mem32[a0 + exefmt.ExeInfo.sym0_size]
				if a2 == 0 then
					t0 = LOAD_OK
					mem64[stack + frame.err_loc] = t0
					goto .bi_done
				end

				// Validate consumer SYM0 (headers, strings, exports, and SEG_RO_REL slot_rva bounds)
				a0 = app_s
				a1 = mem64[stack + frame.app_len]
				invoke validate_sym0
				if r0 ~= LOAD_OK then
					mem64[stack + frame.err_loc] = r0
					goto .bi_done
				end

				// 2. Validate every LoadedLib in libs[0..lib_count-1] is a valid EXE_KIND_LIB with valid SYM0
				idx_s = 0
				while idx_s <u lcnt_s do
					t0 = idx_s
					t0 <<= 4
					t1 = idx_s
					t1 <<= 3
					t0 += t1
					t0 += libs_s
					a0 = mem64[t0 + LoadedLib.file_buf]
					a1 = mem64[t0 + LoadedLib.file_len]
					if a0 == 0 then
						movi @t0, LOAD_ERR_INVALID_EXE
						mem64[stack + frame.err_loc] = t0
						goto .bi_done
					end
					a2 = 0
					addr_stack @a3, frame.lib_info
					invoke exefmt.validate
					if r0 ~= 0 then
						movi @t0, LOAD_ERR_INVALID_EXE
						mem64[stack + frame.err_loc] = t0
						goto .bi_done
					end
					addr_stack @a0, frame.lib_info
					t0 = mem8[a0 + exefmt.ExeInfo.kind]
					if t0 ~= exe.EXE_KIND_LIB then
						movi @t0, LOAD_ERR_NOT_LIB
						mem64[stack + frame.err_loc] = t0
						goto .bi_done
					end
					a2:32 = mem32[a0 + exefmt.ExeInfo.sym0_off]
					a3:32 = mem32[a0 + exefmt.ExeInfo.sym0_size]
					if a2 == 0 then
						movi @t0, LOAD_ERR_BAD_SYM0
						mem64[stack + frame.err_loc] = t0
						goto .bi_done
					end

					t0 = idx_s
					t0 <<= 4
					t1 = idx_s
					t1 <<= 3
					t0 += t1
					t0 += libs_s
					a0 = mem64[t0 + LoadedLib.file_buf]
					a1 = mem64[t0 + LoadedLib.file_len]
					invoke validate_sym0
					if r0 ~= LOAD_OK then
						mem64[stack + frame.err_loc] = r0
						goto .bi_done
					end
					idx_s += 1
				end

				// Locate consumer SYM0 header and imports table
				addr_stack @a0, frame.app_info
				t0:32 = mem32[a0 + exefmt.ExeInfo.sym0_off]
				t0 += app_s
				mem64[stack + frame.app_sym0] = t0
				t1:32 = mem32[t0 + exe.Sym0Header.import_count]
				mem64[stack + frame.imp_cnt] = t1
				if t1 == 0 then
					t0 = LOAD_OK
					mem64[stack + frame.err_loc] = t0
					goto .bi_done
				end
				if base_s == 0 then
					movi @t0, LOAD_ERR_BAD_SLOT
					mem64[stack + frame.err_loc] = t0
					goto .bi_done
				end
				a1:32 = mem32[t0 + exe.Sym0Header.imports_off]
				t0 += a1
				mem64[stack + frame.imp_tbl] = t0

				// 3. Pass 1 (atomic fail-closed verification): resolve every import before mutating any SEG_RO_REL slot
				idx_s = 0
				t0 = mem64[stack + frame.imp_cnt]
				while idx_s <u t0 do
					t0 = idx_s
					t0 <<= 5
					t1 = idx_s
					t1 <<= 3
					t0 += t1
					t1 = mem64[stack + frame.imp_tbl]
					t0 += t1                        // imp_ptr

					// Verify app_mapped_base + slot_rva does not overflow
					a1 = mem64[t0 + exe.Sym0Import.slot_rva]
					a2 = base_s
					a2 += a1
					if a2 <u base_s then
						movi @t0, LOAD_ERR_BAD_SLOT
						mem64[stack + frame.err_loc] = t0
						goto .bi_done
					end

					a0 = mem64[stack + frame.app_sym0]
					a1 = t0
					a2 = libs_s
					a3 = lcnt_s
					invoke _resolve_import
					if r0 ~= LOAD_OK then
						mem64[stack + frame.err_loc] = r0
						goto .bi_done
					end
					idx_s += 1
					t0 = mem64[stack + frame.imp_cnt]
				end

				// 4. Pass 2 (eager write): populate every SEG_RO_REL slot before caller seals PROT_READ
				idx_s = 0
				t0 = mem64[stack + frame.imp_cnt]
				while idx_s <u t0 do
					t0 = idx_s
					t0 <<= 5
					t1 = idx_s
					t1 <<= 3
					t0 += t1
					t1 = mem64[stack + frame.imp_tbl]
					t0 += t1

					a0 = mem64[stack + frame.app_sym0]
					a1 = t0
					a2 = libs_s
					a3 = lcnt_s
					invoke _resolve_import
					if r0 ~= LOAD_OK then
						mem64[stack + frame.err_loc] = r0
						goto .bi_done
					end

					t0 = idx_s
					t0 <<= 5
					t1 = idx_s
					t1 <<= 3
					t0 += t1
					t1 = mem64[stack + frame.imp_tbl]
					t0 += t1
					t1 = mem64[t0 + exe.Sym0Import.slot_rva]
					t1 += base_s
					mem64[t1] = r1

					idx_s += 1
					t0 = mem64[stack + frame.imp_cnt]
				end

				t0 = mem64[stack + frame.imp_cnt]
				mem64[stack + frame.bound_loc] = t0
				t0 = LOAD_OK
				mem64[stack + frame.err_loc] = t0

				.bi_done:
				r0 = mem64[stack + frame.err_loc]
				r1 = mem64[stack + frame.bound_loc]
			end
			ret
		end

	end
end
