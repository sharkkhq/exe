// exe/exe.asm — Layer 1: Freestanding Integer-Only (no_simd) EXE1 Validator, DEP0 & SIG0 Verifier
// Normative specification: sharkkhq/exe docs/exe-v1-format.md (§5.1)
// Dependencies: Layer 0 (exe/abi/exe.asm), Layer 1 (std/hash/crc32c.asm, std/crypto/blake3.asm, std/crypto/ed25519.asm).
// Zero heap allocations, zero hidden mutable globals, 0 bytes emitted on import,
// 100% --no-simd + --contracts PROVEN + pin-safe (r15/x28) on both sysv_x64 and aapcs64.
// Regions:
//   text       — core EXE1 validator & CRC32C (callers must also emit crc.rodata, crc.text)
//   text_dep0  — DEP0 provenance validator (pure integer, no extra regions required)
//   text_sig0  — SIG0 canonical digest & Ed25519 verifier (callers must also emit text, crc.*, blake3.text, fe.text, s512.*, ed25519.*)

module_version 1, 0, 0

import "abi/exe.asm" as exe
import "std/hash/crc32c.asm" as crc
import "std/crypto/blake3.asm" as blake3
import "std/crypto/ed25519.asm" as ed25519

if_arch x86
	bits 64
end

// ---- Validation Policy Flags (ExePolicy.flags) ----
EXE_VAL_F_CHECK_ISA0    = 1 << 0    // also run validate_isa0 against host_isa_mask
EXE_VAL_F_CHECK_REL0    = 1 << 1    // also run validate_rel0 if REL0 is present
EXE_VAL_F_CHECK_TLS0    = 1 << 2    // also run validate_tls0 if TLS0 is present
EXE_VAL_F_ALL           = EXE_VAL_F_CHECK_ISA0 | EXE_VAL_F_CHECK_REL0 | EXE_VAL_F_CHECK_TLS0

// ---- Caller-Owned Validation Policy (16 bytes; fits <= 4 GP args cleanly) ----
struct ExePolicy, layout=c
	expected_arch:   u8         // +0  0 = any valid arch (X64|ARM64), else EXE_ARCH_*
	expected_kind:   u8         // +1  0 = any valid kind (KERNEL|USER|LIB), else EXE_KIND_*
	host_page_shift: u8         // +2  minimum acceptable granule: 12, 14, or 16 (0 = 12)
	_pad0:           u8         // +3
	flags:           u32        // +4  EXE_VAL_F_*
	host_isa_mask:   u64        // +8  host CPU feature bitmask (for EXE_VAL_F_CHECK_ISA0)
end
assert ExePolicy.SIZE == 16

// ---- Caller-Owned Validated Image Summary (144 bytes) ----
struct ExeInfo, layout=c
	image_base:      u64        // +0
	entry_rva:       u64        // +8
	image_span:      u64        // +16
	file_bytes:      u64        // +24
	page_size:       u64        // +32  1 << page_shift
	seg_payload_end: u64        // +40  page-aligned end of last file-backed segment
	meta_end:        u32        // +48  64 + seg_count*32 + ext_count*16
	flags:           u32        // +52  ExeHeader.flags
	stack_bytes:     u32        // +56  resolved stack size (0 for KERNEL/LIB)
	arch:            u8         // +60
	kind:            u8         // +61
	page_shift:      u8         // +62
	seg_count:       u8         // +63
	ext_count:       u8         // +64
	entry_seg_idx:   u8         // +65  0..7 or 0xFF (for LIB with entry_rva==0)
	_pad0:           u16        // +66
	isa0_off:        u32        // +68  0 if absent
	isa0_size:       u32        // +72
	rel0_off:        u32        // +76
	rel0_size:       u32        // +80
	tls0_off:        u32        // +84
	tls0_size:       u32        // +88
	sig0_off:        u32        // +92
	sig0_size:       u32        // +96
	dbg0_off:        u32        // +100
	dbg0_size:       u32        // +104
	unw0_off:        u32        // +108
	unw0_size:       u32        // +112
	cap0_off:        u32        // +116
	cap0_size:       u32        // +120
	sym0_off:        u32        // +124
	sym0_size:       u32        // +128
	dep0_off:        u32        // +132
	dep0_size:       u32        // +136
	_pad1:           u32        // +140
end
assert ExeInfo.SIZE == 144

if_abi none
else

	// ============================================================================
	// Machine-Checkable Contracts (all <= 4 GP args, --no-simd, pin-safe r15/x28)
	// ============================================================================

	// hydro: function header_crc32c(buf: *const u8, meta_end: usize): u32
	contract header_crc32c
		inputs    abi.arg0, abi.arg1
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.t0, abi.t1, flags
		stack_max 96
		stack_net 0
	end

	// hydro: function segment(buf: *const u8, idx: usize): *const exe.ExeSegment
	contract segment
		inputs    abi.arg0, abi.arg1
		outputs   abi.ret0
		clobbers  abi.arg1, flags
		stack_max 0
		stack_net 0
	end

	// hydro: function find_ext(buf: *const u8, buf_len: usize, tag: u32): (*const exe.ExeExt, u64)
	contract find_ext
		inputs    abi.arg0, abi.arg1, abi.arg2
		outputs   abi.ret0, abi.ret1
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.t0, abi.t1, flags
		stack_max 0
		stack_net 0
	end

	// hydro: function validate_isa0(buf: *const u8, len: usize, info: *const ExeInfo, host_isa_mask: u64): i64
	contract validate_isa0
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.t0, abi.t1, flags
		stack_max 0
		stack_net 0
	end

	// hydro: function validate_tls0(buf: *const u8, len: usize, info: *const ExeInfo, out_desc: *exe.ExeTlsDesc): i64
	contract validate_tls0
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
		stack_max 80
		stack_net 0
	end

	// hydro: function validate_rel0(buf: *const u8, len: usize, info: *const ExeInfo): i64
	contract validate_rel0
		inputs    abi.arg0, abi.arg1, abi.arg2
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
		stack_max 96
		stack_net 0
	end

	// hydro: function validate(buf: *const u8, buf_len: usize, policy: *const ExePolicy, info: *ExeInfo): i64
	contract validate
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
		stack_max 832
		stack_net 0
	end

	// hydro: function validate_dep0(buf: *const u8, buf_len: usize, dep0_off: usize, dep0_size: usize): i64
	contract validate_dep0
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0
		clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
		stack_max 160
		stack_net 0
	end

	// hydro: function compute_sig0_digest(buf: *const u8, buf_len: usize, out32: *u8): i64
	contract compute_sig0_digest
		inputs    abi.arg0, abi.arg1, abi.arg2
		outputs   abi.ret0
		clobbers  abi.volatile_gp, flags
		stack_max 3584
		stack_net 0
	end

	// hydro: function verify_sig0(buf: *const u8, buf_len: usize, pubkey32: *const u8, req_trust: u64): (i64, u64)
	contract verify_sig0
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
		outputs   abi.ret0, abi.ret1
		clobbers  abi.volatile_gp, flags
		stack_max 4608
		stack_net 0
	end

	// ============================================================================
	// Implementation
	// ============================================================================

	region text, align=4

	// header_crc32c(arg0=buf, arg1=meta_end) -> ret0=u32 Castagnoli CRC32C with [0x3C..0x40)=0
	header_crc32c:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
			let r0 @ abi.ret0
			let t0 @ abi.t0
			let buf_s @ abi.s0, end_s @ abi.s1

			if a0 == 0 then
				r0 = 0
				ret
			end
			if a1 <u exe.ExeHeader.SIZE then
				r0 = 0
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, locals(z4: u32), align 16
				buf_s = a0
				end_s = a1
				t0:32 = 0
				mem32[stack + frame.z4] = t0:32

				// 1. CRC bytes [0 .. 0x3C)
				a0:32 = 0
				a1 = buf_s
				a2 = exe.ExeHeader.header_crc32c
				invoke crc.update

				// 2. CRC 4 zero bytes for [0x3C .. 0x40)
				a0:32 := r0:32
				addr_stack @a1, frame.z4
				a2 = 4
				invoke crc.update

				// 3. CRC trailing segment & extension tables [0x40 .. meta_end)
				if end_s >u exe.ExeHeader.SIZE then
					a0:32 := r0:32
					a1 = buf_s
					a1 += exe.ExeHeader.SIZE
					a2 = end_s
					a2 -= exe.ExeHeader.SIZE
					invoke crc.update
				end
			end
			ret
		end

	// segment(arg0=validated_buf, arg1=idx) -> ret0=ExeSegment*
	// Unchecked accessor for already-validated EXE1 header buffer with idx < seg_count.
	segment:
		do
			let buf @ abi.arg0, idx @ abi.arg1, res @ abi.ret0
			res := buf
			idx <<= 5                               // * ExeSegment.SIZE (32)
			res += exe.ExeHeader.SIZE
			res += idx
			ret
		end

	// find_ext(arg0=buf, arg1=buf_len, arg2=tag:u32) -> (ret0=ExeExt*_or_0, ret1=1_found/0_not)
	find_ext:
		do
			let buf @ abi.arg0, blen @ abi.arg1, tag @ abi.arg2, cnt @ abi.arg3
			let r0 @ abi.ret0, r1 @ abi.ret1
			let t0 @ abi.t0, t1 @ abi.t1

			if buf == 0 then
				goto .fe_none
			end
			if blen <u exe.ExeHeader.SIZE then
				goto .fe_none
			end
			t0:32 = mem32[buf + exe.ExeHeader.magic]
			movi @t1:32, exe.EXE_MAGIC
			if t0:32 ~= t1:32 then
				goto .fe_none
			end
			t0:32 = mem8[buf + exe.ExeHeader.seg_count]
			cnt:32 = mem8[buf + exe.ExeHeader.ext_count]
			if t0:32 >u exe.EXE_MAX_SEGS then
				goto .fe_none
			end
			if cnt:32 >u exe.EXE_MAX_EXTS then
				goto .fe_none
			end
			// meta_end = 64 + seg_count*32 + ext_count*16
			t0 <<= 5
			t0 += exe.ExeHeader.SIZE
			t1 = cnt
			t1 <<= 4
			t1 += t0
			if t1 >u blen then
				goto .fe_none
			end
			// t0 = byte offset of ext[0]
			t0 += buf
			t1 = 0
			while t1 <u cnt do
				blen:32 = mem32[t0 + exe.ExeExt.tag]
				if blen:32 == tag:32 then
					r0 = t0
					r1 = 1
					ret
				end
				t0 += exe.ExeExt.SIZE
				t1 += 1
			end
			.fe_none:
			r0 = 0
			r1 = 0
			ret
		end

	// validate_isa0(arg0=buf, arg1=len, arg2=const ExeInfo*, arg3=host_isa_mask) -> EXE_OK / EXE_ERR_INVAL / EXE_ERR_UNSUPPORTED
	validate_isa0:
		do
			let buf @ abi.arg0, blen @ abi.arg1, info @ abi.arg2, host_m @ abi.arg3
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

			if buf == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			if info == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			t0:32 = mem32[info + ExeInfo.isa0_off]
			if t0:32 == 0 then
				r0 = exe.EXE_OK
				ret
			end
			t1:32 = mem32[info + ExeInfo.isa0_size]
			if t1:32 ~= exe.ExeIsaDesc.SIZE then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			t1 += t0
			if t1 >u blen then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			t0 += buf
			t1 = mem64[t0 + exe.ExeIsaDesc.required_mask]
			host_m = ~host_m
			t1 &= host_m
			if t1 ~= 0 then
				movi @r0, exe.EXE_ERR_UNSUPPORTED
				ret
			end
			r0 = exe.EXE_OK
			ret
		end

	// validate_tls0(arg0=buf, arg1=len, arg2=const ExeInfo*, arg3=ExeTlsDesc*_or_0) -> EXE_OK / EXE_ERR_INVAL
	validate_tls0:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
			let buf_s @ abi.s0, info_s @ abi.s1, desc_s @ abi.s2, rva_s @ abi.s3, fsz_s @ abi.s4

			if a0 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			if a2 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			t0:32 = mem32[a2 + ExeInfo.tls0_off]
			if t0:32 == 0 then
				r0 = exe.EXE_OK
				ret
			end
			t1:32 = mem32[a2 + ExeInfo.tls0_size]
			if t1:32 ~= exe.ExeTlsDesc.SIZE then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			t1 += t0
			if t1 >u a1 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
				buf_s = a0
				info_s = a2
				desc_s = a0
				desc_s += t0

				// Check _pad[7] == 0
				a0 = desc_s
				a0 += 17
				t0 = 0
				while t0 <u 7 do
					t1 = mem8[a0 + t0]
					if t1 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vt_done
					end
					t0 += 1
				end

				// Check align_shift <= 12, 1 <= mem_size <= EXE_MAX_TLS_BYTES, file_size <= mem_size
				t0 = mem8[desc_s + exe.ExeTlsDesc.align_shift]
				if t0 >u 12 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .vt_done
				end
				fsz_s:32 = mem32[desc_s + exe.ExeTlsDesc.file_size]
				t0:32 = mem32[desc_s + exe.ExeTlsDesc.mem_size]
				if t0:32 == 0 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .vt_done
				end
				movi @t1:32, exe.EXE_MAX_TLS_BYTES
				if t0:32 >u t1:32 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .vt_done
				end
				if fsz_s:32 >u t0:32 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .vt_done
				end

				rva_s = mem64[desc_s + exe.ExeTlsDesc.template_rva]
				if fsz_s == 0 then
					if rva_s ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vt_done
					end
				else
					// template [rva_s, rva_s + fsz_s) must lie strictly inside a SEG_RO or SEG_RO_REL file slice
					a0 = rva_s
					a0 += fsz_s
					if a0 <u rva_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vt_done
					end
					a1 = mem8[info_s + ExeInfo.seg_count]
					a2 = 0
					t0 = 0                          // found
					while a2 <u a1 do
						t1 = a2
						t1 <<= 5
						t1 += buf_s
						t1 += exe.ExeHeader.SIZE
						a4 = mem8[t1 + exe.ExeSegment.kind]
						if a4 == exe.SEG_RO then
							goto .vt_chk_rng
						elseif a4 == exe.SEG_RO_REL then
							.vt_chk_rng:
							a4 = mem64[t1 + exe.ExeSegment.vaddr_rva]
							if rva_s >=u a4 then
								t1:32 = mem32[t1 + exe.ExeSegment.file_size]
								a4 += t1
								if a0 <=u a4 then
									t0 = 1
									break
								end
							end
						end
						a2 += 1
					end
					if t0 == 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vt_done
					end
				end

				if a3 ~= 0 then
					t0 = mem64[desc_s + 0]
					mem64[a3 + 0] = t0
					t0 = mem64[desc_s + 8]
					mem64[a3 + 8] = t0
					t0 = mem64[desc_s + 16]
					mem64[a3 + 16] = t0
				end
				r0 = exe.EXE_OK
				.vt_done:
			end
			ret
		end

	// validate_rel0(arg0=buf, arg1=len, arg2=const ExeInfo*) -> EXE_OK / EXE_ERR_INVAL
	// Validates REL0: size % 8 == 0, 1..65536 u64 RVAs, strictly ascending, 8B-aligned, each [rva, rva+8)
	// strictly inside a SEG_RO_REL or SEG_RW file-backed range (rejects SEG_RX, SEG_RO, .bss, unmapped).
	validate_rel0:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
			let buf_s @ abi.s0, rel_s @ abi.s1, cnt_s @ abi.s2, idx_s @ abi.s3, seg_i @ abi.s4

			if a0 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			if a2 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			t0:32 = mem32[a2 + ExeInfo.rel0_off]
			if t0:32 == 0 then
				r0 = exe.EXE_OK
				ret
			end
			t1:32 = mem32[a2 + ExeInfo.rel0_size]
			if t1:32 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			a3 = t1
			a3 &= 7
			if a3 ~= 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			movi @a3, exe.EXE_CAP_REL0
			if t1 >u a3 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			a3 = t0
			a3 += t1
			if a3 >u a1 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(prev_rva: u64, scnt: u64), align 16
				buf_s = a0
				rel_s = a0
				rel_s += t0
				cnt_s = t1
				cnt_s >>= 3                         // count = size / 8 (1..65536)
				t0 = mem8[a2 + ExeInfo.seg_count]
				mem64[stack + frame.scnt] = t0
				idx_s = 0
				seg_i = 0

				while idx_s <u cnt_s do
					a4 = mem64[rel_s + idx_s * 8]   // rva
					t0 = a4
					t0 &= 7
					if t0 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vr_done
					end
					if idx_s ~= 0 then
						t0 = mem64[stack + frame.prev_rva]
						if a4 <=u t0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vr_done
						end
					end
					mem64[stack + frame.prev_rva] = a4
					a5 = a4
					a5 += 8
					if a5 <u a4 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vr_done
					end

					// Advance monotone segment cursor until seg.vaddr_rva + seg.file_size > rva
					t0 = 0                          // matched flag
					while seg_i <u 16 do
						t1 = mem64[stack + frame.scnt]
						if seg_i >=u t1 then
							break
						end
						a0 = seg_i
						a0 <<= 5
						a0 += buf_s
						a0 += exe.ExeHeader.SIZE
						a1 = mem64[a0 + exe.ExeSegment.vaddr_rva]
						a2:32 = mem32[a0 + exe.ExeSegment.file_size]
						a3 = a1
						a3 += a2                    // seg file-backed VA end
						if a4 >=u a3 then
							seg_i += 1
							continue
						end
						// rva < seg_file_end: must be >= seg.vaddr_rva, a5 <= seg_file_end, and kind RO_REL or RW!
						if a4 <u a1 then
							break
						end
						if a5 >u a3 then
							break
						end
						a1 = mem8[a0 + exe.ExeSegment.kind]
						if a1 == exe.SEG_RO_REL then
							t0 = 1
						elseif a1 == exe.SEG_RW then
							t0 = 1
						end
						break
					end
					if t0 == 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vr_done
					end
					idx_s += 1
				end
				r0 = exe.EXE_OK
				.vr_done:
			end
			ret
		end

	// validate(arg0=buf, arg1=buf_len, arg2=const ExePolicy*_or_0, arg3=ExeInfo*_or_0) -> EXE_OK / EXE_ERR_*
	// Full §5.1 validation using a one-time 448B stack snapshot (P0-1 TOCTOU-safe), 0 heap, 0 SIMD.
	validate:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
			let buf_s @ abi.s0, len_s @ abi.s1, pol_s @ abi.s2, info_s @ abi.s3, snap_s @ abi.s4

			if a0 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			if a1 <u exe.ExeHeader.SIZE then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(snap: u8[exe.EXE_MAX_HDR_BYTES], info_loc: ExeInfo, prev_va: u64, prev_fo: u64, prev_tag: u64, ext_base: u64, scnt: u64, ecnt: u64, idx: u64, entry_ok: u64, pg: u64), align 16
				buf_s = a0
				len_s = a1
				pol_s = a2
				if a3 ~= 0 then
					info_s = a3
				else
					addr_stack @info_s, frame.info_loc
				end
				addr_stack @snap_s, frame.snap

				// Zero ExeInfo (128 bytes)
				t0 = 0
				t1 = 0
				while t0 <u ExeInfo.SIZE do
					mem64[info_s + t0] = t1
					t0 += 8
				end
				t0 = 0xff
				mem8[info_s + ExeInfo.entry_seg_idx] = t0

				// 1. P0-1 one-time stack snapshot of min(len_s, 448) bytes
				a4 = len_s
				movi @t0, exe.EXE_MAX_HDR_BYTES
				if a4 >u t0 then
					a4 = t0
				end
				t0 = 0
				while t0 <u a4 do
					t1 = mem8[buf_s + t0]
					mem8[snap_s + t0] = t1
					t0 += 1
				end

				// 2. Header checks
				t0:32 = mem32[snap_s + exe.ExeHeader.magic]
				movi @t1:32, exe.EXE_MAGIC
				if t0:32 ~= t1:32 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end

				// arch (1=X64, 2=ARM64; RV64=3 unsupported) + abi_version major == 1
				a4 = mem8[snap_s + exe.ExeHeader.arch]
				if a4 ~= exe.EXE_ARCH_X64 then
					if a4 ~= exe.EXE_ARCH_ARM64 then
						movi @r0, exe.EXE_ERR_UNSUPPORTED
						goto .gv_done
					end
				end
				if pol_s ~= 0 then
					t0 = mem8[pol_s + ExePolicy.expected_arch]
					if t0 ~= 0 then
						if a4 ~= t0 then
							movi @r0, exe.EXE_ERR_UNSUPPORTED
							goto .gv_done
						end
					end
				end
				mem8[info_s + ExeInfo.arch] = a4

				t0:32 = mem32[snap_s + exe.ExeHeader.abi_version]
				t0:32 >>= 16
				if t0:32 ~= 1 then
					movi @r0, exe.EXE_ERR_UNSUPPORTED
					goto .gv_done
				end

				// kind (1=KERNEL, 2=USER, 3=LIB)
				a4 = mem8[snap_s + exe.ExeHeader.kind]
				if a4 <u exe.EXE_KIND_KERNEL then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				if a4 >u exe.EXE_KIND_LIB then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				if pol_s ~= 0 then
					t0 = mem8[pol_s + ExePolicy.expected_kind]
					if t0 ~= 0 then
						if a4 ~= t0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					end
				end
				mem8[info_s + ExeInfo.kind] = a4

				// page_shift in {12, 14, 16} and >= host_page_shift
				a4 = mem8[snap_s + exe.ExeHeader.page_shift]
				if a4 == 12 then
					movi @t1, 4096
				elseif a4 == 14 then
					movi @t1, 16384
				elseif a4 == 16 then
					movi @t1, 65536
				else
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				mem64[stack + frame.pg] = t1
				if pol_s ~= 0 then
					t0 = mem8[pol_s + ExePolicy.host_page_shift]
					if t0 ~= 0 then
						if a4 <u t0 then
							movi @r0, exe.EXE_ERR_UNSUPPORTED
							goto .gv_done
						end
					end
				end
				mem8[info_s + ExeInfo.page_shift] = a4
				t1 = mem64[stack + frame.pg]
				mem64[info_s + ExeInfo.page_size] = t1

				// seg_count in 1..8, ext_count in 0..8
				a4 = mem8[snap_s + exe.ExeHeader.seg_count]
				if a4 == 0 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				if a4 >u exe.EXE_MAX_SEGS then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				mem64[stack + frame.scnt] = a4
				mem8[info_s + ExeInfo.seg_count] = a4

				a5 = mem8[snap_s + exe.ExeHeader.ext_count]
				if a5 >u exe.EXE_MAX_EXTS then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				mem64[stack + frame.ecnt] = a5
				mem8[info_s + ExeInfo.ext_count] = a5

				// _pad0[3] == 0 and reserved0 == 0
				t0 = mem8[snap_s + 9]
				t1 = mem8[snap_s + 10]
				t0 |= t1
				t1 = mem8[snap_s + 11]
				t0 |= t1
				t1:32 = mem32[snap_s + exe.ExeHeader.reserved0]
				t0 |= t1
				if t0 ~= 0 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end

				// flags: exact FIXED XOR PIC, no unknown bits
				t0:32 = mem32[snap_s + exe.ExeHeader.flags]
				if t0:32 ~= exe.EXE_F_FIXED then
					if t0:32 ~= exe.EXE_F_PIC then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
				end
				mem32[info_s + ExeInfo.flags] = t0:32

				// file_bytes == len_s and >= page_size
				t0 = mem64[snap_s + exe.ExeHeader.file_bytes]
				if t0 ~= len_s then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				t1 = mem64[stack + frame.pg]
				if t0 <u t1 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				mem64[info_s + ExeInfo.file_bytes] = t0

				// image_base page-aligned; image_span > 0 and page-aligned
				a4 = t1
				a4 -= 1                             // page_mask
				t0 = mem64[snap_s + exe.ExeHeader.image_base]
				t1 = t0
				t1 &= a4
				if t1 ~= 0 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				mem64[info_s + ExeInfo.image_base] = t0

				t0 = mem64[snap_s + exe.ExeHeader.image_span]
				if t0 == 0 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				t1 = t0
				t1 &= a4
				if t1 ~= 0 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				mem64[info_s + ExeInfo.image_span] = t0

				t0 = mem64[snap_s + exe.ExeHeader.entry_rva]
				mem64[info_s + ExeInfo.entry_rva] = t0

				// stack_bytes check
				t0:32 = mem32[snap_s + exe.ExeHeader.stack_bytes]
				t1 = mem8[info_s + ExeInfo.kind]
				if t1 == exe.EXE_KIND_USER then
					if t0:32 ~= 0 then
						a5 = t0
						a5 &= a4
						if a5 ~= 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						movi @a5:32, exe.EXE_MAX_STACK_BYTES
						if t0:32 >u a5:32 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					else
						movi @t0:32, exe.EXE_DEFAULT_STACK_BYTES
					end
				else
					if t0:32 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
				end
				mem32[info_s + ExeInfo.stack_bytes] = t0:32

				// Compute meta_end = 64 + scnt*32 + ecnt*16 and verify header_crc32c!
				a4 = mem64[stack + frame.scnt]
				a4 <<= 5
				a4 += exe.ExeHeader.SIZE
				mem64[stack + frame.ext_base] = a4  // offset of ext[0] inside snap_s
				a5 = mem64[stack + frame.ecnt]
				a5 <<= 4
				a5 += a4                            // meta_end (<= 448)
				mem32[info_s + ExeInfo.meta_end] = a5:32

				t0:32 = mem32[snap_s + exe.ExeHeader.header_crc32c]
				mem64[stack + frame.prev_tag] = t0  // save expected CRC32C
				t1:32 = 0
				mem32[snap_s + exe.ExeHeader.header_crc32c] = t1:32
				a0 = snap_s
				a1 = a5
				invoke crc.hash
				t0 = mem64[stack + frame.prev_tag]
				if r0:32 ~= t0:32 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end

				// Verify zero page-0 padding [meta_end .. page_size)
				a4:32 = mem32[info_s + ExeInfo.meta_end]
				a5 = mem64[stack + frame.pg]
				while a4 <u a5 do
					t0 = mem8[buf_s + a4]
					if t0 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					a4 += 1
				end

				// 3. Segment validation pass (O(seg_count), seg_count <= 8)
				t0 = 0
				mem64[stack + frame.prev_va] = t0
				mem64[stack + frame.prev_fo] = a5   // file-backed segments must start >= page_size
				mem64[stack + frame.entry_ok] = t0
				mem64[stack + frame.idx] = t0
				// For EXE_KIND_LIB with entry_rva == 0, no RX entry required
				t0 = mem8[info_s + ExeInfo.kind]
				if t0 == exe.EXE_KIND_LIB then
					t1 = mem64[info_s + ExeInfo.entry_rva]
					if t1 == 0 then
						t0 = 1
						mem64[stack + frame.entry_ok] = t0
					end
				end

				while t0 <u 100 do
					a4 = mem64[stack + frame.idx]
					a5 = mem64[stack + frame.scnt]
					if a4 >=u a5 then
						break
					end
					a0 = a4
					a0 <<= 5
					a0 += snap_s
					a0 += exe.ExeHeader.SIZE        // ExeSegment*

					// kind in 1..4, unknown flags == 0, _pad == 0
					a1 = mem8[a0 + exe.ExeSegment.kind]
					if a1 <u exe.SEG_RX then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					if a1 >u exe.SEG_RW then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					t0 = mem8[a0 + exe.ExeSegment.flags]
					t1 = t0
					t1 &= ~exe.SEG_F_KNOWN_MASK
					if t1 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					t1 = mem16[a0 + exe.ExeSegment._pad]
					if t1 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end

					// Check vaddr_rva, mem_size (>0), file_off page-aligned
					a5 = mem64[stack + frame.pg]
					a5 -= 1
					a2 = mem64[a0 + exe.ExeSegment.vaddr_rva]
					a3 = mem64[a0 + exe.ExeSegment.mem_size]
					if a3 == 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					t1 = a2
					t1 |= a3
					t1 &= a5
					if t1 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					// VA gap (honor SEG_F_GUARD_LOW on current seg; use a4 as scratch, keeping a0=ExeSegment* intact!)
					t1 = mem64[stack + frame.prev_va]
					a4 = t0
					a4 &= exe.SEG_F_GUARD_LOW
					if a4 ~= 0 then
						a4 = mem64[stack + frame.pg]
						t1 += a4
						if t1 <u a4 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					end
					if a2 <u t1 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					// vaddr_rva + mem_size <= image_span (overflow-safe)
					t1 = a2
					t1 += a3
					if t1 <u a2 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					a4 = mem64[info_s + ExeInfo.image_span]
					if t1 >u a4 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					// Record prev_va (+ guard page if SEG_F_GUARD_HIGH)
					a4 = t0
					a4 &= exe.SEG_F_GUARD_HIGH
					if a4 ~= 0 then
						a4 = mem64[stack + frame.pg]
						t1 += a4
						if t1 <u a4 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					end
					mem64[stack + frame.prev_va] = t1

					// File range checks per segment kind (a0=ExeSegment* still live, reload a4=idx)
					a4 = mem64[stack + frame.idx]
					t0 = mem64[a0 + exe.ExeSegment.file_off]
					t1:32 = mem32[a0 + exe.ExeSegment.file_size]
					a0 = t0
					a0 &= a5
					if a0 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					if a1 ~= exe.SEG_RW then
						// SEG_RX / SEG_RO / SEG_RO_REL: file_size == mem_size, file_off >= page_size
						if t1 ~= a3 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					else
						// SEG_RW: 0 <= file_size <= mem_size
						if t1 >u a3 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					end
					if t1 == 0 then
						if t0 ~= 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					else
						a0 = mem64[stack + frame.prev_fo]
						if t0 <u a0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						// align_up(file_off + file_size, page_size) <= len_s
						a0 = t0
						a0 += t1
						if a0 <u t0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						a0 += a5
						if a0 <u a5 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						a5 = ~a5
						a0 &= a5
						if a0 >u len_s then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem64[stack + frame.prev_fo] = a0
					end

					// Check entry_rva inside SEG_RX file-backed range
					if a1 == exe.SEG_RX then
						a0 = mem64[info_s + ExeInfo.entry_rva]
						if a0 >=u a2 then
							t0 = a2
							t0 += t1
							if a0 <u t0 then
								t0 = 1
								mem64[stack + frame.entry_ok] = t0
								mem8[info_s + ExeInfo.entry_seg_idx] = a4
							end
						end
					end

					a4 += 1
					mem64[stack + frame.idx] = a4
					t0 = 0
				end

				t0 = mem64[stack + frame.entry_ok]
				if t0 == 0 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .gv_done
				end
				t0 = mem64[stack + frame.prev_fo]
				mem64[info_s + ExeInfo.seg_payload_end] = t0

				// 4. Extension validation pass (O(ext_count), <= 8 entries + pairwise non-overlap)
				t0 = 0
				mem64[stack + frame.idx] = t0
				mem64[stack + frame.prev_tag] = t0
				while t0 <u 100 do
					a4 = mem64[stack + frame.idx]
					a5 = mem64[stack + frame.ecnt]
					if a4 >=u a5 then
						break
					end
					a0 = a4
					a0 <<= 4
					t0 = mem64[stack + frame.ext_base]
					a0 += t0
					a0 += snap_s                    // ExeExt*

					a1:32 = mem32[a0 + exe.ExeExt.tag]
					if a4 ~= 0 then
						t0 = mem64[stack + frame.prev_tag]
						if a1 <=u t0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					end
					mem64[stack + frame.prev_tag] = a1

					a2:32 = mem32[a0 + exe.ExeExt.flags]
					t0 = a2
					t0 &= ~exe.EXT_F_KNOWN_MASK
					if t0 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					a3:32 = mem32[a0 + exe.ExeExt.file_off]
					a5:32 = mem32[a0 + exe.ExeExt.size]
					if a5 == 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					t0 = a3
					t0 &= 7
					if t0 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end
					t1 = a3
					t1 += a5                        // ext_end
					if t1 >u len_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .gv_done
					end

					// Placement check: EXT_F_MAPPED inside one SEG_RO slice, else unmapped tail [seg_payload_end, file_bytes]
					t0 = a2
					t0 &= exe.EXT_F_MAPPED
					if t0 ~= 0 then
						t0 = 0                      // si
						a5 = mem64[stack + frame.scnt]
						while t0 <u a5 do
							a0 = t0
							a0 <<= 5
							a0 += snap_s
							a0 += exe.ExeHeader.SIZE
							a2 = mem8[a0 + exe.ExeSegment.kind]
							if a2 == exe.SEG_RO then
								a2 = mem64[a0 + exe.ExeSegment.file_off]
								if a3 >=u a2 then
									a0:32 = mem32[a0 + exe.ExeSegment.file_size]
									a2 += a0
									if t1 <=u a2 then
										break
									end
								end
							end
							t0 += 1
						end
						if t0 >=u a5 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
					else
						t0 = mem64[info_s + ExeInfo.seg_payload_end]
						if a3 <u t0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						// Pairwise non-overlap against all earlier unmapped extensions [0 .. a4)
						t0 = 0
						while t0 <u a4 do
							a0 = t0
							a0 <<= 4
							a5 = mem64[stack + frame.ext_base]
							a0 += a5
							a0 += snap_s
							a5:32 = mem32[a0 + exe.ExeExt.flags]
							a5 &= exe.EXT_F_MAPPED
							if a5 == 0 then
								a2:32 = mem32[a0 + exe.ExeExt.file_off]
								a5:32 = mem32[a0 + exe.ExeExt.size]
								a5 += a2            // other_end
								// overlap iff (a3 < other_end) && (a2 < t1)
								if a3 <u a5 then
									if a2 <u t1 then
										movi @r0, exe.EXE_ERR_INVAL
										goto .gv_done
									end
								end
							end
							t0 += 1
						end
					end

					// Reload ext flags & size and enforce standard registry caps & record into ExeInfo
					a0 = a4
					a0 <<= 4
					t0 = mem64[stack + frame.ext_base]
					a0 += t0
					a0 += snap_s
					a2:32 = mem32[a0 + exe.ExeExt.flags]
					a5:32 = mem32[a0 + exe.ExeExt.size]

					movi @t0:32, exe.EXE_EXT_ISA0
					if a1:32 == t0:32 then
						if a5 ~= exe.EXE_CAP_ISA0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						t1 = a2
						t1 &= exe.EXT_F_MAPPED
						if t1 ~= 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.isa0_off] = a3:32
						mem32[info_s + ExeInfo.isa0_size] = a5:32
						goto .gv_ext_nx
					end
					movi @t0:32, exe.EXE_EXT_REL0
					if a1:32 == t0:32 then
						movi @t1, exe.EXE_CAP_REL0
						if a5 >u t1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						t1 = a2
						t1 &= exe.EXT_F_MAPPED
						if t1 ~= 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.rel0_off] = a3:32
						mem32[info_s + ExeInfo.rel0_size] = a5:32
						goto .gv_ext_nx
					end
					movi @t0:32, exe.EXE_EXT_TLS0
					if a1:32 == t0:32 then
						if a5 ~= exe.EXE_CAP_TLS0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						t1 = a2
						t1 &= exe.EXT_F_MAPPED
						if t1 ~= 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.tls0_off] = a3:32
						mem32[info_s + ExeInfo.tls0_size] = a5:32
						goto .gv_ext_nx
					end
					movi @t0:32, exe.EXE_EXT_SIG0
					if a1:32 == t0:32 then
						movi @t1, exe.EXE_CAP_SIG0
						if a5 >u t1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						t1 = a2
						t1 &= exe.EXT_F_MAPPED
						if t1 ~= 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.sig0_off] = a3:32
						mem32[info_s + ExeInfo.sig0_size] = a5:32
						goto .gv_ext_nx
					end
					movi @t0:32, exe.EXE_EXT_DBG0
					if a1:32 == t0:32 then
						movi @t1, exe.EXE_CAP_DBG0
						if a5 >u t1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.dbg0_off] = a3:32
						mem32[info_s + ExeInfo.dbg0_size] = a5:32
						goto .gv_ext_nx
					end
					movi @t0:32, exe.EXE_EXT_CAP0
					if a1:32 == t0:32 then
						movi @t1, exe.EXE_CAP_CAP0
						if a5 >u t1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.cap0_off] = a3:32
						mem32[info_s + ExeInfo.cap0_size] = a5:32
						goto .gv_ext_nx
					end
					movi @t0:32, exe.EXE_EXT_DEP0
					if a1:32 == t0:32 then
						movi @t1, exe.EXE_MAX_DEP0_BYTES
						if a5 >u t1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						t1 = a2
						t1 &= exe.EXT_F_MAPPED
						if t1 ~= 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.dep0_off] = a3:32
						mem32[info_s + ExeInfo.dep0_size] = a5:32
						goto .gv_ext_nx
					end
					movi @t0:32, exe.EXE_EXT_SYM0
					if a1:32 == t0:32 then
						movi @t1, exe.EXE_CAP_SYM0
						if a5 >u t1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.sym0_off] = a3:32
						mem32[info_s + ExeInfo.sym0_size] = a5:32
						goto .gv_ext_nx
					end
					movi @t0:32, exe.EXE_EXT_UNW0
					if a1:32 == t0:32 then
						movi @t1, exe.EXE_CAP_UNW0
						if a5 >u t1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						t1 = a2
						t1 &= exe.EXT_F_MAPPED
						if t1 == 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .gv_done
						end
						mem32[info_s + ExeInfo.unw0_off] = a3:32
						mem32[info_s + ExeInfo.unw0_size] = a5:32
						goto .gv_ext_nx
					end

					// Unknown extension tag: ERR_UNSUPPORTED if EXT_F_REQUIRED, else skip safely!
					t1 = a2
					t1 &= exe.EXT_F_REQUIRED
					if t1 ~= 0 then
						movi @r0, exe.EXE_ERR_UNSUPPORTED
						goto .gv_done
					end

					.gv_ext_nx:
					a4 += 1
					mem64[stack + frame.idx] = a4
					t0 = 0
				end

				// 5. Optional policy payload checks (ISA0, REL0, TLS0)
				if pol_s ~= 0 then
					t0:32 = mem32[pol_s + ExePolicy.flags]
					t1 = t0
					t1 &= EXE_VAL_F_CHECK_ISA0
					if t1 ~= 0 then
						a0 = buf_s
						a1 = len_s
						a2 = info_s
						a3 = mem64[pol_s + ExePolicy.host_isa_mask]
						invoke validate_isa0
						if r0 ~= 0 then
							goto .gv_done
						end
					end
					t0:32 = mem32[pol_s + ExePolicy.flags]
					t1 = t0
					t1 &= EXE_VAL_F_CHECK_REL0
					if t1 ~= 0 then
						a0 = buf_s
						a1 = len_s
						a2 = info_s
						invoke validate_rel0
						if r0 ~= 0 then
							goto .gv_done
						end
					end
					t0:32 = mem32[pol_s + ExePolicy.flags]
					t1 = t0
					t1 &= EXE_VAL_F_CHECK_TLS0
					if t1 ~= 0 then
						a0 = buf_s
						a1 = len_s
						a2 = info_s
						a3 = 0
						invoke validate_tls0
						if r0 ~= 0 then
							goto .gv_done
						end
					end
				end

				r0 = exe.EXE_OK
				.gv_done:
			end
			ret
		end

	end

	// ============================================================================
	// DEP0 Provenance Validator (region text_dep0; pure integer, zero crypto deps)
	// ============================================================================

	region text_dep0, align=4

	// validate_dep0(arg0=buf, arg1=buf_len, arg2=dep0_off, arg3=dep0_size) -> EXE_OK / EXE_ERR_INVAL
	validate_dep0:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
			let base_s @ abi.s0, dsz_s @ abi.s1, str_s @ abi.s2, slen_s @ abi.s3, idx_s @ abi.s4

			if a0 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			movi @t0, exe.Dep0Header.SIZE
			if a3 <u t0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			movi @t0, exe.EXE_MAX_DEP0_BYTES
			if a3 >u t0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			t0 = a2
			t0 &= 7
			if t0 ~= 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			t0 = a2
			t0 += a3
			if t0 <u a2 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			if t0 >u a1 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(in_ptr: u64, in_cnt: u64, prev_ptr: u64, prev_len: u64), align 16
				base_s = a0
				base_s += a2
				dsz_s = a3

				// 1. Header version, arch, flags
				t0 = mem16[base_s + exe.Dep0Header.version]
				if t0 ~= exe.DEP0_VERSION then
					movi @r0, exe.EXE_ERR_INVAL
					goto .vd_done
				end
				t0 = mem8[base_s + exe.Dep0Header.arch]
				if t0 ~= exe.EXE_ARCH_X64 then
					if t0 ~= exe.EXE_ARCH_ARM64 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
				end
				t0:32 = mem32[base_s + exe.Dep0Header.flags]
				t1 = t0
				t1 &= ~exe.DEP0_F_KNOWN_MASK
				if t1 ~= 0 then
					movi @r0, exe.EXE_ERR_INVAL
					goto .vd_done
				end

				// 2. String table bounds
				a4:32 = mem32[base_s + exe.Dep0Header.strings_off]
				slen_s:32 = mem32[base_s + exe.Dep0Header.strings_len]
				if slen_s ~= 0 then
					movi @t1, exe.Dep0Header.SIZE
					if a4 <u t1 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					t1 = a4
					t1 += slen_s
					if t1 <u a4 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					if t1 >u dsz_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
				else
					if a4 >u dsz_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
				end
				str_s = base_s
				str_s += a4

				// 3. Defines table bounds & alignment (natural 8B align for val: i64)
				a4:32 = mem32[base_s + exe.Dep0Header.defines_off]
				a5:32 = mem32[base_s + exe.Dep0Header.define_count]
				if a5 ~= 0 then
					movi @t1, 0x100000
					if a5 >u t1 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					movi @t1, exe.Dep0Header.SIZE
					if a4 <u t1 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					t1 = a4
					t1 &= 7
					if t1 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					t1 = a5
					t1 <<= 4
					t1 += a4
					if t1 <u a4 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					if t1 >u dsz_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					idx_s = 0
					a0 = base_s
					a0 += a4
					while idx_s <u a5 do
						a1 = idx_s
						a1 <<= 4
						a1 += a0
						a2:32 = mem32[a1 + exe.Dep0Define.name_off]
						a3 = mem16[a1 + exe.Dep0Define.name_len]
						if a3 == 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						t1 = a2
						t1 += a3
						if t1 <u a2 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						if t1 >u slen_s then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						t1 = mem16[a1 + exe.Dep0Define.has_val]
						if t1 >u 1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						idx_s += 1
					end
				else
					if a4 >u dsz_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
				end

				// 4. Optional source capsule (RBY1) bounds & magic
				a4:32 = mem32[base_s + exe.Dep0Header.src_capsule_off]
				a5:32 = mem32[base_s + exe.Dep0Header.src_capsule_len]
				t0:32 = mem32[base_s + exe.Dep0Header.flags]
				t0 &= exe.DEP0_F_HAS_SRC_CAPSULE
				if t0 ~= 0 then
					movi @t1, exe.Dep0CapsuleHeader.SIZE
					if a5 <u t1 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					movi @t1, exe.Dep0Header.SIZE
					if a4 <u t1 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					t1 = a4
					t1 &= 3
					if t1 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					t1 = a4
					t1 += a5
					if t1 <u a4 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					if t1 >u dsz_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					a0 = base_s
					a0 += a4
					t0:32 = mem32[a0 + exe.Dep0CapsuleHeader.magic]
					movi @t1:32, exe.DEP0_CAPSULE_MAGIC
					if t0:32 ~= t1:32 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					t0:32 = mem32[a0 + exe.Dep0CapsuleHeader.comp_bytes]
					t1 = t0
					t1 += exe.Dep0CapsuleHeader.SIZE
					if t1 <u t0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					if t1 >u a5 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
				else
					if a4 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					if a5 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
				end

				// 5. Inputs table bounds, alignment, kind/flags, relative path, strict sort order
				a4:32 = mem32[base_s + exe.Dep0Header.inputs_off]
				a5:32 = mem32[base_s + exe.Dep0Header.input_count]
				if a5 ~= 0 then
					movi @t1, 0x40000
					if a5 >u t1 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					movi @t1, exe.Dep0Header.SIZE
					if a4 <u t1 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					t1 = a4
					t1 &= 3
					if t1 ~= 0 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					// inputs_bytes = input_count * 48
					t0 = a5
					t0 <<= 5
					t1 = a5
					t1 <<= 4
					t0 += t1
					t0 += a4
					if t0 <u a4 then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
					if t0 >u dsz_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end

					t0 = base_s
					t0 += a4
					mem64[stack + frame.in_ptr] = t0
					mem64[stack + frame.in_cnt] = a5
					idx_s = 0
					while idx_s <u a5 do
						t0 = idx_s
						t0 <<= 5
						t1 = idx_s
						t1 <<= 4
						t0 += t1
						a0 = mem64[stack + frame.in_ptr]
						a0 += t0                        // Dep0Input*

						// kind in 1..5, known flags only
						t0 = mem8[a0 + exe.Dep0Input.kind]
						if t0 <u exe.DEP0_KIND_STD then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						if t0 >u exe.DEP0_KIND_EXE_LIB then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						t0 = mem8[a0 + exe.Dep0Input.flags]
						t0 &= ~exe.DEP0_IN_F_KNOWN_MASK
						if t0 ~= 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end

						// path bounds, non-empty, no leading '/', no embedded NUL
						a1:32 = mem32[a0 + exe.Dep0Input.path_off]
						a2 = mem16[a0 + exe.Dep0Input.path_len]
						if a2 == 0 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						t0 = a1
						t0 += a2
						if t0 <u a1 then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						if t0 >u slen_s then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						a1 += str_s                     // cur_ptr
						t0 = mem8[a1]
						if t0 == '/' then
							movi @r0, exe.EXE_ERR_INVAL
							goto .vd_done
						end
						t0 = 0
						while t0 <u a2 do
							t1 = mem8[a1 + t0]
							if t1 == 0 then
								movi @r0, exe.EXE_ERR_INVAL
								goto .vd_done
							end
							t0 += 1
						end

						// Strictly ascending canonical logical path order
						if idx_s ~= 0 then
							a3 = mem64[stack + frame.prev_ptr]
							a4 = mem64[stack + frame.prev_len]
							a0 = a4
							if a2 <u a0 then
								a0 = a2                 // min_len
							end
							t0 = 0
							while t0 <u a0 do
								t1 = mem8[a3 + t0]
								a5 = mem8[a1 + t0]
								if t1 ~= a5 then
									if t1 >u a5 then
										movi @r0, exe.EXE_ERR_INVAL
										goto .vd_done
									end
									goto .vd_ord_ok
								end
								t0 += 1
							end
							// Prefix identical: prev_len must be strictly less than cur_len
							if a4 >=u a2 then
								movi @r0, exe.EXE_ERR_INVAL
								goto .vd_done
							end
							.vd_ord_ok:
						end

						mem64[stack + frame.prev_ptr] = a1
						mem64[stack + frame.prev_len] = a2
						a5 = mem64[stack + frame.in_cnt]
						idx_s += 1
					end
				else
					if a4 >u dsz_s then
						movi @r0, exe.EXE_ERR_INVAL
						goto .vd_done
					end
				end

				r0 = exe.EXE_OK
				.vd_done:
			end
			ret
		end

	end

	// ============================================================================
	// SIG0 Canonical Signing Envelope & Verifier (region text_sig0)
	// ============================================================================

	region text_sig0, align=4

	// compute_sig0_digest(arg0=buf, arg1=buf_len, arg2=out32) -> EXE_OK / EXE_ERR_*
	// Computes BLAKE3-256 over the canonical signing envelope (identical unsigned vs signed):
	//   1. Normalized ExeHeader (64B): header_crc32c=0, ext_count excluding SIG0,
	//      file_bytes = max(seg_payload_end, max end of unmapped non-SIG0 extensions)
	//   2. ExeSegment[0..seg_count-1] (seg_count * 32B)
	//   3. For each ExeExt != SIG0 in wire order: 16B ExeExt descriptor || exact payload bytes
	//   4. Mapped segment payloads [page_size .. seg_payload_end)
	compute_sig0_digest:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
			let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
			let buf_s @ abi.s0, len_s @ abi.s1, out_s @ abi.s2, idx_s @ abi.s3, ep_s @ abi.s4

			if a0 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end
			if a2 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(ctx: blake3.Blake3Ctx, info: ExeInfo, hdr: u8[64], canon_end: u64, ext_base: u64, scnt: u64, ecnt: u64, has_sig0: u64), align 16
				buf_s = a0
				len_s = a1
				out_s = a2

				// 1. Validate structural integrity first
				a0 = buf_s
				a1 = len_s
				a2 = 0
				addr_stack @a3, frame.info
				invoke validate
				if r0 ~= 0 then
					goto .csd_done
				end

				// 2. Scan extensions to compute canonical file_bytes & whether SIG0 is present
				addr_stack @a0, frame.info
				t0 = mem8[a0 + ExeInfo.seg_count]
				mem64[stack + frame.scnt] = t0
				t0 <<= 5
				t0 += exe.ExeHeader.SIZE
				mem64[stack + frame.ext_base] = t0
				t1 = mem8[a0 + ExeInfo.ext_count]
				mem64[stack + frame.ecnt] = t1
				t0 = mem64[a0 + ExeInfo.seg_payload_end]
				mem64[stack + frame.canon_end] = t0
				t0 = 0
				mem64[stack + frame.has_sig0] = t0

				idx_s = 0
				while idx_s <u 16 do
					t0 = mem64[stack + frame.ecnt]
					if idx_s >=u t0 then
						break
					end
					ep_s = idx_s
					ep_s <<= 4
					t0 = mem64[stack + frame.ext_base]
					ep_s += t0
					ep_s += buf_s
					t0:32 = mem32[ep_s + exe.ExeExt.tag]
					movi @t1:32, exe.EXE_EXT_SIG0
					if t0:32 == t1:32 then
						t0 = 1
						mem64[stack + frame.has_sig0] = t0
					else
						t0:32 = mem32[ep_s + exe.ExeExt.flags]
						t0 &= exe.EXT_F_MAPPED
						if t0 == 0 then
							t0:32 = mem32[ep_s + exe.ExeExt.file_off]
							t1:32 = mem32[ep_s + exe.ExeExt.size]
							t0 += t1
							t1 = mem64[stack + frame.canon_end]
							if t0 >u t1 then
								mem64[stack + frame.canon_end] = t0
							end
						end
					end
					idx_s += 1
				end

				// 3. Build normalized 64-byte ExeHeader copy on stack
				addr_stack @a0, frame.hdr
				t0 = 0
				while t0 <u exe.ExeHeader.SIZE do
					t1 = mem64[buf_s + t0]
					mem64[a0 + t0] = t1
					t0 += 8
				end
				t0:32 = 0
				mem32[a0 + exe.ExeHeader.header_crc32c] = t0:32
				t0 = mem64[stack + frame.has_sig0]
				if t0 ~= 0 then
					t1 = mem8[a0 + exe.ExeHeader.ext_count]
					t1 -= 1
					mem8[a0 + exe.ExeHeader.ext_count] = t1
				end
				t0 = mem64[stack + frame.canon_end]
				mem64[a0 + exe.ExeHeader.file_bytes] = t0

				// 4. Stream canonical envelope into BLAKE3
				addr_stack @a0, frame.ctx
				invoke blake3.init

				// 4a. Normalized ExeHeader (64 B)
				addr_stack @a0, frame.ctx
				addr_stack @a1, frame.hdr
				a2 = exe.ExeHeader.SIZE
				invoke blake3.update

				// 4b. ExeSegment[0..seg_count-1]
				addr_stack @a0, frame.ctx
				a1 = buf_s
				a1 += exe.ExeHeader.SIZE
				a2 = mem64[stack + frame.scnt]
				a2 <<= 5
				invoke blake3.update

				// 4c. Non-SIG0 ExeExt descriptors & exact payloads in ascending wire tag order
				idx_s = 0
				while idx_s <u 16 do
					t0 = mem64[stack + frame.ecnt]
					if idx_s >=u t0 then
						break
					end
					ep_s = idx_s
					ep_s <<= 4
					t0 = mem64[stack + frame.ext_base]
					ep_s += t0
					ep_s += buf_s
					t0:32 = mem32[ep_s + exe.ExeExt.tag]
					movi @t1:32, exe.EXE_EXT_SIG0
					if t0:32 ~= t1:32 then
						addr_stack @a0, frame.ctx
						a1 = ep_s
						a2 = exe.ExeExt.SIZE
						invoke blake3.update

						addr_stack @a0, frame.ctx
						a1:32 = mem32[ep_s + exe.ExeExt.file_off]
						a1 += buf_s
						a2:32 = mem32[ep_s + exe.ExeExt.size]
						invoke blake3.update
					end
					idx_s += 1
				end

				// 4d. Mapped segment payloads [page_size .. seg_payload_end)
				addr_stack @a3, frame.info
				t0 = mem64[a3 + ExeInfo.page_size]
				t1 = mem64[a3 + ExeInfo.seg_payload_end]
				if t1 >u t0 then
					a1 = buf_s
					a1 += t0
					a2 = t1
					a2 -= t0
					addr_stack @a0, frame.ctx
					invoke blake3.update
				end

				addr_stack @a0, frame.ctx
				a1 = out_s
				a2 = 32
				invoke blake3.finish

				r0 = exe.EXE_OK
				.csd_done:
			end
			ret
		end

	// verify_sig0(arg0=buf, arg1=buf_len, arg2=pubkey32, arg3=req_trust) -> (ret0=err, ret1=trust_tier)
	verify_sig0:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
			let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
			let buf_s @ abi.s0, len_s @ abi.s1, pub_s @ abi.s2, req_s @ abi.s3, sig_s @ abi.s4

			if a0 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				r1 = 0
				ret
			end
			if a2 == 0 then
				movi @r0, exe.EXE_ERR_INVAL
				r1 = 0
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(info: ExeInfo, key_id: u8[32], digest: u8[32], msg: u8[96], err_loc: i64, tier_loc: u64), align 16
				buf_s = a0
				len_s = a1
				pub_s = a2
				req_s = a3
				movi @t0, exe.EXE_ERR_INVAL
				mem64[stack + frame.err_loc] = t0
				t0 = 0
				mem64[stack + frame.tier_loc] = t0

				// 1. Validate EXE1 container
				a0 = buf_s
				a1 = len_s
				a2 = 0
				addr_stack @a3, frame.info
				invoke validate
				if r0 ~= 0 then
					mem64[stack + frame.err_loc] = r0
					goto .vs_done
				end

				// 2. Check SIG0 presence & exact payload size
				addr_stack @a0, frame.info
				t0:32 = mem32[a0 + ExeInfo.sig0_off]
				if t0:32 == 0 then
					movi @t1, exe.EXE_ERR_ACCESS
					mem64[stack + frame.err_loc] = t1
					goto .vs_done
				end
				t1:32 = mem32[a0 + ExeInfo.sig0_size]
				if t1:32 ~= exe.Sig0Payload.SIZE then
					movi @t1, exe.EXE_ERR_INVAL
					mem64[stack + frame.err_loc] = t1
					goto .vs_done
				end
				sig_s = buf_s
				sig_s += t0

				// 3. Verify Sig0Payload header fields & trust tier policy
				t0 = mem16[sig_s + exe.Sig0Payload.version]
				if t0 ~= exe.SIG0_VERSION then
					movi @t1, exe.EXE_ERR_UNSUPPORTED
					mem64[stack + frame.err_loc] = t1
					goto .vs_done
				end
				t0 = mem16[sig_s + exe.Sig0Payload.alg_id]
				if t0 ~= exe.SIG0_ALG_BLAKE3_ED25519 then
					movi @t1, exe.EXE_ERR_UNSUPPORTED
					mem64[stack + frame.err_loc] = t1
					goto .vs_done
				end
				t0 = mem16[sig_s + exe.Sig0Payload._pad]
				if t0 ~= 0 then
					movi @t1, exe.EXE_ERR_INVAL
					mem64[stack + frame.err_loc] = t1
					goto .vs_done
				end
				t0 = mem16[sig_s + exe.Sig0Payload.trust_tier]
				if t0 ~= exe.SIG0_TRUST_VENDOR then
					if t0 ~= exe.SIG0_TRUST_LOCAL_REBUILD then
						movi @t1, exe.EXE_ERR_INVAL
						mem64[stack + frame.err_loc] = t1
						goto .vs_done
					end
				end
				if req_s ~= 0 then
					if t0 ~= req_s then
						movi @t1, exe.EXE_ERR_ACCESS
						mem64[stack + frame.err_loc] = t1
						goto .vs_done
					end
				end
				mem64[stack + frame.tier_loc] = t0

				// 4. Verify key_id == BLAKE3-256(pubkey32) in constant time
				a0 = pub_s
				a1 = 32
				addr_stack @a2, frame.key_id
				a3 = 32
				invoke blake3.hash

				addr_stack @a0, frame.key_id
				a1 = sig_s
				a1 += exe.Sig0Payload.key_id
				a2 = 0                          // constant-time diff accumulator
				a3 = 0
				while a3 <u 32 do
					t0 = mem8[a0 + a3]
					t1 = mem8[a1 + a3]
					t0 ^= t1
					a2 |= t0
					a3 += 1
				end
				if a2 ~= 0 then
					movi @t1, exe.EXE_ERR_ACCESS
					mem64[stack + frame.err_loc] = t1
					t0 = 0
					mem64[stack + frame.tier_loc] = t0
					goto .vs_done
				end

				// 5. Verify content_digest == compute_sig0_digest(buf, buf_len) in constant time
				a0 = buf_s
				a1 = len_s
				addr_stack @a2, frame.digest
				invoke compute_sig0_digest
				if r0 ~= 0 then
					mem64[stack + frame.err_loc] = r0
					t0 = 0
					mem64[stack + frame.tier_loc] = t0
					goto .vs_done
				end

				addr_stack @a0, frame.digest
				a1 = sig_s
				a1 += exe.Sig0Payload.content_digest
				a2 = 0
				a3 = 0
				while a3 <u 32 do
					t0 = mem8[a0 + a3]
					t1 = mem8[a1 + a3]
					t0 ^= t1
					a2 |= t0
					a3 += 1
				end
				if a2 ~= 0 then
					movi @t1, exe.EXE_ERR_ACCESS
					mem64[stack + frame.err_loc] = t1
					t0 = 0
					mem64[stack + frame.tier_loc] = t0
					goto .vs_done
				end

				// 6. Construct 83-byte domain-separated signing message:
				//    "RUBY-EXE1-SIG0-V1" (17B) || trust_tier (u16 LE) || key_id (32B) || content_digest (32B)
				addr_stack @a0, frame.msg
				movi @t0, exe.SIG0_DOM_Q0
				mem64[a0 + 0] = t0
				movi @t0, exe.SIG0_DOM_Q1
				mem64[a0 + 8] = t0
				t0 = exe.SIG0_DOM_B2
				mem8[a0 + 16] = t0
				t0 = mem64[stack + frame.tier_loc]
				mem8[a0 + 17] = t0
				t0 >>= 8
				mem8[a0 + 18] = t0

				a1 = sig_s
				a1 += exe.Sig0Payload.key_id
				a2 = a0
				a2 += 19
				t0 = 0
				while t0 <u 64 do
					t1 = mem8[a1 + t0]
					mem8[a2 + t0] = t1
					t0 += 1
				end

				// 7. Verify Ed25519 signature over 83-byte message
				a0 = sig_s
				a0 += exe.Sig0Payload.signature
				addr_stack @a1, frame.msg
				a2 = exe.SIG0_SIGN_MSG_LEN
				a3 = pub_s
				invoke ed25519.verify
				if r0 ~= 1 then
					movi @t1, exe.EXE_ERR_ACCESS
					mem64[stack + frame.err_loc] = t1
					t0 = 0
					mem64[stack + frame.tier_loc] = t0
					goto .vs_done
				end

				t0 = exe.EXE_OK
				mem64[stack + frame.err_loc] = t0

				.vs_done:
				r0 = mem64[stack + frame.err_loc]
				r1 = mem64[stack + frame.tier_loc]
			end
			ret
		end

	end
end
