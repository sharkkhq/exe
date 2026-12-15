// exe/signer.asm — Layer 1: Freestanding Integer-Only (no_simd) EXE1 SIG0 Signer
// Dependencies: Layer 0 (exe/abi/exe.asm), Layer 1 (exe/exe.asm, std/crypto/blake3.asm, std/crypto/ed25519.asm).
// Zero heap allocations, zero hidden mutable globals, 0 bytes emitted on import,
// 100% --no-simd + --contracts PROVEN + pin-safe (r15/x28) on both sysv_x64 and aapcs64.
// Callers emitting exe_sign.text must also emit exefmt.text, exefmt.text_sig0, crc.rodata, crc.text,
// blake3.text, fe.text, s512.rodata, s512.text, ed25519.rodata, ed25519.text.

module_version 1, 0, 0

import "abi/exe.asm" as exe
import "std/crypto/blake3.asm" as blake3
import "std/crypto/ed25519.asm" as ed25519
import "exe.asm" as exefmt

if_abi none
else

	// ============================================================================
	// Machine-Checkable Contracts (--no-simd, pin-safe r15/x28)
	// ============================================================================

	// hydro: function sign_size(in_buf: *const u8, in_len: usize): (usize, i64)
	contract sign_size
		inputs    abi.arg0, abi.arg1
		outputs   abi.ret0, abi.ret1
		clobbers  abi.volatile_gp, flags
		stack_max 1152
		stack_net 0
	end

	// hydro: function sign(in_buf: *const u8, in_len: usize, out_buf: *u8, out_cap: usize, seed32: *const u8, trust_tier: u64): (usize, i64)
	contract sign
		inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
		outputs   abi.ret0, abi.ret1
		clobbers  abi.volatile_gp, flags
		stack_max 5120
		stack_net 0
	end

	// ============================================================================
	// Implementation (region text)
	// ============================================================================

	region text, align=4

	// sign_size(arg0=in_buf, arg1=in_len) -> (ret0=out_size, ret1=err)
	sign_size:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
			let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
			let in_s @ abi.s0, len_s @ abi.s1, canon_s @ abi.s2, idx_s @ abi.s3, ecnt_s @ abi.s4

			if a0 == 0 then
				r0 = 0
				movi @r1, exe.EXE_ERR_INVAL
				ret
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(info: exefmt.ExeInfo, ext_base: u64, ret_sz: u64, err_loc: i64), align 16
				in_s = a0
				len_s = a1
				t0 = 0
				mem64[stack + frame.ret_sz] = t0
				movi @t0, exe.EXE_ERR_INVAL
				mem64[stack + frame.err_loc] = t0

				// 1. Validate input EXE1 image
				a0 = in_s
				a1 = len_s
				a2 = 0
				addr_stack @a3, frame.info
				invoke exefmt.validate
				if r0 ~= 0 then
					mem64[stack + frame.err_loc] = r0
					goto .ss_done
				end

				// 2. Ensure extension table has room (replacing SIG0 or ext_count < EXE_MAX_EXTS)
				addr_stack @a0, frame.info
				t0:32 = mem32[a0 + exefmt.ExeInfo.sig0_off]
				ecnt_s = mem8[a0 + exefmt.ExeInfo.ext_count]
				if t0:32 == 0 then
					if ecnt_s >=u exe.EXE_MAX_EXTS then
						goto .ss_done
					end
				end

				// 3. Compute canonical end of segments and all unmapped non-SIG0 extensions
				t0 = mem8[a0 + exefmt.ExeInfo.seg_count]
				t0 <<= 5
				t0 += exe.ExeHeader.SIZE
				mem64[stack + frame.ext_base] = t0
				canon_s = mem64[a0 + exefmt.ExeInfo.seg_payload_end]

				idx_s = 0
				while idx_s <u ecnt_s do
					a1 = idx_s
					a1 <<= 4
					t0 = mem64[stack + frame.ext_base]
					a1 += t0
					a1 += in_s
					t0:32 = mem32[a1 + exe.ExeExt.tag]
					movi @t1:32, exe.EXE_EXT_SIG0
					if t0:32 ~= t1:32 then
						t0:32 = mem32[a1 + exe.ExeExt.flags]
						t0 &= exe.EXT_F_MAPPED
						if t0 == 0 then
							t0:32 = mem32[a1 + exe.ExeExt.file_off]
							t1:32 = mem32[a1 + exe.ExeExt.size]
							t0 += t1
							if t0 >u canon_s then
								canon_s = t0
							end
						end
					end
					idx_s += 1
				end

				// 4. sig0_off = align_up_8(canon_s); out_size = sig0_off + Sig0Payload.SIZE
				t0 = canon_s
				t0 += 7
				if t0 <u canon_s then
					goto .ss_done
				end
				t0 &= ~7
				// ExeExt.file_off is u32: ensure sig0_off fits in 32 bits
				t1 = t0
				t1 >>= 32
				if t1 ~= 0 then
					goto .ss_done
				end
				t1 = t0
				t1 += exe.Sig0Payload.SIZE
				if t1 <u t0 then
					goto .ss_done
				end

				mem64[stack + frame.ret_sz] = t1
				t0 = exe.EXE_OK
				mem64[stack + frame.err_loc] = t0

				.ss_done:
				r0 = mem64[stack + frame.ret_sz]
				r1 = mem64[stack + frame.err_loc]
			end
			ret
		end

	// sign(arg0=in_buf, arg1=in_len, arg2=out_buf, arg3=out_cap, arg4=seed32, arg5=trust_tier) -> (ret0=out_len, ret1=err)
	sign:
		do
			let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
			let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
			let in_s @ abi.s0, inlen_s @ abi.s1, out_s @ abi.s2, idx_s @ abi.s3, dst_s @ abi.s4

			if a0 == 0 then
				r0 = 0
				movi @r1, exe.EXE_ERR_INVAL
				ret
			end
			if a2 == 0 then
				r0 = 0
				movi @r1, exe.EXE_ERR_INVAL
				ret
			end
			if a4 == 0 then
				r0 = 0
				movi @r1, exe.EXE_ERR_INVAL
				ret
			end
			if a5 ~= exe.SIG0_TRUST_VENDOR then
				if a5 ~= exe.SIG0_TRUST_LOCAL_REBUILD then
					r0 = 0
					movi @r1, exe.EXE_ERR_INVAL
					ret
				end
			end

			frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(info: exefmt.ExeInfo, old_hdr: u8[exe.EXE_MAX_HDR_BYTES], pub32: u8[32], key_id: u8[32], digest: u8[32], msg: u8[96], sig64: u8[64], ed_sp: ed25519.SignParams, cap_loc: u64, seed_loc: u64, tier_loc: u64, ext_base: u64, canon_end: u64, sig0_off: u64, out_size: u64, new_ecnt: u64, inserted: u64, ret_len: u64, err_loc: i64), align 16
				in_s = a0
				inlen_s = a1
				out_s = a2
				mem64[stack + frame.cap_loc] = a3
				mem64[stack + frame.seed_loc] = a4
				mem64[stack + frame.tier_loc] = a5
				t0 = 0
				mem64[stack + frame.ret_len] = t0
				movi @t0, exe.EXE_ERR_INVAL
				mem64[stack + frame.err_loc] = t0

				// 1. Validate input EXE1 image
				a0 = in_s
				a1 = inlen_s
				a2 = 0
				addr_stack @a3, frame.info
				invoke exefmt.validate
				if r0 ~= 0 then
					mem64[stack + frame.err_loc] = r0
					goto .gs_done
				end

				// 2. Check extension table capacity
				addr_stack @a0, frame.info
				t0:32 = mem32[a0 + exefmt.ExeInfo.sig0_off]
				t1 = mem8[a0 + exefmt.ExeInfo.ext_count]
				if t0:32 == 0 then
					if t1 >=u exe.EXE_MAX_EXTS then
						goto .gs_done
					end
				end

				// 3. Compute canonical payload end, aligned sig0_off, and exact out_size
				t0 = mem8[a0 + exefmt.ExeInfo.seg_count]
				t0 <<= 5
				t0 += exe.ExeHeader.SIZE
				mem64[stack + frame.ext_base] = t0
				t0 = mem64[a0 + exefmt.ExeInfo.seg_payload_end]
				mem64[stack + frame.canon_end] = t0

				idx_s = 0
				while idx_s <u 16 do
					addr_stack @a0, frame.info
					t0 = mem8[a0 + exefmt.ExeInfo.ext_count]
					if idx_s >=u t0 then
						break
					end
					a1 = idx_s
					a1 <<= 4
					t0 = mem64[stack + frame.ext_base]
					a1 += t0
					a1 += in_s
					t0:32 = mem32[a1 + exe.ExeExt.tag]
					movi @t1:32, exe.EXE_EXT_SIG0
					if t0:32 ~= t1:32 then
						t0:32 = mem32[a1 + exe.ExeExt.flags]
						t0 &= exe.EXT_F_MAPPED
						if t0 == 0 then
							t0:32 = mem32[a1 + exe.ExeExt.file_off]
							t1:32 = mem32[a1 + exe.ExeExt.size]
							t0 += t1
							t1 = mem64[stack + frame.canon_end]
							if t0 >u t1 then
								mem64[stack + frame.canon_end] = t0
							end
						end
					end
					idx_s += 1
				end

				t0 = mem64[stack + frame.canon_end]
				t1 = t0
				t1 += 7
				if t1 <u t0 then
					goto .gs_done
				end
				t1 &= ~7
				t0 = t1
				t0 >>= 32
				if t0 ~= 0 then
					goto .gs_done
				end
				mem64[stack + frame.sig0_off] = t1
				t0 = t1
				t0 += exe.Sig0Payload.SIZE
				if t0 <u t1 then
					goto .gs_done
				end
				t1 = mem64[stack + frame.cap_loc]
				if t0 >u t1 then
					goto .gs_done
				end
				mem64[stack + frame.out_size] = t0

				// 4. Derive Ed25519 pubkey32 & key_id = BLAKE3-256(pubkey32)
				addr_stack @a0, frame.pub32
				a1 = mem64[stack + frame.seed_loc]
				invoke ed25519.pubkey

				addr_stack @a0, frame.pub32
				a1 = 32
				addr_stack @a2, frame.key_id
				a3 = 32
				invoke blake3.hash

				// 5. Compute canonical signing envelope digest
				a0 = in_s
				a1 = inlen_s
				addr_stack @a2, frame.digest
				invoke exefmt.compute_sig0_digest
				if r0 ~= 0 then
					mem64[stack + frame.err_loc] = r0
					goto .gs_done
				end

				// 6. Build 83-byte signing message & sign via Ed25519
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

				addr_stack @a1, frame.key_id
				a2 = a0
				a2 += 19
				t0 = 0
				while t0 <u 32 do
					t1 = mem8[a1 + t0]
					mem8[a2 + t0] = t1
					t0 += 1
				end

				addr_stack @a1, frame.digest
				a2 = a0
				a2 += 51
				t0 = 0
				while t0 <u 32 do
					t1 = mem8[a1 + t0]
					mem8[a2 + t0] = t1
					t0 += 1
				end

				addr_stack @a0, frame.ed_sp
				addr_stack @t0, frame.sig64
				mem64[a0 + ed25519.SignParams.sig] = t0
				addr_stack @t0, frame.msg
				mem64[a0 + ed25519.SignParams.msg] = t0
				t0 = exe.SIG0_SIGN_MSG_LEN
				mem64[a0 + ed25519.SignParams.msg_len] = t0
				t0 = mem64[stack + frame.seed_loc]
				mem64[a0 + ed25519.SignParams.seed] = t0
				addr_stack @t0, frame.pub32
				mem64[a0 + ed25519.SignParams.pub] = t0
				invoke ed25519.sign

				// 7. Snapshot old metadata [0..meta_end) onto stack (safe even when out_buf == in_buf)
				addr_stack @a0, frame.info
				a1:32 = mem32[a0 + exefmt.ExeInfo.meta_end]
				addr_stack @a2, frame.old_hdr
				t0 = 0
				while t0 <u a1 do
					t1 = mem8[in_s + t0]
					mem8[a2 + t0] = t1
					t0 += 1
				end

				// 8. Copy segments & all unmapped non-SIG0 extensions verbatim [page_size .. canon_end)
				addr_stack @a0, frame.info
				a1 = mem64[a0 + exefmt.ExeInfo.page_size]
				a2 = mem64[stack + frame.canon_end]
				if in_s ~= out_s then
					t0 = a1
					while t0 <u a2 do
						t1 = mem8[in_s + t0]
						mem8[out_s + t0] = t1
						t0 += 1
					end
				end

				// If an old non-trailing SIG0 existed inside [page_size .. canon_end), zero its stale bytes
				t0:32 = mem32[a0 + exefmt.ExeInfo.sig0_off]
				if t0:32 ~= 0 then
					if t0 <u a2 then
						t1:32 = mem32[a0 + exefmt.ExeInfo.sig0_size]
						a3 = t0
						a3 += t1
						if a3 >u a2 then
							a3 = a2
						end
						a4 = 0
						while t0 <u a3 do
							mem8[out_s + t0] = a4
							t0 += 1
						end
					end
				end

				// 9. Zero 8-byte alignment gap [canon_end .. sig0_off)
				t0 = mem64[stack + frame.canon_end]
				t1 = mem64[stack + frame.sig0_off]
				a3 = 0
				while t0 <u t1 do
					mem8[out_s + t0] = a3
					t0 += 1
				end

				// 10. Write 136-byte Sig0Payload at out_s + sig0_off
				dst_s = out_s
				dst_s += t1
				t0 = exe.SIG0_VERSION
				mem16[dst_s + exe.Sig0Payload.version] = t0
				t0 = mem64[stack + frame.tier_loc]
				mem16[dst_s + exe.Sig0Payload.trust_tier] = t0
				t0 = exe.SIG0_ALG_BLAKE3_ED25519
				mem16[dst_s + exe.Sig0Payload.alg_id] = t0
				t0 = 0
				mem16[dst_s + exe.Sig0Payload._pad] = t0

				addr_stack @a0, frame.key_id
				a1 = dst_s
				a1 += exe.Sig0Payload.key_id
				t0 = 0
				while t0 <u 32 do
					t1 = mem8[a0 + t0]
					mem8[a1 + t0] = t1
					t0 += 1
				end

				addr_stack @a0, frame.digest
				a1 = dst_s
				a1 += exe.Sig0Payload.content_digest
				t0 = 0
				while t0 <u 32 do
					t1 = mem8[a0 + t0]
					mem8[a1 + t0] = t1
					t0 += 1
				end

				addr_stack @a0, frame.sig64
				a1 = dst_s
				a1 += exe.Sig0Payload.signature
				t0 = 0
				while t0 <u 64 do
					t1 = mem8[a0 + t0]
					mem8[a1 + t0] = t1
					t0 += 1
				end

				// 11. Rebuild page 0: ExeHeader + ExeSegment[] + strictly sorted ExeExt[] with SIG0
				addr_stack @a0, frame.old_hdr
				a1 = mem64[stack + frame.ext_base]
				t0 = 0
				while t0 <u a1 do
					t1 = mem8[a0 + t0]
					mem8[out_s + t0] = t1
					t0 += 1
				end

				dst_s = out_s
				dst_s += a1
				t0 = 0
				mem64[stack + frame.new_ecnt] = t0
				mem64[stack + frame.inserted] = t0
				idx_s = 0
				while idx_s <u 16 do
					addr_stack @a0, frame.info
					t0 = mem8[a0 + exefmt.ExeInfo.ext_count]
					if idx_s >=u t0 then
						break
					end
					a1 = idx_s
					a1 <<= 4
					t0 = mem64[stack + frame.ext_base]
					a1 += t0
					addr_stack @a0, frame.old_hdr
					a1 += a0
					a2:32 = mem32[a1 + exe.ExeExt.tag]
					movi @a3:32, exe.EXE_EXT_SIG0
					if a2:32 == a3:32 then
						idx_s += 1
						continue
					end
					// Insert new SIG0 before first tag > EXE_EXT_SIG0
					t0 = mem64[stack + frame.inserted]
					if t0 == 0 then
						if a2:32 >u a3:32 then
							mem32[dst_s + exe.ExeExt.tag] = a3:32
							t1:32 = 0
							mem32[dst_s + exe.ExeExt.flags] = t1:32
							t1 = mem64[stack + frame.sig0_off]
							mem32[dst_s + exe.ExeExt.file_off] = t1:32
							t1:32 = exe.Sig0Payload.SIZE
							mem32[dst_s + exe.ExeExt.size] = t1:32
							dst_s += exe.ExeExt.SIZE
							t1 = mem64[stack + frame.new_ecnt]
							t1 += 1
							mem64[stack + frame.new_ecnt] = t1
							t1 = 1
							mem64[stack + frame.inserted] = t1
						end
					end
					// Copy original non-SIG0 extension descriptor verbatim
					t0 = mem64[a1 + 0]
					mem64[dst_s + 0] = t0
					t0 = mem64[a1 + 8]
					mem64[dst_s + 8] = t0
					dst_s += exe.ExeExt.SIZE
					t1 = mem64[stack + frame.new_ecnt]
					t1 += 1
					mem64[stack + frame.new_ecnt] = t1
					idx_s += 1
				end

				// Append SIG0 if all existing tags were < EXE_EXT_SIG0
				t0 = mem64[stack + frame.inserted]
				if t0 == 0 then
					movi @a3:32, exe.EXE_EXT_SIG0
					mem32[dst_s + exe.ExeExt.tag] = a3:32
					t1:32 = 0
					mem32[dst_s + exe.ExeExt.flags] = t1:32
					t1 = mem64[stack + frame.sig0_off]
					mem32[dst_s + exe.ExeExt.file_off] = t1:32
					t1:32 = exe.Sig0Payload.SIZE
					mem32[dst_s + exe.ExeExt.size] = t1:32
					t1 = mem64[stack + frame.new_ecnt]
					t1 += 1
					mem64[stack + frame.new_ecnt] = t1
				end

				// Update ext_count, file_bytes, zero remaining page-0 padding, recompute header_crc32c
				t0 = mem64[stack + frame.new_ecnt]
				mem8[out_s + exe.ExeHeader.ext_count] = t0
				t1 = mem64[stack + frame.out_size]
				mem64[out_s + exe.ExeHeader.file_bytes] = t1

				t0 <<= 4
				t1 = mem64[stack + frame.ext_base]
				t0 += t1                            // new_meta_end
				dst_s = t0                          // save new_meta_end across padding loop

				addr_stack @a0, frame.info
				a1 = mem64[a0 + exefmt.ExeInfo.page_size]
				a2 = 0
				while t0 <u a1 do
					mem8[out_s + t0] = a2
					t0 += 1
				end

				a0 = out_s
				a1 = dst_s
				invoke exefmt.header_crc32c
				mem32[out_s + exe.ExeHeader.header_crc32c] = r0:32

				// 12. Self-check signed output structurally
				a0 = out_s
				a1 = mem64[stack + frame.out_size]
				a2 = 0
				a3 = 0
				invoke exefmt.validate
				if r0 ~= 0 then
					mem64[stack + frame.err_loc] = r0
					goto .gs_done
				end

				t0 = mem64[stack + frame.out_size]
				mem64[stack + frame.ret_len] = t0
				t0 = exe.EXE_OK
				mem64[stack + frame.err_loc] = t0

				.gs_done:
				// Scrub temporary crypto buffers on stack
				t0 = 0
				addr_stack @a0, frame.pub32
				a1 = 0
				while a1 <u 32 do
					mem64[a0 + a1] = t0
					a1 += 8
				end
				addr_stack @a0, frame.key_id
				a1 = 0
				while a1 <u 32 do
					mem64[a0 + a1] = t0
					a1 += 8
				end
				addr_stack @a0, frame.digest
				a1 = 0
				while a1 <u 32 do
					mem64[a0 + a1] = t0
					a1 += 8
				end
				addr_stack @a0, frame.msg
				a1 = 0
				while a1 <u 96 do
					mem64[a0 + a1] = t0
					a1 += 8
				end
				addr_stack @a0, frame.sig64
				a1 = 0
				while a1 <u 64 do
					mem64[a0 + a1] = t0
					a1 += 8
				end

				r0 = mem64[stack + frame.ret_len]
				r1 = mem64[stack + frame.err_loc]
			end
			ret
		end

	end
end
