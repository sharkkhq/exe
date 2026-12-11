# exe — EXE1 Strict-W^X Executable Format & Freestanding Libraries

**EXE (`EXE1`)** is the minimalist, strict-W^X executable and versioned-library binary format shared between the [**Sapphire**](https://github.com/sharkkhq/sapphire) assembly toolchain and the [**Ruby**](https://github.com/sharkkhq/ruby) bare-metal OS.

*(Note: `EXE` / `.exe` is our own `EXE1` native container format — not Windows PE32+.)*

## Design Invariants

- **Strict W^X by structure:** `RWX` is unrepresentable in `ExeSegment.kind` (`SEG_RX`, `SEG_RO`, `SEG_RO_REL`, `SEG_RW`).
- **Header isolation:** Page 0 (`[0, 1 << page_shift)`) contains only `ExeHeader` (64 B), `ExeSegment[]` (`1..8` × 32 B), `ExeExt[]` (`0..8` × 16 B), and zero padding (`<= 448 B`, 7 cache lines) — never mapped executable or writable.
- **Bounded, integer-only validation:** Zero heap allocation, `--no-simd`, pin-safe (`r15`/`x28`), `O(N)` CRC32C + bounds validation, 100% statically contract-proven on `sysv_x64` and `aapcs64`.
- **Optional unmapped extensions:** `ISA0`, `DBG0`, `SIG0` (Ed25519 + BLAKE3-256), `REL0`, `SYM0` (eager 2-level `EXE_KIND_LIB` binding with checked ABI contract hashes), `CAP0`, `DEP0` (causal build graph + optional LZ4 `RBY1` source capsule), `TLS0`, `UNW0`.

## Repository Layout

- `docs/exe-v1-format.md` — Normative `EXE1` binary format specification
- `abi/exe.asm` — Layer-0 wire constants & aligned structs (0 bytes on import, zero dependencies)
- `exe.asm` — Layer-1 freestanding validator (`validate`, `validate_isa0`, `validate_rel0`, `validate_tls0`, `validate_dep0`, `compute_sig0_digest`, `verify_sig0`)
- `signer.asm` — Layer-1 freestanding decoupled `SIG0` Ed25519+BLAKE3 signer (`sign_size`, `sign`)
- `loader.asm` — Layer-1 freestanding eager 2-level `EXE_KIND_LIB` + `SYM0` binder (`validate_sym0`, `lookup_export`, `semver_matches`, `bind_imports`)
- `tests/` — Dual-arch (`sysv_x64` & `aapcs64`) verification suites (`test_exe_sig0.sh`, `test_exe_load.sh`)

## Mounting as a Submodule

Mounted as a git submodule (`sharkkhq/exe`) at `exe/` in both Sapphire and Ruby, and registered in `sapphire.toml`:

```toml
[packages]
exe = "exe"
```

Callers import directly via `import "exe/abi/exe.asm" as exe`, `import "exe/exe.asm" as exefmt`, `import "exe/signer.asm" as exe_sign`, and `import "exe/loader.asm" as exe_load`.

## License

MIT
