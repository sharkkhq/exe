// exe/abi/exe.asm — Layer 0: EXE1 (Groudon Executable) Wire Format Constants & Structs
// Normative specification: sharkkhq/exe docs/exe-v1-format.md
// Targets: all 6 profiles (sysv_x64, aapcs64, win64_x64, win64_a64, darwin_x64, darwin_a64).
// Dependencies: none (strictly Layer 0 freestanding, 0 bytes emitted on import).
// Wire SemVer layout (see std/abi/version.asm): { major: u16, minor: u16, patch: u16, pre: u16 } (8 bytes).

module_version 1, 0, 0

// ---- Magic & Structural Bounds ----
EXE_MAGIC               = 0x31455845    // "EXE1" (bytes: 'E', 'X', 'E', '1')
EXEF_MAGIC              = 0x46455845    // "EXEF" (optional universal fat envelope)
EXE_ABI_V1              = 0x00010000    // (major=1 << 16) | minor=0
EXE_MAX_SEGS            = 8
EXE_MAX_EXTS            = 8
EXE_MAX_HDR_BYTES       = 448           // 64 + 8*32 + 8*16 (7 cache lines)

// ---- Target CPU Architectures (ExeHeader.arch) ----
EXE_ARCH_X64            = 1             // x86_64 (little-endian)
EXE_ARCH_ARM64          = 2             // aarch64 (little-endian)
EXE_ARCH_RV64           = 3             // riscv64 (reserved)

// ---- Image Kinds (ExeHeader.kind) ----
EXE_KIND_KERNEL         = 1             // Higher-half kernel loaded by UEFI / direct shim
EXE_KIND_USER           = 2             // Userspace executable loaded by proc_spawn
EXE_KIND_LIB            = 3             // Userspace loadable module

// ---- Image Flags (ExeHeader.flags; exactly one of FIXED or PIC must be set) ----
EXE_F_FIXED             = 1 << 0
EXE_F_PIC               = 1 << 1
EXE_F_KNOWN_MASK        = EXE_F_FIXED | EXE_F_PIC

// ---- Stack & TLS Hard Caps ----
EXE_DEFAULT_STACK_BYTES = 1048576       // 1 MiB when stack_bytes == 0
EXE_MAX_STACK_BYTES     = 67108864      // 64 MiB hard cap
EXE_MAX_TLS_BYTES       = 16777216      // 16 MiB hard cap

// ---- Segment Kinds (closed strict-W^X enum; RWX is unrepresentable) ----
SEG_RX                  = 1             // READ | EXEC (immutable code; never relocated)
SEG_RO                  = 2             // READ (immutable rodata; never relocated)
SEG_RO_REL              = 3             // Relocate-once data; locked READ pre-entry
SEG_RW                  = 4             // READ | WRITE (.data + zeroed trailing .bss)

// ---- Segment Flags (ExeSegment.flags) ----
SEG_F_HUGE_HINT         = 1 << 0
SEG_F_GUARD_LOW         = 1 << 1
SEG_F_GUARD_HIGH        = 1 << 2
SEG_F_KNOWN_MASK        = SEG_F_HUGE_HINT | SEG_F_GUARD_LOW | SEG_F_GUARD_HIGH

// ---- Extension Flags (ExeExt.flags) ----
EXT_F_REQUIRED          = 1 << 0        // Loader MUST return EXE_ERR_UNSUPPORTED if tag unknown
EXT_F_MAPPED            = 1 << 1        // Payload lies inside a SEG_RO file slice (else unmapped tail)
EXT_F_KNOWN_MASK        = EXT_F_REQUIRED | EXT_F_MAPPED

// ---- Standard Extension Tags (raw u32 LE; sorted ascending by raw u32 value!) ----
// Wire sort order: ISA0 < DBG0 < SIG0 < REL0 < SYM0 < CAP0 < DEP0 < TLS0 < UNW0
EXE_EXT_ISA0            = 0x30415349    // "ISA0" == 16 B, unmapped
EXE_EXT_DBG0            = 0x30474244    // "DBG0" <= 4 KiB, unmapped
EXE_EXT_SIG0            = 0x30474953    // "SIG0" == 136 B, unmapped
EXE_EXT_REL0            = 0x304C4552    // "REL0" <= 512 KiB (<= 65536 u64s), unmapped
EXE_EXT_SYM0            = 0x304D5953    // "SYM0" <= 1 MiB, unmapped
EXE_EXT_CAP0            = 0x30504143    // "CAP0" <= 16 KiB, unmapped
EXE_EXT_DEP0            = 0x30504544    // "DEP0" <= 16 MiB, unmapped, optional
EXE_EXT_TLS0            = 0x30534C54    // "TLS0" == 24 B, unmapped
EXE_EXT_UNW0            = 0x30574E55    // "UNW0" <= 1 MiB, mapped (EXT_F_MAPPED)

// Hard per-tag payload size caps
EXE_CAP_CAP0            = 16384
EXE_CAP_DBG0            = 4096
EXE_MAX_DEP0_BYTES      = 16777216      // 16 * 1024 * 1024
EXE_CAP_DEP0            = EXE_MAX_DEP0_BYTES
EXE_CAP_ISA0            = 16
EXE_CAP_REL0            = 524288        // 65536 * 8
EXE_CAP_SIG0            = 4096
EXE_CAP_SYM0            = 1048576
EXE_CAP_TLS0            = 24
EXE_CAP_UNW0            = 1048576

// ---- ISA0 Architecture-Qualified Feature Bitmasks ----
EXE_ISA_X64_SSE2        = 1 << 0
EXE_ISA_X64_SSSE3       = 1 << 1
EXE_ISA_X64_SSE42       = 1 << 2
EXE_ISA_X64_POPCNT      = 1 << 3
EXE_ISA_X64_AVX         = 1 << 4
EXE_ISA_X64_AVX2        = 1 << 5
EXE_ISA_X64_FMA3        = 1 << 6
EXE_ISA_X64_BMI1        = 1 << 7
EXE_ISA_X64_BMI2        = 1 << 8
EXE_ISA_X64_AES         = 1 << 9
EXE_ISA_X64_SHA         = 1 << 10
EXE_ISA_X64_AVX512F     = 1 << 11

EXE_ISA_ARM64_ASIMD     = 1 << 0
EXE_ISA_ARM64_LSE       = 1 << 1
EXE_ISA_ARM64_CRC32     = 1 << 2
EXE_ISA_ARM64_AES       = 1 << 3
EXE_ISA_ARM64_SHA2      = 1 << 4
EXE_ISA_ARM64_DOTPROD   = 1 << 5
EXE_ISA_ARM64_FP16      = 1 << 6
EXE_ISA_ARM64_SVE       = 1 << 7
EXE_ISA_ARM64_SVE2      = 1 << 8
EXE_ISA_ARM64_BTI       = 1 << 9
EXE_ISA_ARM64_PAC       = 1 << 10

// ---- SIG0 / DEP0 / SYM0 / DBG0 / UNW0 Constants ----
SIG0_VERSION            = 1
SIG0_TRUST_VENDOR       = 1
SIG0_TRUST_LOCAL_REBUILD = 2
SIG0_ALG_BLAKE3_ED25519 = 1
SIG0_DOMAIN_LEN         = 20            // "GROUDON-EXE1-SIG0-V1"
SIG0_SIGN_MSG_LEN       = 86            // 20 + 2 + 32 + 32
SIG0_DOM_Q0             = 0x2D4E4F44554F5247 // "GROUDON-"
SIG0_DOM_Q1             = 0x4749532D31455845 // "EXE1-SIG"
SIG0_DOM_D2             = 0x31562D30    // "0-V1"

DEP0_VERSION            = 1
DEP0_F_PRUNED           = 1 << 0
DEP0_F_NO_SIMD          = 1 << 1
DEP0_F_PIC              = 1 << 2
DEP0_F_CONTRACTS_VERIFIED = 1 << 3
DEP0_F_HAS_HYDRO        = 1 << 4
DEP0_F_HAS_SRC_CAPSULE  = 1 << 5
DEP0_F_KNOWN_MASK       = 0x3F

DEP0_KIND_STD           = 1
DEP0_KIND_PKG           = 2
DEP0_KIND_LOCAL         = 3
DEP0_KIND_HYDRO         = 4
DEP0_KIND_INCBIN        = 5
DEP0_KIND_EXE_LIB       = 6

DEP0_IN_F_SURVIVED_PRUNE = 1 << 0
DEP0_IN_F_KNOWN_MASK    = DEP0_IN_F_SURVIVED_PRUNE

DEP0_CAPSULE_MAGIC      = 0x31445247    // "GRD1"

SYM0_VERSION            = 1

EXE_DBG_NONE            = 0
EXE_DBG_EXTERNAL_MAP    = 1
EXE_DBG_INLINE_SYMS     = 2

EXE_UNW_FP_CHAIN        = 0
EXE_UNW_FRAMELESS_IMM   = 1

// ---- Canonical Validator Error Codes (Groudon error space) ----
EXE_OK                  = 0
EXE_ERR_INVAL           = -1
EXE_ERR_ACCESS          = -3
EXE_ERR_UNSUPPORTED     = -16

// ---- Tier 1: Core Wire Structures ----

struct ExeHeader, layout=c
	magic:         u32          // +0x00  EXE_MAGIC ("EXE1")
	arch:          u8           // +0x04  EXE_ARCH_*
	kind:          u8           // +0x05  EXE_KIND_*
	page_shift:    u8           // +0x06  12, 14, or 16
	seg_count:     u8           // +0x07  1..EXE_MAX_SEGS
	ext_count:     u8           // +0x08  0..EXE_MAX_EXTS
	_pad0:         u8[3]        // +0x09  must be 0
	flags:         u32          // +0x0C  EXE_F_FIXED XOR EXE_F_PIC
	abi_version:   u32          // +0x10  (major << 16) | minor
	stack_bytes:   u32          // +0x14  user stack bytes (0 = default; 0 for KERNEL/LIB)
	image_base:    u64          // +0x18  fixed VA or preferred VA / 0 (page-aligned)
	entry_rva:     u64          // +0x20  entry offset from image_base (in SEG_RX; 0 allowed for LIB)
	image_span:    u64          // +0x28  total page-aligned virtual span (> 0)
	file_bytes:    u64          // +0x30  exact expected file length
	reserved0:     u32          // +0x38  must be 0
	header_crc32c: u32          // +0x3C  CRC32C over [0..64 + seg_count*32 + ext_count*16) with [0x3C..0x40)=0
end
assert ExeHeader.SIZE == 64
assert ExeHeader.magic == 0x00
assert ExeHeader.arch == 0x04
assert ExeHeader.kind == 0x05
assert ExeHeader.page_shift == 0x06
assert ExeHeader.seg_count == 0x07
assert ExeHeader.ext_count == 0x08
assert ExeHeader.flags == 0x0C
assert ExeHeader.abi_version == 0x10
assert ExeHeader.stack_bytes == 0x14
assert ExeHeader.image_base == 0x18
assert ExeHeader.entry_rva == 0x20
assert ExeHeader.image_span == 0x28
assert ExeHeader.file_bytes == 0x30
assert ExeHeader.reserved0 == 0x38
assert ExeHeader.header_crc32c == 0x3C

struct ExeSegment, layout=c
	vaddr_rva: u64              // +0x00  page-aligned RVA (strictly ascending, disjoint)
	mem_size:  u64              // +0x08  page-aligned virtual size (> 0)
	file_off:  u64              // +0x10  page-aligned file offset (0 iff file_size == 0; >= page_size else)
	file_size: u32              // +0x18  file-backed byte count (<= mem_size)
	kind:      u8               // +0x1C  SEG_RX | SEG_RO | SEG_RO_REL | SEG_RW
	flags:     u8               // +0x1D  SEG_F_*
	_pad:      u16              // +0x1E  must be 0
end
assert ExeSegment.SIZE == 32
assert ExeSegment.vaddr_rva == 0x00
assert ExeSegment.mem_size == 0x08
assert ExeSegment.file_off == 0x10
assert ExeSegment.file_size == 0x18
assert ExeSegment.kind == 0x1C
assert ExeSegment.flags == 0x1D
assert ExeSegment._pad == 0x1E

// ---- Tier 2: Extension Descriptor & Payloads ----

struct ExeExt, layout=c
	tag:      u32               // +0x00  4-byte ASCII tag (strictly ascending u32 LE)
	flags:    u32               // +0x04  EXT_F_*
	file_off: u32               // +0x08  8-byte aligned file offset
	size:     u32               // +0x0C  exact payload length (> 0)
end
assert ExeExt.SIZE == 16
assert ExeExt.tag == 0x00
assert ExeExt.flags == 0x04
assert ExeExt.file_off == 0x08
assert ExeExt.size == 0x0C

struct ExeTlsDesc, layout=c
	template_rva: u64           // +0x00  inside SEG_RO or SEG_RO_REL if file_size > 0, else 0
	file_size:    u32           // +0x08  initialized bytes (<= mem_size)
	mem_size:     u32           // +0x0C  total TLS block bytes (1..EXE_MAX_TLS_BYTES)
	align_shift:  u8            // +0x10  log2 alignment (0..12)
	_pad:         u8[7]         // +0x11  must be 0
end
assert ExeTlsDesc.SIZE == 24
assert ExeTlsDesc.file_size == 0x08
assert ExeTlsDesc.mem_size == 0x0C
assert ExeTlsDesc.align_shift == 0x10

struct ExeIsaDesc, layout=c
	required_mask: u64          // +0x00
	optional_mask: u64          // +0x08
end
assert ExeIsaDesc.SIZE == 16
assert ExeIsaDesc.optional_mask == 0x08

struct Sig0Payload, layout=c
	version:        u16         // +0x00  SIG0_VERSION (= 1)
	trust_tier:     u16         // +0x02  SIG0_TRUST_VENDOR | SIG0_TRUST_LOCAL_REBUILD
	alg_id:         u16         // +0x04  SIG0_ALG_BLAKE3_ED25519 (= 1)
	_pad:           u16         // +0x06  must be 0
	key_id:         u8[32]      // +0x08  BLAKE3-256 of Ed25519 public key
	content_digest: u8[32]      // +0x28  BLAKE3-256 over canonical signing envelope
	signature:      u8[64]      // +0x48  Ed25519 over "GROUDON-EXE1-SIG0-V1" || trust_tier || key_id || content_digest
end
assert Sig0Payload.SIZE == 136
assert Sig0Payload.version == 0x00
assert Sig0Payload.trust_tier == 0x02
assert Sig0Payload.alg_id == 0x04
assert Sig0Payload._pad == 0x06
assert Sig0Payload.key_id == 0x08
assert Sig0Payload.content_digest == 0x28
assert Sig0Payload.signature == 0x48

struct Dep0Header, layout=c
	version:         u16        // +0x00  DEP0_VERSION (= 1)
	arch:            u8         // +0x02  EXE_ARCH_*
	abi_id:          u8         // +0x03  target ABI identifier
	flags:           u32        // +0x04  DEP0_F_*
	sapphire_ver:      u8[8] // +0x08  wire SemVer (8 B)
	hydro_ver:       u8[8] // +0x10  wire SemVer (8 B)
	sapphire_commit:   u8[16]     // +0x18  NUL-padded short commit ASCII
	hydro_commit:    u8[16]     // +0x28  NUL-padded short commit ASCII
	sapphire_blake3:   u8[32]     // +0x38
	hydro_blake3:    u8[32]     // +0x58
	org:             u64        // +0x78
	stack_bytes:     u32        // +0x80
	isa_mask_lo:     u32        // +0x84
	isa_mask_hi:     u64        // +0x88
	recipe_digest:   u8[32]     // +0x90
	stdlib_merkle:   u8[32]     // +0xB0
	inputs_merkle:   u8[32]     // +0xD0
	input_count:     u32        // +0xF0
	define_count:    u32        // +0xF4
	inputs_off:      u32        // +0xF8
	defines_off:     u32        // +0xFC
	strings_off:     u32        // +0x100
	strings_len:     u32        // +0x104
	src_capsule_off: u32        // +0x108
	src_capsule_len: u32        // +0x10C
end
assert Dep0Header.SIZE == 272
assert Dep0Header.sapphire_ver == 0x08
assert Dep0Header.hydro_ver == 0x10
assert Dep0Header.org == 0x78
assert Dep0Header.isa_mask_hi == 0x88
assert Dep0Header.recipe_digest == 0x90
assert Dep0Header.input_count == 0xF0
assert Dep0Header.src_capsule_off == 0x108
assert Dep0Header.src_capsule_len == 0x10C

struct Dep0Input, layout=c
	path_off: u32               // +0x00  offset into DEP0 string table
	path_len: u16               // +0x04  non-empty logical path byte length
	kind:     u8                // +0x06  DEP0_KIND_* (1..5)
	flags:    u8                // +0x07  DEP0_IN_F_*
	ver:      u8[8]        // +0x08  wire SemVer (8 B)
	blake3:   u8[32]            // +0x10
end
assert Dep0Input.SIZE == 48
assert Dep0Input.path_off == 0x00
assert Dep0Input.path_len == 0x04
assert Dep0Input.kind == 0x06
assert Dep0Input.flags == 0x07
assert Dep0Input.ver == 0x08
assert Dep0Input.blake3 == 0x10

struct Dep0Define, layout=c
	name_off: u32               // +0x00
	name_len: u16               // +0x04
	has_val:  u16               // +0x06
	val:      i64               // +0x08
end
assert Dep0Define.SIZE == 16
assert Dep0Define.name_off == 0x00
assert Dep0Define.name_len == 0x04
assert Dep0Define.has_val == 0x06
assert Dep0Define.val == 0x08

struct Dep0CapsuleHeader, layout=c
	magic:      u32             // +0x00  DEP0_CAPSULE_MAGIC ("GRD1")
	file_count: u32             // +0x04
	raw_bytes:  u32             // +0x08
	comp_bytes: u32             // +0x0C
end
assert Dep0CapsuleHeader.SIZE == 16
assert Dep0CapsuleHeader.magic == 0x00
assert Dep0CapsuleHeader.file_count == 0x04
assert Dep0CapsuleHeader.raw_bytes == 0x08
assert Dep0CapsuleHeader.comp_bytes == 0x0C

struct Sym0Header, layout=c
	version:      u16           // +0x00  SYM0_VERSION (= 1)
	flags:        u16           // +0x02
	lib_id_off:   u32           // +0x04
	lib_id_len:   u16           // +0x08
	_pad0:        u16           // +0x0A  must be 0
	lib_ver:      u8[8]    // +0x0C  wire SemVer (8 B)
	export_count: u32           // +0x14
	import_count: u32           // +0x18
	exports_off:  u32           // +0x1C
	imports_off:  u32           // +0x20
	strings_off:  u32           // +0x24
	strings_len:  u32           // +0x28
	_pad1:        u32           // +0x2C  must be 0 (8-byte total alignment)
end
assert Sym0Header.SIZE == 48
assert Sym0Header.lib_ver == 0x0C
assert Sym0Header.export_count == 0x14
assert Sym0Header.strings_len == 0x28

struct Sym0Export, layout=c
	name_off:      u32          // +0x00
	name_len:      u16          // +0x04
	seg_kind:      u8           // +0x06
	_pad:          u8           // +0x07  must be 0
	vaddr_rva:     u64          // +0x08
	contract_hash: u64          // +0x10
end
assert Sym0Export.SIZE == 24
assert Sym0Export.vaddr_rva == 0x08
assert Sym0Export.contract_hash == 0x10

struct Sym0Import, layout=c
	lib_off:       u32          // +0x00
	name_off:      u32          // +0x04
	lib_len:       u16          // +0x08
	name_len:      u16          // +0x0A
	_pad:          u32          // +0x0C  must be 0
	req_ver:       u8[8]   // +0x10  wire SemVer (8 B)
	slot_rva:      u64          // +0x18
	contract_hash: u64          // +0x20
end
assert Sym0Import.SIZE == 40
assert Sym0Import.lib_off == 0x00
assert Sym0Import.name_off == 0x04
assert Sym0Import.lib_len == 0x08
assert Sym0Import.name_len == 0x0A
assert Sym0Import.req_ver == 0x10
assert Sym0Import.slot_rva == 0x18
assert Sym0Import.contract_hash == 0x20

struct ExeUnwindEntry, layout=c
	pc_rva: u32                 // +0x00
	len:    u32                 // +0x04
	rule:   u32                 // +0x08
end
assert ExeUnwindEntry.SIZE == 12
assert ExeUnwindEntry.len == 0x04
assert ExeUnwindEntry.rule == 0x08

struct ExeDbgHeader, layout=c
	build_id:   u8[32]          // +0x00
	name_len:   u16             // +0x20
	sym_format: u16             // +0x22  EXE_DBG_*
	flags:      u32             // +0x24  must be 0
end
assert ExeDbgHeader.SIZE == 40
assert ExeDbgHeader.name_len == 0x20
assert ExeDbgHeader.sym_format == 0x22
assert ExeDbgHeader.flags == 0x24

// ---- Optional Universal Fat Envelope (EXEF, outside EXE1 core) ----

struct ExeFatHeader, layout=c
	magic:       u32            // +0x00  EXEF_MAGIC ("EXEF")
	slice_count: u8             // +0x04  1..8
	_pad0:       u8[3]          // +0x05  must be 0
	flags:       u32            // +0x08  must be 0
	crc32c:      u32            // +0x0C  CRC32C over header(crc=0) + ExeFatSlice[slice_count]
	_reserved:   u8[48]         // +0x10  must be 0
end
assert ExeFatHeader.SIZE == 64
assert ExeFatHeader.slice_count == 0x04
assert ExeFatHeader.crc32c == 0x0C

struct ExeFatSlice, layout=c
	arch:       u8              // +0x00  EXE_ARCH_*
	_pad:       u8[7]           // +0x01  must be 0
	isa_req:    u64             // +0x08
	file_off:   u64             // +0x10  page-aligned offset of embedded EXE1 image
	file_bytes: u64             // +0x18  exact byte length of embedded EXE1 image
end
assert ExeFatSlice.SIZE == 32
assert ExeFatSlice.isa_req == 0x08
assert ExeFatSlice.file_off == 0x10
assert ExeFatSlice.file_bytes == 0x18
