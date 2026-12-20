# ROM Patching

## Overview

ROM patching fixes ROM functions in the field without a new ROM. The ROM stays
as it was shipped. A small patch blob carries a fixed version of each function,
its **replacement**, and the ROM sends every call of the **original** function
to its replacement.

It works on Caliptra 2.2 (`latest`) only. Caliptra 2.1 has no ROM patching.

How it works:

- **Write.** The ROM checks the patch blob and writes it into the MCI ROM
  Patch SRAM: the replacements and a redirect table.
- **Arm.** The ROM locks one PMP entry per original function (up to 8, entries
  56 to 63). Each entry blocks the original's first word.
- **Trap.** A call to an original function fetches that word and traps.
- **Redirect.** The ROM's redirect handler finds the original in the redirect
  table and jumps to its replacement.

The platform passes one `RomPatchSource` to `populate_probe_and_arm`. The
emulator and FPGA default to the last 4 KiB of staging SRAM.

Every ROM pass runs these steps before the rest of the ROM: cold boot, warm
reset, firmware boot and hitless update. The pass that finds the patch SRAM
empty loads the blob only while hardware permits patch SRAM writes, before
Caliptra leaves reset. Later passes reuse already-populated patch SRAM and
only arm the PMP entries again. A bad blob is a fatal ROM error.

Loading a new patch requires a cold reset. Once Caliptra leaves reset,
hardware blocks further patch SRAM writes until that cold reset; a warm reset
can reuse an active patch but cannot make a previously skipped blob loadable.

## Providing a patch

Implement `RomPatchSource` in `platforms/<platform>/rom/`. The SDK calls
`validate(&mut self, regions)` only when it needs to load a patch. Return
`Ok(None)` for no patch or `Err` for a failed read or integrity check. For a
present patch, call `validate_storage(storage, regions)` and return the
resulting `ValidatedPatch` in `Ok(Some(...))`. The shared validator rejects
an empty patch or missing Start Header and checks the format, layout and SRAM
capacity before the first write.

The snapshot flow below uses an intermediate buffer that stays unchanged from
validation through loading. Stable source storage can also be used directly.

```mermaid
sequenceDiagram
    participant Source as Patch source (e.g., OTP)
    participant Buffer as Intermediate locked buffer
    participant SRAM as Patch SRAM

    Note over Buffer: Optional, integrator-specific storage. The integrator chooses whether to use it and where it resides.
    Source->>Buffer: 1. Copy the declared patch words
    Note over Buffer: 2. Run any platform integrity checks, then validate format, layout, and capacity
    Buffer->>SRAM: 3. Load the redirect table and replacement code from the validated copy
    Note over SRAM: 4. Probe the last written word, then arm the PMP redirects
```

## Lifecycle states

The patch SRAM is only usable in some lifecycle states. The ROM reads the
lifecycle state and patches only in these:

| Lifecycle state | Patching |
|---|---|
| TEST_UNLOCKED0 to TEST_UNLOCKED7 | Yes |
| TEST_LOCKED0 to TEST_LOCKED6 | Yes |
| DEV | Yes |
| RAW, PROD and all others | No. The ROM ignores the blob and boots unpatched, with no error. |

A part moved from DEV to PROD boots unpatched after the next reset.

If a blob was skipped in a forbidden state, entering an allowed state on a
warm reset does not reopen the hardware write gate. For example, a RAW boot
that skips a valid blob followed by TEST_UNLOCKED0 on a warm reset can halt
when the ROM attempts to load it. Use a cold reset to load the blob in the
new lifecycle state.

## Writing a patch

Terms used below:

| Term | Meaning |
|---|---|
| Baseline ROM | The ROM as shipped. |
| Original | A function of the baseline ROM that the patch fixes. |
| Replacement | The fixed version of an original, written inside it. |
| Modified ROM | The baseline ROM's source with the replacements added, built. The patch blob is made from it and the baseline ROM (see [Building a patch](#building-a-patch)). |

The builder's messages call a replacement the copy.

Worked examples:

- the demo replacement in `print_banner` in [`rom/src/rom.rs`](../../rom/src/rom.rs).
- the test replacements in
  [`tests/integration/rom_patches/redirects/`](../../tests/integration/rom_patches/redirects/),
  one file per original, each a different case: methods, arguments that the
  compiler changed, closures, a function that never returns, and a replacement
  that calls another original. The tests insert them into the source when they
  build the modified ROM;

### Adding a replacement

Take the original:

```rust
impl MyType {
    pub fn function_to_patch(&self, a: u32) -> u32 {
        // The original body.
    }
}
```

At the top of its body, add two items: the replacement, a function named
`__rom_patch`, and a `KEEP` static that keeps the replacement in the build.
Leave the original body as it is.

```rust
impl MyType {
    pub fn function_to_patch(&self, a: u32) -> u32 {
        #[link_section = ".patch_funcs"]
        #[inline(never)]
        fn __rom_patch(self_: &MyType, a: u32) -> u32 {
            // The fixed body.
        }

        #[used]
        #[link_section = ".patch_funcs.keep"]
        static KEEP: fn(&MyType, u32) -> u32 = __rom_patch;

        // The original body, unchanged.
    }
}
```

- The builder finds the replacement by its path: `__rom_patch` inside
  `function_to_patch` replaces `function_to_patch`.
- The type after `static KEEP: fn` repeats the replacement's argument and return
  types; change both together.
- Patch at most 8 functions. All replacements and their data together must fit
  in 4,024 bytes. The builder says if the patch with its redirects does not fit
  the 4 KiB blob; then patch fewer functions or use less code.

### Arguments

- Start with the arguments of the original. For a method, the replacement
  cannot take `self`: take it as a normal first argument named `self_` with the
  same type, for example `self_: &Soc` for `&self`.
- Build the patch. The compiler may have changed how the original is called,
  and the replacement must take its arguments the same way. If the builder
  refuses the arguments, change them as it says:
  - leave out an argument it says to remove: it is unused, or always has the
    same value, which the replacement then uses directly;
  - take the field it names instead of a reference, with that exact name and the
    field's type, for example `self_0: StaticRef<soc::regs::Soc>`;
  - return nothing when it says the return value was removed.
- Use every argument in the replacement.
- If the original never returns, the replacement must not return either.

### The body

- Do not call the original: the call would trap and run the replacement again.
- Do not panic: no `unwrap`, `expect`, or indexing that can fail.
- Text:
  - a `println!` line that the original already has may be repeated exactly
    (same text and arguments): the build reuses the text already in the ROM;
  - new text goes in a static in the patch, for example
    `#[link_section = ".patch_funcs.my_text"] static TEXT: [u8; 5] = *b"text\n";`,
    printed with `write_str` on `caliptra_mcu_romtime::WRITER`, as the demo
    replacement does. Do not use `println!` for it: its text would be added to
    the ROM;
  - if the builder refuses a repeated `println!` line because ROM data moved,
    print that text from a static too.
- The replacement may call any function that is already in the ROM, and
  helper functions you add to `.patch_funcs` (`#[link_section = ".patch_funcs"]`,
  `#[inline(never)]`). Helpers must report their actual memory effects: an
  assembly UART store must not use `options(nomem)`. For replacements whose
  original memory contract forbids extra writes, observe execution from the
  emulator instead of adding diagnostic UART writes to the replacement.
- Some code makes the compiler add a new function to the ROM instead, which
  the builder refuses and names. Two common causes:
  - `==` or `!=` on a struct or enum: compare its fields, or `match` it;
  - a closure passed to a generic function such as an iterator adapter: use a
    plain loop.
- No CFI macros (`cfi_assert*`, `cfi_launder`): they jump to the ROM's CFI
  panic handler, which the patch SRAM cannot reach, so the modified ROM does
  not link.
- If you patch several functions, no two replacements may compile to the same
  code: the compiler would merge them into one function, and the builder
  refuses it.
- Callers were compiled against the original and may rely on what it does. Keep
  the replacement within it:
  - if the original only reads through a reference or pointer argument, the
    replacement must not write through it;
  - the builder refuses a replacement that may return values outside the
    original's return range, or touch memory the original does not. Printing
    through `WRITER` and accesses through a `StaticRef` count as other memory:
    print as
    [`patch_println.rs`](../../tests/integration/rom_patches/redirects/patch_println.rs)
    does, and take register blocks as references.

## Building a patch

| Step | Command | Output |
|---|---|---|
| 1. Baseline ROM | `cargo xtask rom-build --platform <platform>`, when you build the ROM you ship. Keep its outputs | `<rom>.bin`, `<rom>.elf`, `<rom>.ll` |
| 2. Modified ROM: the same source, with the replacements added | `cargo xtask rom-build --platform <platform>` | `<rom>.elf`, `<rom>.ll` |
| 3. Patch blob | `cargo xtask rom-patch-build --baseline <baseline>.elf --modified <modified>.elf --out <blob>` | the blob and a report |

`rom-build` prints where it wrote the ROM; the `.elf` and `.ll` are next to the
`.bin`. Step 2 writes to the same place as step 1, so use the kept copies of the
baseline ROM's files, not the build directory. `rom-patch-build` reads each
ROM's `<rom>.ll` from next to its ELF.

The device keeps running the baseline ROM. The blob adds only the replacements,
so everything else in the modified ROM must match the baseline ROM byte for
byte:

- build it from the same source, toolchain, checkout path, `Cargo.lock` and
  Cargo features as the baseline ROM, and add only the replacements;
- for a ROM with Cargo features, build both ROMs with `--patchable` (add
  `--features <features> --patchable` to steps 1 and 2), so that its functions
  are not inlined, as in the default ROM.

For testing, when one source tree builds both ROMs, put the replacements behind
`#[cfg(<name>)]` and build the modified ROM with `--cfg <name>` (declare the
name in the crate's `build.rs`). Do not use a Cargo feature for this: it changes
every mangled name, so the ROM moves and the builder refuses the patch. The
demo replacement in `print_banner` (`rom/src/rom.rs`) uses
`--cfg rom_patch_demo`.

**Keep `<rom>.elf` and `<rom>.ll` of every ROM you ship.** Without them, no
patch can be checked against that ROM.

The builder refuses a patch it cannot prove safe, and names the symbols. The
main kinds:

- the modified ROM differs from the baseline ROM outside the replacements;
- a replacement has no single matching workspace function, or is generic;
- the original cannot be redirected: it is not 4-byte aligned, is shorter than
  4 bytes, is outside the patchable code, or is the exception handler;
- the replacement's arguments or return value do not match how the original is
  called. The message says what to change, or that the original cannot be
  patched;
- the replacement may return values outside the original's return range, or
  touch memory the original does not;
- two replacements for one original;
- a replacement is missing from the modified ROM or was merged with another;
- more than 8 redirects, or a blob that does not fit.

Check that the report lists one redirect per replacement.

## Limits

| Limit | Value |
|---|---|
| Patched functions | At most 8 |
| Replacements and their data | 4,024 bytes (`0xFB8`) |
| Whole blob | 4 KiB |
| What can be patched | Workspace functions in the patchable `.text` |
| Cannot be patched | Code that runs before the PMP entries are armed, the exception handler, functions under 4 bytes |
| Argument passing | An original that the compiler calls with more than 8 argument words, or with a 128-bit integer argument, cannot be patched. |
| Inlined functions | A function inlined anywhere cannot be patched. The ROM is built so that workspace functions are not inlined. |
| Caliptra version | 2.2 (`latest`) only. 2.1 has no patching. |
