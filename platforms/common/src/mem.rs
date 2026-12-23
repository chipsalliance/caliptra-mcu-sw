// Licensed under the Apache-2.0 license

//! Small `memcpy` and `memmove` that replace the larger weak ones from compiler_builtins.

use core::ptr::{read_volatile, write_volatile};

/// Copies words when both pointers are 4-byte aligned, bytes otherwise. Volatile accesses
/// keep LLVM from turning the loops back into a call to `memcpy`.
#[cfg_attr(target_arch = "riscv32", no_mangle)]
unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    if (dest as usize | src as usize) & 3 == 0 {
        while n - i >= 4 {
            write_volatile(
                dest.add(i).cast::<u32>(),
                read_volatile(src.add(i).cast::<u32>()),
            );
            i += 4;
        }
    }
    while i < n {
        write_volatile(dest.add(i), read_volatile(src.add(i)));
        i += 1;
    }
    dest
}

/// Copies forward through `memcpy` unless `dest` starts inside the source, then backward bytewise.
#[cfg_attr(target_arch = "riscv32", no_mangle)]
unsafe extern "C" fn memmove(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dest as usize).wrapping_sub(src as usize) >= n {
        return memcpy(dest, src, n);
    }
    let mut i = n;
    while i != 0 {
        i -= 1;
        write_volatile(dest.add(i), read_volatile(src.add(i)));
    }
    dest
}

#[cfg(test)]
mod tests {
    #[repr(align(4))]
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Buf([u8; 32]);

    // Every alignment pair and overlap direction, checked against core::ptr::copy.
    #[test]
    fn memmove_matches_ptr_copy() {
        let init = Buf(core::array::from_fn(|i| i as u8));
        for n in 0..13 {
            for src in 0..8 {
                for dest in 0..8 {
                    let (mut got, mut want) = (init, init);
                    unsafe {
                        let p = got.0.as_mut_ptr();
                        super::memmove(p.add(dest), p.add(src), n);
                        let p = want.0.as_mut_ptr();
                        core::ptr::copy(p.add(src), p.add(dest), n);
                    }
                    assert_eq!(got, want, "n={n} src={src} dest={dest}");
                }
            }
        }
    }
}
