#!/bin/bash
# Licensed under the Apache-2.0 license

# rustc wrapper for ROM builds, as in caliptra-sw builder/no_meta_rustc_wrapper.sh. It drops Cargo's
# "-C metadata=..." from the firmware (--target) crates: Cargo mixes the identity of every dependency, build-time
# ones included, into that hash, and the hash is part of every symbol name, so the ROM layout changes with it.
# NO_META_INNER_RUSTC_WRAPPER is the caller's own wrapper (e.g. sccache); rustc runs through it.
case " $* " in
    *" --target "*) ;;
    *) exec ${NO_META_INNER_RUSTC_WRAPPER:+"$NO_META_INNER_RUSTC_WRAPPER"} "$@" ;;
esac
args=()
while (($#)); do
    if [[ $1 == -C && $2 == metadata=* ]]; then shift 2; else args+=("$1"); shift; fi
done
exec ${NO_META_INNER_RUSTC_WRAPPER:+"$NO_META_INNER_RUSTC_WRAPPER"} "${args[@]}"
