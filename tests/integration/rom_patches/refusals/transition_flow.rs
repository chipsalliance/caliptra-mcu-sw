// Licensed under the Apache-2.0 license
// insert: romtime/src/lifecycle.rs, after the body's "{" of: fn transition_flow(

/// LTO passes the original the token as an `i128`, which `fastcc` passes differently from the
/// replacement's C convention.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(
    self_: &Lifecycle,
    _mutex: TransitionMutexGuard,
    state: LifecycleControllerState,
    token: &LifecycleToken,
) -> McuResult<()> {
    self_
        .registers
        .transition_target
        .set(u8::from(state) as u32);
    self_.registers.transition_token_0.set(token.0[0] as u32);
    Ok(())
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(
    &Lifecycle,
    TransitionMutexGuard,
    LifecycleControllerState,
    &LifecycleToken,
) -> McuResult<()> = __rom_patch;
