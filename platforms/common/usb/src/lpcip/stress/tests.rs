// Licensed under the Apache-2.0 license

extern crate std;
use super::*;

const KEEP_CLOCK: u32 = DevcmdstatT::ForceNeedclk::SET.value;

fn driver() -> UsbStressDriver {
    let params = super::super::tests::params();
    let buffers = std::boxed::Box::leak(std::boxed::Box::new(UsbStressBuffers::new()));
    let mut driver = UsbStressDriver::new(params, buffers);
    driver.driver.initialized = true;
    driver.driver.connected = true;
    driver.driver.address = 7;
    driver.driver.configuration = 1;
    unsafe {
        let config = core::ptr::addr_of!(driver.driver.hw.params.registers.dev0_csr_config);
        core::ptr::write_volatile(config as *mut u32, 14);
    }
    driver
        .driver
        .hw
        .params
        .registers
        .dev0_csr_devcmdstat
        .set(KEEP_CLOCK | (1 << 7) | (1 << 16) | (1 << 28) | (2 << 22));
    driver
}

fn setup(raw: [u8; 8]) -> SetupPacket {
    zerocopy::transmute!(raw)
}

fn set_toggle(driver: &UsbStressDriver, value: u32) {
    unsafe {
        let address = core::ptr::addr_of!(driver.driver.hw.params.registers.dev0_csr_eptoggle);
        core::ptr::write_volatile(address as *mut u32, value);
    }
}

#[test]
fn interrupt_periodic_tr_reset_waits_for_nak_and_data0_then_primes_each_direction_once() {
    let mut driver = driver();
    driver.driver.hw.params.force_full_speed = true;
    driver.profile.out_type = TransferType::Interrupt;
    driver.profile.in_type = TransferType::Interrupt;
    driver.alternate = 1;
    driver.mode = 1;
    driver.start_toggle_reset(false).unwrap();
    driver.start_toggle_reset(true).unwrap();
    assert_eq!(driver.toggle_reset_pending, [true; 2]);
    for (descriptor, buffer) in [(BULK_OUT, BULK_OUT_BUFFER), (BULK_IN, BULK_IN_BUFFER)] {
        let address = driver.driver.hw.descriptor(buffer, 0, BULK_MAX).unwrap();
        assert_eq!(
            driver.driver.hw.read_word(descriptor).unwrap(),
            ENDPOINT_TYPE | TOGGLE_RESET | address
        );
    }
    let nak = DevcmdstatT::IntonnakAo::SET.value | DevcmdstatT::IntonnakAi::SET.value;
    driver.driver.command(true, 0);
    assert_eq!(
        driver.driver.hw.params.registers.dev0_csr_devcmdstat.get() & nak,
        nak
    );
    driver.driver.hw.params.registers.dev0_csr_intstat.set(0);
    driver.poll_bulk().unwrap();
    assert_eq!(driver.armed, [false; 2]);
    driver.driver.hw.params.registers.dev0_csr_intstat.set(4);
    set_toggle(&driver, 4);
    driver.poll_bulk().unwrap();
    assert!(driver.toggle_reset_pending[0]);
    set_toggle(&driver, 0);
    driver.poll_bulk().unwrap();
    assert_eq!(driver.toggle_reset_pending, [false, true]);
    assert_eq!(driver.armed, [true, false]);
    assert_eq!(
        driver.driver.hw.read_word(BULK_OUT).unwrap() & (INTERRUPT_TYPE | TOGGLE_RESET),
        INTERRUPT_TYPE
    );

    driver.buffer_write(BULK_OUT_BUFFER, &[0x20]).unwrap();
    driver
        .driver
        .hw
        .write_word(BULK_OUT, ((64 - 1) << 11) | INTERRUPT_TYPE)
        .unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(4);
    driver.poll_bulk().unwrap();
    assert_eq!(&driver.sink_data[..driver.sink_length], &[0x20]);
    assert!(!driver.armed[1]);
    driver.driver.hw.params.registers.dev0_csr_intstat.set(8);
    driver.poll_bulk().unwrap();
    assert_eq!(driver.toggle_reset_pending, [false; 2]);
    let word = driver.driver.hw.read_word(BULK_IN).unwrap();
    assert_eq!(
        word & (ACTIVE | INTERRUPT_TYPE | TOGGLE_RESET),
        ACTIVE | INTERRUPT_TYPE
    );
    assert_eq!((word >> 11) & 0x7fff, 1);
    let mut echo = [0];
    driver.buffer_read(BULK_IN_BUFFER, &mut echo).unwrap();
    assert_eq!(echo, [0x20]);
    assert_eq!(driver.driver.nak_interrupts, 0);
    driver.driver.command(true, 0);
    assert_eq!(
        driver.driver.hw.params.registers.dev0_csr_devcmdstat.get() & nak,
        0
    );
    driver
        .driver
        .hw
        .write_word(BULK_IN, INTERRUPT_TYPE)
        .unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(8);
    driver.poll_bulk().unwrap();
    assert_eq!(
        driver.driver.hw.read_word(BULK_OUT).unwrap() & TOGGLE_RESET,
        0
    );
    assert_eq!(driver.nak_reset_events, 2);
}

#[test]
fn ep0_continuations_do_not_replay_reserved_toggle_or_reset_bits() {
    let driver = driver();
    for input in [false, true] {
        let descriptor = if input { 2 } else { 0 };
        driver
            .driver
            .hw
            .write_word(descriptor, TOGGLE | TOGGLE_RESET)
            .unwrap();
        driver.arm_control_next(input, 64).unwrap();
        let word = driver.driver.hw.read_word(descriptor).unwrap();
        assert_ne!(word & ACTIVE, 0);
        assert_eq!(word & (TOGGLE | TOGGLE_RESET), 0);
    }
}

#[test]
fn periodic_tr_reset_rejects_stale_data1_in_both_directions() {
    let mut driver = driver();
    driver.driver.hw.params.force_full_speed = true;
    driver.profile.out_type = TransferType::Interrupt;
    driver.profile.in_type = TransferType::Interrupt;
    driver.alternate = 1;
    driver.mode = 1;
    for input in [false, true] {
        let bit = driver.endpoint_bit(input);
        set_toggle(&driver, bit);
        driver.start_toggle_reset(input).unwrap();
        let word = driver
            .driver
            .hw
            .read_word(driver.descriptor_index(input))
            .unwrap();
        assert_eq!(
            word & (ACTIVE | DISABLED | INTERRUPT_TYPE | TOGGLE_RESET),
            ENDPOINT_TYPE | TOGGLE_RESET
        );
        driver.driver.hw.params.registers.dev0_csr_intstat.set(bit);
        driver.poll_toggle_resets().unwrap();
        assert!(driver.toggle_reset_pending[usize::from(input)]);
        assert_eq!(driver.nak_reset_events, u32::from(input));
        set_toggle(&driver, 0);
        driver.poll_toggle_resets().unwrap();
        assert!(!driver.toggle_reset_pending[usize::from(input)]);
        assert_eq!(
            driver
                .driver
                .hw
                .read_word(driver.descriptor_index(input))
                .unwrap()
                & (INTERRUPT_TYPE | TOGGLE_RESET),
            INTERRUPT_TYPE
        );
    }
    assert_eq!(driver.nak_reset_events, 2);
    assert_eq!(driver.driver.nak_interrupts, 0);
}

#[test]
fn frame_diagnostic_reads_live_info_without_changing_endpoint_state() {
    let mut driver = driver();
    driver.alternate = 1;
    driver.counters = [7, 9, 2, 3];
    for frame in [0, 1, 0x7e0, 0x7ff] {
        unsafe {
            let info = core::ptr::addr_of!(driver.driver.hw.params.registers.dev0_csr_info);
            core::ptr::write_volatile(info as *mut u32, 0xabc0_0000 | frame);
        }
        driver
            .request(&setup([0xc0, 0x6a, 0, 0, 0, 0, 8, 0]))
            .unwrap();
        assert_eq!(&driver.data[..4], &1u32.to_le_bytes());
        assert_eq!(&driver.data[4..8], &frame.to_le_bytes());
        assert_eq!(driver.counters, [7, 9, 2, 3]);
        assert_eq!(driver.alternate, 1);
    }
    for raw in [
        [0xc0, 0x6a, 1, 0, 0, 0, 8, 0],
        [0xc0, 0x6a, 0, 0, 0, 0, 7, 0],
    ] {
        assert!(matches!(
            driver.request(&setup(raw)),
            Err(UsbError::UnsupportedRequest)
        ));
    }
}

#[test]
fn interrupt_self_test_preserves_enable_mask_and_does_not_fake_mmio_semantics() {
    let mut driver = driver();
    driver
        .driver
        .hw
        .params
        .registers
        .dev0_csr_inten
        .set(0x8000_0003);
    driver
        .request(&setup([0xc0, 0x69, 0, 0, 0, 0, 32, 0]))
        .unwrap();
    assert_eq!(
        driver.interrupt_test,
        [1, 0xfffc, 0, 0, 0, 0x8000_0003, 0x8000_0003]
    );
    driver.alternate = 1;
    driver.nak_reset_events = 17;
    driver
        .request(&setup([0xc0, 0x69, 0, 0, 0, 0, 32, 0]))
        .unwrap();
    assert_eq!(&driver.data[28..32], &17u32.to_le_bytes());
    driver.reset_session();
    assert_eq!(driver.interrupt_test, [0; 7]);
    assert_eq!(driver.nak_reset_events, 0);
}

#[test]
fn interrupt_self_test_refuses_pending_events_and_invalid_requests() {
    let mut driver = driver();
    let regs = driver.driver.hw.params.registers;
    regs.dev0_csr_intstat.set(4);
    regs.dev0_csr_intsetstat.set(0x55);
    driver
        .request(&setup([0xc0, 0x69, 0, 0, 0, 0, 32, 0]))
        .unwrap();
    assert_eq!(driver.interrupt_test[2..5], [4, 0, 0]);
    assert_eq!(regs.dev0_csr_intsetstat.get(), 0x55);
    assert_eq!(regs.dev0_csr_intstat.get(), 4);
    for raw in [
        [0xc0, 0x69, 1, 0, 0, 0, 32, 0],
        [0xc0, 0x69, 0, 0, 0, 0, 31, 0],
    ] {
        assert!(matches!(
            driver.request(&setup(raw)),
            Err(UsbError::UnsupportedRequest)
        ));
    }
}

#[test]
fn interrupt_clear_halt_stages_a_fresh_data0_reset_and_session_reset_cancels_it() {
    for input in [false, true] {
        let mut driver = driver();
        driver.profile.out_type = TransferType::Interrupt;
        driver.profile.in_type = TransferType::Interrupt;
        driver.mode = 1;
        driver.alternate = 1;
        driver.halted[usize::from(input)] = true;
        set_toggle(&driver, driver.endpoint_bit(input));
        driver
            .apply(ControlAction::Halt {
                input,
                halted: false,
            })
            .unwrap();
        assert!(driver.toggle_reset_pending[usize::from(input)]);
        let word = driver
            .driver
            .hw
            .read_word(driver.descriptor_index(input))
            .unwrap();
        assert_ne!(word & TOGGLE_RESET, 0);
        assert_eq!(
            word & (ACTIVE | DISABLED | INTERRUPT_TYPE | STALL),
            ENDPOINT_TYPE
        );
        driver.reset_session();
        assert_eq!(driver.toggle_reset_pending, [false; 2]);
        assert_eq!(driver.driver.nak_interrupts, 0);
    }
}

#[test]
fn halting_in_preserves_an_out_toggle_reset_requested_by_clear_halt() {
    let mut driver = driver();
    driver.profile.out_type = TransferType::Interrupt;
    driver.profile.in_type = TransferType::Interrupt;
    driver.mode = 1;
    driver.alternate = 1;
    driver.halted[0] = true;
    set_toggle(&driver, 0x0c);
    driver
        .apply(ControlAction::Halt {
            input: false,
            halted: false,
        })
        .unwrap();
    assert_eq!(driver.toggle_reset_pending, [true, false]);
    driver
        .apply(ControlAction::Halt {
            input: true,
            halted: true,
        })
        .unwrap();
    assert_eq!(driver.toggle_reset_pending, [true, false]);
    driver
        .apply(ControlAction::Halt {
            input: true,
            halted: false,
        })
        .unwrap();
    assert_eq!(driver.toggle_reset_pending, [true, true]);
    for (descriptor, buffer) in [(BULK_OUT, BULK_OUT_BUFFER), (BULK_IN, BULK_IN_BUFFER)] {
        let address = driver.driver.hw.descriptor(buffer, 0, BULK_MAX).unwrap();
        assert_eq!(
            driver.driver.hw.read_word(descriptor).unwrap(),
            ENDPOINT_TYPE | TOGGLE_RESET | address
        );
    }
}

#[test]
fn mixed_runtime_alternate_resets_only_the_interrupt_direction() {
    let mut driver = driver();
    driver.driver.hw.params.force_full_speed = true;
    driver
        .apply(ControlAction::Standard(Action::Configuration(1)))
        .unwrap();
    assert_eq!(driver.toggle_reset_pending, [false; 2]);
    set_toggle(&driver, u32::MAX);
    driver.apply(ControlAction::Alternate(3)).unwrap();
    assert_eq!(driver.profile.out_type, TransferType::Bulk);
    assert_eq!(driver.profile.in_type, TransferType::Interrupt);
    assert_eq!(driver.toggle_reset_pending, [false, true]);
    assert!(driver.armed[0]);
    let incoming = driver.descriptor_index(true);
    assert_eq!(
        driver.driver.hw.read_word(incoming).unwrap() & (ACTIVE | INTERRUPT_TYPE | TOGGLE_RESET),
        ENDPOINT_TYPE | TOGGLE_RESET
    );
    let bit = driver.endpoint_bit(true);
    set_toggle(&driver, 0);
    driver.driver.hw.params.registers.dev0_csr_intstat.set(bit);
    driver.poll_bulk().unwrap();
    assert_eq!(driver.toggle_reset_pending, [false; 2]);
    assert_eq!(
        driver.driver.hw.read_word(incoming).unwrap() & (ACTIVE | INTERRUPT_TYPE | TOGGLE_RESET),
        ACTIVE | INTERRUPT_TYPE
    );
    assert_eq!(
        driver
            .driver
            .hw
            .read_word(driver.descriptor_index(false))
            .unwrap()
            & ENDPOINT_TYPE,
        0
    );
}

#[test]
fn endpoint_profiles_cover_supported_directions_and_reject_unadvertised_alternates() {
    let mut outgoing = [0u8; 8];
    let mut incoming = [0u8; 8];
    let count = 14;
    for alternate in 2..count {
        let profile = EndpointProfile::for_alternate(alternate, 14).unwrap();
        outgoing[profile.out as usize] |=
            1 << u8::from(profile.out_type == TransferType::Interrupt);
        incoming[profile.input as usize] |=
            1 << u8::from(profile.in_type == TransferType::Interrupt);
    }
    assert_eq!(&outgoing[1..], &[3, 0, 3, 0, 3, 0, 0]);
    assert_eq!(&incoming[1..], &[0, 3, 0, 3, 0, 3, 0]);
    let same = EndpointProfile::for_alternate(count, 14).unwrap();
    assert_eq!((same.out, same.input), (2, 2));
    assert_eq!(same.out_type, TransferType::Bulk);
    assert_eq!(same.in_type, TransferType::Bulk);
    assert_eq!(
        EndpointProfile::for_alternate(count + 7 * 4, 14),
        Some(EndpointProfile::ISO_LOOPBACK)
    );
    assert!(EndpointProfile::for_alternate(count + 7 * 4 + 1, 14).is_none());
    assert!(EndpointProfile::for_alternate(2, 0).is_none());
}

#[test]
fn same_endpoint_profiles_cover_all_types_and_fit_every_controller_limit() {
    let mut driver = driver();
    for physical in 2..=28 {
        unsafe {
            let config = core::ptr::addr_of!(driver.driver.hw.params.registers.dev0_csr_config);
            core::ptr::write_volatile(config as *mut u32, physical);
        }
        let length = driver.configuration_descriptor(2);
        assert!(length <= RESPONSE_MAX);
        let count = EndpointProfile::iso_alternate(physical);
        let first = 2 + EndpointProfile::pair_count(physical) as u8 * 4;
        let mut combinations = [0u8; 15];
        for alternate in first..count {
            let profile = EndpointProfile::for_alternate(alternate, physical).unwrap();
            assert_eq!(profile.out, profile.input);
            assert!(u32::from(profile.out) <= physical / 2);
            let kind = (u8::from(profile.out_type == TransferType::Interrupt) << 1)
                | u8::from(profile.in_type == TransferType::Interrupt);
            combinations[usize::from(profile.out)] |= 1 << kind;
            let start = 18 + usize::from(alternate - 1) * 23;
            assert_eq!(driver.data[start + 11], profile.out);
            assert_eq!(driver.data[start + 12], profile.out_type as u8);
            assert_eq!(driver.data[start + 18], profile.input | 0x80);
            assert_eq!(driver.data[start + 19], profile.in_type as u8);
        }
        assert!(combinations[1..=physical as usize / 2]
            .iter()
            .all(|&types| types == 15));
        assert_eq!(
            EndpointProfile::for_alternate(count, physical),
            Some(EndpointProfile::ISO_LOOPBACK)
        );
        assert!(EndpointProfile::for_alternate(count + 1, physical).is_none());
        driver
            .request(&setup([0xc0, 0x63, 0, 0, 0, 0, 8, 0]))
            .unwrap();
        assert_eq!(
            &driver.data[..3],
            &[5, physical.div_ceil(2) as u8, (physical / 2) as u8]
        );
    }
}

#[test]
fn epconfig_type_tracks_each_direction_and_resets_interrupt_to_bulk_transitions() {
    let mut driver = driver();
    for (out_interrupt, in_interrupt) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        driver.profile = EndpointProfile {
            out: 1,
            input: 1,
            out_type: if out_interrupt {
                TransferType::Interrupt
            } else {
                TransferType::Bulk
            },
            in_type: if in_interrupt {
                TransferType::Interrupt
            } else {
                TransferType::Bulk
            },
        };
        for input in [false, true] {
            driver.arm_bulk(input, 1).unwrap();
            let word = driver
                .driver
                .hw
                .read_word(driver.descriptor_index(input))
                .unwrap();
            let interrupt = if input { in_interrupt } else { out_interrupt };
            assert_eq!(
                word & ENDPOINT_TYPE,
                if interrupt { ENDPOINT_TYPE } else { 0 }
            );
            if interrupt {
                assert_eq!(word & INTERRUPT_TYPE, INTERRUPT_TYPE);
            } else {
                assert_eq!(
                    word & TOGGLE,
                    0,
                    "Interrupt RF/TV must not become bulk DATA1"
                );
            }
        }
    }
    driver.profile.out_type = TransferType::Bulk;
    driver.arm_bulk(false, 1).unwrap();
    let word = driver.driver.hw.read_word(BULK_OUT).unwrap();
    assert_eq!(word & (ENDPOINT_TYPE | TOGGLE), 0);
    assert_ne!(word & TOGGLE_RESET, 0);
    driver.driver.hw.write_word(BULK_OUT, TOGGLE).unwrap();
    driver.arm_bulk(false, 1).unwrap();
    assert_ne!(driver.driver.hw.read_word(BULK_OUT).unwrap() & TOGGLE, 0);
}

#[test]
fn interrupt_epconfig_type_survives_idle_halt_and_clear_halt() {
    for input in [false, true] {
        let mut driver = driver();
        driver.driver.hw.params.force_full_speed = true;
        driver.profile = EndpointProfile {
            out: 1,
            input: 1,
            out_type: TransferType::Interrupt,
            in_type: TransferType::Interrupt,
        };
        driver.mode = 1;
        driver.alternate = 1;
        driver.cancel_bulk_endpoint(input).unwrap();
        let descriptor = driver.descriptor_index(input);
        assert_eq!(
            driver.driver.hw.read_word(descriptor).unwrap() & INTERRUPT_TYPE,
            INTERRUPT_TYPE
        );
        driver.enable_idle_bulk(input).unwrap();
        assert_eq!(
            driver.driver.hw.read_word(descriptor).unwrap() & INTERRUPT_TYPE,
            INTERRUPT_TYPE
        );
        driver
            .apply(ControlAction::Halt {
                input,
                halted: true,
            })
            .unwrap();
        let word = driver.driver.hw.read_word(descriptor).unwrap();
        assert_eq!(word & (INTERRUPT_TYPE | STALL), INTERRUPT_TYPE | STALL);
        assert_eq!(word & TOGGLE_RESET, 0);
        set_toggle(&driver, driver.endpoint_bit(input));
        driver
            .apply(ControlAction::Halt {
                input,
                halted: false,
            })
            .unwrap();
        let word = driver.driver.hw.read_word(descriptor).unwrap();
        assert_eq!(word & (INTERRUPT_TYPE | STALL | ACTIVE), ENDPOINT_TYPE);
        assert_ne!(word & TOGGLE_RESET, 0);
        assert!(driver.toggle_reset_pending[usize::from(input)]);
        set_toggle(&driver, 0);
        driver
            .driver
            .hw
            .params
            .registers
            .dev0_csr_intstat
            .set(driver.endpoint_bit(input));
        driver.poll_bulk().unwrap();
        assert_eq!(
            driver.driver.hw.read_word(descriptor).unwrap() & (INTERRUPT_TYPE | TOGGLE_RESET),
            INTERRUPT_TYPE
        );
    }
}

#[test]
fn endpoint_profiles_change_descriptors_masks_and_private_packet_slots() {
    let mut driver = driver();
    driver.profile = EndpointProfile {
        out: 3,
        input: 7,
        out_type: TransferType::Interrupt,
        in_type: TransferType::Interrupt,
    };
    assert_eq!(
        driver.interrupt_mask(),
        (1 << 31) | 3 | (1 << 6) | (1 << 15)
    );
    driver.alternate = 1;
    driver.poll_bulk().unwrap();
    assert_ne!(driver.driver.hw.read_word(12).unwrap() & ACTIVE, 0);
    assert_ne!(driver.driver.hw.read_word(30).unwrap() & ACTIVE, 0);
    assert_eq!(driver.driver.hw.read_word(4).unwrap(), 0);
    driver.buffer_write(BULK_OUT_BUFFER, b"sweep").unwrap();
    driver.driver.hw.write_word(12, (512 - 5) << 11).unwrap();
    driver
        .driver
        .hw
        .params
        .registers
        .dev0_csr_intstat
        .set(1 << 6);
    driver.poll_bulk().unwrap();
    assert_eq!(&driver.sink_data[..driver.sink_length], b"sweep");
}

#[test]
fn static_descriptors_do_not_change_when_switching_profiles() {
    let mut driver = driver();
    driver.driver.hw.params.force_full_speed = true;
    let count = 43;
    let length = driver.configuration_descriptor(2);
    assert_eq!(length, 18 + (count - 1) * 23);
    let original = *driver.data;
    driver
        .apply(ControlAction::Alternate((count - 1) as u8))
        .unwrap();
    assert_eq!(usize::from(driver.alternate), count - 1);
    assert_eq!(driver.profile, EndpointProfile::ISO_LOOPBACK);
    driver.configuration_descriptor(2);
    assert_eq!(&driver.data[..length], &original[..length]);
    for alternate in 1..count {
        let start = 18 + (alternate - 1) * 23;
        assert_eq!(driver.data[start + 3], alternate as u8);
        let profile = EndpointProfile::for_alternate(alternate as u8, 14).unwrap();
        assert_eq!(driver.data[start + 11], profile.out);
        assert_eq!(driver.data[start + 18], profile.input | 0x80);
    }
    assert!(matches!(
        driver.request(&setup([1, 11, count as u8, 0, 0, 0, 0, 0])),
        Err(UsbError::UnsupportedRequest)
    ));
    driver.reset_session();
    assert_eq!(driver.profile, EndpointProfile::DEFAULT);
}

#[test]
fn maximum_static_configuration_fits_and_has_a_complete_descriptor_chain() {
    let mut driver = driver();
    unsafe {
        let config = core::ptr::addr_of!(driver.driver.hw.params.registers.dev0_csr_config);
        core::ptr::write_volatile(config as *mut u32, 30);
    }
    let length = driver.configuration_descriptor(2);
    let count = 87;
    assert_eq!(length, 18 + (count - 1) * 23);
    assert!(length <= RESPONSE_MAX);
    assert_eq!(
        u16::from_le_bytes([driver.data[2], driver.data[3]]) as usize,
        length
    );
    let mut cursor = 0;
    let mut interfaces = 0;
    while cursor < length {
        let bytes = usize::from(driver.data[cursor]);
        assert!(bytes >= 2 && cursor + bytes <= length);
        interfaces += usize::from(driver.data[cursor + 1] == 4);
        cursor += bytes;
    }
    assert_eq!(interfaces, count);
    driver
        .apply(ControlAction::Alternate((count - 1) as u8))
        .unwrap();
    assert_eq!(driver.interrupt_mask() & (1 << 30), 0);
    assert_eq!(driver.profile, EndpointProfile::ISO_LOOPBACK);
}

#[test]
fn ram_trace_is_opt_in_bounded_and_captures_both_sides_of_loopback_copy() {
    let mut driver = driver();
    driver.alternate = 1;
    driver.mode = 1;
    driver.poll_bulk().unwrap();
    assert_eq!(driver.trace_count, 0);
    driver.apply(ControlAction::Trace(true)).unwrap();
    driver.buffer_write(BULK_OUT_BUFFER, b"test").unwrap();
    driver
        .driver
        .hw
        .write_word(BULK_OUT, (512 - 4) << 11)
        .unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(4);
    driver.poll_bulk().unwrap();
    let before = driver.trace.iter().find(|row| row[1] == 4).unwrap();
    assert_eq!(before[10], u32::from_le_bytes(*b"test"));
    let after = driver.trace.iter().find(|row| row[1] == 5).unwrap();
    assert_eq!(after[12], u32::from_le_bytes(*b"test"));
    for _ in 0..40 {
        driver.trace_event(7).unwrap();
    }
    assert_eq!(driver.trace_count, 32);
    assert_eq!(driver.trace[31][0], 31);
    driver.apply(ControlAction::Trace(false)).unwrap();
    driver.trace_event(7).unwrap();
    assert_eq!(driver.trace_count, 32);
    assert!(matches!(
        driver.request(&setup([0xc0, 0x65, 32, 0, 0, 0, 64, 0])),
        Err(UsbError::UnsupportedRequest)
    ));
    assert!(matches!(
        driver.request(&setup([0xc0, 0x66, 0, 0, 0, 0, 8, 0])),
        Ok(Response::Read(8))
    ));
    assert_eq!(&driver.data[..4], &[1, 32, 32, 16]);
}

#[test]
fn isolated_iso_profile_echoes_512_bytes_without_toggle_reset_or_halt() {
    let mut driver = driver();
    let alternate = EndpointProfile::iso_alternate(driver.physical_endpoints());
    let length = driver.configuration_descriptor(2);
    let start = length - 23;
    assert_eq!(&driver.data[start + 9..start + 16], &[7, 5, 1, 1, 0, 2, 4]);
    assert_eq!(
        &driver.data[start + 16..start + 23],
        &[7, 5, 0x81, 1, 0, 2, 4]
    );
    driver.sink_length = 4;
    driver.counters = [4; 4];
    driver.apply(ControlAction::Alternate(alternate)).unwrap();
    assert_eq!(driver.mode, 1);
    assert_eq!(driver.sink_length, 0);
    assert_eq!(driver.counters, [0; 4]);
    assert_eq!(driver.toggle_reset_pending, [false; 2]);
    assert_eq!(driver.armed, [true, false]);
    let packet: [u8; 512] = core::array::from_fn(|index| (index as u8).wrapping_add(0x20));
    driver.buffer_write(BULK_OUT_BUFFER, &packet).unwrap();
    driver
        .driver
        .hw
        .write_word(BULK_OUT, ENDPOINT_TYPE)
        .unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(4);
    driver.poll_bulk().unwrap();
    assert_eq!(driver.in_length, 512);
    assert_eq!(
        driver.driver.hw.read_word(BULK_IN).unwrap() & (ENDPOINT_TYPE | TOGGLE | TOGGLE_RESET),
        ENDPOINT_TYPE
    );
    let mut echo = [0; 512];
    driver.buffer_read(BULK_IN_BUFFER, &mut echo).unwrap();
    assert_eq!(echo, packet);
    driver
        .request(&setup([0xc0, 0x68, 0, 0, 0, 0, 16, 0]))
        .unwrap();
    assert_eq!(&driver.data[..8], &[1, alternate, 0, 2, 0, 2, 1, 1]);
    assert_eq!(&driver.data[8..16], &[1, 0, 0, 0, 0, 0, 0, 0]);
    for request in [1, 3] {
        assert!(matches!(
            driver.request(&setup([2, request, 0, 0, 1, 0, 0, 0])),
            Err(UsbError::UnsupportedRequest)
        ));
    }
    driver.driver.hw.write_word(BULK_IN, ENDPOINT_TYPE).unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(8);
    driver.poll_bulk().unwrap();
    driver
        .request(&setup([0xc0, 0x68, 0, 0, 0, 0, 16, 0]))
        .unwrap();
    assert_eq!(driver.data[6], 0);
    assert_eq!(&driver.data[12..16], &[1, 0, 0, 0]);
}

#[test]
fn secondary_initialization_leaves_shared_recovery_hub_and_phy_untouched() {
    #[repr(align(131072))]
    struct AlignedMemory(usb_dev0_mem::regs::UsbDev0Mem);
    let memory = std::boxed::Box::leak(std::boxed::Box::new(AlignedMemory(unsafe {
        core::mem::zeroed()
    })));
    let mut params = super::super::tests::params();
    params.packet_memory = unsafe { StaticRef::new(&memory.0) };
    params.shared_phy_owner = false;
    let registers = params.registers;
    registers.recovery_caliptra_ctrl.set(0);
    registers.hub_control.set(0x1234);
    registers.hub_ulpidebug.set(0x5678);
    let buffers = std::boxed::Box::leak(std::boxed::Box::new(UsbStressBuffers::new()));
    let mut driver = UsbStressDriver::new(params, buffers);
    assert_eq!(driver.initialize(), Err(UsbError::UnsupportedPhyInterface));
    assert_eq!(registers.recovery_caliptra_ctrl.get(), 0);
    assert_eq!(registers.hub_control.get(), 0x1234);
    assert_eq!(registers.hub_ulpidebug.get(), 0x5678);
    driver.driver.hw.params.enable_hub = true;
    assert_eq!(
        driver.driver.hw.validate(),
        Err(UsbError::InvalidParameters)
    );
}

#[test]
fn stress_descriptors_keep_ep0_64_and_select_bulk_packet_size_by_speed() {
    let mut driver = driver();
    for (speed, packet) in [(1, 64u16), (2, 512)] {
        let register = &driver.driver.hw.params.registers.dev0_csr_devcmdstat;
        register.set((register.get() & !(3 << 22)) | (speed << 22));
        for (kind, size) in [(2, packet), (7, 576 - packet)] {
            assert!(matches!(
                driver.request(&setup([0x80, 6, 0, kind, 0, 0, 255, 0])),
                Ok(Response::Read(_))
            ));
            assert_eq!(driver.data[13], 0);
            assert_eq!(driver.data[22], 2);
            assert_eq!(u16::from_le_bytes([driver.data[31], driver.data[32]]), size);
            assert_eq!(u16::from_le_bytes([driver.data[38], driver.data[39]]), size);
        }
        driver
            .request(&setup([0x80, 6, 0, 1, 0, 0, 18, 0]))
            .unwrap();
        assert_eq!(driver.data[7], 64);
    }
}

#[test]
fn source_sink_and_short_loopback_use_distinct_nonoverlapping_buffers() {
    let mut driver = driver();
    driver.alternate = 1;
    driver.poll_bulk().unwrap();
    assert!(driver.armed.iter().all(|&armed| armed));
    assert_eq!(
        (driver.driver.hw.read_word(BULK_IN).unwrap() >> 11) & 0x7fff,
        512
    );
    let mut data = [1; 512];
    driver.buffer_read(BULK_IN_BUFFER, &mut data).unwrap();
    assert_eq!(data, [0; 512]);

    driver.armed = [false; 2];
    driver.mode = 1;
    driver
        .driver
        .hw
        .write_word(BULK_OUT, DISABLED | TOGGLE_RESET)
        .unwrap();
    driver
        .driver
        .hw
        .write_word(BULK_IN, DISABLED | TOGGLE_RESET)
        .unwrap();
    driver.poll_bulk().unwrap();
    assert_eq!(driver.armed, [true, false]);
    assert_eq!(driver.driver.hw.read_word(BULK_IN).unwrap() & DISABLED, 0);
    driver.buffer_write(BULK_OUT_BUFFER, b"short").unwrap();
    driver
        .driver
        .hw
        .write_word(BULK_OUT, (512 - 5) << 11)
        .unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(4);
    driver.poll_bulk().unwrap();
    assert_eq!(driver.armed, [false, true]);
    let mut data = [0; 5];
    driver.buffer_read(BULK_IN_BUFFER, &mut data).unwrap();
    assert_eq!(&data, b"short");
    assert_eq!(driver.in_length, 5);
    assert_eq!(driver.counters[0], 5);
    assert_eq!(&driver.sink_data[..driver.sink_length], b"short");
    driver.driver.hw.write_word(BULK_IN, 0).unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(8);
    driver.poll_bulk().unwrap();
    assert_eq!(driver.counters[1], 5);
    assert!(driver.armed[0]);
}

#[test]
fn vbus_restoration_without_host_reset_does_not_resume_the_session() {
    let mut driver = driver();
    let registers = driver.driver.hw.params.registers;
    driver.driver.connected = false;
    driver.driver.address = 0;
    driver.driver.configuration = 0;
    registers.dev0_csr_devcmdstat.set(KEEP_CLOCK);
    assert!(driver.driver.initialized);
    assert!(!driver.driver.connected);
    assert_eq!(driver.driver.address, 0);
    assert_eq!(driver.driver.configuration, 0);
    assert_eq!(driver.poll().unwrap(), UsbPoll::Idle);
    registers
        .dev0_csr_devcmdstat
        .set(KEEP_CLOCK | DevcmdstatT::VbusDebounced::SET.value);
    assert_eq!(driver.poll().unwrap(), UsbPoll::Idle);
    assert!(!driver.driver.connected);
}

#[test]
fn integrity_requests_snapshot_sink_and_defer_source_length_until_status() {
    let mut driver = driver();
    driver.sink_data[..3].copy_from_slice(b"out");
    driver.sink_length = 3;
    assert!(matches!(
        driver.request(&setup([0xc0, 0x60, 0, 0, 0, 0, 0, 2])),
        Ok(Response::Read(3))
    ));
    assert_eq!(&driver.data[..3], b"out");
    let Ok(Response::Status(action)) = driver.request(&setup([0x40, 0x61, 64, 0, 0, 0, 0, 0]))
    else {
        panic!("source length control rejected");
    };
    assert_eq!(driver.source_length, 512);
    driver.apply(action).unwrap();
    assert_eq!(driver.source_length, 64);
    driver.alternate = 1;
    driver.poll_bulk().unwrap();
    assert_eq!(driver.in_length, 64);
    for raw in [
        [0x40, 0x61, 1, 2, 0, 0, 0, 0],
        [0x40, 0x61, 64, 0, 1, 0, 0, 0],
        [0xc0, 0x60, 1, 0, 0, 0, 3, 0],
    ] {
        assert!(matches!(
            driver.request(&setup(raw)),
            Err(UsbError::UnsupportedRequest)
        ));
    }
}

#[test]
fn bulk_clear_halt_resets_data0_without_disarming_a_nonhalted_transfer() {
    let mut driver = driver();
    driver.profile.out_type = TransferType::Bulk;
    driver.profile.in_type = TransferType::Bulk;
    driver.alternate = 1;
    driver.poll_bulk().unwrap();
    let before = driver.driver.hw.read_word(BULK_IN).unwrap() | TOGGLE;
    driver.driver.hw.write_word(BULK_IN, before).unwrap();
    driver
        .apply(ControlAction::Halt {
            input: true,
            halted: false,
        })
        .unwrap();
    let after = driver.driver.hw.read_word(BULK_IN).unwrap();
    assert_ne!(after & ACTIVE, 0);
    assert_ne!(after & TOGGLE_RESET, 0);
    assert_eq!(after & TOGGLE, 0);
    assert_eq!(
        after & !(TOGGLE | TOGGLE_RESET),
        before & !(TOGGLE | TOGGLE_RESET)
    );
}

#[test]
fn unsupported_vendor_requests_and_oversized_control_writes_stall() {
    let mut driver = driver();
    for raw in [
        [0x40, 0x5b, 0, 0, 0, 0, 1, 4],
        [0x40, 0x5e, 2, 0, 0, 0, 0, 0],
        [0xc0, 0x22, 0, 0, 0, 0, 16, 0],
        [0xc0, 0x67, 0, 0, 0, 0, 40, 0],
    ] {
        assert!(matches!(
            driver.request(&setup(raw)),
            Err(UsbError::UnsupportedRequest)
        ));
    }
    driver
        .request(&setup([0xc0, 0x5d, 0, 0, 0, 0, 16, 0]))
        .unwrap();
    assert_eq!(&driver.data[..4], b"CST1");
    assert_eq!(u16::from_le_bytes([driver.data[8], driver.data[9]]), 512);
}

#[test]
fn control_write_is_committed_only_after_status_and_continuations_keep_toggle() {
    let mut driver = driver();
    driver.stored[..3].copy_from_slice(b"old");
    driver.stored_length = 3;
    driver.control = ControlStage::Write {
        total: 65,
        received: 0,
        armed: 64,
    };
    driver.buffer_write(OUT_OFFSET, &[0x5a; 64]).unwrap();
    driver.driver.hw.write_word(0, 0).unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(0);
    assert_eq!(driver.poll_control().unwrap(), UsbPoll::Idle);
    assert!(matches!(
        driver.control,
        ControlStage::Write { received: 0, .. }
    ));
    driver.driver.hw.params.registers.dev0_csr_intstat.set(1);
    driver.poll_control().unwrap();
    assert_eq!(driver.driver.hw.params.registers.dev0_csr_intstat.get(), 1);
    assert_eq!(&driver.stored[..3], b"old");
    assert_eq!(driver.driver.hw.read_word(0).unwrap() & TOGGLE_RESET, 0);
    driver.buffer_write(OUT_OFFSET, &[0x99]).unwrap();
    driver.driver.hw.write_word(0, 0).unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(1);
    driver.poll_control().unwrap();
    assert_eq!(&driver.stored[..3], b"old");
    driver.driver.hw.write_word(2, 0).unwrap();
    driver.driver.hw.params.registers.dev0_csr_intstat.set(2);
    driver.poll_control().unwrap();
    assert_eq!(driver.stored_length, 65);
    assert_eq!(&driver.stored[..64], &[0x5a; 64]);
    assert_eq!(driver.stored[64], 0x99);
}

#[test]
fn interrupt_service_preserves_suspend_and_does_not_clear_setup_or_reset() {
    let mut driver = driver();
    let registers = driver.driver.hw.params.registers;
    let command = registers.dev0_csr_devcmdstat.get()
        | DevcmdstatT::Dsus::SET.value
        | DevcmdstatT::DsusC::SET.value
        | DevcmdstatT::DresC::SET.value
        | DevcmdstatT::Setup::SET.value;
    registers.dev0_csr_devcmdstat.set(command);
    // This fake MMIO block does not implement W1C. Poll sees only the value
    // written while acknowledging the change, exposing accidental flag clears.
    driver.service_interrupt().unwrap();
    let acknowledged = registers.dev0_csr_devcmdstat.get();
    assert_ne!(acknowledged & DevcmdstatT::Dsus::SET.value, 0);
    assert_ne!(acknowledged & DevcmdstatT::DsusC::SET.value, 0);
    assert_eq!(acknowledged & DevcmdstatT::Setup::SET.value, 0);
    assert_eq!(acknowledged & DevcmdstatT::DresC::SET.value, 0);
}
