// SPDX-License-Identifier: GPL-3.0-only
//! Standalone host tests for the same gate and dispatch code used in kernel.
#[path = "../kernel/driver/src/device_gate.rs"]
mod device_gate;
#[path = "../kernel/driver/src/proof_gate.rs"]
mod proof_gate;
#[path = "../kernel/wdk/src/queue_gate.rs"]
mod queue_gate;
#[path = "../kernel/wdk/src/filter_engine/registry.rs"]
mod registry;
#[path = "../kernel/wdk/src/irp_helpers.rs"]
mod irp_helpers;
