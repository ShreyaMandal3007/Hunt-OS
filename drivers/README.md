# Drivers Subsystem (`/drivers`)

This directory houses device drivers for Hunt OS. In accordance with the capability-based architecture, drivers execute in isolated domains with restricted memory and I/O port capabilities.

## Planned Drivers
- `uart16550`: Serial communications (COM1-COM4) for debugging and headless telemetry.
- `virtio-net`: High-performance paravirtualized network interface.
- `virtio-blk`: Paravirtualized block storage device.
- `nvme` / `ahci`: Native hardware storage controllers.
- `i8042`: PS/2 keyboard and mouse controller.
- `framebuffer`: High-resolution graphics drawing interface.
