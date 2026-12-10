/* QEMU mps2-an505 (SSE-200, Cortex-M33), secure aliases; the CPU boots secure.
 * Source: QEMU's own map (`info mtree -f`, QEMU 11.1.3, address space
 * cpu-secure-memory-0): 0x10000000-0x103fffff = ssram-0 (4 MiB, secure alias of
 * 0x00000000; the IoTKit initial SVTOR is 0x10000000), 0x38000000-0x383fffff =
 * ssram-1 + ssram-2 (2 + 2 MiB, secure alias of 0x28000000). Same map as QEMU
 * hw/arm/mps2-tz.c an505_raminfo.
 * RAM is cut to 768 KiB: the contiguous SRAM1+2+3 of the STM32U585 (786 KB
 * total with SRAM4), so a run that fits here fits the target part's RAM. */
MEMORY
{
  FLASH : ORIGIN = 0x10000000, LENGTH = 4M
  RAM   : ORIGIN = 0x38000000, LENGTH = 768K
}
