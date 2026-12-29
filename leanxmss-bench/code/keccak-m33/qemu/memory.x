/* QEMU mps2-an505 (Cortex-M33), secure aliases: 4 MiB of code at 0x1000_0000,
 * RAM cut to the STM32U585's 768 KiB. */
MEMORY
{
  FLASH : ORIGIN = 0x10000000, LENGTH = 4M
  RAM   : ORIGIN = 0x38000000, LENGTH = 768K
}
