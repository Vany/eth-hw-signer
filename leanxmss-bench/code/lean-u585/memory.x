/* STM32U585CIU6 (RM0456): 2 MB flash at 0x0800_0000; SRAM1 192K @0x2000_0000
 * + SRAM2 64K @0x2003_0000 + SRAM3 512K @0x2004_0000 = 768K contiguous
 * (TrustZone off: the non-secure addresses).
 *
 * FLASH is cut to 1280K (0x0800_0000..0x0814_0000): bank-2 pages 32..=63
 * (0x0814_0000..0x0818_0000) are the record scratch range of this firmware and no
 * image can reach them — the link fails instead. */
MEMORY
{
  FLASH : ORIGIN = 0x08000000, LENGTH = 1280K
  RAM   : ORIGIN = 0x20000000, LENGTH = 768K
}
