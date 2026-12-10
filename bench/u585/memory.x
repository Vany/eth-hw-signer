/* STM32U585CIU6 (RM0456): 2 MB flash at 0x0800_0000; SRAM1 192K @0x2000_0000
 * + SRAM2 64K @0x2003_0000 + SRAM3 512K @0x2004_0000 = 768K contiguous
 * (TrustZone off: the non-secure addresses). The heap arena, the report
 * buffer and the stack all live in that region. */
MEMORY
{
  FLASH : ORIGIN = 0x08000000, LENGTH = 2M
  RAM   : ORIGIN = 0x20000000, LENGTH = 768K
}
