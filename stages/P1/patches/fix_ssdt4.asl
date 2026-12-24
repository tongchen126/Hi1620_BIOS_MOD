/*
 * P1 ACPI fix SSDT4 for Hi1620/D920S10:
 *   - Hide bogus \_SB.UART PNP0501 device (invalid _CRS 0x3F00003F8)
 *     by adding _STA = 0.
 *   - Reserve the six PCI ECAM regions in the ACPI namespace using a
 *     present PNP0C02 resource device under \_SB so Linux
 *     acpi_resource_consumer() finds them and no longer logs
 *     "ECAM area ... not reserved in ACPI namespace".
 *
 * ECAM ranges are derived from MCFG (base 0xD0000000, 1 MiB per bus)
 * and the bus ranges of PNP0A08:00..05 in DSDT:
 *   PCI0 buses 00-3f -> 0xd0000000-0xd3ffffff (0x04000000)
 *   PCI1 bus  7b     -> 0xd7b00000-0xd7bfffff (0x00100000)
 *   PCI2 bus  7a     -> 0xd7a00000-0xd7afffff (0x00100000)
 *   PCI3 buses 78-79 -> 0xd7800000-0xd79fffff (0x00200000)
 *   PCI4 buses 7c-7d -> 0xd7c00000-0xd7dfffff (0x00200000)
 *   PCI5 buses 74-76 -> 0xd7400000-0xd76fffff (0x00300000)
 */
DefinitionBlock ("", "SSDT", 2, "HUAWEI", "D920FIX4", 0x00000001)
{
    External (\_SB.UART, DeviceObj)

    Scope (\_SB.UART)
    {
        Name (_STA, Zero)
    }

    Scope (\_SB)
    {
        Device (ECAM)
        {
            Name (_HID, "PNP0C02")
            Name (_UID, Zero)
            Name (_STA, 0x0F)
            Name (_CRS, ResourceTemplate ()
            {
                QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite,
                    0x0000000000000000, // Granularity
                    0x00000000D0000000, // Range Minimum
                    0x00000000D3FFFFFF, // Range Maximum
                    0x0000000000000000, // Translation Offset
                    0x0000000004000000, // Length
                    ,, , AddressRangeMemory, TypeStatic)
                QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite,
                    0x0000000000000000, // Granularity
                    0x00000000D7B00000, // Range Minimum
                    0x00000000D7BFFFFF, // Range Maximum
                    0x0000000000000000, // Translation Offset
                    0x0000000000100000, // Length
                    ,, , AddressRangeMemory, TypeStatic)
                QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite,
                    0x0000000000000000, // Granularity
                    0x00000000D7A00000, // Range Minimum
                    0x00000000D7AFFFFF, // Range Maximum
                    0x0000000000000000, // Translation Offset
                    0x0000000000100000, // Length
                    ,, , AddressRangeMemory, TypeStatic)
                QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite,
                    0x0000000000000000, // Granularity
                    0x00000000D7800000, // Range Minimum
                    0x00000000D79FFFFF, // Range Maximum
                    0x0000000000000000, // Translation Offset
                    0x0000000000200000, // Length
                    ,, , AddressRangeMemory, TypeStatic)
                QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite,
                    0x0000000000000000, // Granularity
                    0x00000000D7C00000, // Range Minimum
                    0x00000000D7DFFFFF, // Range Maximum
                    0x0000000000000000, // Translation Offset
                    0x0000000000200000, // Length
                    ,, , AddressRangeMemory, TypeStatic)
                QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite,
                    0x0000000000000000, // Granularity
                    0x00000000D7400000, // Range Minimum
                    0x00000000D76FFFFF, // Range Maximum
                    0x0000000000000000, // Translation Offset
                    0x0000000000300000, // Length
                    ,, , AddressRangeMemory, TypeStatic)
            })
        }
    }
}
