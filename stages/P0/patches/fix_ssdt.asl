/*
 * P0-3/P0-4 ACPI fix SSDT for Hi1620/D920S10:
 *   - Add _HID "DIXY0001" to \_SB.I2C4.RTC0 (RTC0 only has invalid _CID "RX8900")
 *   - Add _STA = 0 to \_SB.DDR0..DDR3 (HISI0233 DDRC PMU devices) so the
 *     hisi_ddrc_pmu driver cannot probe offline DDRC channels.
 */
DefinitionBlock ("", "SSDT", 2, "HUAWEI", "D920FIX ", 0x00000001)
{
    External (\_SB.I2C4.RTC0, DeviceObj)
    External (\_SB.DDR0, DeviceObj)
    External (\_SB.DDR1, DeviceObj)
    External (\_SB.DDR2, DeviceObj)
    External (\_SB.DDR3, DeviceObj)

    Scope (\_SB.I2C4.RTC0)
    {
        Name (_HID, "DIXY0001")
    }

    Scope (\_SB.DDR0)
    {
        Name (_STA, Zero)
    }

    Scope (\_SB.DDR1)
    {
        Name (_STA, Zero)
    }

    Scope (\_SB.DDR2)
    {
        Name (_STA, Zero)
    }

    Scope (\_SB.DDR3)
    {
        Name (_STA, Zero)
    }
}
