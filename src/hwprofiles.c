#include "hwprofiles.h"
#include "prng.h"

/**
 * Hardware Profile Database v2.1
 * 
 * Real-world system configurations with accurate component matching.
 * All NIC MAC OUIs, NVMe models, and firmware versions are based on
 * actual production hardware to ensure realistic fingerprints.
 *
 * Profiles organized by category:
 *  [0-2]   Business Desktops
 *  [3-5]   Workstations  
 *  [6-8]   Gaming Desktops
 *  [9-11]  Business Laptops
 *  [12-14] Consumer Systems
 */
const HW_PROFILE g_hw_profiles[NUM_HW_PROFILES] = {
    
    /* ═══════════════════════════════════════════════════════════
     * BUSINESS DESKTOPS
     * ═══════════════════════════════════════════════════════════ */
    
    /* ══ 0: Dell OptiPlex 7090 - Business Desktop ══ */
    {
        .BiosVendor          = "Dell Inc.",
        .BiosVersion         = "2.18.0",
        .BiosDate            = "03/15/2024",
        .SystemManufacturer  = "Dell Inc.",
        .SystemProduct       = "OptiPlex 7090",
        .SystemVersion       = "",
        .SystemSKU           = "0982",
        .SystemFamily        = "OptiPlex",
        .BoardManufacturer   = "Dell Inc.",
        .BoardProduct        = "0K3WKR",
        .BoardVersion        = "A01",
        .ChassisManufacturer = "Dell Inc.",
        .ChassisType         = 3,
        .ChassisVersion      = "",
        .ChassisAssetTag     = "",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "11th Gen Intel(R) Core(TM) i7-11700",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "Fill By OEM",
        .OemStrings     = { "Dell System", "1[0982]", "[www.dell.com]", NULL },
        .OemStringCount = 3,
        .MemoryManufacturer = "Samsung",
        .MemoryPartNumber   = "M378A2G43AB3-CWE",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "DELL TPM 2.0",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 7,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 10,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 7,
        .AcpiOemId       = "DELL  ",
        .AcpiOemTableId  = "DELL    ",
        .AcpiCreatorId   = "DELL",
        .AcpiCreatorRev  = 0x00040000,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x15FB,
            .MacOui      = { 0xB0, 0x7B, 0x25 },
            .Description = "Intel(R) Ethernet Connection (13) I219-LM",
        },
        .Nvme = {
            .VendorId    = 0x144D,
            .DeviceId    = 0xA80A,
            .ModelNumber = "SAMSUNG MZVL2512HCJQ-00$07",
            .FirmwareRev = "GXA7401Q",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 1: HP ProDesk 400 G7 - Business Desktop ══ */
    {
        .BiosVendor          = "HP",
        .BiosVersion         = "U60 Ver. 02.05.01",
        .BiosDate            = "11/28/2023",
        .SystemManufacturer  = "HP",
        .SystemProduct       = "HP ProDesk 400 G7 Small Form Factor PC",
        .SystemVersion       = "",
        .SystemSKU           = "2V7M5PA#AB5",
        .SystemFamily        = "103C_53307F HP ProDesk",
        .BoardManufacturer   = "HP",
        .BoardProduct        = "87A2",
        .BoardVersion        = "KBC Version 10.73.00",
        .ChassisManufacturer = "HP",
        .ChassisType         = 4,
        .ChassisVersion      = "",
        .ChassisAssetTag     = "",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "10th Gen Intel(R) Core(TM) i5-10500",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "",
        .OemStrings     = { "HP ProDesk", "103C_53307F", NULL, NULL },
        .OemStringCount = 2,
        .MemoryManufacturer = "Micron Technology",
        .MemoryPartNumber   = "MTA8ATF1G64AZ-3G2R1",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "IFX TPM 2.0",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 10,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 12,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 10,
        .AcpiOemId       = "HPQOEM",
        .AcpiOemTableId  = "87A2    ",
        .AcpiCreatorId   = "HP  ",
        .AcpiCreatorRev  = 0x00040000,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x0D4F,
            .MacOui      = { 0x80, 0xCE, 0x62 },
            .Description = "Intel(R) Ethernet Connection (12) I219-V",
        },
        .Nvme = {
            .VendorId    = 0x15B7,
            .DeviceId    = 0x5006,
            .ModelNumber = "WDC PC SN730 SDBPNTY-512G",
            .FirmwareRev = "HPS1",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 2: Lenovo ThinkCentre M90a - Business Desktop ══ */
    {
        .BiosVendor          = "Lenovo",
        .BiosVersion         = "M3AKT53A",
        .BiosDate            = "06/14/2023",
        .SystemManufacturer  = "LENOVO",
        .SystemProduct       = "11GFCTO1WW",
        .SystemVersion       = "ThinkCentre M90a Gen 3",
        .SystemSKU           = "LENOVO_MT_11GF_BU_Think_FM_ThinkCentre M90a Gen 3",
        .SystemFamily        = "ThinkCentre M90a Gen 3",
        .BoardManufacturer   = "Lenovo",
        .BoardProduct        = "3181",
        .BoardVersion        = "SDK0T76530 WIN",
        .ChassisManufacturer = "Lenovo",
        .ChassisType         = 3,
        .ChassisVersion      = "None",
        .ChassisAssetTag     = "No Asset Information",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "12th Gen Intel(R) Core(TM) i7-12700",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "None",
        .OemStrings     = { "LENOVO_MT_11GF", "ThinkCentre", NULL, NULL },
        .OemStringCount = 2,
        .MemoryManufacturer = "Samsung",
        .MemoryPartNumber   = "M471A2K43DB1-CWE",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "Nuvoton NPCT750",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 8,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 11,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 8,
        .AcpiOemId       = "LENOVO",
        .AcpiOemTableId  = "CB-01   ",
        .AcpiCreatorId   = "ACPI",
        .AcpiCreatorRev  = 0x00040000,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x15F3,
            .MacOui      = { 0x4C, 0x79, 0xBA },
            .Description = "Intel(R) Ethernet Connection (14) I219-LM",
        },
        .Nvme = {
            .VendorId    = 0x144D,
            .DeviceId    = 0xA80A,
            .ModelNumber = "SAMSUNG MZVL2512HCJQ-00B00",
            .FirmwareRev = "GXA7602Q",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ═══════════════════════════════════════════════════════════
     * WORKSTATIONS
     * ═══════════════════════════════════════════════════════════ */

    /* ══ 3: Dell Precision 3660 Tower - Workstation ══ */
    {
        .BiosVendor          = "Dell Inc.",
        .BiosVersion         = "1.19.0",
        .BiosDate            = "05/22/2024",
        .SystemManufacturer  = "Dell Inc.",
        .SystemProduct       = "Precision 3660 Tower",
        .SystemVersion       = "",
        .SystemSKU           = "0B2C",
        .SystemFamily        = "Precision",
        .BoardManufacturer   = "Dell Inc.",
        .BoardProduct        = "0CRH6C",
        .BoardVersion        = "A02",
        .ChassisManufacturer = "Dell Inc.",
        .ChassisType         = 3,
        .ChassisVersion      = "",
        .ChassisAssetTag     = "",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "12th Gen Intel(R) Core(TM) i9-12900K",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "Fill By OEM",
        .OemStrings     = { "Dell System", "1[0B2C]", "[www.dell.com]", "Precision" },
        .OemStringCount = 4,
        .MemoryManufacturer = "Kingston",
        .MemoryPartNumber   = "KF432C16BB/16",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "DELL TPM 2.0",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 7,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 10,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 7,
        .AcpiOemId       = "DELL  ",
        .AcpiOemTableId  = "PRECI   ",
        .AcpiCreatorId   = "DELL",
        .AcpiCreatorRev  = 0x00040000,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x15F3,
            .MacOui      = { 0xB0, 0x7B, 0x25 },
            .Description = "Intel(R) Ethernet Connection (14) I219-LM",
        },
        .Nvme = {
            .VendorId    = 0x144D,
            .DeviceId    = 0xA80A,
            .ModelNumber = "SAMSUNG MZVL21T0HCLR-00B00",
            .FirmwareRev = "GXA7602Q",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 4: HP Z2 G9 Tower - Workstation ══ */
    {
        .BiosVendor          = "HP",
        .BiosVersion         = "U77 Ver. 01.05.02",
        .BiosDate            = "08/15/2023",
        .SystemManufacturer  = "HP",
        .SystemProduct       = "HP Z2 Tower G9 Workstation",
        .SystemVersion       = "",
        .SystemSKU           = "67F14AV",
        .SystemFamily        = "103C_53307F HP Workstation",
        .BoardManufacturer   = "HP",
        .BoardProduct        = "8B18",
        .BoardVersion        = "KBC Version 13.50.00",
        .ChassisManufacturer = "HP",
        .ChassisType         = 3,
        .ChassisVersion      = "Desktop",
        .ChassisAssetTag     = "",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "12th Gen Intel(R) Core(TM) i7-12700",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "",
        .OemStrings     = { "HP Workstation", "103C_53307F HP Z2", NULL, NULL },
        .OemStringCount = 2,
        .MemoryManufacturer = "Micron Technology",
        .MemoryPartNumber   = "36ASF4G72PZ-3G2R1",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "IFX TPM 2.0",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 10,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 12,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 10,
        .AcpiOemId       = "HPQOEM",
        .AcpiOemTableId  = "8B18    ",
        .AcpiCreatorId   = "HP  ",
        .AcpiCreatorRev  = 0x00040000,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x15F3,
            .MacOui      = { 0x80, 0xCE, 0x62 },
            .Description = "Intel(R) Ethernet Connection (14) I219-LM",
        },
        .Nvme = {
            .VendorId    = 0x15B7,
            .DeviceId    = 0x5011,
            .ModelNumber = "WDC PC SN810 SDCQNRY-1T00",
            .FirmwareRev = "HPS4",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 5: Lenovo ThinkStation P360 Tower - Workstation ══ */
    {
        .BiosVendor          = "Lenovo",
        .BiosVersion         = "S06KT36A",
        .BiosDate            = "04/10/2024",
        .SystemManufacturer  = "LENOVO",
        .SystemProduct       = "30GSCTO1WW",
        .SystemVersion       = "ThinkStation P360 Tower",
        .SystemSKU           = "LENOVO_MT_30GS_BU_Think_FM_ThinkStation P360 Tower",
        .SystemFamily        = "ThinkStation P360 Tower",
        .BoardManufacturer   = "Lenovo",
        .BoardProduct        = "102F",
        .BoardVersion        = "SDK0T76479 WIN",
        .ChassisManufacturer = "Lenovo",
        .ChassisType         = 3,
        .ChassisVersion      = "None",
        .ChassisAssetTag     = "No Asset Information",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "12th Gen Intel(R) Core(TM) i9-12900",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "None",
        .OemStrings     = { "LENOVO_MT_30GS", "ThinkStation", NULL, NULL },
        .OemStringCount = 2,
        .MemoryManufacturer = "Samsung",
        .MemoryPartNumber   = "M378A4G43AB2-CWE",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "Nuvoton NPCT750",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 8,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 11,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 8,
        .AcpiOemId       = "LENOVO",
        .AcpiOemTableId  = "TP-S06  ",
        .AcpiCreatorId   = "PTEC",
        .AcpiCreatorRev  = 0x00000002,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x15F3,
            .MacOui      = { 0x4C, 0x79, 0xBA },
            .Description = "Intel(R) Ethernet Connection (14) I219-LM",
        },
        .Nvme = {
            .VendorId    = 0x144D,
            .DeviceId    = 0xA80A,
            .ModelNumber = "SAMSUNG MZVL21T0HCLR-00B00",
            .FirmwareRev = "GXA7602Q",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ═══════════════════════════════════════════════════════════
     * GAMING DESKTOPS
     * ═══════════════════════════════════════════════════════════ */

    /* ══ 6: ASUS ROG STRIX B650E - Gaming Desktop ══ */
    {
        .BiosVendor          = "American Megatrends Inc.",
        .BiosVersion         = "2004",
        .BiosDate            = "07/10/2023",
        .SystemManufacturer  = "ASUS",
        .SystemProduct       = "System Product Name",
        .SystemVersion       = "System Version",
        .SystemSKU           = "SKU",
        .SystemFamily        = "To be filled by O.E.M.",
        .BoardManufacturer   = "ASUSTeK COMPUTER INC.",
        .BoardProduct        = "ROG STRIX B650E-E GAMING WIFI",
        .BoardVersion        = "Rev 1.xx",
        .ChassisManufacturer = "Default string",
        .ChassisType         = 3,
        .ChassisVersion      = "Default string",
        .ChassisAssetTag     = "Default string",
        .ProcessorManufacturer = "Advanced Micro Devices, Inc.",
        .ProcessorVersion      = "AMD Ryzen 9 7950X 16-Core Processor",
        .ProcessorSerialNumber = "Unknown",
        .ProcessorPartNumber   = "Unknown",
        .ProcessorAssetTag     = "Unknown",
        .OemStrings     = { "Default string", "To Be Filled By O.E.M.", NULL, NULL },
        .OemStringCount = 2,
        .MemoryManufacturer = "G.Skill Intl",
        .MemoryPartNumber   = "F5-6000J3636F16G",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "AMD fTPM",
        .SystemSerialFmt     = SERIAL_FMT_MIXED,
        .SystemSerialLen     = 12,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 13,
        .ChassisSerialFmt    = SERIAL_FMT_MIXED,
        .ChassisSerialLen    = 12,
        .AcpiOemId       = "ALASKA",
        .AcpiOemTableId  = "A M I   ",
        .AcpiCreatorId   = "AMI ",
        .AcpiCreatorRev  = 0x01000013,
        .Nic = {
            .VendorId    = 0x10EC,
            .DeviceId    = 0x8125,
            .MacOui      = { 0x04, 0x42, 0x1A },
            .Description = "Realtek Gaming 2.5GbE Family Controller",
        },
        .Nvme = {
            .VendorId    = 0x144D,
            .DeviceId    = 0xA809,
            .ModelNumber = "Samsung SSD 980 PRO 1TB",
            .FirmwareRev = "5B2QGXA7",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 7: MSI MAG B760 TOMAHAWK - Gaming Desktop ══ */
    {
        .BiosVendor          = "American Megatrends International, LLC.",
        .BiosVersion         = "H.A2",
        .BiosDate            = "09/05/2023",
        .SystemManufacturer  = "Micro-Star International Co., Ltd.",
        .SystemProduct       = "MS-7D78",
        .SystemVersion       = "1.0",
        .SystemSKU           = "",
        .SystemFamily        = "",
        .BoardManufacturer   = "Micro-Star International Co., Ltd.",
        .BoardProduct        = "MAG B760 TOMAHAWK WIFI (MS-7D78)",
        .BoardVersion        = "1.0",
        .ChassisManufacturer = "Micro-Star International Co., Ltd.",
        .ChassisType         = 3,
        .ChassisVersion      = "1.0",
        .ChassisAssetTag     = "To be filled by O.E.M.",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "13th Gen Intel(R) Core(TM) i7-13700K",
        .ProcessorSerialNumber = "To Be Filled By O.E.M.",
        .ProcessorPartNumber   = "To Be Filled By O.E.M.",
        .ProcessorAssetTag     = "To Be Filled By O.E.M.",
        .OemStrings     = { "To Be Filled By O.E.M.", NULL, NULL, NULL },
        .OemStringCount = 1,
        .MemoryManufacturer = "Kingston",
        .MemoryPartNumber   = "KF560C36-16",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "Intel PTT",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 11,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 13,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 11,
        .AcpiOemId       = "ALASKA",
        .AcpiOemTableId  = "A M I   ",
        .AcpiCreatorId   = "MSFT",
        .AcpiCreatorRev  = 0x0100000D,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x125C,
            .MacOui      = { 0xD8, 0xBB, 0xC1 },
            .Description = "Intel(R) Ethernet Controller (2) I226-V",
        },
        .Nvme = {
            .VendorId    = 0x144D,
            .DeviceId    = 0xA808,
            .ModelNumber = "Samsung SSD 970 EVO Plus 1TB",
            .FirmwareRev = "2B2QEXM7",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 8: Gigabyte B650 AORUS ELITE - Gaming Desktop ══ */
    {
        .BiosVendor          = "American Megatrends International, LLC.",
        .BiosVersion         = "F23c",
        .BiosDate            = "12/12/2023",
        .SystemManufacturer  = "Gigabyte Technology Co., Ltd.",
        .SystemProduct       = "B650 AORUS ELITE AX",
        .SystemVersion       = "",
        .SystemSKU           = "",
        .SystemFamily        = "",
        .BoardManufacturer   = "Gigabyte Technology Co., Ltd.",
        .BoardProduct        = "B650 AORUS ELITE AX",
        .BoardVersion        = "x.x",
        .ChassisManufacturer = "Default string",
        .ChassisType         = 3,
        .ChassisVersion      = "Default string",
        .ChassisAssetTag     = "Default string",
        .ProcessorManufacturer = "Advanced Micro Devices, Inc.",
        .ProcessorVersion      = "AMD Ryzen 7 7800X3D 8-Core Processor",
        .ProcessorSerialNumber = "Unknown",
        .ProcessorPartNumber   = "Unknown",
        .ProcessorAssetTag     = "Unknown",
        .OemStrings     = { "Default string", NULL, NULL, NULL },
        .OemStringCount = 1,
        .MemoryManufacturer = "Corsair",
        .MemoryPartNumber   = "CMK32GX5M2B5600C36",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "AMD fTPM",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 9,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 12,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 9,
        .AcpiOemId       = "ALASKA",
        .AcpiOemTableId  = "A M I   ",
        .AcpiCreatorId   = "AMI ",
        .AcpiCreatorRev  = 0x01000013,
        .Nic = {
            .VendorId    = 0x10EC,
            .DeviceId    = 0x8125,
            .MacOui      = { 0xB4, 0x2E, 0x99 },
            .Description = "Realtek PCIe 2.5GbE Family Controller",
        },
        .Nvme = {
            .VendorId    = 0x15B7,
            .DeviceId    = 0x5030,
            .ModelNumber = "WDC WDS100T2X0E-00BCA0",
            .FirmwareRev = "614900WD",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ═══════════════════════════════════════════════════════════
     * BUSINESS LAPTOPS
     * ═══════════════════════════════════════════════════════════ */

    /* ══ 9: Lenovo ThinkPad T14 Gen 3 - Business Laptop ══ */
    {
        .BiosVendor          = "Lenovo",
        .BiosVersion         = "N3HET82W (1.52)",
        .BiosDate            = "01/22/2024",
        .SystemManufacturer  = "LENOVO",
        .SystemProduct       = "21AH00CAUS",
        .SystemVersion       = "ThinkPad T14 Gen 3",
        .SystemSKU           = "LENOVO_MT_21AH_BU_Think_FM_ThinkPad T14 Gen 3",
        .SystemFamily        = "ThinkPad T14 Gen 3",
        .BoardManufacturer   = "Lenovo",
        .BoardProduct        = "21AH00CAUS",
        .BoardVersion        = "SDK0T76461 WIN",
        .ChassisManufacturer = "Lenovo",
        .ChassisType         = 10,
        .ChassisVersion      = "None",
        .ChassisAssetTag     = "No Asset Information",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "12th Gen Intel(R) Core(TM) i7-1260P",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "None",
        .OemStrings     = { "LENOVO_MT_21AH", "ThinkPad", NULL, NULL },
        .OemStringCount = 2,
        .MemoryManufacturer = "SK Hynix",
        .MemoryPartNumber   = "HMCG66AGBSA092N",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "Nuvoton NPCT750",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 8,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 11,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 8,
        .AcpiOemId       = "LENOVO",
        .AcpiOemTableId  = "TP-N3H  ",
        .AcpiCreatorId   = "PTEC",
        .AcpiCreatorRev  = 0x00000002,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x51F0,
            .MacOui      = { 0x48, 0x51, 0xB7 },
            .Description = "Intel(R) Wi-Fi 6E AX211 160MHz",
        },
        .Nvme = {
            .VendorId    = 0x1C5C,
            .DeviceId    = 0x2263,
            .ModelNumber = "SKHynix_HFS512GEJ9X115N",
            .FirmwareRev = "51000C20",
            .SerialLen   = 16,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 10: Dell Latitude 5430 - Business Laptop ══ */
    {
        .BiosVendor          = "Dell Inc.",
        .BiosVersion         = "1.22.0",
        .BiosDate            = "02/28/2024",
        .SystemManufacturer  = "Dell Inc.",
        .SystemProduct       = "Latitude 5430",
        .SystemVersion       = "",
        .SystemSKU           = "0B0E",
        .SystemFamily        = "Latitude",
        .BoardManufacturer   = "Dell Inc.",
        .BoardProduct        = "0F7X4P",
        .BoardVersion        = "A00",
        .ChassisManufacturer = "Dell Inc.",
        .ChassisType         = 9,
        .ChassisVersion      = "",
        .ChassisAssetTag     = "",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "12th Gen Intel(R) Core(TM) i5-1245U",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "Fill By OEM",
        .OemStrings     = { "Dell System", "1[0B0E]", "[www.dell.com]", "Latitude" },
        .OemStringCount = 4,
        .MemoryManufacturer = "Samsung",
        .MemoryPartNumber   = "M471A2K43DB1-CWE",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "DELL TPM 2.0",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 7,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 10,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 7,
        .AcpiOemId       = "DELL  ",
        .AcpiOemTableId  = "LATI    ",
        .AcpiCreatorId   = "DELL",
        .AcpiCreatorRev  = 0x00040000,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x51F0,
            .MacOui      = { 0xB0, 0x7B, 0x25 },
            .Description = "Intel(R) Wi-Fi 6E AX211 160MHz",
        },
        .Nvme = {
            .VendorId    = 0x144D,
            .DeviceId    = 0xA809,
            .ModelNumber = "SAMSUNG MZVL2512HCJQ-00B00",
            .FirmwareRev = "GXA7401Q",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 11: HP EliteBook 840 G9 - Business Laptop ══ */
    {
        .BiosVendor          = "HP",
        .BiosVersion         = "U77 Ver. 01.11.00",
        .BiosDate            = "10/10/2023",
        .SystemManufacturer  = "HP",
        .SystemProduct       = "HP EliteBook 840 14 inch G9 Notebook PC",
        .SystemVersion       = "",
        .SystemSKU           = "6F7S3PA#AB5",
        .SystemFamily        = "103C_5336AN HP EliteBook",
        .BoardManufacturer   = "HP",
        .BoardProduct        = "8A21",
        .BoardVersion        = "KBC Version 13.61.00",
        .ChassisManufacturer = "HP",
        .ChassisType         = 10,
        .ChassisVersion      = "Notebook",
        .ChassisAssetTag     = "",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "12th Gen Intel(R) Core(TM) i7-1265U",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "",
        .OemStrings     = { "HP EliteBook", "103C_5336AN", NULL, NULL },
        .OemStringCount = 2,
        .MemoryManufacturer = "SK Hynix",
        .MemoryPartNumber   = "HMCG78AGBSA095N",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "IFX TPM 2.0",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 10,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 12,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 10,
        .AcpiOemId       = "HPQOEM",
        .AcpiOemTableId  = "8A21    ",
        .AcpiCreatorId   = "HP  ",
        .AcpiCreatorRev  = 0x00040000,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x51F0,
            .MacOui      = { 0x80, 0xCE, 0x62 },
            .Description = "Intel(R) Wi-Fi 6E AX211 160MHz",
        },
        .Nvme = {
            .VendorId    = 0x15B7,
            .DeviceId    = 0x5011,
            .ModelNumber = "WDC PC SN810 SDCQNRY-512G",
            .FirmwareRev = "HPS4",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ═══════════════════════════════════════════════════════════
     * CONSUMER SYSTEMS
     * ═══════════════════════════════════════════════════════════ */

    /* ══ 12: ASUS TUF Gaming B550M - Consumer Gaming ══ */
    {
        .BiosVendor          = "American Megatrends Inc.",
        .BiosVersion         = "2803",
        .BiosDate            = "11/15/2023",
        .SystemManufacturer  = "ASUS",
        .SystemProduct       = "System Product Name",
        .SystemVersion       = "System Version",
        .SystemSKU           = "SKU",
        .SystemFamily        = "To be filled by O.E.M.",
        .BoardManufacturer   = "ASUSTeK COMPUTER INC.",
        .BoardProduct        = "TUF GAMING B550M-PLUS WIFI II",
        .BoardVersion        = "Rev X.0x",
        .ChassisManufacturer = "Default string",
        .ChassisType         = 3,
        .ChassisVersion      = "Default string",
        .ChassisAssetTag     = "Default string",
        .ProcessorManufacturer = "Advanced Micro Devices, Inc.",
        .ProcessorVersion      = "AMD Ryzen 5 5600X 6-Core Processor",
        .ProcessorSerialNumber = "Unknown",
        .ProcessorPartNumber   = "Unknown",
        .ProcessorAssetTag     = "Unknown",
        .OemStrings     = { "Default string", "To Be Filled By O.E.M.", NULL, NULL },
        .OemStringCount = 2,
        .MemoryManufacturer = "Corsair",
        .MemoryPartNumber   = "CMK16GX4M2B3200C16",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "AMD fTPM",
        .SystemSerialFmt     = SERIAL_FMT_MIXED,
        .SystemSerialLen     = 10,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 13,
        .ChassisSerialFmt    = SERIAL_FMT_MIXED,
        .ChassisSerialLen    = 10,
        .AcpiOemId       = "ALASKA",
        .AcpiOemTableId  = "A M I   ",
        .AcpiCreatorId   = "AMI ",
        .AcpiCreatorRev  = 0x01000013,
        .Nic = {
            .VendorId    = 0x10EC,
            .DeviceId    = 0x8125,
            .MacOui      = { 0x04, 0x42, 0x1A },
            .Description = "Realtek Gaming 2.5GbE Family Controller",
        },
        .Nvme = {
            .VendorId    = 0x15B7,
            .DeviceId    = 0x5009,
            .ModelNumber = "WDC WDS500G3X0C-00SJG0",
            .FirmwareRev = "111110WD",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 13: ASRock B450M Pro4 - Budget Gaming ══ */
    {
        .BiosVendor          = "American Megatrends Inc.",
        .BiosVersion         = "P5.40",
        .BiosDate            = "06/25/2021",
        .SystemManufacturer  = "To Be Filled By O.E.M.",
        .SystemProduct       = "To Be Filled By O.E.M.",
        .SystemVersion       = "To Be Filled By O.E.M.",
        .SystemSKU           = "To Be Filled By O.E.M.",
        .SystemFamily        = "To Be Filled By O.E.M.",
        .BoardManufacturer   = "ASRock",
        .BoardProduct        = "B450M Pro4",
        .BoardVersion        = "",
        .ChassisManufacturer = "To Be Filled By O.E.M.",
        .ChassisType         = 3,
        .ChassisVersion      = "To Be Filled By O.E.M.",
        .ChassisAssetTag     = "To Be Filled By O.E.M.",
        .ProcessorManufacturer = "Advanced Micro Devices, Inc.",
        .ProcessorVersion      = "AMD Ryzen 5 3600 6-Core Processor",
        .ProcessorSerialNumber = "Unknown",
        .ProcessorPartNumber   = "Unknown",
        .ProcessorAssetTag     = "Unknown",
        .OemStrings     = { "To Be Filled By O.E.M.", NULL, NULL, NULL },
        .OemStringCount = 1,
        .MemoryManufacturer = "Kingston",
        .MemoryPartNumber   = "KHX3200C16D4/8GX",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "AMD fTPM",
        .SystemSerialFmt     = SERIAL_FMT_MIXED,
        .SystemSerialLen     = 9,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 11,
        .ChassisSerialFmt    = SERIAL_FMT_MIXED,
        .ChassisSerialLen    = 9,
        .AcpiOemId       = "ALASKA",
        .AcpiOemTableId  = "A M I   ",
        .AcpiCreatorId   = "AMI ",
        .AcpiCreatorRev  = 0x01000013,
        .Nic = {
            .VendorId    = 0x10EC,
            .DeviceId    = 0x8168,
            .MacOui      = { 0x70, 0x85, 0xC2 },
            .Description = "Realtek PCIe GbE Family Controller",
        },
        .Nvme = {
            .VendorId    = 0x1987,
            .DeviceId    = 0x5012,
            .ModelNumber = "KINGSTON SA2000M8250G",
            .FirmwareRev = "S5Z42105",
            .SerialLen   = 16,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },

    /* ══ 14: Intel NUC 11 Pro - Mini PC ══ */
    {
        .BiosVendor          = "Intel Corporation",
        .BiosVersion         = "TNTGL357.0065.2023.0808.1958",
        .BiosDate            = "08/08/2023",
        .SystemManufacturer  = "Intel(R) Client Systems",
        .SystemProduct       = "NUC11TNHi5",
        .SystemVersion       = "M11908-404",
        .SystemSKU           = "RNUC11PAHI50000",
        .SystemFamily        = "Intel NUC",
        .BoardManufacturer   = "Intel Corporation",
        .BoardProduct        = "NUC11TNBv5",
        .BoardVersion        = "M11908-404",
        .ChassisManufacturer = "Intel Corporation",
        .ChassisType         = 3,
        .ChassisVersion      = "2.0",
        .ChassisAssetTag     = "Default string",
        .ProcessorManufacturer = "Intel(R) Corporation",
        .ProcessorVersion      = "11th Gen Intel(R) Core(TM) i5-1145G7",
        .ProcessorSerialNumber = "",
        .ProcessorPartNumber   = "",
        .ProcessorAssetTag     = "Fill By OEM",
        .OemStrings     = { "Default string", NULL, NULL, NULL },
        .OemStringCount = 1,
        .MemoryManufacturer = "Crucial Technology",
        .MemoryPartNumber   = "CT8G4SFRA266.C8FE",
        .MemorySerialLen    = 8,
        .MemorySerialFmt    = SERIAL_FMT_HEX,
        .TpmDescription = "Intel PTT",
        .SystemSerialFmt     = SERIAL_FMT_ALPHANUM,
        .SystemSerialLen     = 12,
        .BoardSerialFmt      = SERIAL_FMT_MIXED,
        .BoardSerialLen      = 13,
        .ChassisSerialFmt    = SERIAL_FMT_ALPHANUM,
        .ChassisSerialLen    = 12,
        .AcpiOemId       = "INTEL ",
        .AcpiOemTableId  = "NUC11TN ",
        .AcpiCreatorId   = "INTL",
        .AcpiCreatorRev  = 0x20210331,
        .Nic = {
            .VendorId    = 0x8086,
            .DeviceId    = 0x15FB,
            .MacOui      = { 0x94, 0xC6, 0x91 },
            .Description = "Intel(R) Ethernet Connection (13) I219-V",
        },
        .Nvme = {
            .VendorId    = 0x15B7,
            .DeviceId    = 0x5009,
            .ModelNumber = "WDC PC SN530 SDBPNPZ-512G",
            .FirmwareRev = "21111000",
            .SerialLen   = 15,
            .SerialFmt   = SERIAL_FMT_ALPHANUM,
        },
    },
};

/* ══════════════════════════════════════════════════════════════
 * Profile Selection (Singleton Pattern)
 * 
 * Ensures the same profile is used throughout a single boot cycle.
 * Multiple calls to hwprofile_select() return the same instance.
 * ══════════════════════════════════════════════════════════════ */
static const HW_PROFILE *selected_profile = NULL;

const HW_PROFILE *hwprofile_select(void) {
    if (!selected_profile) {
        UINT32 idx = prng_range(0, NUM_HW_PROFILES - 1);
        selected_profile = &g_hw_profiles[idx];
    }
    return selected_profile;
}

/* ══════════════════════════════════════════════════════════════
 * Serial Number Generator
 * 
 * Generates realistic manufacturer-style serial numbers matching
 * the format patterns used by real hardware vendors.
 * ══════════════════════════════════════════════════════════════ */

static CHAR8 alpha_upper(void) {
    return 'A' + (CHAR8)(prng_next() % 26);
}

static CHAR8 digit_char(void) {
    return '0' + (CHAR8)(prng_next() % 10);
}

static CHAR8 hex_char(void) {
    static const char h[] = "0123456789ABCDEF";
    return h[prng_next() % 16];
}

/**
 * hwprofile_gen_serial - Generate manufacturer-style serial number
 * @buf: Output buffer (must be len+1 bytes for null terminator)
 * @len: Serial number length
 * @fmt: Format style (ALPHANUM, HEX, or MIXED)
 *
 * Generates realistic serial numbers matching real vendor patterns:
 * - ALPHANUM: Mixed letters and digits (e.g., Dell, HP style)
 * - HEX: Pure hexadecimal (e.g., memory modules)
 * - MIXED: Alpha prefix + numeric suffix (e.g., Lenovo style)
 */
void hwprofile_gen_serial(CHAR8 *buf, UINTN len, SerialFormat fmt) {
    if (len == 0) return;

    switch (fmt) {
    case SERIAL_FMT_ALPHANUM:
        {
            /* Dell/HP style: AB1234C or similar */
            UINTN alpha_count = (len <= 4) ? 1 : prng_range(2, 3);
            for (UINTN i = 0; i < len; i++) {
                buf[i] = (i < alpha_count) ? alpha_upper() : digit_char();
            }
            /* Sprinkle one more alpha character in the middle for realism */
            if (len > 4) {
                UINTN swap = prng_range(2, (UINT32)(len - 1));
                buf[swap] = alpha_upper();
            }
        }
        break;

    case SERIAL_FMT_HEX:
        /* Memory modules typically use hex serials */
        for (UINTN i = 0; i < len; i++)
            buf[i] = hex_char();
        break;

    case SERIAL_FMT_MIXED:
        {
            /* Lenovo style: ABC123456 */
            UINTN prefix = prng_range(2, 4);
            if (prefix >= len) prefix = 1;
            for (UINTN i = 0; i < len; i++) {
                if (i < prefix)
                    buf[i] = alpha_upper();
                else
                    buf[i] = digit_char();
            }
        }
        break;
    }

    buf[len] = '\0';
}