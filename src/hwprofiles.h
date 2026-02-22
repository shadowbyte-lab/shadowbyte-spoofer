#ifndef HWPROFILES_H
#define HWPROFILES_H

#include <efi.h>

/*
 * Hardware Profile System v2.0
 * 
 * Realistic hardware profile database for SMBIOS/ACPI spoofing.
 * Each profile represents a real-world system configuration with
 * matching components (BIOS, chipset, NIC, storage) that would
 * actually be found together in production hardware.
 *
 * Profile categories:
 *  - Business desktops (Dell OptiPlex, HP ProDesk, Lenovo ThinkCentre)
 *  - Workstations (Dell Precision, HP Z-Series, Lenovo ThinkStation)
 *  - Gaming desktops (ASUS ROG, MSI Gaming, Gigabyte AORUS)
 *  - Consumer laptops (Lenovo ThinkPad, Dell Latitude, HP EliteBook)
 */

typedef enum {
    SERIAL_FMT_ALPHANUM,  /* Mixed alphanumeric (e.g., "AB1234C") */
    SERIAL_FMT_HEX,       /* Pure hexadecimal (e.g., "1A2B3C4D") */
    SERIAL_FMT_MIXED,     /* Prefix alpha + numeric (e.g., "ABC123456") */
} SerialFormat;

typedef struct {
    UINT16      VendorId;
    UINT16      DeviceId;
    UINT8       MacOui[3];     /* IEEE OUI (first 3 bytes of MAC) */
    const char *Description;
} NIC_PROFILE;

typedef struct {
    UINT16      VendorId;
    UINT16      DeviceId;
    const char *ModelNumber;
    const char *FirmwareRev;
    UINTN       SerialLen;
    SerialFormat SerialFmt;
} NVME_PROFILE;

typedef struct {
    /* SMBIOS Type 0 - BIOS Information */
    const char *BiosVendor;
    const char *BiosVersion;
    const char *BiosDate;
    
    /* SMBIOS Type 1 - System Information */
    const char *SystemManufacturer;
    const char *SystemProduct;
    const char *SystemVersion;
    const char *SystemSKU;
    const char *SystemFamily;
    
    /* SMBIOS Type 2 - Baseboard Information */
    const char *BoardManufacturer;
    const char *BoardProduct;
    const char *BoardVersion;
    
    /* SMBIOS Type 3 - Chassis Information */
    const char *ChassisManufacturer;
    UINT8       ChassisType;  /* 3=Desktop, 4=Low Profile Desktop, 9=Laptop, 10=Notebook */
    const char *ChassisVersion;
    const char *ChassisAssetTag;
    
    /* SMBIOS Type 4 - Processor Information */
    const char *ProcessorManufacturer;
    const char *ProcessorVersion;
    const char *ProcessorSerialNumber;
    const char *ProcessorPartNumber;
    const char *ProcessorAssetTag;
    
    /* SMBIOS Type 11 - OEM Strings */
    const char *OemStrings[4];
    UINTN       OemStringCount;
    
    /* SMBIOS Type 17 - Memory Device */
    const char *MemoryManufacturer;
    const char *MemoryPartNumber;
    UINTN       MemorySerialLen;
    SerialFormat MemorySerialFmt;
    
    /* SMBIOS Type 43 - TPM Device */
    const char *TpmDescription;
    
    /* Serial Number Formats */
    SerialFormat SystemSerialFmt;
    UINTN        SystemSerialLen;
    SerialFormat BoardSerialFmt;
    UINTN        BoardSerialLen;
    SerialFormat ChassisSerialFmt;
    UINTN        ChassisSerialLen;
    
    /* ACPI Table Identifiers */
    const char *AcpiOemId;       /* 6 chars, space-padded */
    const char *AcpiOemTableId;  /* 8 chars, space-padded */
    const char *AcpiCreatorId;   /* 4 chars */
    UINT32      AcpiCreatorRev;
    
    /* Hardware Components */
    NIC_PROFILE  Nic;
    NVME_PROFILE Nvme;
} HW_PROFILE;

#define NUM_HW_PROFILES 15
extern const HW_PROFILE g_hw_profiles[NUM_HW_PROFILES];

/**
 * hwprofile_select - Select hardware profile for current boot
 *
 * Returns a singleton profile that persists for the entire boot cycle.
 * If called multiple times, returns the same profile.
 */
const HW_PROFILE *hwprofile_select(void);

/**
 * hwprofile_gen_serial - Generate realistic serial number
 * @buf: Output buffer (must be at least len+1 bytes)
 * @len: Desired serial length
 * @fmt: Serial format style
 *
 * Generates manufacturer-style serial numbers that match real
 * hardware patterns. Buffer must have space for null terminator.
 */
void hwprofile_gen_serial(CHAR8 *buf, UINTN len, SerialFormat fmt);

#endif