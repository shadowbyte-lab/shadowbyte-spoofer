#ifndef MY_SMBIOS_H
#define MY_SMBIOS_H

#include <efi.h>
#include <efilib.h>

/**
 * SMBIOS Spoofing Module
 * 
 * Handles modification of System Management BIOS tables for hardware
 * identity spoofing. Supports both SMBIOS 2.x (32-bit) and 3.x (64-bit)
 * entry points.
 *
 * Currently supported types:
 *  - Type 0:  BIOS Information
 *  - Type 1:  System Information  
 *  - Type 2:  Baseboard Information
 *  - Type 3:  System Enclosure/Chassis
 *  - Type 4:  Processor Information
 *  - Type 8:  Port Connector Information (NEW)
 *  - Type 10: On Board Devices Information (NEW)
 *  - Type 11: OEM Strings
 *  - Type 17: Memory Device
 *  - Type 22: Portable Battery (NEW)
 *  - Type 39: System Power Supply (NEW)
 *  - Type 43: TPM Device
 *
 * Note: gnu-efi's libsmbios.h provides basic type definitions.
 * We use NOCT_ prefix for types not in gnu-efi or where custom
 * layouts are needed.
 */

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Entry Points
 * ══════════════════════════════════════════════════════════════ */

/**
 * SMBIOS 3.x Entry Point Structure (64-bit)
 * Introduced in SMBIOS 3.0 to support >4GB table addresses
 */
typedef struct {
    UINT8   AnchorString[5];                 /* "_SM3_" */
    UINT8   EntryPointStructureChecksum;
    UINT8   EntryPointLength;                /* 0x18 */
    UINT8   MajorVersion;
    UINT8   MinorVersion;
    UINT8   DocRev;
    UINT8   EntryPointRevision;              /* 0x01 */
    UINT8   Reserved;
    UINT32  TableMaximumSize;
    UINT64  TableAddress;
} __attribute__((packed)) SMBIOS3_TABLE_HEADER;

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Type 4 - Processor Information
 * ══════════════════════════════════════════════════════════════ */

/**
 * Raw byte offsets for Type 4 structure fields
 * We use offsets instead of struct due to variable string positions
 */
#define SMBIOS_T4_OFF_SOCKET_STR     0x04    /* Socket designation string index */
#define SMBIOS_T4_OFF_MANUFACTURER   0x07    /* Processor manufacturer string index */
#define SMBIOS_T4_OFF_PROCESSOR_ID   0x08    /* CPUID signature (8 bytes) */
#define SMBIOS_T4_OFF_VERSION        0x10    /* Processor version string index */
#define SMBIOS_T4_OFF_SERIAL         0x20    /* Serial number string index */
#define SMBIOS_T4_OFF_ASSET_TAG      0x21    /* Asset tag string index */
#define SMBIOS_T4_OFF_PART_NUMBER    0x22    /* Part number string index */
#define SMBIOS_T4_MIN_LENGTH         0x23    /* Minimum structure length */

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Type 8 - Port Connector Information
 * ══════════════════════════════════════════════════════════════ */

/**
 * Describes physical ports and connectors on the system
 * Examples: USB ports, video ports, serial ports, power jacks
 */
typedef struct {
    SMBIOS_HEADER Hdr;                       /* Type 8 */
    UINT8  InternalReferenceDesignator;      /* String index */
    UINT8  InternalConnectorType;            /* Connector type enum */
    UINT8  ExternalReferenceDesignator;      /* String index */
    UINT8  ExternalConnectorType;            /* Connector type enum */
    UINT8  PortType;                         /* Port type enum */
} __attribute__((packed)) NOCT_SMBIOS_TYPE8;

/* Port connector type enums (partial list) */
#define CONNECTOR_TYPE_NONE                  0x00
#define CONNECTOR_TYPE_USB                   0x12
#define CONNECTOR_TYPE_RJ45                  0x0B
#define CONNECTOR_TYPE_HDMI                  0x1E
#define CONNECTOR_TYPE_MINI_JACK             0x1F

/* Port type enums (partial list) */
#define PORT_TYPE_NONE                       0x00
#define PORT_TYPE_USB                        0x10
#define PORT_TYPE_NETWORK_PORT               0x11
#define PORT_TYPE_VIDEO_PORT                 0x14
#define PORT_TYPE_AUDIO_PORT                 0x1D

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Type 10 - On Board Devices Information
 * ══════════════════════════════════════════════════════════════ */

/**
 * Describes devices integrated into the motherboard
 * Examples: onboard video, ethernet, sound, SATA controllers
 *
 * Note: This is the legacy format. Modern systems use Type 41 instead,
 * but we keep Type 10 for compatibility with older BIOSes.
 */
typedef struct {
    UINT8  Type;                             /* Bit 7=status, bits 6-0=device type */
    UINT8  DescriptionString;                /* String index */
} __attribute__((packed)) ONBOARD_DEVICE_INFO;

typedef struct {
    SMBIOS_HEADER Hdr;                       /* Type 10 */
    /* Variable number of ONBOARD_DEVICE_INFO follows */
} __attribute__((packed)) NOCT_SMBIOS_TYPE10;

/* Device type enums (bits 6-0 of Type field) */
#define ONBOARD_DEVICE_TYPE_OTHER            0x01
#define ONBOARD_DEVICE_TYPE_VIDEO            0x03
#define ONBOARD_DEVICE_TYPE_ETHERNET         0x05
#define ONBOARD_DEVICE_TYPE_SOUND            0x07

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Type 11 - OEM Strings
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    SMBIOS_HEADER Hdr;                       /* Type 11 */
    UINT8  Count;                            /* Number of strings */
} __attribute__((packed)) NOCT_SMBIOS_TYPE11;

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Type 17 - Memory Device
 * ══════════════════════════════════════════════════════════════ */

/**
 * Raw byte offsets for Type 17 structure fields
 */
#define SMBIOS_T17_OFF_SPEED         0x15    /* Memory speed (UINT16, MT/s) */
#define SMBIOS_T17_OFF_MANUFACTURER  0x17    /* Manufacturer string index */
#define SMBIOS_T17_OFF_SERIAL        0x18    /* Serial number string index */
#define SMBIOS_T17_OFF_ASSET_TAG     0x19    /* Asset tag string index */
#define SMBIOS_T17_OFF_PART_NUMBER   0x1A    /* Part number string index */
#define SMBIOS_T17_MIN_LENGTH        0x1B    /* Minimum structure length */

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Type 22 - Portable Battery
 * ══════════════════════════════════════════════════════════════ */

/**
 * Describes portable battery for laptops
 * Only present in notebook/laptop systems
 */
typedef struct {
    SMBIOS_HEADER Hdr;                       /* Type 22 */
    UINT8  Location;                         /* String index */
    UINT8  Manufacturer;                     /* String index */
    UINT8  ManufactureDate;                  /* String index */
    UINT8  SerialNumber;                     /* String index */
    UINT8  DeviceName;                       /* String index */
    UINT8  DeviceChemistry;                  /* Battery chemistry enum */
    UINT16 DesignCapacity;                   /* mWh */
    UINT16 DesignVoltage;                    /* mV */
    UINT8  SBDSVersionNumber;                /* String index */
    UINT8  MaximumErrorInBatteryData;        /* Percentage */
    UINT16 SBDSSerialNumber;
    UINT16 SBDSManufactureDate;
    UINT8  SBDSDeviceChemistry;              /* String index */
    UINT8  DesignCapacityMultiplier;
    UINT32 OEMSpecific;
} __attribute__((packed)) NOCT_SMBIOS_TYPE22;

/* Battery chemistry enums */
#define BATTERY_CHEMISTRY_LION       0x06    /* Lithium-ion */
#define BATTERY_CHEMISTRY_LIPOLY     0x07    /* Lithium-polymer */

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Type 39 - System Power Supply
 * ══════════════════════════════════════════════════════════════ */

/**
 * Describes system power supply unit
 * Present in desktop systems and workstations
 */
typedef struct {
    SMBIOS_HEADER Hdr;                       /* Type 39 */
    UINT8  PowerUnitGroup;
    UINT8  Location;                         /* String index */
    UINT8  DeviceName;                       /* String index */
    UINT8  Manufacturer;                     /* String index */
    UINT8  SerialNumber;                     /* String index */
    UINT8  AssetTagNumber;                   /* String index */
    UINT8  ModelPartNumber;                  /* String index */
    UINT8  RevisionLevel;                    /* String index */
    UINT16 MaxPowerCapacity;                 /* Watts */
    UINT16 PowerSupplyCharacteristics;       /* Bit field */
    UINT16 InputVoltageProbeHandle;
    UINT16 CoolingDeviceHandle;
    UINT16 InputCurrentProbeHandle;
} __attribute__((packed)) NOCT_SMBIOS_TYPE39;

/**
 * SMBIOS Type 41: Onboard Devices Extended Information
 * 
 * Modern replacement for Type 10 with additional details.
 * Contains information about integrated devices like network
 * controllers, video adapters, sound cards, etc.
 *
 * Structure:
 *  - Reference Designation (string index)
 *  - Device Type (video/ethernet/sound/etc)
 *  - Device Type Instance (1st, 2nd device of same type)
 *  - Segment Group Number (PCI segment)
 *  - Bus Number (PCI bus)
 *  - Device/Function Number (PCI dev/func)
 */
typedef struct {
    SMBIOS_HEADER Header;           /* 0x00: Standard header (type 41) */
    UINT8  ReferenceDesignation;    /* 0x04: String index */
    UINT8  DeviceType;              /* 0x05: Device type (see below) */
    UINT8  DeviceTypeInstance;      /* 0x06: Instance number */
    UINT16 SegmentGroupNumber;      /* 0x07: PCI segment */
    UINT8  BusNumber;               /* 0x09: PCI bus */
    UINT8  DevFuncNumber;           /* 0x0A: Device[7:3] + Function[2:0] */
} NOCT_SMBIOS_TYPE41;

/* Type 41 Device Types */
#define TYPE41_DEV_OTHER            0x01
#define TYPE41_DEV_UNKNOWN          0x02
#define TYPE41_DEV_VIDEO            0x03
#define TYPE41_DEV_SCSI             0x04
#define TYPE41_DEV_ETHERNET         0x05
#define TYPE41_DEV_TOKEN_RING       0x06
#define TYPE41_DEV_SOUND            0x07
#define TYPE41_DEV_PATA             0x08
#define TYPE41_DEV_SATA             0x09
#define TYPE41_DEV_SAS              0x0A

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Type 43 - TPM Device
 * ══════════════════════════════════════════════════════════════ */

#define SMBIOS_T43_OFF_DESCRIPTION   0x0A    /* Description string index */
#define SMBIOS_T43_MIN_LENGTH        0x0B

/* ══════════════════════════════════════════════════════════════
 * Public API
 * ══════════════════════════════════════════════════════════════ */

/**
 * collect_smbios - Dump current SMBIOS tables for inspection
 * @SystemTable: EFI System Table pointer
 *
 * Debug function that prints current SMBIOS contents.
 * Useful for understanding hardware configuration.
 */
void collect_smbios(EFI_SYSTEM_TABLE *SystemTable);

/**
 * spoof_smbios - Apply hardware profile to SMBIOS tables
 * @SystemTable: EFI System Table pointer
 *
 * Main spoofing function. Clones SMBIOS tables, modifies them
 * according to selected hardware profile, and hooks them into
 * the system configuration table.
 *
 * Modifies both 2.x and 3.x entry points if present.
 */
void spoof_smbios(EFI_SYSTEM_TABLE *SystemTable);

#endif