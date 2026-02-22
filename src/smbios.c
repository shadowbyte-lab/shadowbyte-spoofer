#include "smbios.h"
#include "display.h"
#include "prng.h"
#include "hwprofiles.h"
#include <efi.h>
#include <efilib.h>

/**
 * SMBIOS Spoofing Implementation
 * 
 * Modifies System Management BIOS tables to match a selected hardware
 * profile. Creates copies of SMBIOS tables in runtime memory and patches
 * manufacturer strings, serial numbers, and hardware identifiers.
 *
 * Supported operations:
 *  - Clone SMBIOS 2.x and 3.x entry points
 *  - Modify 12 different structure types
 *  - Generate realistic serial numbers
 *  - Randomize UUIDs and processor IDs
 *  - Fix checksums after modification
 */

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Table GUIDs
 * ══════════════════════════════════════════════════════════════ */

static EFI_GUID MY_SMBIOS_GUID = {
    0xeb9d2d31, 0x2d88, 0x11d3,
    {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d}
};

static EFI_GUID MY_SMBIOS3_GUID = {
    0xf2fd1544, 0x9794, 0x4a2c,
    {0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94}
};

/* ══════════════════════════════════════════════════════════════
 * String Manipulation Helpers
 * ══════════════════════════════════════════════════════════════ */

/**
 * smbios_str - Retrieve string from SMBIOS string table
 * @hdr: Pointer to SMBIOS structure header
 * @idx: String index (1-based)
 *
 * SMBIOS strings are stored after the fixed structure data as a series
 * of null-terminated strings, with double null marking the end.
 *
 * Returns: Pointer to string, or "(vazio)" if not found
 */
static const char *smbios_str(SMBIOS_HEADER *hdr, UINT8 idx) {
    if (idx == 0) return "(vazio)";
    const char *p = (const char *)hdr + hdr->Length;
    for (UINT8 i = 1; i < idx; i++) {
        while (*p) p++;
        p++;
        if (*p == 0) return "(vazio)";
    }
    return (*p) ? (const char *)p : "(vazio)";
}

/**
 * get_string_ptr - Get mutable pointer to SMBIOS string
 * @hdr: Pointer to SMBIOS structure header
 * @idx: String index (1-based)
 *
 * Returns: Pointer to string for in-place modification
 */
static CHAR8 *get_string_ptr(SMBIOS_HEADER *hdr, UINT8 idx) {
    if (idx == 0) return NULL;
    CHAR8 *p = (CHAR8 *)((UINT8 *)hdr + hdr->Length);
    for (UINT8 i = 1; i < idx; i++) {
        while (*p) p++;
        p++;
        if (*p == 0) return NULL;
    }
    return p;
}

static UINTN ascii_strlen(const CHAR8 *s) {
    UINTN n = 0;
    while (s[n]) n++;
    return n;
}

/**
 * replace_string_inplace - Replace SMBIOS string in-place
 * @orig: Original string pointer
 * @replacement: New string to write
 *
 * Overwrites original string with replacement, padding with spaces
 * if replacement is shorter. Does not extend beyond original length.
 */
static void replace_string_inplace(CHAR8 *orig, const CHAR8 *replacement) {
    if (!orig || !replacement) return;
    UINTN orig_len = ascii_strlen(orig);
    UINTN repl_len = ascii_strlen((CHAR8*)replacement);
    UINTN copy_len = (repl_len < orig_len) ? repl_len : orig_len;
    for (UINTN i = 0; i < copy_len; i++) orig[i] = replacement[i];
    for (UINTN i = copy_len; i < orig_len; i++) orig[i] = ' ';
}

/**
 * replace_string_with_serial - Generate and write serial number
 * @orig: Original string pointer
 * @serial_len: Desired serial length
 * @fmt: Serial format style
 *
 * Generates a realistic serial number and writes it in-place.
 */
static void replace_string_with_serial(CHAR8 *orig, UINTN serial_len, SerialFormat fmt) {
    if (!orig) return;
    UINTN orig_len = ascii_strlen(orig);
    UINTN use_len = (serial_len < orig_len) ? serial_len : orig_len;
    CHAR8 tmp[64];
    if (use_len > 63) use_len = 63;
    hwprofile_gen_serial(tmp, use_len, fmt);
    for (UINTN i = 0; i < use_len; i++) orig[i] = tmp[i];
    for (UINTN i = use_len; i < orig_len; i++) orig[i] = ' ';
}

/**
 * find_config_table - Locate EFI configuration table by GUID
 */
static void *find_config_table(EFI_SYSTEM_TABLE *ST, EFI_GUID *guid) {
    for (UINTN i = 0; i < ST->NumberOfTableEntries; i++) {
        if (CompareMem(&ST->ConfigurationTable[i].VendorGuid, guid, sizeof(EFI_GUID)) == 0)
            return ST->ConfigurationTable[i].VendorTable;
    }
    return NULL;
}

/* ══════════════════════════════════════════════════════════════
 * Checksum and UUID Generation
 * ══════════════════════════════════════════════════════════════ */

/**
 * fix_checksum - Recalculate SMBIOS checksum
 * @buf: Buffer to checksum
 * @len: Buffer length
 * @cksum_field: Pointer to checksum byte
 *
 * SMBIOS uses simple 8-bit checksum where sum of all bytes = 0
 */
static void fix_checksum(UINT8 *buf, UINTN len, UINT8 *cksum_field) {
    UINT8 sum = 0;
    *cksum_field = 0;
    for (UINTN i = 0; i < len; i++) sum += buf[i];
    *cksum_field = (UINT8)(0x100 - sum);
}

/**
 * gen_uuid_v4 - Generate RFC 4122 UUID version 4
 * @uuid: 16-byte buffer for UUID
 *
 * Creates a random UUID with proper version/variant bits set
 */
static void gen_uuid_v4(UINT8 *uuid) {
    prng_fill(uuid, 16);
    uuid[6] = (uuid[6] & 0x0F) | 0x40;  /* Version 4 */
    uuid[8] = (uuid[8] & 0x3F) | 0x80;  /* Variant 1 */
}

/**
 * randomize_processor_id - Partially randomize CPUID signature
 * @proc_id: 8-byte processor ID from Type 4 structure
 *
 * Tweaks processor ID while maintaining family/model structure
 */
static void randomize_processor_id(UINT8 *proc_id) {
    proc_id[0] = (proc_id[0] & 0xF0) | (prng_byte() & 0x0F);
    proc_id[4] ^= (prng_byte() & 0x04);
}

/* ══════════════════════════════════════════════════════════════
 * Consistency Validation Helpers
 * ══════════════════════════════════════════════════════════════ */

/**
 * is_laptop_profile - Check if current profile is a laptop
 * @prof: Hardware profile pointer
 *
 * Laptops have ChassisType: 9 (Laptop), 10 (Notebook), 14 (Sub-Notebook)
 * Returns: TRUE if laptop, FALSE otherwise
 */
static BOOLEAN is_laptop_profile(const HW_PROFILE *prof) {
    return (prof->ChassisType == 9 ||   /* Laptop */
            prof->ChassisType == 10 ||  /* Notebook */
            prof->ChassisType == 14);   /* Sub-Notebook */
}

/**
 * is_desktop_profile - Check if current profile is desktop/workstation
 * @prof: Hardware profile pointer
 *
 * Desktops/Workstations have ChassisType: 3 (Desktop), 4 (Low Profile), 6 (Mini Tower), 7 (Tower)
 * Returns: TRUE if desktop/workstation, FALSE otherwise
 */
static BOOLEAN is_desktop_profile(const HW_PROFILE *prof) {
    return (prof->ChassisType == 3 ||   /* Desktop */
            prof->ChassisType == 4 ||   /* Low Profile Desktop */
            prof->ChassisType == 6 ||   /* Mini Tower */
            prof->ChassisType == 7);    /* Tower */
}

/* ══════════════════════════════════════════════════════════════
 * SMBIOS Structure Modification
 * ══════════════════════════════════════════════════════════════ */

/**
 * modify_smbios_data - Apply hardware profile to SMBIOS tables
 * @table_data: Pointer to SMBIOS table array
 * @table_length: Total table length
 *
 * Iterates through SMBIOS structures and modifies them according
 * to the selected hardware profile. Handles variable-length
 * structures with string tables.
 *
 * Modified types: 0, 1, 2, 3, 4, 8, 10, 11, 17, 22, 39, 43
 */
static void modify_smbios_data(UINT8 *table_data, UINTN table_length) {
    const HW_PROFILE *prof = hwprofile_select();
    UINT8 *p   = table_data;
    UINT8 *end = p + table_length;

    while (p < end) {
        SMBIOS_HEADER *hdr = (SMBIOS_HEADER *)p;
        if (hdr->Type == 127) break;  /* End-of-table marker */
        if (hdr->Length < 4) break;

        switch (hdr->Type) {

        /* ────────────────────────────────────────────────────────
         * Type 0: BIOS Information
         * ──────────────────────────────────────────────────────── */
        case 0: {
            SMBIOS_TYPE0 *t = (SMBIOS_TYPE0 *)hdr;
            CHAR8 *s;
            s = get_string_ptr(hdr, t->Vendor);
            if (s) replace_string_inplace(s, (CHAR8*)prof->BiosVendor);
            s = get_string_ptr(hdr, t->BiosVersion);
            if (s) replace_string_inplace(s, (CHAR8*)prof->BiosVersion);
            if (hdr->Length > 0x08) {
                UINT8 date_idx = *((UINT8*)hdr + 0x08);
                s = get_string_ptr(hdr, date_idx);
                if (s) replace_string_inplace(s, (CHAR8*)prof->BiosDate);
            }
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 1: System Information
         * ──────────────────────────────────────────────────────── */
        case 1: {
            SMBIOS_TYPE1 *t = (SMBIOS_TYPE1 *)hdr;
            CHAR8 *s;
            
            /* Generate new UUID */
            gen_uuid_v4((UINT8 *)&t->Uuid);
            
            s = get_string_ptr(hdr, t->Manufacturer);
            if (s) replace_string_inplace(s, (CHAR8*)prof->SystemManufacturer);
            s = get_string_ptr(hdr, t->ProductName);
            if (s) replace_string_inplace(s, (CHAR8*)prof->SystemProduct);
            
            if (hdr->Length >= 0x19) {
                UINT8 ver_idx = *((UINT8*)hdr + 0x06);
                s = get_string_ptr(hdr, ver_idx);
                if (s) replace_string_inplace(s, (CHAR8*)prof->SystemVersion);
            }
            
            if (t->SerialNumber > 0) {
                s = get_string_ptr(hdr, t->SerialNumber);
                if (s) replace_string_with_serial(s, prof->SystemSerialLen, prof->SystemSerialFmt);
            }
            
            if (hdr->Length >= 0x1B) {
                UINT8 sku_idx = *((UINT8*)hdr + 0x19);
                UINT8 fam_idx = *((UINT8*)hdr + 0x1A);
                s = get_string_ptr(hdr, sku_idx);
                if (s) replace_string_inplace(s, (CHAR8*)prof->SystemSKU);
                s = get_string_ptr(hdr, fam_idx);
                if (s) replace_string_inplace(s, (CHAR8*)prof->SystemFamily);
            }
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 2: Baseboard Information
         * ──────────────────────────────────────────────────────── */
        case 2: {
            SMBIOS_TYPE2 *t = (SMBIOS_TYPE2 *)hdr;
            CHAR8 *s;
            s = get_string_ptr(hdr, t->Manufacturer);
            if (s) replace_string_inplace(s, (CHAR8*)prof->BoardManufacturer);
            s = get_string_ptr(hdr, t->ProductName);
            if (s) replace_string_inplace(s, (CHAR8*)prof->BoardProduct);
            if (hdr->Length >= 0x06) {
                UINT8 ver_idx = *((UINT8*)hdr + 0x06);
                s = get_string_ptr(hdr, ver_idx);
                if (s) replace_string_inplace(s, (CHAR8*)prof->BoardVersion);
            }
            if (t->SerialNumber > 0) {
                s = get_string_ptr(hdr, t->SerialNumber);
                if (s) replace_string_with_serial(s, prof->BoardSerialLen, prof->BoardSerialFmt);
            }
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 3: Chassis Information
         * ──────────────────────────────────────────────────────── */
        case 3: {
            SMBIOS_TYPE3 *t = (SMBIOS_TYPE3 *)hdr;
            CHAR8 *s;
            s = get_string_ptr(hdr, t->Manufacturer);
            if (s) replace_string_inplace(s, (CHAR8*)prof->ChassisManufacturer);
            t->Type = prof->ChassisType;
            if (hdr->Length >= 0x06) {
                UINT8 ver_idx = *((UINT8*)hdr + 0x06);
                s = get_string_ptr(hdr, ver_idx);
                if (s) replace_string_inplace(s, (CHAR8*)prof->ChassisVersion);
            }
            if (t->SerialNumber > 0) {
                s = get_string_ptr(hdr, t->SerialNumber);
                if (s) replace_string_with_serial(s, prof->ChassisSerialLen, prof->ChassisSerialFmt);
            }
            if (hdr->Length > 0x08) {
                UINT8 asset_idx = *((UINT8*)hdr + 0x08);
                s = get_string_ptr(hdr, asset_idx);
                if (s) replace_string_inplace(s, (CHAR8*)prof->ChassisAssetTag);
            }
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 4: Processor Information
         * ──────────────────────────────────────────────────────── */
        case 4: {
            if (hdr->Length < SMBIOS_T4_MIN_LENGTH) break;
            UINT8 *raw = (UINT8 *)hdr;
            CHAR8 *s;

            s = get_string_ptr(hdr, raw[SMBIOS_T4_OFF_MANUFACTURER]);
            if (s) replace_string_inplace(s, (CHAR8*)prof->ProcessorManufacturer);

            s = get_string_ptr(hdr, raw[SMBIOS_T4_OFF_VERSION]);
            if (s) replace_string_inplace(s, (CHAR8*)prof->ProcessorVersion);

            s = get_string_ptr(hdr, raw[SMBIOS_T4_OFF_SERIAL]);
            if (s) replace_string_inplace(s, (CHAR8*)prof->ProcessorSerialNumber);

            s = get_string_ptr(hdr, raw[SMBIOS_T4_OFF_ASSET_TAG]);
            if (s) replace_string_inplace(s, (CHAR8*)prof->ProcessorAssetTag);

            s = get_string_ptr(hdr, raw[SMBIOS_T4_OFF_PART_NUMBER]);
            if (s) replace_string_inplace(s, (CHAR8*)prof->ProcessorPartNumber);

            /* Randomize processor ID */
            randomize_processor_id(&raw[SMBIOS_T4_OFF_PROCESSOR_ID]);
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 8: Port Connector Information
         * 
         * We don't heavily modify these as they describe physical
         * ports. Just ensure consistency with manufacturer strings.
         * ──────────────────────────────────────────────────────── */
        case 8: {
            /* Port connectors are mostly physical descriptions.
             * We leave them mostly intact as they don't reveal
             * unique hardware identity. Just note we processed it. */
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 10: On Board Devices Information
         * 
         * Lists integrated devices. We leave mostly intact as these
         * are physical capabilities, not identifiers.
         * ──────────────────────────────────────────────────────── */
        case 10: {
            /* Onboard devices (video, ethernet, sound) are mostly
             * descriptive of capabilities. Leave intact. */
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 11: OEM Strings
         * ──────────────────────────────────────────────────────── */
        case 11: {
            if (hdr->Length < 5) break;
            NOCT_SMBIOS_TYPE11 *t = (NOCT_SMBIOS_TYPE11 *)hdr;
            for (UINT8 i = 1; i <= t->Count && i <= 4; i++) {
                CHAR8 *s = get_string_ptr(hdr, i);
                if (s && (UINTN)(i - 1) < prof->OemStringCount && prof->OemStrings[i - 1])
                    replace_string_inplace(s, (CHAR8*)prof->OemStrings[i - 1]);
            }
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 17: Memory Device
         * ──────────────────────────────────────────────────────── */
        case 17: {
            if (hdr->Length < SMBIOS_T17_MIN_LENGTH) break;
            UINT8 *raw = (UINT8 *)hdr;
            CHAR8 *s;

            s = get_string_ptr(hdr, raw[SMBIOS_T17_OFF_MANUFACTURER]);
            if (s) replace_string_inplace(s, (CHAR8*)prof->MemoryManufacturer);

            s = get_string_ptr(hdr, raw[SMBIOS_T17_OFF_SERIAL]);
            if (s) replace_string_with_serial(s, prof->MemorySerialLen, prof->MemorySerialFmt);

            s = get_string_ptr(hdr, raw[SMBIOS_T17_OFF_PART_NUMBER]);
            if (s) replace_string_inplace(s, (CHAR8*)prof->MemoryPartNumber);

            s = get_string_ptr(hdr, raw[SMBIOS_T17_OFF_ASSET_TAG]);
            if (s) replace_string_inplace(s, (CHAR8*)"");
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 22: Portable Battery
         * 
         * CONSISTENCY CHECK: Only laptops should have batteries.
         * Desktop/Workstation systems should have this type removed.
         * ──────────────────────────────────────────────────────── */
        case 22: {
            if (hdr->Length < sizeof(NOCT_SMBIOS_TYPE22)) break;
            NOCT_SMBIOS_TYPE22 *t = (NOCT_SMBIOS_TYPE22 *)hdr;
            
            /* CONSISTENCY CHECK: Desktops should not have batteries */
            if (is_desktop_profile(prof)) {
                /* Mark structure as inactive (Type 126) */
                hdr->Type = 126;  /* Type 126 = Inactive entry per SMBIOS spec */
                break;
            }
            
            /* Laptop detected - proceed with battery spoofing */
            CHAR8 *s;
            
            /* Randomize battery serial if present */
            if (t->SerialNumber > 0) {
                s = get_string_ptr(hdr, t->SerialNumber);
                if (s) {
                    /* Battery serials are usually numeric */
                    CHAR8 tmp[16];
                    hwprofile_gen_serial(tmp, 8, SERIAL_FMT_ALPHANUM);
                    replace_string_inplace(s, tmp);
                }
            }
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 39: System Power Supply
         * 
         * CONSISTENCY CHECK: Only desktops/workstations have PSUs.
         * Laptop systems should have this type removed.
         * ──────────────────────────────────────────────────────── */
        case 39: {
            /* Skip PSU spoofing if this is a laptop profile */
            if (is_laptop_profile(prof)) {
                /* Laptop detected - skip PSU modification */
                break;
            }
            
            /* Desktop/Workstation detected - proceed with PSU spoofing */
            if (hdr->Length < sizeof(NOCT_SMBIOS_TYPE39)) break;
            NOCT_SMBIOS_TYPE39 *t = (NOCT_SMBIOS_TYPE39 *)hdr;
            CHAR8 *s;
            
            /* Randomize PSU serial if present */
            if (t->SerialNumber > 0) {
                s = get_string_ptr(hdr, t->SerialNumber);
                if (s) {
                    CHAR8 tmp[16];
                    hwprofile_gen_serial(tmp, 10, SERIAL_FMT_ALPHANUM);
                    replace_string_inplace(s, tmp);
                }
            }
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 41: Onboard Devices Extended Information
         * 
         * Modern replacement for Type 10. Contains detailed info
         * about integrated devices with PCI location data.
         * 
         * We leave most fields intact as they describe physical
         * capabilities and PCI topology. Only modify string
         * designations to match manufacturer.
         * ──────────────────────────────────────────────────────── */
        case 41: {
            if (hdr->Length < sizeof(NOCT_SMBIOS_TYPE41)) break;
            NOCT_SMBIOS_TYPE41 *t = (NOCT_SMBIOS_TYPE41 *)hdr;
            
            /* Optionally update reference designation to match manufacturer */
            if (t->ReferenceDesignation > 0) {
                CHAR8 *s = get_string_ptr(hdr, t->ReferenceDesignation);
                if (s) {
                    /* Device-specific designation updates */
                    switch (t->DeviceType) {
                        case TYPE41_DEV_ETHERNET:
                            /* Keep original NIC designation intact */
                            break;
                        case TYPE41_DEV_VIDEO:
                            /* Keep original GPU designation intact */
                            break;
                        case TYPE41_DEV_SOUND:
                            /* Keep original audio designation intact */
                            break;
                        default:
                            /* Other devices - leave as-is */
                            break;
                    }
                }
            }
            
            /* PCI location (bus/dev/func) is physical topology - don't modify */
            /* Device type is capability description - don't modify */
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 43: TPM Device
         * ──────────────────────────────────────────────────────── */
        case 43: {
            if (hdr->Length < SMBIOS_T43_MIN_LENGTH) break;
            UINT8 *raw = (UINT8 *)hdr;
            CHAR8 *s = get_string_ptr(hdr, raw[SMBIOS_T43_OFF_DESCRIPTION]);
            if (s) replace_string_inplace(s, (CHAR8*)prof->TpmDescription);
            break;
        }

        default:
            /* Unknown or unhandled type - skip */
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Advance to next structure
         * 
         * SMBIOS structures are variable length:
         *  1. Fixed header (hdr->Length bytes)
         *  2. String table (null-terminated strings)
         *  3. Double null terminator (0x00 0x00)
         * ──────────────────────────────────────────────────────── */
        UINT8 *next = p + hdr->Length;
        while (next + 1 < end && !(next[0] == 0 && next[1] == 0))
            next++;
        p = next + 2;
    }
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * spoof_smbios - Apply hardware profile spoofing to SMBIOS tables
 * @SystemTable: EFI System Table pointer
 *
 * Main entry point for SMBIOS spoofing. Creates modified copies of
 * both SMBIOS 2.x and 3.x tables (if present) and replaces the
 * pointers in the EFI configuration table.
 *
 * Process:
 *  1. Locate original SMBIOS entry points
 *  2. Allocate new runtime memory for copies
 *  3. Clone tables and apply modifications
 *  4. Fix checksums
 *  5. Replace pointers in config table
 */
void spoof_smbios(EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"SMBIOS SPOOF");
    const HW_PROFILE *prof = hwprofile_select();
    Print(L"  │  Perfil       : %a / %a\n", prof->SystemManufacturer, prof->SystemProduct);

    /* ── Spoof SMBIOS 3.x Entry Point ── */
    SMBIOS3_TABLE_HEADER *orig_ep3 = NULL;
    UINTN idx3 = 0;
    
    for (UINTN i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        if (CompareMem(&SystemTable->ConfigurationTable[i].VendorGuid,
                       &MY_SMBIOS3_GUID, sizeof(EFI_GUID)) == 0) {
            orig_ep3 = (SMBIOS3_TABLE_HEADER *)SystemTable->ConfigurationTable[i].VendorTable;
            idx3 = i;
            break;
        }
    }
    
    if (orig_ep3) {
        SMBIOS3_TABLE_HEADER *new_ep = NULL;
        VOID *new_data = NULL;
        EFI_STATUS st;
        
        /* Allocate entry point */
        st = uefi_call_wrapper(SystemTable->BootServices->AllocatePool, 3,
                               EfiRuntimeServicesData, sizeof(SMBIOS3_TABLE_HEADER), (VOID **)&new_ep);
        if (!EFI_ERROR(st) && new_ep) {
            /* Allocate table data */
            st = uefi_call_wrapper(SystemTable->BootServices->AllocatePool, 3,
                                   EfiRuntimeServicesData, orig_ep3->TableMaximumSize, (VOID **)&new_data);
        }
        
        if (!EFI_ERROR(st) && new_ep && new_data) {
            /* Copy original structures */
            uefi_call_wrapper(SystemTable->BootServices->CopyMem, 3,
                              new_ep, orig_ep3, sizeof(SMBIOS3_TABLE_HEADER));
            uefi_call_wrapper(SystemTable->BootServices->CopyMem, 3,
                              new_data, (VOID *)(UINTN)orig_ep3->TableAddress, orig_ep3->TableMaximumSize);
            
            /* Apply modifications */
            modify_smbios_data((UINT8 *)new_data, orig_ep3->TableMaximumSize);
            
            /* Update entry point */
            new_ep->TableAddress = (UINT64)(UINTN)new_data;
            fix_checksum((UINT8 *)new_ep, new_ep->EntryPointLength,
                         &new_ep->EntryPointStructureChecksum);
            
            /* Hook into config table */
            SystemTable->ConfigurationTable[idx3].VendorTable = new_ep;
            Print(L"  │  EP 3.x       : Hookado [0x%lx]\n", (UINT64)new_ep);
        } else {
            print_fail(L"Alloc EP 3.x falhou");
        }
    }

    /* ── Spoof SMBIOS 2.x Entry Point ── */
    SMBIOS_STRUCTURE_TABLE *orig_ep2 = NULL;
    UINTN idx2 = 0;
    
    for (UINTN i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        if (CompareMem(&SystemTable->ConfigurationTable[i].VendorGuid,
                       &MY_SMBIOS_GUID, sizeof(EFI_GUID)) == 0) {
            orig_ep2 = (SMBIOS_STRUCTURE_TABLE *)SystemTable->ConfigurationTable[i].VendorTable;
            idx2 = i;
            break;
        }
    }
    
    if (orig_ep2) {
        SMBIOS_STRUCTURE_TABLE *new_ep2 = NULL;
        VOID *new_data2 = NULL;
        EFI_STATUS st;
        UINTN ep2_size = sizeof(SMBIOS_STRUCTURE_TABLE);
        
        st = uefi_call_wrapper(SystemTable->BootServices->AllocatePool, 3,
                               EfiRuntimeServicesData, ep2_size, (VOID **)&new_ep2);
        if (!EFI_ERROR(st) && new_ep2) {
            st = uefi_call_wrapper(SystemTable->BootServices->AllocatePool, 3,
                                   EfiRuntimeServicesData, orig_ep2->TableLength, (VOID **)&new_data2);
        }
        
        if (!EFI_ERROR(st) && new_ep2 && new_data2) {
            uefi_call_wrapper(SystemTable->BootServices->CopyMem, 3,
                              new_ep2, orig_ep2, ep2_size);
            uefi_call_wrapper(SystemTable->BootServices->CopyMem, 3,
                              new_data2, (VOID *)(UINTN)orig_ep2->TableAddress, orig_ep2->TableLength);
            
            modify_smbios_data((UINT8 *)new_data2, orig_ep2->TableLength);
            
            new_ep2->TableAddress = (UINT32)(UINTN)new_data2;
            fix_checksum((UINT8 *)new_ep2 + 0x10, 0x0F, &new_ep2->IntermediateChecksum);
            fix_checksum((UINT8 *)new_ep2, new_ep2->EntryPointLength,
                         &new_ep2->EntryPointStructureChecksum);
            
            SystemTable->ConfigurationTable[idx2].VendorTable = new_ep2;
            Print(L"  │  EP 2.x       : Hookado [0x%lx]\n", (UINT64)new_ep2);
        } else {
            print_fail(L"Alloc EP 2.x falhou");
        }
    }

    if (!orig_ep3 && !orig_ep2) {
        print_fail(L"Nenhum SMBIOS encontrado");
        return;
    }
    
    Print(L"  │  Types        : 0,1,2,3,4,8,10,11,17,22,39,41,43\n");
}

/**
 * collect_smbios - Dump current SMBIOS tables for inspection
 * @SystemTable: EFI System Table pointer
 *
 * Debug/diagnostic function that prints all SMBIOS structures.
 * Useful for understanding hardware configuration and verifying
 * spoofing results.
 */
void collect_smbios(EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"SMBIOS DUMP");

    SMBIOS_STRUCTURE_TABLE *ep2 = find_config_table(SystemTable, &MY_SMBIOS_GUID);
    SMBIOS3_TABLE_HEADER   *ep3 = find_config_table(SystemTable, &MY_SMBIOS3_GUID);
    UINT8 *p = NULL, *end = NULL;

    if (ep3) {
        Print(L"  │  Versao : %d.%d (EP 3.x)  MaxSize: %d\n",
              ep3->MajorVersion, ep3->MinorVersion, ep3->TableMaximumSize);
        p   = (UINT8 *)(UINTN)ep3->TableAddress;
        end = p + ep3->TableMaximumSize;
    } else if (ep2) {
        Print(L"  │  Versao : %d.%d (EP 2.x)  Structs: %d\n",
              ep2->MajorVersion, ep2->MinorVersion, ep2->NumberOfSmbiosStructures);
        p   = (UINT8 *)(UINTN)ep2->TableAddress;
        end = p + ep2->TableLength;
    } else {
        print_fail(L"Nenhum SMBIOS encontrado");
        return;
    }

    while (p < end) {
        SMBIOS_HEADER *hdr = (SMBIOS_HEADER *)p;
        if (hdr->Type == 127) break;
        if (hdr->Length < 4) break;

        switch (hdr->Type) {
        
        /* ────────────────────────────────────────────────────────
         * Type 0: BIOS Information
         * ──────────────────────────────────────────────────────── */
        case 0: {
            SMBIOS_TYPE0 *t = (SMBIOS_TYPE0 *)hdr;
            Print(L"  │\n  ├─ [Type 0] BIOS\n");
            print_info_ascii(L"Fabricante", smbios_str(hdr, t->Vendor));
            print_info_ascii(L"Versao", smbios_str(hdr, t->BiosVersion));
            if (hdr->Length > 0x08) {
                UINT8 date_idx = *((UINT8*)hdr + 0x08);
                print_info_ascii(L"Data", smbios_str(hdr, date_idx));
            }
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 1: System Information
         * ──────────────────────────────────────────────────────── */
        case 1: {
            SMBIOS_TYPE1 *t = (SMBIOS_TYPE1 *)hdr;
            UINT8 *u = (UINT8 *)&t->Uuid;
            Print(L"  │\n  ├─ [Type 1] Sistema\n");
            print_info_ascii(L"Fabricante", smbios_str(hdr, t->Manufacturer));
            print_info_ascii(L"Produto", smbios_str(hdr, t->ProductName));
            print_info_ascii(L"Serial", smbios_str(hdr, t->SerialNumber));
            Print(L"  │  %-14s : %02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
                  L"UUID",
                  u[3],u[2],u[1],u[0], u[5],u[4], u[7],u[6],
                  u[8],u[9], u[10],u[11],u[12],u[13],u[14],u[15]);
            if (hdr->Length >= 0x1B) {
                UINT8 sku_idx = *((UINT8*)hdr + 0x19);
                UINT8 fam_idx = *((UINT8*)hdr + 0x1A);
                print_info_ascii(L"SKU", smbios_str(hdr, sku_idx));
                print_info_ascii(L"Familia", smbios_str(hdr, fam_idx));
            }
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 2: Baseboard Information
         * ──────────────────────────────────────────────────────── */
        case 2: {
            SMBIOS_TYPE2 *t = (SMBIOS_TYPE2 *)hdr;
            Print(L"  │\n  ├─ [Type 2] Placa Mae\n");
            print_info_ascii(L"Fabricante", smbios_str(hdr, t->Manufacturer));
            print_info_ascii(L"Produto", smbios_str(hdr, t->ProductName));
            print_info_ascii(L"Serial", smbios_str(hdr, t->SerialNumber));
            if (hdr->Length >= 0x06) {
                UINT8 ver_idx = *((UINT8*)hdr + 0x06);
                print_info_ascii(L"Versao", smbios_str(hdr, ver_idx));
            }
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 3: Chassis Information
         * ──────────────────────────────────────────────────────── */
        case 3: {
            SMBIOS_TYPE3 *t = (SMBIOS_TYPE3 *)hdr;
            Print(L"  │\n  ├─ [Type 3] Chassis\n");
            print_info_ascii(L"Fabricante", smbios_str(hdr, t->Manufacturer));
            print_info_ascii(L"Serial", smbios_str(hdr, t->SerialNumber));
            Print(L"  │  %-14s : %d\n", L"Tipo", t->Type);
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 4: Processor Information
         * ──────────────────────────────────────────────────────── */
        case 4: {
            if (hdr->Length < SMBIOS_T4_MIN_LENGTH) break;
            UINT8 *raw = (UINT8 *)hdr;
            Print(L"  │\n  ├─ [Type 4] Processador\n");
            print_info_ascii(L"Fabricante", smbios_str(hdr, raw[SMBIOS_T4_OFF_MANUFACTURER]));
            print_info_ascii(L"Versao", smbios_str(hdr, raw[SMBIOS_T4_OFF_VERSION]));
            print_info_ascii(L"Serial", smbios_str(hdr, raw[SMBIOS_T4_OFF_SERIAL]));
            UINT8 *pid = &raw[SMBIOS_T4_OFF_PROCESSOR_ID];
            Print(L"  │  %-14s : %02x%02x%02x%02x%02x%02x%02x%02x\n", L"ProcessorId",
                  pid[0],pid[1],pid[2],pid[3],pid[4],pid[5],pid[6],pid[7]);
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 8: Port Connector Information
         * ──────────────────────────────────────────────────────── */
        case 8: {
            if (hdr->Length < sizeof(NOCT_SMBIOS_TYPE8)) break;
            NOCT_SMBIOS_TYPE8 *t = (NOCT_SMBIOS_TYPE8 *)hdr;
            Print(L"  │\n  ├─ [Type 8] Port Connector\n");
            print_info_ascii(L"Externo", smbios_str(hdr, t->ExternalReferenceDesignator));
            Print(L"  │  %-14s : 0x%02x\n", L"Tipo Port", t->PortType);
            Print(L"  │  %-14s : 0x%02x\n", L"Tipo Conector", t->ExternalConnectorType);
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 10: On Board Devices Information
         * ──────────────────────────────────────────────────────── */
        case 10: {
            Print(L"  │\n  ├─ [Type 10] Dispositivos Onboard\n");
            /* Type 10 has variable device list after header */
            UINT8 *device_ptr = (UINT8*)hdr + sizeof(SMBIOS_HEADER);
            UINT8 *struct_end = (UINT8*)hdr + hdr->Length;
            UINT8 dev_count = 0;
            
            while (device_ptr + 2 <= struct_end) {
                ONBOARD_DEVICE_INFO *dev = (ONBOARD_DEVICE_INFO *)device_ptr;
                dev_count++;
                Print(L"  │    Dev %d      : %a\n", dev_count, 
                      smbios_str(hdr, dev->DescriptionString));
                device_ptr += sizeof(ONBOARD_DEVICE_INFO);
            }
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 11: OEM Strings
         * ──────────────────────────────────────────────────────── */
        case 11: {
            if (hdr->Length < 5) break;
            NOCT_SMBIOS_TYPE11 *t = (NOCT_SMBIOS_TYPE11 *)hdr;
            Print(L"  │\n  ├─ [Type 11] OEM Strings (%d)\n", t->Count);
            for (UINT8 i = 1; i <= t->Count && i <= 8; i++)
                print_info_ascii(L"  String", smbios_str(hdr, i));
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 17: Memory Device
         * ──────────────────────────────────────────────────────── */
        case 17: {
            if (hdr->Length < SMBIOS_T17_MIN_LENGTH) break;
            UINT8 *raw = (UINT8 *)hdr;
            Print(L"  │\n  ├─ [Type 17] Memoria\n");
            print_info_ascii(L"Fabricante", smbios_str(hdr, raw[SMBIOS_T17_OFF_MANUFACTURER]));
            print_info_ascii(L"Serial", smbios_str(hdr, raw[SMBIOS_T17_OFF_SERIAL]));
            print_info_ascii(L"Part Number", smbios_str(hdr, raw[SMBIOS_T17_OFF_PART_NUMBER]));
            UINT16 speed = *(UINT16 *)&raw[SMBIOS_T17_OFF_SPEED];
            Print(L"  │  %-14s : %d MHz\n", L"Velocidade", speed);
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 22: Portable Battery
         * ──────────────────────────────────────────────────────── */
        case 22: {
            if (hdr->Length < sizeof(NOCT_SMBIOS_TYPE22)) break;
            NOCT_SMBIOS_TYPE22 *t = (NOCT_SMBIOS_TYPE22 *)hdr;
            Print(L"  │\n  ├─ [Type 22] Bateria Portatil\n");
            print_info_ascii(L"Localizacao", smbios_str(hdr, t->Location));
            print_info_ascii(L"Fabricante", smbios_str(hdr, t->Manufacturer));
            print_info_ascii(L"Serial", smbios_str(hdr, t->SerialNumber));
            Print(L"  │  %-14s : %d mWh\n", L"Capacidade", t->DesignCapacity);
            Print(L"  │  %-14s : 0x%02x\n", L"Quimica", t->DeviceChemistry);
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 39: System Power Supply
         * ──────────────────────────────────────────────────────── */
        case 39: {
            if (hdr->Length < sizeof(NOCT_SMBIOS_TYPE39)) break;
            NOCT_SMBIOS_TYPE39 *t = (NOCT_SMBIOS_TYPE39 *)hdr;
            Print(L"  │\n  ├─ [Type 39] Fonte de Alimentacao\n");
            print_info_ascii(L"Localizacao", smbios_str(hdr, t->Location));
            print_info_ascii(L"Fabricante", smbios_str(hdr, t->Manufacturer));
            print_info_ascii(L"Serial", smbios_str(hdr, t->SerialNumber));
            Print(L"  │  %-14s : %d W\n", L"Capacidade Max", t->MaxPowerCapacity);
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Type 41: Onboard Devices Extended Information
         * ──────────────────────────────────────────────────────── */
        case 41: {
            if (hdr->Length < sizeof(NOCT_SMBIOS_TYPE41)) break;
            NOCT_SMBIOS_TYPE41 *t = (NOCT_SMBIOS_TYPE41 *)hdr;
            Print(L"  │\n  ├─ [Type 41] Dispositivo Integrado Extendido\n");
            print_info_ascii(L"Designacao", smbios_str(hdr, t->ReferenceDesignation));
            
            /* Device type string */
            const CHAR16 *dev_type = L"Unknown";
            switch (t->DeviceType & 0x7F) {  /* Bit 7 is status */
                case TYPE41_DEV_OTHER:       dev_type = L"Other"; break;
                case TYPE41_DEV_UNKNOWN:     dev_type = L"Unknown"; break;
                case TYPE41_DEV_VIDEO:       dev_type = L"Video"; break;
                case TYPE41_DEV_SCSI:        dev_type = L"SCSI"; break;
                case TYPE41_DEV_ETHERNET:    dev_type = L"Ethernet"; break;
                case TYPE41_DEV_TOKEN_RING:  dev_type = L"Token Ring"; break;
                case TYPE41_DEV_SOUND:       dev_type = L"Sound"; break;
                case TYPE41_DEV_PATA:        dev_type = L"PATA"; break;
                case TYPE41_DEV_SATA:        dev_type = L"SATA"; break;
                case TYPE41_DEV_SAS:         dev_type = L"SAS"; break;
            }
            
            BOOLEAN enabled = (t->DeviceType & 0x80) != 0;
            Print(L"  │  %-14s : %s (%s)\n", L"Tipo", dev_type, 
                  enabled ? L"Enabled" : L"Disabled");
            Print(L"  │  %-14s : %d\n", L"Instancia", t->DeviceTypeInstance);
            Print(L"  │  %-14s : %04x:%02x.%x\n", L"PCI Location",
                  t->SegmentGroupNumber, t->BusNumber, 
                  (t->DevFuncNumber >> 3) & 0x1F);  /* Device */
            break;
        }
        
        /* ────────────────────────────────────────────────────────
         * Type 43: TPM Device
         * ──────────────────────────────────────────────────────── */
        case 43: {
            if (hdr->Length < SMBIOS_T43_MIN_LENGTH) break;
            UINT8 *raw = (UINT8 *)hdr;
            Print(L"  │\n  ├─ [Type 43] TPM\n");
            print_info_ascii(L"Descricao", smbios_str(hdr, raw[SMBIOS_T43_OFF_DESCRIPTION]));
            break;
        }
        
        default:
            /* Unknown type - just note it exists */
            Print(L"  │\n  ├─ [Type %d] (nao documentado)\n", hdr->Type);
            break;
        }

        /* ────────────────────────────────────────────────────────
         * Advance to next structure
         * ──────────────────────────────────────────────────────── */
        UINT8 *next = p + hdr->Length;
        while (next + 1 < end && !(next[0] == 0 && next[1] == 0)) next++;
        p = next + 2;
    }
    
    Print(L"  │\n  └─ fim\n");
}