#include "edid.h"
#include "display.h"
#include "prng.h"
#include <efi.h>
#include <efilib.h>

/**
 * EDID Spoofing Implementation
 * 
 * Modifies monitor identification data to prevent hardware fingerprinting
 * via display serial numbers. Critical for systems using external monitors.
 */

/* EFI EDID Active Protocol GUID */
static EFI_GUID EdidActiveProtocolGuid = EFI_EDID_ACTIVE_PROTOCOL_GUID;

/* EDID Structure (first 128 bytes - base block) */
#pragma pack(1)
typedef struct {
    UINT8  Header[8];              /* 0x00: Fixed header (0x00 FF FF FF FF FF FF 00) */
    UINT16 ManufacturerId;         /* 0x08: Manufacturer ID (compressed 3-char) */
    UINT16 ProductCode;            /* 0x0A: Product code */
    UINT32 SerialNumber;           /* 0x0C: Serial number (32-bit) */
    UINT8  WeekOfManufacture;      /* 0x10: Week of manufacture (1-54, 0xFF=unknown) */
    UINT8  YearOfManufacture;      /* 0x11: Year of manufacture (offset from 1990) */
    UINT8  EdidVersion;            /* 0x12: EDID version (usually 1) */
    UINT8  EdidRevision;           /* 0x13: EDID revision (usually 3 or 4) */
    UINT8  VideoInputDefinition;   /* 0x14: Video input parameters */
    UINT8  MaxHorizontalSize;      /* 0x15: Max horizontal image size (cm) */
    UINT8  MaxVerticalSize;        /* 0x16: Max vertical image size (cm) */
    UINT8  DisplayGamma;           /* 0x17: Display gamma (value = (gamma*100)-100) */
    UINT8  FeatureSupport;         /* 0x18: Supported features */
    UINT8  ChromaInfo[10];         /* 0x19: Chromaticity coordinates */
    UINT8  EstablishedTimings[3];  /* 0x23: Established timings */
    UINT8  StandardTimings[16];    /* 0x26: Standard timing identification */
    UINT8  DetailedTimings[72];    /* 0x36: Detailed timing descriptors */
    UINT8  ExtensionFlag;          /* 0x7E: Number of extension blocks */
    UINT8  Checksum;               /* 0x7F: Checksum (sum of all 128 bytes = 0) */
} EDID_BASE_BLOCK;
#pragma pack()

/* ══════════════════════════════════════════════════════════════
 * EDID Modification Helpers
 * ══════════════════════════════════════════════════════════════ */

/**
 * calculate_edid_checksum - Recalculate EDID checksum
 * @edid: Pointer to 128-byte EDID block
 *
 * EDID checksum is calculated so that sum of all 128 bytes = 0.
 */
static void calculate_edid_checksum(UINT8 *edid) {
    if (!edid) return;
    
    UINT8 sum = 0;
    edid[127] = 0;  /* Clear checksum field */
    
    for (UINTN i = 0; i < 127; i++) {
        sum += edid[i];
    }
    
    edid[127] = (UINT8)(0x100 - sum);  /* Set checksum */
}

/**
 * randomize_edid_serial - Randomize EDID serial number
 * @edid: Pointer to EDID base block
 *
 * Modifies serial number (offset 0x0C) while maintaining
 * manufacturer identity and other critical fields.
 */
static void randomize_edid_serial(EDID_BASE_BLOCK *edid) {
    if (!edid) return;
    
    /* Generate new random serial (avoid 0x00000000 and 0xFFFFFFFF) */
    UINT32 new_serial;
    do {
        new_serial = prng_next();
    } while (new_serial == 0 || new_serial == 0xFFFFFFFF);
    
    edid->SerialNumber = new_serial;
    
    /* Randomize product code slightly (keep in valid range) */
    UINT16 orig_product = edid->ProductCode;
    edid->ProductCode = (orig_product & 0xFF00) | (prng_byte() & 0xFF);
    
    /* Randomize week/year slightly (keep realistic) */
    /* Week: 1-54 (or 0xFF for unknown) */
    edid->WeekOfManufacture = (UINT8)(prng_range(1, 54));
    
    /* Year: offset from 1990, current year 2026 = 36 */
    /* Randomize within last 5 years (31-36) */
    edid->YearOfManufacture = (UINT8)(prng_range(31, 36));
    
    /* Recalculate checksum after modifications */
    calculate_edid_checksum((UINT8 *)edid);
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * spoof_edid - Randomize EDID data on all displays
 */
void spoof_edid(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
  
    print_section(L"EDID SPOOF");
    
    EFI_STATUS Status;
    UINTN HandleCount = 0;
    EFI_HANDLE *HandleBuffer = NULL;
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    
    /* Locate all EDID Active Protocol handles */
    Status = uefi_call_wrapper(bs->LocateHandleBuffer, 5,
                               ByProtocol,
                               &EdidActiveProtocolGuid,
                               NULL,
                               &HandleCount,
                               &HandleBuffer);
    
    if (EFI_ERROR(Status) || HandleCount == 0) {
        print_fail(L"Nenhum display com EDID detectado.");
        if (HandleBuffer) uefi_call_wrapper(bs->FreePool, 1, HandleBuffer);
        return;
    }
    
    UINTN spoofed_count = 0;
    
    for (UINTN i = 0; i < HandleCount; i++) {
        EFI_EDID_ACTIVE_PROTOCOL *EdidActive = NULL;
        
        /* Open EDID Active Protocol */
        Status = uefi_call_wrapper(bs->HandleProtocol, 3,
                                   HandleBuffer[i],
                                   &EdidActiveProtocolGuid,
                                   (VOID **)&EdidActive);
        
        if (EFI_ERROR(Status) || !EdidActive || !EdidActive->Edid) continue;
        
        /* Validate EDID size (must be at least 128 bytes) */
        if (EdidActive->SizeOfEdid < 128) continue;
        
        /* Validate EDID header (should start with 00 FF FF FF FF FF FF 00) */
        UINT8 *edid_data = EdidActive->Edid;
        if (edid_data[0] != 0x00 || edid_data[1] != 0xFF || 
            edid_data[2] != 0xFF || edid_data[7] != 0x00) {
            continue;  /* Invalid EDID */
        }
        
        /* Cast to EDID structure and randomize */
        EDID_BASE_BLOCK *edid = (EDID_BASE_BLOCK *)edid_data;
        randomize_edid_serial(edid);
        
        spoofed_count++;
    }
    
    if (HandleBuffer) uefi_call_wrapper(bs->FreePool, 1, HandleBuffer);
    
    if (spoofed_count > 0) {
        Print(L"  │  Status       : SUCESSO\n");
        Print(L"  │  Displays     : %d monitor(es) modificado(s)\n", spoofed_count);
        Print(L"  │  Modificacoes : Serial, Product Code, Week/Year\n");
    } else {
        print_fail(L"Nenhum EDID valido encontrado para spoofing.");
    }
}

/**
 * collect_edid - Dump EDID data for debugging
 */
void collect_edid(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    
    print_section(L"EDID DUMP");
    
    EFI_STATUS Status;
    UINTN HandleCount = 0;
    EFI_HANDLE *HandleBuffer = NULL;
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    
    Status = uefi_call_wrapper(bs->LocateHandleBuffer, 5,
                               ByProtocol,
                               &EdidActiveProtocolGuid,
                               NULL,
                               &HandleCount,
                               &HandleBuffer);
    
    if (EFI_ERROR(Status) || HandleCount == 0) {
        print_fail(L"Nenhum display detectado.");
        if (HandleBuffer) uefi_call_wrapper(bs->FreePool, 1, HandleBuffer);
        return;
    }
    
    Print(L"  │  Displays     : %d detectado(s)\n  │\n", HandleCount);
    
    for (UINTN i = 0; i < HandleCount; i++) {
        EFI_EDID_ACTIVE_PROTOCOL *EdidActive = NULL;
        
        Status = uefi_call_wrapper(bs->HandleProtocol, 3,
                                   HandleBuffer[i],
                                   &EdidActiveProtocolGuid,
                                   (VOID **)&EdidActive);
        
        if (EFI_ERROR(Status) || !EdidActive || !EdidActive->Edid) continue;
        
        EDID_BASE_BLOCK *edid = (EDID_BASE_BLOCK *)EdidActive->Edid;
        
        Print(L"  ├─ Display %d\n", i + 1);
        Print(L"  │  EDID Size    : %d bytes\n", EdidActive->SizeOfEdid);
        Print(L"  │  Manufacturer : 0x%04x\n", edid->ManufacturerId);
        Print(L"  │  Product Code : 0x%04x\n", edid->ProductCode);
        Print(L"  │  Serial       : 0x%08x\n", edid->SerialNumber);
        Print(L"  │  Manufacture  : Week %d, Year %d\n", 
              edid->WeekOfManufacture, 
              1990 + edid->YearOfManufacture);
        Print(L"  │  Version      : %d.%d\n", edid->EdidVersion, edid->EdidRevision);
        Print(L"  │\n");
    }
    
    if (HandleBuffer) uefi_call_wrapper(bs->FreePool, 1, HandleBuffer);
    Print(L"  └─ fim\n");
}