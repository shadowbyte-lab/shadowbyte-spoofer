#include "nvme.h"
#include "display.h"
#include "hwprofiles.h"
#include "prng.h"
#include <efi.h>
#include <efilib.h>

/**
 * NVMe Storage Spoofing Implementation
 * 
 * Hooks the EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL to intercept
 * IDENTIFY commands sent to NVMe SSDs. Overwrites response buffer
 * with spoofed serial number, model, and firmware revision.
 *
 * Critical for anti-cheat systems that fingerprint storage devices.
 */

/* ══════════════════════════════════════════════════════════════
 * NVMe Protocol GUIDs and Structures
 * ══════════════════════════════════════════════════════════════ */

static EFI_GUID gEfiNvmExpressPassThruProtocolGuid = 
    { 0x52c78312, 0x8edc, 0x4233, { 0x98, 0xf2, 0x1a, 0x1a, 0xa5, 0xe3, 0x88, 0xa5 } };

#pragma pack(1)

/**
 * NVME_SQ_ENTRY - NVMe Submission Queue Entry
 * 
 * Structure for submitting commands to NVMe controller.
 * Critical fields:
 *  - Opcode: Command type (0x06 = IDENTIFY)
 *  - Cdw10: Command-specific parameter
 *  - Prp1: Physical memory pointer to data buffer
 */
typedef struct {
    UINT8  Opcode;              /* 0x00: Command opcode */
    UINT8  Fuse;                /* 0x01: Fused operation */
    UINT16 CommandId;           /* 0x02: Command identifier */
    UINT32 NsId;                /* 0x04: Namespace ID */
    UINT64 Reserved1;           /* 0x08 */
    UINT64 Mptr;                /* 0x10: Metadata pointer */
    UINT64 Prp1;                /* 0x18: Data pointer 1 */
    UINT64 Prp2;                /* 0x20: Data pointer 2 */
    UINT32 Cdw10;               /* 0x28: Command DWord 10 */
    UINT32 Cdw11;               /* 0x2C */
    UINT32 Cdw12;               /* 0x30 */
    UINT32 Cdw13;               /* 0x34 */
    UINT32 Cdw14;               /* 0x38 */
    UINT32 Cdw15;               /* 0x3C */
} NVME_SQ_ENTRY;

/**
 * NVME_CQ_ENTRY - NVMe Completion Queue Entry
 * 
 * Response structure from NVMe controller.
 */
typedef struct {
    UINT32 Cdw0;                /* 0x00: Command-specific result */
    UINT32 Reserved;            /* 0x04 */
    UINT16 SqHead;              /* 0x08: Submission queue head */
    UINT16 SqId;                /* 0x0A: Submission queue ID */
    UINT16 CommandId;           /* 0x0C: Completed command ID */
    UINT16 Status;              /* 0x0E: Status code */
} NVME_CQ_ENTRY;

/**
 * NVME_IDENTIFY_CONTROLLER_DATA - NVMe Controller Identification
 * 
 * 4096-byte structure returned by IDENTIFY controller command.
 * Contains serial number, model, firmware revision, and other
 * identifying information.
 *
 * CRITICAL: Must be exactly 4096 bytes to match NVMe spec.
 */
typedef struct {
    UINT16 Vid;                 /* 0x000: PCI Vendor ID */
    UINT16 Ssvid;               /* 0x002: PCI Subsystem Vendor ID */
    CHAR8  Sn[20];              /* 0x004: Serial Number (ASCII, space-padded) */
    CHAR8  Mn[40];              /* 0x018: Model Number (ASCII, space-padded) */
    CHAR8  Fr[8];               /* 0x040: Firmware Revision (ASCII, space-padded) */
    UINT8  Rab;                 /* 0x048: Recommended Arbitration Burst */
    UINT8  Ieee[3];             /* 0x049: IEEE OUI Identifier */
    UINT8  Cmic;                /* 0x04C: Controller Multi-Path I/O */
    UINT8  Mdts;                /* 0x04D: Maximum Data Transfer Size */
    UINT16 Cntlid;              /* 0x04E: Controller ID */
    UINT32 Ver;                 /* 0x050: Version */
    UINT32 Rtd3r;               /* 0x054: RTD3 Resume Latency */
    UINT32 Rtd3e;               /* 0x058: RTD3 Entry Latency */
    UINT32 Oaes;                /* 0x05C: Optional Async Events Supported */
    UINT32 Ctratt;              /* 0x060: Controller Attributes */
    UINT16 Rrls;                /* 0x064: Read Recovery Levels Supported */
    UINT8  Reserved1[9];        /* 0x066 */
    UINT8  Cntrltype;           /* 0x06F: Controller Type */
    UINT8  Fguid[16];           /* 0x070: FRU Globally Unique Identifier */
    UINT16 Crdt1;               /* 0x080: Command Retry Delay Time 1 */
    UINT16 Crdt2;               /* 0x082: Command Retry Delay Time 2 */
    UINT16 Crdt3;               /* 0x084: Command Retry Delay Time 3 */
    UINT8  Reserved2[106];      /* 0x086 */
    UINT8  Reserved3[13];       /* 0x0F0 */
    UINT8  Nvmsr;               /* 0x0FD: NVM Subsystem Report */
    UINT8  Vwci;                /* 0x0FE: VPD Write Cycle Information */
    UINT8  Mec;                 /* 0x0FF: Management Endpoint Capabilities */
    
    /* Padding to reach 4096 bytes total */
    UINT8  Reserved[3840];      /* 0x100-0xFFF: Remaining bytes */
} NVME_IDENTIFY_CONTROLLER_DATA;

#pragma pack()

/* Protocol function pointer type */
typedef struct _EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_NVM_EXPRESS_PASS_THRU_PASSTHRU) (
    IN EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *This,
    IN UINT32 NamespaceId,
    IN OUT NVME_SQ_ENTRY *Packet,
    IN OUT NVME_CQ_ENTRY *CompletionQueueEntry OPTIONAL
);

struct _EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL {
    UINT64 Mode;
    EFI_NVM_EXPRESS_PASS_THRU_PASSTHRU PassThru;
};

/* ══════════════════════════════════════════════════════════════
 * Global Hook State
 * ══════════════════════════════════════════════════════════════ */

static EFI_NVM_EXPRESS_PASS_THRU_PASSTHRU OriginalPassThru = NULL;

/* ══════════════════════════════════════════════════════════════
 * String Helpers
 * ══════════════════════════════════════════════════════════════ */

/**
 * ascii_pad_copy - Copy string with space padding
 * @dst: Destination buffer
 * @src: Source string
 * @max_len: Exact field length per NVMe spec
 *
 * NVMe specification requires ASCII strings to be space-padded,
 * not null-terminated. This is critical for compatibility.
 */
static void ascii_pad_copy(CHAR8 *dst, const char *src, UINTN max_len) {
    if (!dst) return;
    
    UINTN i = 0;
    if (src) {
        while (src[i] && i < max_len) {
            dst[i] = (CHAR8)src[i];
            i++;
        }
    }
    while (i < max_len) {
        dst[i] = ' '; /* Space padding required by NVMe spec */
        i++;
    }
}

/* ══════════════════════════════════════════════════════════════
 * Hook Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * HookedPassThru - Interceptor for NVMe commands
 * @This: Protocol instance pointer
 * @NamespaceId: Target namespace
 * @Packet: Command packet
 * @CompletionQueueEntry: Completion queue entry
 *
 * Intercepts all NVMe commands. When IDENTIFY Controller (opcode 0x06,
 * CDW10=1) is detected, allows hardware to respond then overwrites
 * the response buffer with spoofed identity data.
 *
 * This executes for EVERY NVMe command during boot, so performance
 * is critical.
 */
EFI_STATUS EFIAPI HookedPassThru(
    IN EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *This,
    IN UINT32 NamespaceId,
    IN OUT NVME_SQ_ENTRY *Packet,
    IN OUT NVME_CQ_ENTRY *CompletionQueueEntry OPTIONAL
) {
    if (!OriginalPassThru) return EFI_UNSUPPORTED;

    /* Execute real hardware command first */
    EFI_STATUS Status = OriginalPassThru(This, NamespaceId, Packet, CompletionQueueEntry);

    /* Validation: command succeeded and pointers valid? */
    if (EFI_ERROR(Status) || !Packet || !Packet->Prp1) {
        return Status;
    }

    /* Check if this is IDENTIFY command (opcode 0x06) */
    if (Packet->Opcode == 0x06) {
        
        /* CDW10 == 1 means Identify Controller */
        if (Packet->Cdw10 == 1) {
            
            /* Prp1 points to 4096-byte response buffer */
            NVME_IDENTIFY_CONTROLLER_DATA *IdData = (NVME_IDENTIFY_CONTROLLER_DATA *)(UINTN)Packet->Prp1;
            
            if (IdData) {
                const HW_PROFILE *prof = hwprofile_select();
                CHAR8 fake_serial[21];
                CHAR8 fake_fw[9];
                
                /* Generate spoofed identifiers */
                hwprofile_gen_serial(fake_serial, 20, prof->Nvme.SerialFmt);
                hwprofile_gen_serial(fake_fw, 8, SERIAL_FMT_ALPHANUM);
                
                /* Overwrite response buffer in-place */
                ascii_pad_copy(IdData->Sn, (const char*)fake_serial, 20);
                ascii_pad_copy(IdData->Mn, (const char*)prof->Nvme.ModelNumber, 40);
                ascii_pad_copy(IdData->Fr, (const char*)fake_fw, 8);
            }
        }
    }
    
    return Status;
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * spoof_nvme - Install NVMe command interceptor
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Locates all NVMe controllers and installs hook on PassThru function.
 * Hook remains active for entire boot process.
 */
void spoof_nvme(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"NVME INTERCEPTION");
    
    EFI_STATUS Status;
    UINTN HandleCount = 0;
    EFI_HANDLE *HandleBuffer = NULL;
    
    /* Locate all NVMe PassThru protocol handles */
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateHandleBuffer, 5,
                               ByProtocol,
                               &gEfiNvmExpressPassThruProtocolGuid,
                               NULL,
                               &HandleCount,
                               &HandleBuffer);
                               
    if (EFI_ERROR(Status) || HandleCount == 0) {
        print_fail(L"Nenhum controlador NVMe detectado via Protocolo.");
        if (HandleBuffer) uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
        return;
    }

    UINTN HookedCount = 0;
    for (UINTN i = 0; i < HandleCount; i++) {
        EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *NvmeProto = NULL;
        
        /* Open protocol for modification */
        Status = uefi_call_wrapper(SystemTable->BootServices->OpenProtocol, 6,
                                   HandleBuffer[i],
                                   &gEfiNvmExpressPassThruProtocolGuid,
                                   (VOID **)&NvmeProto,
                                   ImageHandle,
                                   NULL,
                                   EFI_OPEN_PROTOCOL_GET_PROTOCOL);
                                   
        if (!EFI_ERROR(Status) && NvmeProto) {
            /* Avoid double-hooking */
            if (NvmeProto->PassThru != HookedPassThru) {
                OriginalPassThru = NvmeProto->PassThru;
                NvmeProto->PassThru = HookedPassThru;
                HookedCount++;
            }
        }
    }
    
    if (HandleBuffer) {
        uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
    }

    if (HookedCount > 0) {
        Print(L"  │  Status       : %d Controlador(es) interceptado(s)\n", HookedCount);
        Print(L"  │  Modificacoes : Serial, Model, Firmware Revision\n");
    } else {
        print_fail(L"Falha ao instalar hook.");
    }
}

/**
 * collect_nvme - Debug tool to display NVMe info
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Note: To actually read NVMe data, would need to manually construct
 * and send IDENTIFY command. Currently just notes hook is active.
 */
void collect_nvme(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    (void)SystemTable;
    print_section(L"NVME DUMP");
    Print(L"  │  [Info] Interceptacao ativa. Dados visiveis no SO.\n");
    Print(L"  │\n  └─ fim\n");
}