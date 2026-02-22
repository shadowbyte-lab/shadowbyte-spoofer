#include "disk.h"
#include "display.h"
#include "hwprofiles.h"
#include "prng.h"
#include <efi.h>
#include <efilib.h>

/**
 * Unified Disk Serial Spoofing Implementation
 * 
 * Hooks multiple storage protocols to intercept serial number reads.
 * Critical for preventing hardware fingerprinting via storage devices.
 */

/* ══════════════════════════════════════════════════════════════
 * Protocol GUIDs
 * ══════════════════════════════════════════════════════════════ */

/* NVMe PassThru Protocol */
static EFI_GUID gEfiNvmExpressPassThruProtocolGuid = 
    { 0x52c78312, 0x8edc, 0x4233, { 0x98, 0xf2, 0x1a, 0x1a, 0xa5, 0xe3, 0x88, 0xa5 } };

/* ATA PassThru Protocol (SATA/PATA) */
static EFI_GUID gEfiAtaPassThruProtocolGuid = 
    { 0x1d3de7f0, 0x0807, 0x424f, { 0xaa, 0x69, 0x11, 0xa5, 0x4e, 0x19, 0xa4, 0x6f } };

/* SCSI PassThru Protocol */
static EFI_GUID gEfiScsiPassThruProtocolGuid = 
    { 0xa59e8fcf, 0xbda0, 0x43bb, { 0x90, 0xb1, 0xd3, 0x73, 0x2e, 0xca, 0xa8, 0x77 } };

/* Extended SCSI PassThru Protocol */
static EFI_GUID gEfiExtScsiPassThruProtocolGuid = 
    { 0x143b7632, 0xb81b, 0x4cb7, { 0xab, 0xd3, 0xb6, 0x25, 0xa5, 0xb9, 0xbf, 0xfe } };

/* ══════════════════════════════════════════════════════════════
 * NVMe Structures (from nvme.c)
 * ══════════════════════════════════════════════════════════════ */

#pragma pack(1)

typedef struct {
    UINT8  Opcode;
    UINT8  Fuse;
    UINT16 CommandId;
    UINT32 NsId;
    UINT64 Reserved1;
    UINT64 Mptr;
    UINT64 Prp1;
    UINT64 Prp2;
    UINT32 Cdw10;
    UINT32 Cdw11;
    UINT32 Cdw12;
    UINT32 Cdw13;
    UINT32 Cdw14;
    UINT32 Cdw15;
} NVME_SQ_ENTRY;

typedef struct {
    UINT32 Cdw0;
    UINT32 Reserved;
    UINT16 SqHead;
    UINT16 SqId;
    UINT16 CommandId;
    UINT16 Status;
} NVME_CQ_ENTRY;

typedef struct {
    UINT16 Vid;
    UINT16 Ssvid;
    CHAR8  Sn[20];
    CHAR8  Mn[40];
    CHAR8  Fr[8];
    UINT8  Remaining[4028];  /* Rest of 4096-byte structure */
} NVME_IDENTIFY_CONTROLLER_DATA;

/* ══════════════════════════════════════════════════════════════
 * ATA Structures
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    UINT16 Reserved1[10];        /* 0-9: Reserved */
    CHAR8  SerialNumber[20];     /* 10-19: Serial number (ASCII) */
    UINT16 Reserved2[3];         /* 20-22: Reserved */
    CHAR8  FirmwareRevision[8];  /* 23-26: Firmware revision */
    CHAR8  ModelNumber[40];      /* 27-46: Model number (ASCII) */
    UINT16 Reserved3[209];       /* 47-255: Additional fields */
} ATA_IDENTIFY_DEVICE_DATA;

/* ATA Command Block */
typedef struct {
    UINT8  Reserved1[2];
    UINT8  AtaCommand;
    UINT8  AtaFeatures;
    UINT8  AtaSectorNumber;
    UINT8  AtaCylinderLow;
    UINT8  AtaCylinderHigh;
    UINT8  AtaDeviceHead;
    UINT8  AtaSectorNumberExp;
    UINT8  AtaCylinderLowExp;
    UINT8  AtaCylinderHighExp;
    UINT8  AtaFeaturesExp;
    UINT8  AtaSectorCount;
    UINT8  AtaSectorCountExp;
    UINT8  Reserved2[6];
} EFI_ATA_COMMAND_BLOCK;

/* ATA Status Block */
typedef struct {
    UINT8  Reserved1[2];
    UINT8  AtaStatus;
    UINT8  AtaError;
    UINT8  AtaSectorNumber;
    UINT8  AtaCylinderLow;
    UINT8  AtaCylinderHigh;
    UINT8  AtaDeviceHead;
    UINT8  AtaSectorNumberExp;
    UINT8  AtaCylinderLowExp;
    UINT8  AtaCylinderHighExp;
    UINT8  Reserved2;
    UINT8  AtaSectorCount;
    UINT8  AtaSectorCountExp;
    UINT8  Reserved3[6];
} EFI_ATA_STATUS_BLOCK;

/* ATA Pass Thru Packet */
typedef struct {
    UINT64                  Timeout;
    VOID                    *InDataBuffer;
    VOID                    *OutDataBuffer;
    EFI_ATA_COMMAND_BLOCK   *Acb;
    EFI_ATA_STATUS_BLOCK    *Asb;
    UINT32                  InTransferLength;
    UINT32                  OutTransferLength;
    UINT8                   Protocol;
    UINT8                   Length;
} EFI_ATA_PASS_THRU_COMMAND_PACKET;

/* ══════════════════════════════════════════════════════════════
 * SCSI Structures
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    UINT8  PeripheralType;       /* 0: Device type */
    UINT8  RMB;                  /* 1: Removable media bit */
    UINT8  Version;              /* 2: SCSI version */
    UINT8  ResponseDataFormat;   /* 3: Response format */
    UINT8  AdditionalLength;     /* 4: Additional data length */
    UINT8  Reserved[3];          /* 5-7: Reserved */
    CHAR8  VendorInfo[8];        /* 8-15: Vendor identification */
    CHAR8  ProductId[16];        /* 16-31: Product identification */
    CHAR8  ProductRevision[4];   /* 32-35: Product revision */
    CHAR8  VendorSpecific[20];   /* 36-55: Vendor specific */
    UINT8  Reserved2[40];        /* 56-95: Reserved */
} SCSI_INQUIRY_DATA;

/* SCSI Command Block */
typedef struct {
    UINT64  Timeout;
    VOID    *InDataBuffer;
    VOID    *OutDataBuffer;
    VOID    *SenseData;
    VOID    *Cdb;
    UINT32  InTransferLength;
    UINT32  OutTransferLength;
    UINT8   CdbLength;
    UINT8   DataDirection;
    UINT8   HostAdapterStatus;
    UINT8   TargetStatus;
    UINT8   SenseDataLength;
} EFI_SCSI_PASS_THRU_SCSI_REQUEST_PACKET;

#pragma pack()

/* ══════════════════════════════════════════════════════════════
 * Protocol Definitions
 * ══════════════════════════════════════════════════════════════ */

typedef struct _EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL;
typedef struct _EFI_ATA_PASS_THRU_PROTOCOL EFI_ATA_PASS_THRU_PROTOCOL;
typedef struct _EFI_SCSI_PASS_THRU_PROTOCOL EFI_SCSI_PASS_THRU_PROTOCOL;
typedef struct _EFI_EXT_SCSI_PASS_THRU_PROTOCOL EFI_EXT_SCSI_PASS_THRU_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_NVM_EXPRESS_PASS_THRU_PASSTHRU)(
    IN EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *This,
    IN UINT32 NamespaceId,
    IN OUT NVME_SQ_ENTRY *Packet,
    IN OUT NVME_CQ_ENTRY *CompletionQueueEntry OPTIONAL
);

typedef EFI_STATUS (EFIAPI *EFI_ATA_PASS_THRU_PASSTHRU)(
    IN EFI_ATA_PASS_THRU_PROTOCOL *This,
    IN UINT16 Port,
    IN UINT16 PortMultiplierPort,
    IN OUT EFI_ATA_PASS_THRU_COMMAND_PACKET *Packet,
    IN EFI_EVENT Event OPTIONAL
);

typedef EFI_STATUS (EFIAPI *EFI_SCSI_PASS_THRU_PASSTHRU)(
    IN EFI_SCSI_PASS_THRU_PROTOCOL *This,
    IN UINT32 Target,
    IN UINT64 Lun,
    IN OUT EFI_SCSI_PASS_THRU_SCSI_REQUEST_PACKET *Packet,
    IN EFI_EVENT Event OPTIONAL
);

typedef EFI_STATUS (EFIAPI *EFI_EXT_SCSI_PASS_THRU_PASSTHRU)(
    IN EFI_EXT_SCSI_PASS_THRU_PROTOCOL *This,
    IN UINT8 *Target,
    IN UINT64 Lun,
    IN OUT EFI_SCSI_PASS_THRU_SCSI_REQUEST_PACKET *Packet,
    IN EFI_EVENT Event OPTIONAL
);

struct _EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL {
    UINT64 Mode;
    EFI_NVM_EXPRESS_PASS_THRU_PASSTHRU PassThru;
    VOID *GetNextNamespace;
    VOID *BuildDevicePath;
    VOID *GetNamespace;
};

struct _EFI_ATA_PASS_THRU_PROTOCOL {
    VOID *Mode;
    EFI_ATA_PASS_THRU_PASSTHRU PassThru;
    VOID *GetNextPort;
    VOID *GetNextDevice;
    VOID *BuildDevicePath;
    VOID *GetDevice;
    VOID *ResetPort;
    VOID *ResetDevice;
};

struct _EFI_SCSI_PASS_THRU_PROTOCOL {
    VOID *Mode;
    EFI_SCSI_PASS_THRU_PASSTHRU PassThru;
    VOID *GetNextDevice;
    VOID *BuildDevicePath;
    VOID *GetTargetLun;
    VOID *ResetChannel;
    VOID *ResetTarget;
};

struct _EFI_EXT_SCSI_PASS_THRU_PROTOCOL {
    VOID *Mode;
    EFI_EXT_SCSI_PASS_THRU_PASSTHRU PassThru;
    VOID *GetNextTargetLun;
    VOID *BuildDevicePath;
    VOID *GetTargetLun;
    VOID *ResetChannel;
    VOID *ResetTargetLun;
    VOID *GetNextTarget;
};

/* ══════════════════════════════════════════════════════════════
 * Global Hook State
 * ══════════════════════════════════════════════════════════════ */

static EFI_NVM_EXPRESS_PASS_THRU_PASSTHRU OriginalNvmePassThru = NULL;
static EFI_ATA_PASS_THRU_PASSTHRU OriginalAtaPassThru = NULL;
static EFI_SCSI_PASS_THRU_PASSTHRU OriginalScsiPassThru = NULL;
static EFI_EXT_SCSI_PASS_THRU_PASSTHRU OriginalExtScsiPassThru = NULL;

/* ══════════════════════════════════════════════════════════════
 * String Helpers
 * ══════════════════════════════════════════════════════════════ */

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
        dst[i] = ' ';
        i++;
    }
}

/* Swap bytes for ATA (little-endian word-swapped format) */
static void ata_string_copy(CHAR8 *dst, const char *src, UINTN max_len) {
    if (!dst || !src) return;
    
    UINTN src_len = 0;
    while (src[src_len] && src_len < max_len) src_len++;
    
    /* Copy and swap pairs */
    for (UINTN i = 0; i < max_len; i += 2) {
        if (i < src_len) {
            dst[i + 1] = (i < src_len) ? src[i] : ' ';
            dst[i] = (i + 1 < src_len) ? src[i + 1] : ' ';
        } else {
            dst[i] = dst[i + 1] = ' ';
        }
    }
}

/* ══════════════════════════════════════════════════════════════
 * NVMe Hook
 * ══════════════════════════════════════════════════════════════ */

EFI_STATUS EFIAPI HookedNvmePassThru(
    IN EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *This,
    IN UINT32 NamespaceId,
    IN OUT NVME_SQ_ENTRY *Packet,
    IN OUT NVME_CQ_ENTRY *CompletionQueueEntry OPTIONAL
) {
    if (!OriginalNvmePassThru) return EFI_UNSUPPORTED;
    
    EFI_STATUS Status = OriginalNvmePassThru(This, NamespaceId, Packet, CompletionQueueEntry);
    
    if (EFI_ERROR(Status) || !Packet || !Packet->Prp1) return Status;
    
    /* IDENTIFY Controller (opcode 0x06, CDW10=1) */
    if (Packet->Opcode == 0x06 && Packet->Cdw10 == 1) {
        NVME_IDENTIFY_CONTROLLER_DATA *IdData = (NVME_IDENTIFY_CONTROLLER_DATA *)(UINTN)Packet->Prp1;
        if (IdData) {
            const HW_PROFILE *prof = hwprofile_select();
            CHAR8 fake_serial[21], fake_fw[9];
            
            hwprofile_gen_serial(fake_serial, 20, prof->Nvme.SerialFmt);
            hwprofile_gen_serial(fake_fw, 8, SERIAL_FMT_ALPHANUM);
            
            ascii_pad_copy(IdData->Sn, (const char*)fake_serial, 20);
            ascii_pad_copy(IdData->Mn, (const char*)prof->Nvme.ModelNumber, 40);
            ascii_pad_copy(IdData->Fr, (const char*)fake_fw, 8);
        }
    }
    
    return Status;
}

/* ══════════════════════════════════════════════════════════════
 * ATA Hook
 * ══════════════════════════════════════════════════════════════ */

EFI_STATUS EFIAPI HookedAtaPassThru(
    IN EFI_ATA_PASS_THRU_PROTOCOL *This,
    IN UINT16 Port,
    IN UINT16 PortMultiplierPort,
    IN OUT EFI_ATA_PASS_THRU_COMMAND_PACKET *Packet,
    IN EFI_EVENT Event OPTIONAL
) {
    if (!OriginalAtaPassThru) return EFI_UNSUPPORTED;
    
    EFI_STATUS Status = OriginalAtaPassThru(This, Port, PortMultiplierPort, Packet, Event);
    
    if (EFI_ERROR(Status) || !Packet || !Packet->Acb || !Packet->InDataBuffer) return Status;
    
    /* IDENTIFY DEVICE command (0xEC) */
    if (Packet->Acb->AtaCommand == 0xEC && Packet->InTransferLength >= 512) {
        ATA_IDENTIFY_DEVICE_DATA *IdData = (ATA_IDENTIFY_DEVICE_DATA *)Packet->InDataBuffer;
        
        const HW_PROFILE *prof = hwprofile_select();
        CHAR8 fake_serial[21], fake_fw[9], fake_model[41];
        
        hwprofile_gen_serial(fake_serial, 20, prof->Nvme.SerialFmt);
        hwprofile_gen_serial(fake_fw, 8, SERIAL_FMT_ALPHANUM);
        
        /* Generate SATA-style model (use NVMe model as base) */
        UINTN model_len = 0;
        while (prof->Nvme.ModelNumber[model_len] && model_len < 40) {
            fake_model[model_len] = prof->Nvme.ModelNumber[model_len];
            model_len++;
        }
        fake_model[model_len] = '\0';
        
        /* ATA strings are byte-swapped */
        ata_string_copy(IdData->SerialNumber, (const char*)fake_serial, 20);
        ata_string_copy(IdData->FirmwareRevision, (const char*)fake_fw, 8);
        ata_string_copy(IdData->ModelNumber, (const char*)fake_model, 40);
    }
    
    return Status;
}

/* ══════════════════════════════════════════════════════════════
 * SCSI Hook
 * ══════════════════════════════════════════════════════════════ */

EFI_STATUS EFIAPI HookedScsiPassThru(
    IN EFI_SCSI_PASS_THRU_PROTOCOL *This,
    IN UINT32 Target,
    IN UINT64 Lun,
    IN OUT EFI_SCSI_PASS_THRU_SCSI_REQUEST_PACKET *Packet,
    IN EFI_EVENT Event OPTIONAL
) {
    if (!OriginalScsiPassThru) return EFI_UNSUPPORTED;
    
    EFI_STATUS Status = OriginalScsiPassThru(This, Target, Lun, Packet, Event);
    
    if (EFI_ERROR(Status) || !Packet || !Packet->Cdb || !Packet->InDataBuffer) return Status;
    
    /* INQUIRY command (0x12) */
    UINT8 *cdb = (UINT8 *)Packet->Cdb;
    if (cdb[0] == 0x12 && Packet->InTransferLength >= sizeof(SCSI_INQUIRY_DATA)) {
        SCSI_INQUIRY_DATA *InqData = (SCSI_INQUIRY_DATA *)Packet->InDataBuffer;
        
        const HW_PROFILE *prof = hwprofile_select();
        CHAR8 fake_vendor[9], fake_product[17];
        
        /* Use manufacturer name as vendor */
        ascii_pad_copy(fake_vendor, (const char*)prof->SystemManufacturer, 8);
        fake_vendor[8] = '\0';
        
        /* Use NVMe model as product */
        ascii_pad_copy(fake_product, (const char*)prof->Nvme.ModelNumber, 16);
        fake_product[16] = '\0';
        
        ascii_pad_copy(InqData->VendorInfo, (const char*)fake_vendor, 8);
        ascii_pad_copy(InqData->ProductId, (const char*)fake_product, 16);
    }
    
    return Status;
}

/* ══════════════════════════════════════════════════════════════
 * Extended SCSI Hook
 * ══════════════════════════════════════════════════════════════ */

EFI_STATUS EFIAPI HookedExtScsiPassThru(
    IN EFI_EXT_SCSI_PASS_THRU_PROTOCOL *This,
    IN UINT8 *Target,
    IN UINT64 Lun,
    IN OUT EFI_SCSI_PASS_THRU_SCSI_REQUEST_PACKET *Packet,
    IN EFI_EVENT Event OPTIONAL
) {
    if (!OriginalExtScsiPassThru) return EFI_UNSUPPORTED;
    
    EFI_STATUS Status = OriginalExtScsiPassThru(This, Target, Lun, Packet, Event);
    
    if (EFI_ERROR(Status) || !Packet || !Packet->Cdb || !Packet->InDataBuffer) return Status;
    
    /* Same INQUIRY handling as regular SCSI */
    UINT8 *cdb = (UINT8 *)Packet->Cdb;
    if (cdb[0] == 0x12 && Packet->InTransferLength >= sizeof(SCSI_INQUIRY_DATA)) {
        SCSI_INQUIRY_DATA *InqData = (SCSI_INQUIRY_DATA *)Packet->InDataBuffer;
        
        const HW_PROFILE *prof = hwprofile_select();
        CHAR8 fake_vendor[9], fake_product[17];
        
        ascii_pad_copy(fake_vendor, (const char*)prof->SystemManufacturer, 8);
        fake_vendor[8] = '\0';
        ascii_pad_copy(fake_product, (const char*)prof->Nvme.ModelNumber, 16);
        fake_product[16] = '\0';
        
        ascii_pad_copy(InqData->VendorInfo, (const char*)fake_vendor, 8);
        ascii_pad_copy(InqData->ProductId, (const char*)fake_product, 16);
    }
    
    return Status;
}

/* ══════════════════════════════════════════════════════════════
 * Public API
 * ══════════════════════════════════════════════════════════════ */

void spoof_disk(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"DISK SERIAL SPOOF");
    
    EFI_STATUS Status;
    UINTN HandleCount = 0;
    EFI_HANDLE *HandleBuffer = NULL;
    UINTN total_hooked = 0;
    
    /* Hook NVMe */
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateHandleBuffer, 5,
                               ByProtocol, &gEfiNvmExpressPassThruProtocolGuid,
                               NULL, &HandleCount, &HandleBuffer);
    
    if (!EFI_ERROR(Status) && HandleCount > 0) {
        for (UINTN i = 0; i < HandleCount; i++) {
            EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *Proto = NULL;
            Status = uefi_call_wrapper(SystemTable->BootServices->OpenProtocol, 6,
                                       HandleBuffer[i], &gEfiNvmExpressPassThruProtocolGuid,
                                       (VOID **)&Proto, ImageHandle, NULL,
                                       EFI_OPEN_PROTOCOL_GET_PROTOCOL);
            
            if (!EFI_ERROR(Status) && Proto && Proto->PassThru != HookedNvmePassThru) {
                OriginalNvmePassThru = Proto->PassThru;
                Proto->PassThru = HookedNvmePassThru;
                total_hooked++;
            }
        }
        uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
    }
    
    /* Hook ATA */
    HandleCount = 0;
    HandleBuffer = NULL;
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateHandleBuffer, 5,
                               ByProtocol, &gEfiAtaPassThruProtocolGuid,
                               NULL, &HandleCount, &HandleBuffer);
    
    if (!EFI_ERROR(Status) && HandleCount > 0) {
        for (UINTN i = 0; i < HandleCount; i++) {
            EFI_ATA_PASS_THRU_PROTOCOL *Proto = NULL;
            Status = uefi_call_wrapper(SystemTable->BootServices->OpenProtocol, 6,
                                       HandleBuffer[i], &gEfiAtaPassThruProtocolGuid,
                                       (VOID **)&Proto, ImageHandle, NULL,
                                       EFI_OPEN_PROTOCOL_GET_PROTOCOL);
            
            if (!EFI_ERROR(Status) && Proto && Proto->PassThru != HookedAtaPassThru) {
                OriginalAtaPassThru = Proto->PassThru;
                Proto->PassThru = HookedAtaPassThru;
                total_hooked++;
            }
        }
        uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
    }
    
    /* Hook SCSI */
    HandleCount = 0;
    HandleBuffer = NULL;
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateHandleBuffer, 5,
                               ByProtocol, &gEfiScsiPassThruProtocolGuid,
                               NULL, &HandleCount, &HandleBuffer);
    
    if (!EFI_ERROR(Status) && HandleCount > 0) {
        for (UINTN i = 0; i < HandleCount; i++) {
            EFI_SCSI_PASS_THRU_PROTOCOL *Proto = NULL;
            Status = uefi_call_wrapper(SystemTable->BootServices->OpenProtocol, 6,
                                       HandleBuffer[i], &gEfiScsiPassThruProtocolGuid,
                                       (VOID **)&Proto, ImageHandle, NULL,
                                       EFI_OPEN_PROTOCOL_GET_PROTOCOL);
            
            if (!EFI_ERROR(Status) && Proto && Proto->PassThru != HookedScsiPassThru) {
                OriginalScsiPassThru = Proto->PassThru;
                Proto->PassThru = HookedScsiPassThru;
                total_hooked++;
            }
        }
        uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
    }
    
    /* Hook Extended SCSI */
    HandleCount = 0;
    HandleBuffer = NULL;
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateHandleBuffer, 5,
                               ByProtocol, &gEfiExtScsiPassThruProtocolGuid,
                               NULL, &HandleCount, &HandleBuffer);
    
    if (!EFI_ERROR(Status) && HandleCount > 0) {
        for (UINTN i = 0; i < HandleCount; i++) {
            EFI_EXT_SCSI_PASS_THRU_PROTOCOL *Proto = NULL;
            Status = uefi_call_wrapper(SystemTable->BootServices->OpenProtocol, 6,
                                       HandleBuffer[i], &gEfiExtScsiPassThruProtocolGuid,
                                       (VOID **)&Proto, ImageHandle, NULL,
                                       EFI_OPEN_PROTOCOL_GET_PROTOCOL);
            
            if (!EFI_ERROR(Status) && Proto && Proto->PassThru != HookedExtScsiPassThru) {
                OriginalExtScsiPassThru = Proto->PassThru;
                Proto->PassThru = HookedExtScsiPassThru;
                total_hooked++;
            }
        }
        uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
    }
    
    if (total_hooked > 0) {
        Print(L"  │  Status       : SUCESSO\n");
        Print(L"  │  Controladores: %d disco(s) interceptado(s)\n", total_hooked);
        Print(L"  │  Protocolos   : NVMe, ATA, SCSI\n");
        Print(L"  │  Modificacoes : Serial, Model, Firmware\n");
    } else {
        print_fail(L"Nenhum controlador de disco detectado.");
    }
}

void collect_disk(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    (void)SystemTable;
    
    print_section(L"DISK DUMP");
    Print(L"  │  [Info] Interceptacao ativa em todos protocolos.\n");
    Print(L"  │  [Info] Serials visiveis via OS storage enumeration.\n");
    Print(L"  │\n  └─ fim\n");
}