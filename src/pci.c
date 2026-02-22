#include "pci.h"
#include "display.h"
#include "prng.h"
#include <efi.h>
#include <efilib.h>

/**
 * PCI Device Spoofing Implementation
 * 
 * Advanced technique using MS_ABI calling convention to ensure
 * compatibility with Windows Boot Manager while running on Linux-
 * compiled UEFI binaries.
 *
 * The hook intercepts Pci.Read calls and modifies response buffers
 * on-the-fly for specific configuration space offsets.
 */

/* EFI PCI I/O Protocol GUID */
static EFI_GUID PciIoProtocolGuid = {
    0x4cf5b200, 0x68b8, 0x4ca5,
    {0x9e, 0xec, 0xb2, 0x3e, 0x3f, 0x50, 0x02, 0x9a}
};

#define MAX_PCI_DEVICES 256

/* ══════════════════════════════════════════════════════════════
 * MS_ABI Calling Convention Fix
 * 
 * Critical for cross-platform compatibility. The GNU-EFI library
 * uses EFI_FUNCTION_WRAPPER which converts System V (Linux) to
 * Microsoft x64 calling convention. However, when we hook a function,
 * Windows Boot Manager will call OUR hook using MS calling convention.
 *
 * Without __attribute__((ms_abi)), the stack gets corrupted and
 * the system crashes with an Invalid Opcode or Page Fault exception.
 * ══════════════════════════════════════════════════════════════ */

#define MS_ABI __attribute__((ms_abi))

/**
 * REAL_PCI_READ - Function pointer type for original Pci.Read
 * 
 * Must use MS_ABI to match Windows calling convention when we
 * call the original function from our hook.
 */
typedef EFI_STATUS (MS_ABI *REAL_PCI_READ)(
    IN EFI_PCI_IO_PROTOCOL *This,
    IN EFI_PCI_IO_PROTOCOL_WIDTH Width,
    IN UINT32 Offset,
    IN UINTN Count,
    IN OUT VOID *Buffer
);

/**
 * PCI_HOOK_ENTRY - Hook cache entry
 * 
 * Stores hook state for each PCI device to prevent double-hooking
 * and enable fast lookup during read interception.
 */
typedef struct {
    EFI_PCI_IO_PROTOCOL *Protocol;      /* Protocol instance */
    VOID *OriginalRead;                 /* Original Pci.Read function */
    UINT32 SpoofedSubsystem;            /* Spoofed Subsystem Vendor/Device ID */
    UINT8  SpoofedRevId;                /* Spoofed Revision ID */
    BOOLEAN IsGpu;                      /* TRUE if this device is a GPU */
    UINT16 SpoofedVendorId;             /* Spoofed Vendor ID (GPUs only) */
    UINT16 SpoofedDeviceId;             /* Spoofed Device ID (GPUs only) */
} PCI_HOOK_ENTRY;

static PCI_HOOK_ENTRY HookCache[MAX_PCI_DEVICES];
static UINTN HookCount = 0;

/* ══════════════════════════════════════════════════════════════
 * GPU Profile Database
 * 
 * Realistic GPU configurations for spoofing. Each entry contains
 * Vendor/Device IDs that match real production hardware.
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    UINT16 VendorId;
    UINT16 DeviceId;
    const CHAR16 *Description;
} GPU_PROFILE;

/* Modern gaming/workstation GPUs */
static const GPU_PROFILE GPU_PROFILES[] = {
    /* NVIDIA GeForce RTX 40-Series */
    { 0x10DE, 0x2684, L"NVIDIA GeForce RTX 4090" },
    { 0x10DE, 0x2704, L"NVIDIA GeForce RTX 4080" },
    { 0x10DE, 0x2782, L"NVIDIA GeForce RTX 4070 Ti" },
    { 0x10DE, 0x2786, L"NVIDIA GeForce RTX 4070" },
    { 0x10DE, 0x2803, L"NVIDIA GeForce RTX 4060 Ti" },
    
    /* NVIDIA GeForce RTX 30-Series */
    { 0x10DE, 0x2204, L"NVIDIA GeForce RTX 3090" },
    { 0x10DE, 0x2206, L"NVIDIA GeForce RTX 3080" },
    { 0x10DE, 0x2484, L"NVIDIA GeForce RTX 3070" },
    { 0x10DE, 0x2487, L"NVIDIA GeForce RTX 3060 Ti" },
    { 0x10DE, 0x2503, L"NVIDIA GeForce RTX 3060" },
    
    /* AMD Radeon RX 7000-Series */
    { 0x1002, 0x744C, L"AMD Radeon RX 7900 XTX" },
    { 0x1002, 0x7448, L"AMD Radeon RX 7900 XT" },
    { 0x1002, 0x747E, L"AMD Radeon RX 7800 XT" },
    { 0x1002, 0x7480, L"AMD Radeon RX 7700 XT" },
    
    /* AMD Radeon RX 6000-Series */
    { 0x1002, 0x73BF, L"AMD Radeon RX 6900 XT" },
    { 0x1002, 0x73DF, L"AMD Radeon RX 6800 XT" },
    { 0x1002, 0x73EF, L"AMD Radeon RX 6700 XT" },
    { 0x1002, 0x73FF, L"AMD Radeon RX 6600 XT" },
    
    /* Intel Arc A-Series */
    { 0x8086, 0x56A0, L"Intel Arc A770" },
    { 0x8086, 0x56A5, L"Intel Arc A750" },
    { 0x8086, 0x56A6, L"Intel Arc A580" },
    
    /* Integrated Graphics (for laptops/budget systems) */
    { 0x8086, 0x9A49, L"Intel Iris Xe Graphics" },
    { 0x8086, 0x46A6, L"Intel UHD Graphics 770" },
    { 0x1002, 0x1638, L"AMD Radeon Vega 8" },
};

#define GPU_PROFILE_COUNT (sizeof(GPU_PROFILES) / sizeof(GPU_PROFILE))

/* ══════════════════════════════════════════════════════════════
 * GPU Detection Helper
 * ══════════════════════════════════════════════════════════════ */

/**
 * is_gpu_device - Check if PCI device is a GPU
 * @ClassCode: PCI class code (32-bit register at offset 0x08)
 *
 * GPUs are Class 0x03:
 *  - Subclass 0x00: VGA Compatible Controller
 *  - Subclass 0x02: 3D Controller
 *  - Subclass 0x80: Display Controller
 *
 * Returns: TRUE if GPU, FALSE otherwise
 */
static BOOLEAN is_gpu_device(UINT32 ClassCode) {
    UINT8 BaseClass = (ClassCode >> 24) & 0xFF;
    UINT8 SubClass = (ClassCode >> 16) & 0xFF;
    
    if (BaseClass != 0x03) return FALSE;  /* Not display controller */
    
    /* VGA, 3D, or Display Controller */
    return (SubClass == 0x00 || SubClass == 0x02 || SubClass == 0x80);
}

/**
 * select_random_gpu - Pick random GPU from profile database
 *
 * Returns: Pointer to GPU_PROFILE entry
 */
static const GPU_PROFILE *select_random_gpu(void) {
    UINT32 idx = prng_range(0, GPU_PROFILE_COUNT - 1);
    return &GPU_PROFILES[idx];
}

/* ══════════════════════════════════════════════════════════════
 * Hook Function - The Interceptor
 * ══════════════════════════════════════════════════════════════ */

/**
 * HookedPciRead - Interceptor for PCI configuration space reads
 * @This: PCI I/O Protocol instance
 * @Width: Read width (byte/word/dword)
 * @Offset: Configuration space offset
 * @Count: Number of units to read
 * @Buffer: Output buffer
 *
 * Intercepts all PCI config space reads. Special handling for GPUs:
 *  - Offset 0x00: Vendor ID + Device ID (GPUs only)
 *  - Offset 0x2C: Subsystem IDs (all devices)
 *  - Offset 0x08: Revision ID (all devices)
 *
 * CRITICAL: Must use MS_ABI to work with Windows Boot Manager.
 *
 * Returns: Status from real hardware read
 */
EFI_STATUS MS_ABI HookedPciRead(
    IN EFI_PCI_IO_PROTOCOL *This,
    IN EFI_PCI_IO_PROTOCOL_WIDTH Width,
    IN UINT32 Offset,
    IN UINTN Count,
    IN OUT VOID *Buffer
) {
    /* Fast lookup: find our hook entry */
    PCI_HOOK_ENTRY *Entry = NULL;
    for (UINTN i = 0; i < HookCount; i++) {
        if (HookCache[i].Protocol == This) {
            Entry = &HookCache[i];
            break;
        }
    }
    
    if (!Entry || !Entry->OriginalRead) {
        return EFI_UNSUPPORTED;
    }

    /* Call original hardware read function */
    REAL_PCI_READ RealRead = (REAL_PCI_READ)Entry->OriginalRead;
    EFI_STATUS Status = RealRead(This, Width, Offset, Count, Buffer);
    
    if (EFI_ERROR(Status) || !Buffer) {
        return Status;
    }

    /* Modify response buffer for targeted offsets */
    if (Width == EfiPciIoWidthUint32 && Count == 1) {
        UINT32 *Val = (UINT32 *)Buffer;

        /* Offset 0x00: Vendor ID (low word) + Device ID (high word)
         * ONLY spoof for GPUs - other devices would break drivers */
        if (Offset == 0x00 && Entry->IsGpu) {
            /* Only spoof if original value is valid */
            if (*Val != 0 && *Val != 0xFFFFFFFF) {
                *Val = (Entry->SpoofedDeviceId << 16) | Entry->SpoofedVendorId;
            }
        }
        /* Offset 0x2C: Subsystem Vendor ID (low word) + Subsystem ID (high word) */
        else if (Offset == 0x2C) {
            if (*Val != 0 && *Val != 0xFFFFFFFF) {
                *Val = Entry->SpoofedSubsystem;
            }
        }
        /* Offset 0x08: Class Code (24 bits) + Revision ID (8 bits) */
        else if (Offset == 0x08) {
            UINT32 ClassCode = *Val & 0xFFFFFF00;
            *Val = ClassCode | (Entry->SpoofedRevId & 0xFF);
        }
    }

    return Status;
}

/* ══════════════════════════════════════════════════════════════
 * Utility Functions
 * ══════════════════════════════════════════════════════════════ */

/**
 * pci_class_str - Get human-readable PCI class name
 * @class: PCI base class code
 *
 * Returns: String description of PCI device class
 */
static const CHAR16 *pci_class_str(UINT8 class) {
    switch (class) {
        case 0x00: return L"Pre-2.0";
        case 0x01: return L"Storage";
        case 0x02: return L"Network";
        case 0x03: return L"Display";
        case 0x04: return L"Multimedia";
        case 0x05: return L"Memory";
        case 0x06: return L"Bridge";
        case 0x07: return L"Communications";
        case 0x08: return L"Peripheral";
        case 0x09: return L"Input";
        case 0x0C: return L"Serial Bus";
        case 0x0D: return L"Wireless";
        default:   return L"Other";
    }
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * spoof_pci - Install PCI device read interceptors
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Enumerates all PCI devices, generates spoofed IDs, and installs
 * hooks on Pci.Read functions. Hooks remain active throughout boot.
 */
void spoof_pci(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"PCI SPOOF");
    
    EFI_STATUS Status;
    UINTN HandleCount = 0;
    EFI_HANDLE *Handles = NULL;
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    
    /* Locate all PCI I/O Protocol handles */
    Status = uefi_call_wrapper(bs->LocateHandleBuffer, 5,
                               ByProtocol, &PciIoProtocolGuid, NULL, 
                               &HandleCount, &Handles);
                               
    if (EFI_ERROR(Status) || HandleCount == 0) {
        print_fail(L"Nenhum dispositivo PCI encontrado.");
        if (Handles) uefi_call_wrapper(bs->FreePool, 1, Handles);
        return;
    }

    HookCount = 0;
    UINTN SpoofedCount = 0;

    for (UINTN i = 0; i < HandleCount && HookCount < MAX_PCI_DEVICES; i++) {
        EFI_PCI_IO_PROTOCOL *PciIo = NULL;
        
        /* Open protocol for modification */
        Status = uefi_call_wrapper(bs->OpenProtocol, 6,
                                   Handles[i], &PciIoProtocolGuid, (VOID **)&PciIo,
                                   ImageHandle, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
                                   
        /* Install hook if not already hooked */
        if (!EFI_ERROR(Status) && PciIo && (VOID*)PciIo->Pci.Read != (VOID*)HookedPciRead) {
            
            /* Read original IDs and class code */
            UINT32 OrigVidDid = 0, OrigSub = 0, OrigClassRev = 0;
            uefi_call_wrapper(PciIo->Pci.Read, 5, PciIo, EfiPciIoWidthUint32, 0x00, 1, &OrigVidDid);
            uefi_call_wrapper(PciIo->Pci.Read, 5, PciIo, EfiPciIoWidthUint32, 0x2C, 1, &OrigSub);
            uefi_call_wrapper(PciIo->Pci.Read, 5, PciIo, EfiPciIoWidthUint32, 0x08, 1, &OrigClassRev);

            /* Check if this is a GPU */
            BOOLEAN IsGpu = is_gpu_device(OrigClassRev);

            /* Prepare hook entry */
            HookCache[HookCount].Protocol = PciIo;
            HookCache[HookCount].OriginalRead = (VOID*)PciIo->Pci.Read;
            HookCache[HookCount].IsGpu = IsGpu;
            
            /* Generate spoofed Subsystem IDs (all devices) */
            HookCache[HookCount].SpoofedSubsystem = OrigSub ^ (prng_dword() & 0x7F7F7F7F);
            
            /* Increment revision ID by random small value (all devices) */
            HookCache[HookCount].SpoofedRevId = (OrigClassRev & 0xFF) + (prng_byte() % 5) + 1;

            /* Special GPU handling: spoof Vendor/Device IDs */
            if (IsGpu) {
                const GPU_PROFILE *GpuProf = select_random_gpu();
                HookCache[HookCount].SpoofedVendorId = GpuProf->VendorId;
                HookCache[HookCount].SpoofedDeviceId = GpuProf->DeviceId;
            } else {
                /* Non-GPU: preserve original VID/DID (not spoofed) */
                HookCache[HookCount].SpoofedVendorId = OrigVidDid & 0xFFFF;
                HookCache[HookCount].SpoofedDeviceId = (OrigVidDid >> 16) & 0xFFFF;
            }

            /* Install hook */
            PciIo->Pci.Read = (VOID*)HookedPciRead;
            
            HookCount++;
            SpoofedCount++;
        }
    }
    
    if (Handles) uefi_call_wrapper(bs->FreePool, 1, Handles);

    if (SpoofedCount > 0) {
        Print(L"  │  Status       : SUCESSO\n");
        Print(L"  │  Modificacoes : %d dispositivo(s) interceptado(s)\n", SpoofedCount);
        Print(L"  │  GPU Spoof    : Vendor/Device IDs (0x00) + SubsystemIDs (0x2C)\n");
        Print(L"  │  Outros       : Subsystem IDs (0x2C), RevID (0x08)\n");
    } else {
        print_fail(L"Falha ao instalar hooks PCI.");
    }
}

/**
 * collect_pci - Debug tool to enumerate PCI devices
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Lists all PCI devices with their identifying information.
 * Useful for debugging and verifying spoofing effectiveness.
 */
void collect_pci(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_STATUS status;
    UINTN count = 0;
    EFI_HANDLE *handles = NULL;
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    
    print_section(L"PCI DUMP");
    
    status = uefi_call_wrapper(bs->LocateHandleBuffer, 5,
        ByProtocol, &PciIoProtocolGuid, NULL, &count, &handles);
        
    if (EFI_ERROR(status)) { 
        print_fail(L"PCI nao disponivel"); 
        if (handles) uefi_call_wrapper(bs->FreePool, 1, handles);
        return; 
    }
    
    Print(L"  │  Dispositivos : %d\n  │\n", count);
    Print(L"  │  Bus:Dev.Fn   VID:DID    SVID:SID   Classe\n");
    Print(L"  │  ──────────────────────────────────────────────────\n");
    
    for (UINTN i = 0; i < count; i++) {
        EFI_PCI_IO_PROTOCOL *pci_io = NULL;
        status = uefi_call_wrapper(bs->OpenProtocol, 6,
            handles[i], &PciIoProtocolGuid, (VOID **)&pci_io,
            ImageHandle, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
            
        if (EFI_ERROR(status) || !pci_io) continue;
        
        /* Get device location */
        UINTN seg, bus, dev, func;
        status = uefi_call_wrapper(pci_io->GetLocation, 5, pci_io, &seg, &bus, &dev, &func);
        if (EFI_ERROR(status)) continue;
        
        /* Read configuration space */
        UINT32 pci_id = 0, class_reg = 0, sub_id = 0;
        
        uefi_call_wrapper(pci_io->Pci.Read, 5, pci_io, EfiPciIoWidthUint32, 0x00, 1, &pci_id);
        uefi_call_wrapper(pci_io->Pci.Read, 5, pci_io, EfiPciIoWidthUint32, 0x08, 1, &class_reg);
        uefi_call_wrapper(pci_io->Pci.Read, 5, pci_io, EfiPciIoWidthUint32, 0x2C, 1, &sub_id);
        
        UINT16 vendor = pci_id & 0xFFFF;
        UINT16 device = (pci_id >> 16) & 0xFFFF;
        UINT16 svid = sub_id & 0xFFFF;
        UINT16 sid = (sub_id >> 16) & 0xFFFF;
        UINT8 base_class = (class_reg >> 24) & 0xFF;
        
        if (vendor != 0xFFFF) {
            Print(L"  │  %02x:%02x.%x     %04x:%04x  %04x:%04x  %s\n",
                  bus, dev, func, vendor, device, svid, sid, pci_class_str(base_class));
        }
    }
    
    Print(L"  │\n  └─ fim\n");
    if (handles) uefi_call_wrapper(bs->FreePool, 1, handles);
}