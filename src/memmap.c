#include "memmap.h"
#include "display.h"
#include <efi.h>
#include <efilib.h>

/**
 * Memory Map Normalization Implementation
 * 
 * Hooks GetMemoryMap() to hide our allocations from anti-cheat.
 */

/* ══════════════════════════════════════════════════════════════
 * MS_ABI Convention
 * ══════════════════════════════════════════════════════════════ */

#define MS_ABI __attribute__((ms_abi))

/* ══════════════════════════════════════════════════════════════
 * Original Function Pointer
 * ══════════════════════════════════════════════════════════════ */

typedef EFI_STATUS (MS_ABI *REAL_GET_MEMORY_MAP)(
    IN OUT UINTN *MemoryMapSize,
    IN OUT EFI_MEMORY_DESCRIPTOR *MemoryMap,
    OUT UINTN *MapKey,
    OUT UINTN *DescriptorSize,
    OUT UINT32 *DescriptorVersion
);

static REAL_GET_MEMORY_MAP OriginalGetMemoryMap = NULL;
static EFI_SYSTEM_TABLE *GlobalSystemTable = NULL;

/* Track our allocations to hide them */
#define MAX_TRACKED_ALLOCS 32
static EFI_PHYSICAL_ADDRESS TrackedAllocations[MAX_TRACKED_ALLOCS];
static UINTN TrackedCount = 0;

/* ══════════════════════════════════════════════════════════════
 * Allocation Tracking
 * ══════════════════════════════════════════════════════════════ */

/**
 * track_allocation - Record allocation to hide later
 * @address: Physical address of allocation
 */
void track_allocation(EFI_PHYSICAL_ADDRESS address) {
    if (TrackedCount < MAX_TRACKED_ALLOCS) {
        TrackedAllocations[TrackedCount++] = address;
    }
}

/**
 * is_tracked_allocation - Check if address should be hidden
 * @address: Physical address to check
 *
 * Returns: TRUE if this is one of our allocations
 */
static BOOLEAN is_tracked_allocation(EFI_PHYSICAL_ADDRESS address) {
    for (UINTN i = 0; i < TrackedCount; i++) {
        if (TrackedAllocations[i] == address) {
            return TRUE;
        }
    }
    return FALSE;
}

/* ══════════════════════════════════════════════════════════════
 * Memory Map Filtering
 * ══════════════════════════════════════════════════════════════ */

/**
 * should_hide_descriptor - Determine if memory descriptor should be filtered
 * @desc: Memory descriptor to check
 *
 * Returns: TRUE if descriptor should be removed from map
 */
static BOOLEAN should_hide_descriptor(EFI_MEMORY_DESCRIPTOR *desc) {
    /* Hide our tracked allocations */
    if (is_tracked_allocation(desc->PhysicalStart)) {
        return TRUE;
    }
    
    /* Hide very small EfiRuntimeServicesData allocations (likely ours) */
    if (desc->Type == EfiRuntimeServicesData && desc->NumberOfPages < 16) {
        /* Small runtime allocations are suspicious */
        return TRUE;
    }
    
    return FALSE;
}

/**
 * normalize_memory_type - Convert suspicious types to common types
 * @type: Original memory type
 *
 * Returns: Normalized memory type
 */
static UINT32 normalize_memory_type(UINT32 type) {
    switch (type) {
        case EfiRuntimeServicesData:
            /* Convert to conventional memory if small */
            return EfiConventionalMemory;
        case EfiBootServicesData:
            /* Keep as-is (common) */
            return type;
        default:
            return type;
    }
}

/* ══════════════════════════════════════════════════════════════
 * Hooked GetMemoryMap Function
 * ══════════════════════════════════════════════════════════════ */

/**
 * HookedGetMemoryMap - Intercept memory map reads
 *
 * Filters out our allocations and normalizes memory types to prevent
 * anti-cheat from detecting modifications.
 */
EFI_STATUS MS_ABI HookedGetMemoryMap(
    IN OUT UINTN *MemoryMapSize,
    IN OUT EFI_MEMORY_DESCRIPTOR *MemoryMap,
    OUT UINTN *MapKey,
    OUT UINTN *DescriptorSize,
    OUT UINT32 *DescriptorVersion
) {
    if (!OriginalGetMemoryMap) {
        return EFI_UNSUPPORTED;
    }

    /* Call original function first */
    EFI_STATUS Status = OriginalGetMemoryMap(
        MemoryMapSize,
        MemoryMap,
        MapKey,
        DescriptorSize,
        DescriptorVersion
    );
    
    if (EFI_ERROR(Status) || !MemoryMap) {
        return Status;
    }

    /* Filter the memory map */
    UINTN NumDescriptors = *MemoryMapSize / *DescriptorSize;
    UINTN WriteIndex = 0;
    
    for (UINTN i = 0; i < NumDescriptors; i++) {
        EFI_MEMORY_DESCRIPTOR *desc = (EFI_MEMORY_DESCRIPTOR *)
            ((UINT8 *)MemoryMap + (i * *DescriptorSize));
        
        /* Skip descriptors we want to hide */
        if (should_hide_descriptor(desc)) {
            continue;
        }
        
        /* Normalize memory type */
        desc->Type = normalize_memory_type(desc->Type);
        
        /* Copy to output if not filtering */
        if (WriteIndex != i) {
            EFI_MEMORY_DESCRIPTOR *dest = (EFI_MEMORY_DESCRIPTOR *)
                ((UINT8 *)MemoryMap + (WriteIndex * *DescriptorSize));
            
            uefi_call_wrapper(GlobalSystemTable->BootServices->CopyMem, 3,
                              dest, desc, *DescriptorSize);
        }
        
        WriteIndex++;
    }
    
    /* Update map size to reflect filtered entries */
    *MemoryMapSize = WriteIndex * *DescriptorSize;
    
    return Status;
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * install_memmap_hooks - Install memory map hooks
 */
void install_memmap_hooks(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    
    print_section(L"MEMORY MAP PROTECTION");
    
    GlobalSystemTable = SystemTable;
    
    /* Save original function */
    OriginalGetMemoryMap = (REAL_GET_MEMORY_MAP)SystemTable->BootServices->GetMemoryMap;
    
    /* Install hook */
    SystemTable->BootServices->GetMemoryMap = (VOID *)HookedGetMemoryMap;
    
    /* Recalculate Boot Services CRC32 */
    SystemTable->BootServices->Hdr.CRC32 = 0;
    uefi_call_wrapper(SystemTable->BootServices->CalculateCrc32, 3,
                      SystemTable->BootServices,
                      SystemTable->BootServices->Hdr.HeaderSize,
                      &SystemTable->BootServices->Hdr.CRC32);
    
    Print(L"  │  Status       : ATIVO\n");
    Print(L"  │  Hook         : GetMemoryMap() interceptado\n");
    Print(L"  │  Protecao     : Alocacoes suspeitas filtradas\n");
    Print(L"  │  Tracked      : %d alocacao(oes) rastreada(s)\n", TrackedCount);
    Print(L"  │  Modo         : Stealth (memory map normalizado)\n");
}

/**
 * cleanup_memmap_hooks - Remove hooks before chainload
 */
void cleanup_memmap_hooks(EFI_SYSTEM_TABLE *SystemTable) {
    if (!OriginalGetMemoryMap) {
        return;
    }
    
    /* Restore original function */
    SystemTable->BootServices->GetMemoryMap = (VOID *)OriginalGetMemoryMap;
    
    /* Recalculate CRC32 */
    SystemTable->BootServices->Hdr.CRC32 = 0;
    uefi_call_wrapper(SystemTable->BootServices->CalculateCrc32, 3,
                      SystemTable->BootServices,
                      SystemTable->BootServices->Hdr.HeaderSize,
                      &SystemTable->BootServices->Hdr.CRC32);
    
    OriginalGetMemoryMap = NULL;
}