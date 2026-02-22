#include "antivm.h"
#include "display.h"
#include "smbios.h"
#include <efi.h>
#include <efilib.h>

/**
 * Anti-VM Detection Implementation
 * 
 * Uses multiple detection vectors to identify virtualization.
 * Critical for preventing dual-detection scenarios.
 */

/* SMBIOS GUIDs (same as smbios.c) */
static EFI_GUID SMBIOS_GUID = {
    0xeb9d2d31, 0x2d88, 0x11d3,
    {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d}
};

static EFI_GUID SMBIOS3_GUID = {
    0xf2fd1544, 0x9794, 0x4a2c,
    {0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94}
};

/* ══════════════════════════════════════════════════════════════
 * CPUID Detection
 * ══════════════════════════════════════════════════════════════ */

/**
 * cpuid - Execute CPUID instruction safely
 * @leaf: CPUID leaf (EAX input)
 * @eax, @ebx, @ecx, @edx: Output registers
 */
static void cpuid(UINT32 leaf, UINT32 *eax, UINT32 *ebx, UINT32 *ecx, UINT32 *edx) {
    __asm__ __volatile__(
        "cpuid"
        : "=a" (*eax), "=b" (*ebx), "=c" (*ecx), "=d" (*edx)
        : "a" (leaf)
    );
}

/**
 * check_cpuid_hypervisor - Check CPUID hypervisor bit
 *
 * Leaf 0x1, ECX bit 31 indicates hypervisor presence.
 * This is the most reliable VM detection method.
 *
 * Returns: TRUE if hypervisor detected, FALSE otherwise
 */
static BOOLEAN check_cpuid_hypervisor(void) {
    UINT32 eax, ebx, ecx, edx;
    cpuid(0x1, &eax, &ebx, &ecx, &edx);
    
    /* Bit 31 of ECX = hypervisor present */
    return (ecx & (1U << 31)) != 0;
}

/**
 * get_hypervisor_vendor - Get hypervisor vendor string via CPUID
 * @vendor: 13-byte buffer for vendor string (12 chars + null)
 *
 * Leaf 0x40000000 returns hypervisor vendor:
 *  - "KVMKVMKVM\0\0\0" = QEMU/KVM
 *  - "VBoxVBoxVBox" = VirtualBox
 *  - "VMwareVMware" = VMware
 *  - "Microsoft Hv" = Hyper-V
 *
 * Returns: TRUE if vendor string obtained
 */
static BOOLEAN get_hypervisor_vendor(char *vendor) {
    UINT32 eax, ebx, ecx, edx;
    
    /* Check if leaf 0x40000000 is supported */
    cpuid(0x40000000, &eax, &ebx, &ecx, &edx);
    if (eax < 0x40000000) return FALSE;
    
    /* Vendor string is in EBX, ECX, EDX */
    *(UINT32 *)(vendor + 0) = ebx;
    *(UINT32 *)(vendor + 4) = ecx;
    *(UINT32 *)(vendor + 8) = edx;
    vendor[12] = '\0';
    
    return TRUE;
}

/* ══════════════════════════════════════════════════════════════
 * SMBIOS String Analysis
 * ══════════════════════════════════════════════════════════════ */

/**
 * ascii_contains - Case-insensitive substring search
 */
static BOOLEAN ascii_contains(const char *haystack, const char *needle) {
    if (!haystack || !needle) return FALSE;
    
    UINTN hlen = 0, nlen = 0;
    while (haystack[hlen]) hlen++;
    while (needle[nlen]) nlen++;
    
    if (nlen == 0 || nlen > hlen) return FALSE;
    
    for (UINTN i = 0; i <= hlen - nlen; i++) {
        BOOLEAN match = TRUE;
        for (UINTN j = 0; j < nlen; j++) {
            char h = haystack[i + j];
            char n = needle[j];
            
            /* Convert to lowercase */
            if (h >= 'A' && h <= 'Z') h += 32;
            if (n >= 'A' && n <= 'Z') n += 32;
            
            if (h != n) {
                match = FALSE;
                break;
            }
        }
        if (match) return TRUE;
    }
    return FALSE;
}

/**
 * check_smbios_vm_strings - Scan SMBIOS for VM signatures
 * @SystemTable: EFI System Table
 *
 * Searches SMBIOS strings for common VM indicators:
 *  - "QEMU", "Bochs"
 *  - "VirtualBox", "innotek", "Oracle"
 *  - "VMware", "VMW"
 *  - "Microsoft", "Virtual"
 *  - "Parallels"
 *
 * Returns: VM_TYPE if detected, VM_NONE otherwise
 */
static VM_TYPE check_smbios_vm_strings(EFI_SYSTEM_TABLE *ST) {
    void *smbios_ptr = NULL;
    
    /* Try SMBIOS 3.0 first */
    for (UINTN i = 0; i < ST->NumberOfTableEntries; i++) {
        if (CompareMem(&ST->ConfigurationTable[i].VendorGuid, 
                       &SMBIOS3_GUID, sizeof(EFI_GUID)) == 0) {
            smbios_ptr = ST->ConfigurationTable[i].VendorTable;
            break;
        }
    }
    
    /* Fallback to SMBIOS 2.x */
    if (!smbios_ptr) {
        for (UINTN i = 0; i < ST->NumberOfTableEntries; i++) {
            if (CompareMem(&ST->ConfigurationTable[i].VendorGuid,
                           &SMBIOS_GUID, sizeof(EFI_GUID)) == 0) {
                smbios_ptr = ST->ConfigurationTable[i].VendorTable;
                break;
            }
        }
    }
    
    if (!smbios_ptr) return VM_NONE;
    
    /* Get table address and scan strings */
    UINT8 *table_addr = NULL;
    UINTN table_len = 0;
    
    /* Extract from SMBIOS 3.0 structure */
    if (*(UINT64 *)smbios_ptr != 0) {
        UINT8 *ep = (UINT8 *)smbios_ptr;
        if (ep[15] >= 3) {  /* Version >= 3.0 */
            table_addr = (UINT8 *)(UINTN)(*(UINT64 *)(ep + 16));
            table_len = *(UINT32 *)(ep + 12);
        } else {  /* Version 2.x */
            table_addr = (UINT8 *)(UINTN)(*(UINT32 *)(ep + 24));
            table_len = *(UINT16 *)(ep + 22);
        }
    }
    
    if (!table_addr || table_len < 32 || table_len > 0x100000) return VM_NONE;
    
    /* Scan for VM strings (simple linear search) */
    for (UINTN i = 0; i < table_len - 4; i++) {
        const char *str = (const char *)(table_addr + i);
        
        /* QEMU/KVM detection */
        if (ascii_contains(str, "qemu") || ascii_contains(str, "bochs")) {
            return VM_QEMU;
        }
        
        /* VirtualBox detection */
        if (ascii_contains(str, "virtualbox") || ascii_contains(str, "vbox") ||
            ascii_contains(str, "innotek") || ascii_contains(str, "oracle")) {
            return VM_VIRTUALBOX;
        }
        
        /* VMware detection */
        if (ascii_contains(str, "vmware") || ascii_contains(str, "vmw")) {
            return VM_VMWARE;
        }
        
        /* Hyper-V detection */
        if (ascii_contains(str, "microsoft") && ascii_contains(str, "virtual")) {
            return VM_HYPERV;
        }
        
        /* Parallels detection */
        if (ascii_contains(str, "parallels")) {
            return VM_PARALLELS;
        }
    }
    
    return VM_NONE;
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * detect_virtualization - Multi-stage VM detection
 */
VM_TYPE detect_virtualization(EFI_SYSTEM_TABLE *SystemTable) {
    /* Stage 1: CPUID hypervisor bit (most reliable) */
    if (!check_cpuid_hypervisor()) {
        return VM_NONE;  /* Bare metal */
    }
    
    /* Stage 2: CPUID vendor string */
    char vendor[13];
    if (get_hypervisor_vendor(vendor)) {
        if (ascii_contains(vendor, "kvm")) return VM_QEMU;
        if (ascii_contains(vendor, "vbox")) return VM_VIRTUALBOX;
        if (ascii_contains(vendor, "vmware")) return VM_VMWARE;
        if (ascii_contains(vendor, "microsoft")) return VM_HYPERV;
        if (ascii_contains(vendor, "parallels")) return VM_PARALLELS;
    }
    
    /* Stage 3: SMBIOS string analysis */
    VM_TYPE smbios_result = check_smbios_vm_strings(SystemTable);
    if (smbios_result != VM_NONE) {
        return smbios_result;
    }
    
    /* Hypervisor detected but vendor unknown */
    return VM_UNKNOWN;
}

/**
 * get_vm_name - Convert VM_TYPE to string
 */
const CHAR16 *get_vm_name(VM_TYPE type) {
    switch (type) {
        case VM_NONE:       return L"Bare Metal";
        case VM_QEMU:       return L"QEMU/KVM";
        case VM_VIRTUALBOX: return L"VirtualBox";
        case VM_VMWARE:     return L"VMware";
        case VM_HYPERV:     return L"Hyper-V";
        case VM_PARALLELS:  return L"Parallels";
        case VM_UNKNOWN:    return L"Unknown Hypervisor";
        default:            return L"Error";
    }
}

/**
 * show_vm_warning - Display prominent VM detection warning
 */
void show_vm_warning(VM_TYPE type, EFI_SYSTEM_TABLE *SystemTable) {
    if (type == VM_NONE) return;
    
    Print(L"\n");
    Print(L"  ╔═══════════════════════════════════════════════════════════════╗\n");
    Print(L"  ║  ⚠️  AVISO: VIRTUALIZACAO DETECTADA                           ║\n");
    Print(L"  ╔═══════════════════════════════════════════════════════════════╗\n");
    Print(L"  ║                                                               ║\n");
    Print(L"  ║  Ambiente: %-48s║\n", get_vm_name(type));
    Print(L"  ║                                                               ║\n");
    Print(L"  ║  RISCO DE DUPLA DETECCAO:                                     ║\n");
    Print(L"  ║  - Anti-cheats podem detectar assinaturas de VM               ║\n");
    Print(L"  ║  - Spoofing + VM = Alta probabilidade de ban                  ║\n");
    Print(L"  ║                                                               ║\n");
    Print(L"  ║  RECOMENDACAO:                                                ║\n");
    Print(L"  ║  Use em hardware bare metal para maxima efetividade           ║\n");
    Print(L"  ║                                                               ║\n");
    Print(L"  ╚═══════════════════════════════════════════════════════════════╝\n");
    Print(L"\n");
    
    /* Wait 3 seconds for user to read */
    uefi_call_wrapper(SystemTable->BootServices->Stall, 1, 3000000);
}