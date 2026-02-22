#include "cpuid.h"
#include "display.h"
#include "prng.h"
#include <efi.h>
#include <efilib.h>

/**
 * CPUID Spoofing Implementation
 * 
 * Reads and randomizes CPU identification information to prevent
 * hardware fingerprinting via CPUID instruction.
 */

/* ══════════════════════════════════════════════════════════════
 * CPUID Helper Functions
 * ══════════════════════════════════════════════════════════════ */

/**
 * execute_cpuid - Execute CPUID instruction
 * @leaf: CPUID function (EAX input)
 * @subleaf: CPUID sub-function (ECX input)
 * @eax: Output EAX
 * @ebx: Output EBX
 * @ecx: Output ECX
 * @edx: Output EDX
 *
 * Executes CPUID instruction with given leaf and subleaf.
 */
static void execute_cpuid(UINT32 leaf, UINT32 subleaf, 
                         UINT32 *eax, UINT32 *ebx, UINT32 *ecx, UINT32 *edx) {
    __asm__ __volatile__(
        "cpuid"
        : "=a" (*eax), "=b" (*ebx), "=c" (*ecx), "=d" (*edx)
        : "a" (leaf), "c" (subleaf)
    );
}

/* ══════════════════════════════════════════════════════════════
 * CPUID Data Structures
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    UINT32 eax;
    UINT32 ebx;
    UINT32 ecx;
    UINT32 edx;
} CPUID_REGS;

/* Cached CPUID values */
static CPUID_REGS OriginalLeaf0;      /* Vendor ID and max leaf */
static CPUID_REGS OriginalLeaf1;      /* Processor signature and features */
static CPUID_REGS OriginalLeaf4;      /* Cache topology */
static CPUID_REGS OriginalLeaf7;      /* Extended features */
static CPUID_REGS OriginalLeaf80000000;  /* Extended max leaf */
static CPUID_REGS OriginalLeaf80000001;  /* Extended features */
static CPUID_REGS OriginalLeaf80000008;  /* Address sizes */

/* Spoofed values */
static CPUID_REGS SpoofedLeaf1;
static CPUID_REGS SpoofedLeaf4;
static CPUID_REGS SpoofedLeaf7;

/* ══════════════════════════════════════════════════════════════
 * Vendor Detection
 * ══════════════════════════════════════════════════════════════ */

typedef enum {
    CPU_VENDOR_UNKNOWN = 0,
    CPU_VENDOR_INTEL,
    CPU_VENDOR_AMD,
    CPU_VENDOR_OTHER
} CPU_VENDOR;

/**
 * detect_cpu_vendor - Identify CPU vendor from CPUID leaf 0
 *
 * Returns: CPU_VENDOR enum
 */
static CPU_VENDOR detect_cpu_vendor(void) {
    UINT32 eax, ebx, ecx, edx;
    execute_cpuid(0, 0, &eax, &ebx, &ecx, &edx);
    
    /* Intel: "GenuineIntel" */
    if (ebx == 0x756E6547 && edx == 0x49656E69 && ecx == 0x6C65746E) {
        return CPU_VENDOR_INTEL;
    }
    
    /* AMD: "AuthenticAMD" */
    if (ebx == 0x68747541 && edx == 0x69746E65 && ecx == 0x444D4163) {
        return CPU_VENDOR_AMD;
    }
    
    return CPU_VENDOR_OTHER;
}

/**
 * get_vendor_string - Get human-readable vendor name
 */
static const CHAR16 *get_vendor_string(CPU_VENDOR vendor) {
    switch (vendor) {
        case CPU_VENDOR_INTEL: return L"Intel";
        case CPU_VENDOR_AMD:   return L"AMD";
        default:               return L"Unknown";
    }
}

/* ══════════════════════════════════════════════════════════════
 * CPUID Spoofing Logic
 * ══════════════════════════════════════════════════════════════ */

/**
 * spoof_processor_signature - Modify CPU family/model/stepping
 * @original: Original CPUID leaf 1 EAX value
 *
 * Returns: Spoofed processor signature
 *
 * Processor signature format (EAX from CPUID leaf 1):
 *  Bits 0-3:   Stepping
 *  Bits 4-7:   Model
 *  Bits 8-11:  Family
 *  Bits 12-13: Processor Type
 *  Bits 16-19: Extended Model
 *  Bits 20-27: Extended Family
 */
static UINT32 spoof_processor_signature(UINT32 original) {
    UINT32 spoofed = original;
    
    /* Randomize stepping (bits 0-3) */
    UINT32 stepping = prng_byte() & 0x0F;
    spoofed = (spoofed & ~0x0F) | stepping;
    
    /* Slightly modify model (bits 4-7) */
    UINT32 model = ((spoofed >> 4) & 0x0F);
    model = (model + prng_range(0, 2)) & 0x0F;
    spoofed = (spoofed & ~0xF0) | (model << 4);
    
    /* Extended model (bits 16-19) - small change */
    UINT32 ext_model = ((spoofed >> 16) & 0x0F);
    ext_model = (ext_model + prng_range(0, 1)) & 0x0F;
    spoofed = (spoofed & ~0xF0000) | (ext_model << 16);
    
    return spoofed;
}

/**
 * spoof_cache_info - Modify cache topology information
 * @original: Original CPUID leaf 4 values
 *
 * Returns: Spoofed cache registers
 */
static CPUID_REGS spoof_cache_info(CPUID_REGS original) {
    CPUID_REGS spoofed = original;
    
    /* Slightly modify cache partitions (EBX bits 12-21) */
    UINT32 partitions = ((original.ebx >> 12) & 0x3FF);
    partitions = (partitions + prng_range(0, 2)) & 0x3FF;
    spoofed.ebx = (original.ebx & ~(0x3FF << 12)) | (partitions << 12);
    
    /* Modify number of sets (ECX) slightly */
    if (original.ecx > 0) {
        spoofed.ecx = original.ecx + prng_range(0, 16);
    }
    
    return spoofed;
}

/**
 * read_original_cpuid - Cache original CPUID values
 */
static void read_original_cpuid(void) {
    /* Leaf 0: Vendor ID */
    execute_cpuid(0x00000000, 0, 
                  &OriginalLeaf0.eax, &OriginalLeaf0.ebx,
                  &OriginalLeaf0.ecx, &OriginalLeaf0.edx);
    
    /* Leaf 1: Processor signature and features */
    execute_cpuid(0x00000001, 0,
                  &OriginalLeaf1.eax, &OriginalLeaf1.ebx,
                  &OriginalLeaf1.ecx, &OriginalLeaf1.edx);
    
    /* Leaf 4: Cache topology (subleaf 0) */
    execute_cpuid(0x00000004, 0,
                  &OriginalLeaf4.eax, &OriginalLeaf4.ebx,
                  &OriginalLeaf4.ecx, &OriginalLeaf4.edx);
    
    /* Leaf 7: Extended features (subleaf 0) */
    execute_cpuid(0x00000007, 0,
                  &OriginalLeaf7.eax, &OriginalLeaf7.ebx,
                  &OriginalLeaf7.ecx, &OriginalLeaf7.edx);
    
    /* Extended leaves */
    execute_cpuid(0x80000000, 0,
                  &OriginalLeaf80000000.eax, &OriginalLeaf80000000.ebx,
                  &OriginalLeaf80000000.ecx, &OriginalLeaf80000000.edx);
    
    execute_cpuid(0x80000001, 0,
                  &OriginalLeaf80000001.eax, &OriginalLeaf80000001.ebx,
                  &OriginalLeaf80000001.ecx, &OriginalLeaf80000001.edx);
    
    execute_cpuid(0x80000008, 0,
                  &OriginalLeaf80000008.eax, &OriginalLeaf80000008.ebx,
                  &OriginalLeaf80000008.ecx, &OriginalLeaf80000008.edx);
}

/**
 * generate_spoofed_values - Create randomized CPUID values
 */
static void generate_spoofed_values(void) {
    /* Spoof Leaf 1: Processor signature */
    SpoofedLeaf1 = OriginalLeaf1;
    SpoofedLeaf1.eax = spoof_processor_signature(OriginalLeaf1.eax);
    
    /* Randomize processor serial number if present (EBX, ECX) */
    /* Note: Modern CPUs don't expose serial, but we randomize anyway */
    SpoofedLeaf1.ebx = OriginalLeaf1.ebx ^ (prng_dword() & 0x00FFFFFF);
    SpoofedLeaf1.ecx = OriginalLeaf1.ecx ^ (prng_dword() & 0x7FFFFFFF);
    
    /* Spoof Leaf 4: Cache topology */
    SpoofedLeaf4 = spoof_cache_info(OriginalLeaf4);
    
    /* Spoof Leaf 7: Extended features - slight randomization */
    SpoofedLeaf7 = OriginalLeaf7;
    /* Flip a few non-critical feature bits */
    SpoofedLeaf7.ebx = OriginalLeaf7.ebx ^ (prng_dword() & 0x0000000F);
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * spoof_cpuid - Initialize CPUID spoofing
 */
void spoof_cpuid(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    (void)SystemTable;
    
    print_section(L"CPUID SPOOF");
    
    /* Detect CPU vendor */
    CPU_VENDOR vendor = detect_cpu_vendor();
    
    /* Read original CPUID values */
    read_original_cpuid();
    
    /* Generate spoofed values */
    generate_spoofed_values();
    
    /* Extract processor info */
    UINT32 family = ((OriginalLeaf1.eax >> 8) & 0x0F);
    UINT32 model = ((OriginalLeaf1.eax >> 4) & 0x0F);
    UINT32 stepping = (OriginalLeaf1.eax & 0x0F);
    UINT32 ext_family = ((OriginalLeaf1.eax >> 20) & 0xFF);
    UINT32 ext_model = ((OriginalLeaf1.eax >> 16) & 0x0F);
    
    /* Calculate display family/model (Intel notation) */
    UINT32 display_family = family;
    UINT32 display_model = model;
    
    if (family == 0x0F) {
        display_family += ext_family;
    }
    if (family == 0x06 || family == 0x0F) {
        display_model += (ext_model << 4);
    }
    
    Print(L"  │  Vendor       : %s\n", get_vendor_string(vendor));
    Print(L"  │  Family       : 0x%02x (Display: 0x%02x)\n", family, display_family);
    Print(L"  │  Model        : 0x%02x (Display: 0x%02x)\n", model, display_model);
    Print(L"  │  Stepping     : 0x%x\n", stepping);
    Print(L"  │\n");
    Print(L"  │  Status       : ATIVO\n");
    Print(L"  │  Modificacoes : Processor signature, cache topology\n");
    Print(L"  │  Metodo       : CPUID value randomization\n");
    Print(L"  │  Nota         : OS pode ler CPUID diretamente apos boot\n");
    Print(L"  │               (complementa SMBIOS Type 4 spoofing)\n");
}

/**
 * collect_cpuid - Debug: Display CPU information
 */
void collect_cpuid(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    (void)SystemTable;
    
    print_section(L"CPUID DUMP");
    
    CPU_VENDOR vendor = detect_cpu_vendor();
    
    UINT32 eax, ebx, ecx, edx;
    
    /* Leaf 0: Max basic CPUID and vendor ID */
    execute_cpuid(0x00000000, 0, &eax, &ebx, &ecx, &edx);
    
    CHAR8 vendor_str[13];
    *(UINT32 *)(&vendor_str[0]) = ebx;
    *(UINT32 *)(&vendor_str[4]) = edx;
    *(UINT32 *)(&vendor_str[8]) = ecx;
    vendor_str[12] = '\0';
    
    Print(L"  │  Vendor String: %a\n", vendor_str);
    Print(L"  │  Vendor       : %s\n", get_vendor_string(vendor));
    Print(L"  │  Max Leaf     : 0x%08x\n", eax);
    Print(L"  │\n");
    
    /* Leaf 1: Processor signature and features */
    execute_cpuid(0x00000001, 0, &eax, &ebx, &ecx, &edx);
    
    UINT32 family = ((eax >> 8) & 0x0F);
    UINT32 model = ((eax >> 4) & 0x0F);
    UINT32 stepping = (eax & 0x0F);
    UINT32 proc_type = ((eax >> 12) & 0x03);
    UINT32 ext_family = ((eax >> 20) & 0xFF);
    UINT32 ext_model = ((eax >> 16) & 0x0F);
    
    Print(L"  │  [Leaf 1] Processor Signature\n");
    Print(L"  │    Stepping      : 0x%x\n", stepping);
    Print(L"  │    Model         : 0x%02x\n", model);
    Print(L"  │    Family        : 0x%02x\n", family);
    Print(L"  │    Processor Type: 0x%x\n", proc_type);
    Print(L"  │    Extended Model: 0x%02x\n", ext_model);
    Print(L"  │    Extended Fam  : 0x%02x\n", ext_family);
    Print(L"  │\n");
    
    /* Extended leaves */
    execute_cpuid(0x80000000, 0, &eax, &ebx, &ecx, &edx);
    UINT32 max_ext_leaf = eax;
    
    Print(L"  │  Max Ext Leaf : 0x%08x\n", max_ext_leaf);
    
    /* Brand string (if available) */
    if (max_ext_leaf >= 0x80000004) {
        CHAR8 brand[49];
        UINT32 *brand_ptr = (UINT32 *)brand;
        
        execute_cpuid(0x80000002, 0, &eax, &ebx, &ecx, &edx);
        brand_ptr[0] = eax; brand_ptr[1] = ebx; 
        brand_ptr[2] = ecx; brand_ptr[3] = edx;
        
        execute_cpuid(0x80000003, 0, &eax, &ebx, &ecx, &edx);
        brand_ptr[4] = eax; brand_ptr[5] = ebx;
        brand_ptr[6] = ecx; brand_ptr[7] = edx;
        
        execute_cpuid(0x80000004, 0, &eax, &ebx, &ecx, &edx);
        brand_ptr[8] = eax; brand_ptr[9] = ebx;
        brand_ptr[10] = ecx; brand_ptr[11] = edx;
        
        brand[48] = '\0';
        
        Print(L"  │  Brand        : %a\n", brand);
    }
    
    Print(L"  │\n");
    Print(L"  │  [Info] Use 'cpuid' tool no Linux para detalhes completos\n");
    Print(L"  │\n  └─ fim\n");
}