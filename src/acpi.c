#include "acpi.h"
#include "display.h"
#include "prng.h"
#include "hwprofiles.h"
#include <efi.h>
#include <efilib.h>

/**
 * Implementação do Spoofing ACPI
 * * Sobrescreve OemId, OemTableId e CreatorId em todas as tabelas (RSDP, XSDT, RSDT).
 * * Utiliza um Cache de Clonagem para garantir que tabelas compartilhadas 
 * (apontadas simultaneamente pelo XSDT e RSDT) não sejam duplicadas na memória.
 */

/* GUIDs Padrão UEFI para localização do RSDP */
static EFI_GUID ACPI1_GUID = { 
    0xeb9d2d30, 0x2d88, 0x11d3, 
    {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d} 
};
static EFI_GUID ACPI2_GUID = {
    0x8868e871, 0xe4f1, 0x11d3,
    {0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81}
};

/* ACPI Table Signatures para sanitização */
#define ACPI_SIG_SLIC 0x43494C53  /* 'SLIC' - OEM License/Activation Table */
#define ACPI_SIG_MSDM 0x4D44534D  /* 'MSDM' - Microsoft OEM Software Key */

/* ══════════════════════════════════════════════════════════════
 * Estruturas e Macros ACPI
 * ══════════════════════════════════════════════════════════════ */

#pragma pack(1)

typedef struct {
    UINT32 Signature;
    UINT32 Length;
    UINT8  Revision;
    UINT8  Checksum;
    UINT8  OemId[6];
    UINT64 OemTableId;
    UINT32 OemRevision;
    UINT32 CreatorId;
    UINT32 CreatorRevision;
} ACPI_SDT_HEADER;

typedef struct {
    CHAR8  Signature[8];
    UINT8  Checksum;
    UINT8  OemId[6];
    UINT8  Revision;
    UINT32 RsdtAddress;
    UINT32 Length;
    UINT64 XsdtAddress;
    UINT8  ExtendedChecksum;
    UINT8  Reserved[3];
} RSDP_20;

#pragma pack()

#define ACPI_SIG_FADT 0x50434146 /* 'FACP' em little-endian */

/* Offsets conhecidos dentro da tabela FADT (Fixed ACPI Description Table) */
#define FADT_OFFSET_FACS_32  40  /* FIRMWARE_CTRL */
#define FADT_OFFSET_DSDT_32  44  /* DSDT */
#define FADT_OFFSET_FACS_64  132 /* X_FIRMWARE_CTRL */
#define FADT_OFFSET_DSDT_64  140 /* X_DSDT */

/* ══════════════════════════════════════════════════════════════
 * Sistema de Cache de Clonagem (Evita duplicação de tabelas)
 * ══════════════════════════════════════════════════════════════ */

#define MAX_CLONE_CACHE 64
static struct { UINTN orig; UINTN cloned; } clone_cache[MAX_CLONE_CACHE];
static UINTN clone_cache_count = 0;

static UINTN cache_lookup(UINTN orig_addr) {
    for (UINTN i = 0; i < clone_cache_count; i++)
        if (clone_cache[i].orig == orig_addr) return clone_cache[i].cloned;
    return 0;
}

static void cache_insert(UINTN orig_addr, UINTN cloned_addr) {
    if (clone_cache_count < MAX_CLONE_CACHE) {
        clone_cache[clone_cache_count].orig = orig_addr;
        clone_cache[clone_cache_count].cloned = cloned_addr;
        clone_cache_count++;
    }
}

/* ══════════════════════════════════════════════════════════════
 * Helpers e Utilitários de Checksum
 * ══════════════════════════════════════════════════════════════ */

/**
 * fix_acpi_checksum - Recalcula o checksum de 8-bits padrão ACPI
 */
static void fix_acpi_checksum(ACPI_SDT_HEADER *hdr) {
    UINT8 *ptr = (UINT8 *)hdr;
    UINT8 sum = 0;
    hdr->Checksum = 0;
    for (UINTN i = 0; i < hdr->Length; i++) sum += ptr[i];
    hdr->Checksum = (UINT8)(0x100 - sum);
}

/**
 * fix_rsdp_checksums - Recalcula os dois checksums do RSDP (Base e Extendido)
 */
static void fix_rsdp_checksums(RSDP_20 *rsdp) {
    UINT8 *ptr = (UINT8 *)rsdp;
    UINT8 sum = 0;
    
    rsdp->Checksum = 0;
    for (UINTN i = 0; i < 20; i++) sum += ptr[i];
    rsdp->Checksum = (UINT8)(0x100 - sum);
    
    if (rsdp->Revision >= 2 && rsdp->Length > 20) {
        rsdp->ExtendedChecksum = 0;
        sum = 0;
        for (UINTN i = 0; i < rsdp->Length; i++) sum += ptr[i];
        rsdp->ExtendedChecksum = (UINT8)(0x100 - sum);
    }
}

static void *clone_buf(EFI_BOOT_SERVICES *bs, const void *src, UINTN size) {
    void *dst = NULL;
    EFI_STATUS st = uefi_call_wrapper(bs->AllocatePool, 3,
                                       EfiACPIReclaimMemory, size, &dst);
    if (EFI_ERROR(st) || !dst) return NULL;
    uefi_call_wrapper(bs->CopyMem, 3, dst, (void *)src, size);
    return dst;
}

static void ascii_copy6(UINT8 *dst, const CHAR8 *src) {
    for (int i = 0; i < 6; i++) dst[i] = src[i] ? src[i] : ' ';
}

/* ══════════════════════════════════════════════════════════════
 * ACPI License Table Sanitization
 * ══════════════════════════════════════════════════════════════ */

/**
 * sanitize_slic_table - Randomize SLIC table unique identifiers
 * @hdr: SLIC table header
 *
 * SLIC (Software Licensing) tables contain unique motherboard
 * identifiers used for OEM activation. We randomize:
 *  - Marker section (vendor-specific data)
 *  - Public Key section (unique crypto keys)
 *  - Signature section (vendor signatures)
 *
 * Structure:
 *  [Header 36 bytes] [Marker] [Public Key] [Signature]
 */
static void sanitize_slic_table(ACPI_SDT_HEADER *hdr) {
    if (!hdr || hdr->Length <= sizeof(ACPI_SDT_HEADER)) return;
    
    /* SLIC has variable structures after header */
    UINT8 *data = (UINT8 *)hdr + sizeof(ACPI_SDT_HEADER);
    UINTN data_len = hdr->Length - sizeof(ACPI_SDT_HEADER);
    
    /* Randomize everything except first 16 bytes (structure type markers) */
    if (data_len > 16) {
        prng_fill(data + 16, data_len - 16);
    }
    
    fix_acpi_checksum(hdr);
}

/**
 * sanitize_msdm_table - Randomize MSDM OEM software key
 * @hdr: MSDM table header
 *
 * MSDM (Microsoft Data Management) contains the OEM Windows
 * product key embedded in BIOS. We randomize:
 *  - Software Licensing Version (offset 36)
 *  - Data Type (offset 40)
 *  - Data Reserved (offset 44)
 *  - Data Length (offset 48)
 *  - Product Key (offset 52+, typically 29 bytes)
 *
 * Structure:
 *  [Header 36 bytes] [Version 4] [Type 4] [Reserved 4] [Length 4] [Key 29+]
 */
static void sanitize_msdm_table(ACPI_SDT_HEADER *hdr) {
    if (!hdr || hdr->Length < 65) return;  /* Minimum MSDM size */
    
    UINT8 *data = (UINT8 *)hdr;
    
    /* Offset 52: Product Key (29 bytes) */
    if (hdr->Length >= 81) {
        /* Generate realistic Windows key format: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX */
        const char valid_chars[] = "BCDFGHJKMPQRTVWXY2346789";
        UINTN valid_len = sizeof(valid_chars) - 1;
        
        for (UINTN i = 0; i < 29; i++) {
            if (i == 5 || i == 11 || i == 17 || i == 23) {
                data[52 + i] = '-';  /* Hyphens */
            } else {
                data[52 + i] = valid_chars[prng_next() % valid_len];
            }
        }
    }
    
    /* Randomize Version/Type/Reserved fields (offsets 36-51) */
    prng_fill(data + 36, 16);
    
    fix_acpi_checksum(hdr);
}

/**
 * sanitize_license_tables - Apply sanitization to SLIC/MSDM if present
 * @tbl: ACPI table header to check and sanitize
 */
static void sanitize_license_tables(ACPI_SDT_HEADER *tbl) {
    if (!tbl) return;
    
    if (tbl->Signature == ACPI_SIG_SLIC) {
        sanitize_slic_table(tbl);
    } else if (tbl->Signature == ACPI_SIG_MSDM) {
        sanitize_msdm_table(tbl);
    }
}

/**
 * patch_oem - Aplica o perfil de hardware nos identificadores da tabela
 */
static void patch_oem(ACPI_SDT_HEADER *hdr) {
    if (!hdr) return;
    const HW_PROFILE *prof = hwprofile_select();
    
    ascii_copy6(hdr->OemId, (const CHAR8*)prof->AcpiOemId);
    
    const CHAR8 *tid = (const CHAR8*)prof->AcpiOemTableId;
    UINT8 *p = (UINT8 *)&hdr->OemTableId;
    for (int i = 0; i < 8; i++) p[i] = tid[i] ? tid[i] : ' ';
    
    const CHAR8 *cid = (const CHAR8*)prof->AcpiCreatorId;
    UINT8 *c = (UINT8 *)&hdr->CreatorId;
    for (int i = 0; i < 4; i++) c[i] = cid[i] ? cid[i] : ' ';
    
    hdr->CreatorRevision = prof->AcpiCreatorRev;
    fix_acpi_checksum(hdr);
}

/* ══════════════════════════════════════════════════════════════
 * Modificação Profunda (Deep Clone & Patch)
 * ══════════════════════════════════════════════════════════════ */

/**
 * clone_and_patch_table - Clona uma tabela de sistema e verifica dependências
 * * Caso seja a FADT, desce um nível a mais para clonar e patchear
 * as tabelas DSDT e FACS embarcadas nela.
 */
static ACPI_SDT_HEADER *clone_and_patch_table(EFI_BOOT_SERVICES *bs, ACPI_SDT_HEADER *orig) {
    if (!orig || orig->Length < sizeof(ACPI_SDT_HEADER) || orig->Length > 0x200000) 
        return NULL;

    UINTN cached = cache_lookup((UINTN)orig);
    if (cached) return (ACPI_SDT_HEADER *)cached;

    ACPI_SDT_HEADER *tbl = clone_buf(bs, orig, orig->Length);
    if (!tbl) return NULL;
    
    cache_insert((UINTN)orig, (UINTN)tbl);

    /* Tratamento especial para a FADT (Aponta para DSDT e FACS) */
    if (tbl->Signature == ACPI_SIG_FADT) {
        UINT8 *fadt = (UINT8 *)tbl;

        /* 1. Clonar e interceptar DSDT */
        UINT64 dsdt_addr = 0;
        if (tbl->Length >= FADT_OFFSET_DSDT_64 + 8) 
            dsdt_addr = *(UINT64 *)(fadt + FADT_OFFSET_DSDT_64);
        if (dsdt_addr == 0 && tbl->Length >= FADT_OFFSET_DSDT_32 + 4) 
            dsdt_addr = (UINT64)(*(UINT32 *)(fadt + FADT_OFFSET_DSDT_32));
            
        if (dsdt_addr) {
            ACPI_SDT_HEADER *orig_dsdt = (ACPI_SDT_HEADER *)(UINTN)dsdt_addr;
            if (orig_dsdt->Length >= sizeof(ACPI_SDT_HEADER) && orig_dsdt->Length < 0x200000) {
                UINTN cd = cache_lookup((UINTN)orig_dsdt);
                ACPI_SDT_HEADER *new_dsdt = cd ? (ACPI_SDT_HEADER *)cd : NULL;
                
                if (!new_dsdt) {
                    new_dsdt = clone_buf(bs, orig_dsdt, orig_dsdt->Length);
                    if (new_dsdt) { 
                        cache_insert((UINTN)orig_dsdt, (UINTN)new_dsdt); 
                        patch_oem(new_dsdt); 
                    }
                }
                
                if (new_dsdt) {
                    if (tbl->Length >= FADT_OFFSET_DSDT_32 + 4) 
                        *(UINT32 *)(fadt + FADT_OFFSET_DSDT_32) = (UINT32)(UINTN)new_dsdt;
                    if (tbl->Length >= FADT_OFFSET_DSDT_64 + 8) 
                        *(UINT64 *)(fadt + FADT_OFFSET_DSDT_64) = (UINT64)(UINTN)new_dsdt;
                }
            }
        }

        /* 2. Clonar FACS (Não possui Header SDT completo, apenas assinatura 'FACS') */
        UINT64 facs_addr = 0;
        if (tbl->Length >= FADT_OFFSET_FACS_64 + 8) 
            facs_addr = *(UINT64 *)(fadt + FADT_OFFSET_FACS_64);
        if (facs_addr == 0 && tbl->Length >= FADT_OFFSET_FACS_32 + 4) 
            facs_addr = (UINT64)(*(UINT32 *)(fadt + FADT_OFFSET_FACS_32));
            
        if (facs_addr) {
            UINT32 facs_len = *(UINT32 *)((UINTN)facs_addr + 4); /* Tamanho está no offset 4 */
            if (facs_len >= 64 && facs_len < 0x10000) {
                UINTN cf = cache_lookup(facs_addr);
                void *new_facs = cf ? (void *)cf : clone_buf(bs, (void *)(UINTN)facs_addr, facs_len);
                
                if (new_facs && !cf) cache_insert(facs_addr, (UINTN)new_facs);
                
                if (new_facs) {
                    if (tbl->Length >= FADT_OFFSET_FACS_32 + 4) 
                        *(UINT32 *)(fadt + FADT_OFFSET_FACS_32) = (UINT32)(UINTN)new_facs;
                    if (tbl->Length >= FADT_OFFSET_FACS_64 + 8) 
                        *(UINT64 *)(fadt + FADT_OFFSET_FACS_64) = (UINT64)(UINTN)new_facs;
                }
            }
        }
    }

    patch_oem(tbl);
    sanitize_license_tables(tbl);
    return tbl;
}

/**
 * patch_original_tables_inplace - Estratégia B (Modifica tabelas originais da placa-mãe)
 * * Importante para sistemas onde o Boot Manager valida ponteiros físicos.
 */
static void patch_original_tables_inplace(RSDP_20 *rsdp) {
    if (!rsdp) return;
    const HW_PROFILE *prof = hwprofile_select();

    ascii_copy6(rsdp->OemId, (const CHAR8*)prof->AcpiOemId);
    fix_rsdp_checksums(rsdp);

    /* Patch XSDT */
    if (rsdp->Revision >= 2 && rsdp->XsdtAddress) {
        ACPI_SDT_HEADER *xsdt = (ACPI_SDT_HEADER *)(UINTN)rsdp->XsdtAddress;
        if (xsdt->Length > sizeof(ACPI_SDT_HEADER) && xsdt->Length < 0x100000) {
            UINTN count = (xsdt->Length - sizeof(ACPI_SDT_HEADER)) / sizeof(UINT64);
            UINT64 *entries = (UINT64 *)((UINT8 *)xsdt + sizeof(ACPI_SDT_HEADER));
            
            for (UINTN i = 0; i < count; i++) {
                if (entries[i] == 0) continue;
                ACPI_SDT_HEADER *tbl = (ACPI_SDT_HEADER *)(UINTN)entries[i];
                if (tbl->Length >= sizeof(ACPI_SDT_HEADER) && tbl->Length < 0x200000) {
                    if (tbl->Signature == ACPI_SIG_FADT) {
                        UINT8 *fadt = (UINT8 *)tbl;
                        UINT64 da = 0;
                        if (tbl->Length >= FADT_OFFSET_DSDT_64 + 8) da = *(UINT64 *)(fadt + FADT_OFFSET_DSDT_64);
                        if (da == 0 && tbl->Length >= FADT_OFFSET_DSDT_32 + 4) da = (UINT64)(*(UINT32 *)(fadt + FADT_OFFSET_DSDT_32));
                        if (da) {
                            ACPI_SDT_HEADER *dsdt = (ACPI_SDT_HEADER *)(UINTN)da;
                            if (dsdt->Length >= sizeof(ACPI_SDT_HEADER) && dsdt->Length < 0x200000)
                                patch_oem(dsdt);
                        }
                    }
                    patch_oem(tbl);
                    sanitize_license_tables(tbl);
                }
            }
            patch_oem(xsdt);
        }
    }

    /* Patch RSDT */
    if (rsdp->RsdtAddress) {
        ACPI_SDT_HEADER *rsdt = (ACPI_SDT_HEADER *)(UINTN)rsdp->RsdtAddress;
        if (rsdt->Length >= sizeof(ACPI_SDT_HEADER) && rsdt->Length < 0x100000) {
            UINTN count = (rsdt->Length - sizeof(ACPI_SDT_HEADER)) / sizeof(UINT32);
            UINT32 *entries = (UINT32 *)((UINT8 *)rsdt + sizeof(ACPI_SDT_HEADER));
            
            for (UINTN i = 0; i < count; i++) {
                if (entries[i] == 0) continue;
                ACPI_SDT_HEADER *tbl = (ACPI_SDT_HEADER *)(UINTN)entries[i];
                if (tbl->Length >= sizeof(ACPI_SDT_HEADER) && tbl->Length < 0x200000) {
                    if (tbl->Signature == ACPI_SIG_FADT) {
                        UINT8 *fadt = (UINT8 *)tbl;
                        UINT64 da = 0;
                        if (tbl->Length >= FADT_OFFSET_DSDT_64 + 8) da = *(UINT64 *)(fadt + FADT_OFFSET_DSDT_64);
                        if (da == 0 && tbl->Length >= FADT_OFFSET_DSDT_32 + 4) da = (UINT64)(*(UINT32 *)(fadt + FADT_OFFSET_DSDT_32));
                        if (da) {
                            ACPI_SDT_HEADER *dsdt = (ACPI_SDT_HEADER *)(UINTN)da;
                            if (dsdt->Length >= sizeof(ACPI_SDT_HEADER) && dsdt->Length < 0x200000)
                                patch_oem(dsdt);
                        }
                    }
                    patch_oem(tbl);
                    sanitize_license_tables(tbl);
                }
            }
            patch_oem(rsdt);
        }
    }
}

/* ══════════════════════════════════════════════════════════════
 * Implementação da API Pública
 * ══════════════════════════════════════════════════════════════ */

void spoof_acpi(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle; /* Evitar warning */
    
    print_section(L"ACPI SPOOF");
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    const HW_PROFILE *prof = hwprofile_select();
    clone_cache_count = 0;

    RSDP_20 *orig_rsdp = NULL;
    UINTN idx_v2 = (UINTN)-1, idx_v1 = (UINTN)-1;
    
    for (UINTN i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        if (CompareMem(&SystemTable->ConfigurationTable[i].VendorGuid,
                       &ACPI2_GUID, sizeof(EFI_GUID)) == 0) {
            if (idx_v2 == (UINTN)-1) {
                orig_rsdp = (RSDP_20 *)SystemTable->ConfigurationTable[i].VendorTable;
                idx_v2 = i;
            }
        }
        if (CompareMem(&SystemTable->ConfigurationTable[i].VendorGuid,
                       &ACPI1_GUID, sizeof(EFI_GUID)) == 0) {
            if (idx_v1 == (UINTN)-1) {
                if (!orig_rsdp) orig_rsdp = (RSDP_20 *)SystemTable->ConfigurationTable[i].VendorTable;
                idx_v1 = i;
            }
        }
    }

    if (!orig_rsdp) { print_fail(L"RSDP nao encontrado"); return; }
    Print(L"  │  Perfil ACPI  : %a\n", prof->AcpiOemId);

    /* Executa a estratégia B primeiro (Patching na tabela física) */
    patch_original_tables_inplace(orig_rsdp);
    Print(L"  │  In-place     : Tabelas originais patcheadas\n");

    /* Executa a estratégia A (Deep Clone) e substitui o ponteiro do UEFI */
    UINTN rsdp_size = (orig_rsdp->Revision >= 2 && orig_rsdp->Length >= 33) ? orig_rsdp->Length : 20;
    RSDP_20 *new_rsdp = clone_buf(bs, orig_rsdp, rsdp_size);
    if (!new_rsdp) { print_fail(L"Clone RSDP falhou"); return; }
    
    ascii_copy6(new_rsdp->OemId, (const CHAR8*)prof->AcpiOemId);

    UINTN sub_count = 0;
    UINTN sanitized_count = 0;

    if (orig_rsdp->Revision >= 2 && orig_rsdp->XsdtAddress) {
        ACPI_SDT_HEADER *orig_xsdt = (ACPI_SDT_HEADER *)(UINTN)orig_rsdp->XsdtAddress;
        ACPI_SDT_HEADER *new_xsdt = clone_buf(bs, orig_xsdt, orig_xsdt->Length);
        if (new_xsdt && new_xsdt->Length > sizeof(ACPI_SDT_HEADER)) {
            UINTN ec = (new_xsdt->Length - sizeof(ACPI_SDT_HEADER)) / sizeof(UINT64);
            UINT64 *entries = (UINT64 *)((UINT8 *)new_xsdt + sizeof(ACPI_SDT_HEADER));
            
            for (UINTN i = 0; i < ec; i++) {
                if (entries[i] == 0) continue;
                ACPI_SDT_HEADER *ns = clone_and_patch_table(bs, (ACPI_SDT_HEADER *)(UINTN)entries[i]);
                if (ns) { 
                    entries[i] = (UINT64)(UINTN)ns; 
                    sub_count++;
                    if (ns->Signature == ACPI_SIG_SLIC || ns->Signature == ACPI_SIG_MSDM) {
                        sanitized_count++;
                    }
                }
            }
            patch_oem(new_xsdt);
            new_rsdp->XsdtAddress = (UINT64)(UINTN)new_xsdt;
        }
    }

    if (orig_rsdp->RsdtAddress) {
        ACPI_SDT_HEADER *orig_rsdt = (ACPI_SDT_HEADER *)(UINTN)orig_rsdp->RsdtAddress;
        if (orig_rsdt->Length >= sizeof(ACPI_SDT_HEADER) && orig_rsdt->Length < 0x100000) {
            ACPI_SDT_HEADER *new_rsdt = clone_buf(bs, orig_rsdt, orig_rsdt->Length);
            if (new_rsdt && new_rsdt->Length > sizeof(ACPI_SDT_HEADER)) {
                UINTN ec = (new_rsdt->Length - sizeof(ACPI_SDT_HEADER)) / sizeof(UINT32);
                UINT32 *entries = (UINT32 *)((UINT8 *)new_rsdt + sizeof(ACPI_SDT_HEADER));
                
                for (UINTN i = 0; i < ec; i++) {
                    if (entries[i] == 0) continue;
                    ACPI_SDT_HEADER *ns = clone_and_patch_table(bs, (ACPI_SDT_HEADER *)(UINTN)entries[i]);
                    if (ns) { 
                        entries[i] = (UINT32)(UINTN)ns; 
                        sub_count++;
                        if (ns->Signature == ACPI_SIG_SLIC || ns->Signature == ACPI_SIG_MSDM) {
                            sanitized_count++;
                        }
                    }
                }
                patch_oem(new_rsdt);
                new_rsdp->RsdtAddress = (UINT32)(UINTN)new_rsdt;
            }
        }
    }

    fix_rsdp_checksums(new_rsdp);

    BOOLEAN hooked = FALSE;
    if (idx_v2 != (UINTN)-1) {
        SystemTable->ConfigurationTable[idx_v2].VendorTable = new_rsdp;
        Print(L"  │  Hook V2.0    : OK (idx %d)\n", idx_v2);
        hooked = TRUE;
    }
    if (idx_v1 != (UINTN)-1) {
        SystemTable->ConfigurationTable[idx_v1].VendorTable = new_rsdp;
        Print(L"  │  Hook V1.0    : OK (idx %d)\n", idx_v1);
        hooked = TRUE;
    }

    Print(L"  │  Sub-tabelas  : %d (+ DSDT/FACS)\n", sub_count);
    Print(L"  │  Clone cache  : %d entradas\n", clone_cache_count);
    if (sanitized_count > 0) {
        Print(L"  │  Sanitizadas  : %d (SLIC/MSDM)\n", sanitized_count);
    }
    if (hooked) Print(L"  │  Status       : SPOOF APLICADO\n");
}

void collect_acpi(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle; /* Evitar warning */
    print_section(L"ACPI DUMP");
    
    RSDP_20 *rsdp = NULL;
    for (UINTN i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        if (CompareMem(&SystemTable->ConfigurationTable[i].VendorGuid,
                       &ACPI2_GUID, sizeof(EFI_GUID)) == 0) {
            rsdp = (RSDP_20 *)SystemTable->ConfigurationTable[i].VendorTable;
            break;
        }
    }
    if (!rsdp) { print_fail(L"ACPI 2.0 nao encontrado"); return; }

    Print(L"  │  RSDP         : 0x%016lx  rev=%d\n", (UINT64)rsdp, rsdp->Revision);
    Print(L"  │  OEM ID       : %c%c%c%c%c%c\n",
          rsdp->OemId[0] ? rsdp->OemId[0] : ' ', rsdp->OemId[1] ? rsdp->OemId[1] : ' ',
          rsdp->OemId[2] ? rsdp->OemId[2] : ' ', rsdp->OemId[3] ? rsdp->OemId[3] : ' ', 
          rsdp->OemId[4] ? rsdp->OemId[4] : ' ', rsdp->OemId[5] ? rsdp->OemId[5] : ' ');

    if (rsdp->Revision >= 2 && rsdp->XsdtAddress) {
        ACPI_SDT_HEADER *xsdt = (ACPI_SDT_HEADER *)(UINTN)rsdp->XsdtAddress;
        Print(L"  │  XSDT         : 0x%lx  (len=%d)\n", (UINT64)(UINTN)xsdt, xsdt->Length);
        
        if (xsdt->Length > sizeof(ACPI_SDT_HEADER)) {
            UINTN count = (xsdt->Length - sizeof(ACPI_SDT_HEADER)) / sizeof(UINT64);
            UINT64 *entries = (UINT64 *)((UINT8 *)xsdt + sizeof(ACPI_SDT_HEADER));
            Print(L"  │\n");
            for (UINTN i = 0; i < count && i < 24; i++) {
                if (entries[i] == 0) continue;
                ACPI_SDT_HEADER *tbl = (ACPI_SDT_HEADER *)(UINTN)entries[i];
                UINT8 *sig = (UINT8 *)&tbl->Signature;
                
                UINT8 sum = 0, *raw = (UINT8 *)tbl;
                for (UINTN j = 0; j < tbl->Length; j++) sum += raw[j];
                
                Print(L"  │  [%02d] %c%c%c%c  oem=%c%c%c%c%c%c  cksum=%s\n",
                      i, sig[0], sig[1], sig[2], sig[3],
                      tbl->OemId[0] ? tbl->OemId[0] : ' ', tbl->OemId[1] ? tbl->OemId[1] : ' ', 
                      tbl->OemId[2] ? tbl->OemId[2] : ' ', tbl->OemId[3] ? tbl->OemId[3] : ' ', 
                      tbl->OemId[4] ? tbl->OemId[4] : ' ', tbl->OemId[5] ? tbl->OemId[5] : ' ',
                      (sum == 0) ? L"OK" : L"FAIL");
            }
        }
    }

    UINT8 *rp = (UINT8 *)rsdp;
    UINT8 sum1 = 0;
    for (UINTN i = 0; i < 20; i++) sum1 += rp[i];
    Print(L"  │\n  │  RSDP cksum   : %s\n", (sum1 == 0) ? L"OK" : L"FAIL");
    
    if (rsdp->Revision >= 2 && rsdp->Length > 20) {
        UINT8 sum2 = 0;
        for (UINTN i = 0; i < rsdp->Length; i++) sum2 += rp[i];
        Print(L"  │  RSDP ext     : %s\n", (sum2 == 0) ? L"OK" : L"FAIL");
    }
    Print(L"  │\n  └─ fim\n");
}