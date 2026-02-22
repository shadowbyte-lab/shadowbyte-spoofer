#include "memory.h"
#include "display.h"
#include <efi.h>
#include <efilib.h>

/* * Removi a função 'memory_type_str' que causava o warning 
 * porque ela não estava sendo chamada dentro de collect_memory_map.
 */

void collect_memory_map(EFI_SYSTEM_TABLE *SystemTable) {
    EFI_STATUS status;
    EFI_MEMORY_DESCRIPTOR *map = NULL;
    UINTN map_size = 0, map_key = 0, desc_size = 0;
    UINT32 desc_version = 0;
    
    print_section(L"MEMORY MAP");
    
    /* 1. Pega o tamanho necessário */
    status = uefi_call_wrapper(SystemTable->BootServices->GetMemoryMap, 5,
        &map_size, NULL, &map_key, &desc_size, &desc_version);
        
    if (status != EFI_BUFFER_TOO_SMALL) { 
        print_fail(L"Erro ao ler tamanho do mapa"); 
        return; 
    }
    
    /* 2. Aloca pool com margem de segurança */
    map_size += 16 * desc_size;
    status = uefi_call_wrapper(SystemTable->BootServices->AllocatePool, 3,
        EfiLoaderData, map_size, (VOID **)&map);
        
    if (EFI_ERROR(status)) { 
        print_fail(L"AllocatePool falhou"); 
        return; 
    }
    
    /* 3. Pega o mapa real */
    status = uefi_call_wrapper(SystemTable->BootServices->GetMemoryMap, 5,
        &map_size, map, &map_key, &desc_size, &desc_version);
        
    if (EFI_ERROR(status)) {
        print_fail(L"GetMemoryMap falhou");
        uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, map);
        return;
    }
    
    /* 4. Calcula RAM Total */
    UINTN count = map_size / desc_size;
    UINT64 total_conv = 0;
    
    /* Nota: %d em UEFI padrão pode não imprimir UINTN corretamente dependendo da lib, 
       mas no gnu-efi costuma funcionar. Se der erro, use %ld */
    Print(L"  │  Descritores: %d  |  Versao: %d\n", count, desc_version);
    
    for (UINTN i = 0; i < count; i++) {
        EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)map + (i * desc_size));
        /* Soma apenas memória convencional (RAM usável) */
        if (d->Type == EfiConventionalMemory) {
            total_conv += d->NumberOfPages * 4096;
        }
    }
    
    Print(L"  │  RAM Convencional: %ld MB\n", total_conv / (1024 * 1024));
    Print(L"  └─ fim\n");
    
    uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, map);
}