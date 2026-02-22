#include <efi.h>
#include <efilib.h>
#include "display.h"
#include "prng.h"
#include "hwprofiles.h"
#include "smbios.h"
#include "acpi.h"
#include "nic.h"
#include "pci.h"
#include "utils.h"
#include "antivm.h"
#include "edid.h"
#include "disk.h"
#include "uefivar.h"
#include "tpm.h"
#include "cpuid.h"
#include "memmap.h"
#include "bstable.h"

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    InitializeLib(ImageHandle, SystemTable);
    
    /* Inicialização básica */
    display_init(SystemTable);

    /* ── BACKUP BOOT SERVICES TABLE (ANTES DE QUALQUER HOOK!) ── */
    backup_boot_services_table(SystemTable);

    /* Detecção de Virtualização */
    VM_TYPE vm = detect_virtualization(SystemTable);
    if (vm != VM_NONE) {
        show_vm_warning(vm, SystemTable);
    }

    print_noct_logo();
    
    Print(L"\n");
    Print(L"  ═══════════════════════════════════════════════════════════════\n");
    Print(L"  Noct Spoofer\n");
    Print(L"  ═══════════════════════════════════════════════════════════════\n");
    Print(L"\n");
    
    /* ── Carrega ou gera configuração ── */
    BOOLEAN has_config = config_load(SystemTable);
    BOOLEAN generate_new = FALSE;
    
    if (has_config) {
        const HW_PROFILE *saved_prof = config_get_profile();
        
        Print(L"  [✓] Configuracao existente detectada\n");
        Print(L"  ├─ Boot Count: %d\n", g_Config.BootCount);
        Print(L"  ├─ Fabricante: %a\n", saved_prof->SystemManufacturer);
        Print(L"  └─ Modelo: %a\n", saved_prof->SystemProduct);
        Print(L"\n");
        
        /* Menu simples */
        const CHAR16 *options[] = {
            L"Manter identidade atual (Hardware Persistente)",
            L"Gerar nova identidade (Novo Hardware)",
            L"Resetar e gerar nova identidade"
        };
        
        UINTN choice = show_simple_menu(options, 3);
        Print(L"\n");
        
        if (choice == 2) {
            Print(L"  [!] Resetando configuracao...\n");
            config_reset(SystemTable);
            generate_new = TRUE;
        } else if (choice == 1) {
            generate_new = TRUE;
        } else {
            generate_new = FALSE;
        }
        
    } else {
        Print(L"  [*] Primeira execucao - gerando nova identidade\n");
        generate_new = TRUE;
    }
    
    /* ── Gera ou mantém configuração ── */
    if (generate_new) {
        Print(L"  [*] Gerando nova identidade...\n");
        prng_seed(SystemTable);
        config_generate_new(SystemTable);
        config_save(SystemTable);
        config_init_prng();
        Print(L"  [✓] Nova identidade gerada\n");
    } else {
        Print(L"  [*] Usando identidade existente...\n");
        config_save(SystemTable);
        config_init_prng();
    }
    
    const HW_PROFILE *prof = config_get_profile();
    
    Print(L"\n");
    Print(L"  Perfil de Hardware:\n");
    Print(L"  ├─ Fabricante: %a\n", prof->SystemManufacturer);
    Print(L"  ├─ Modelo: %a\n", prof->SystemProduct);
    Print(L"  ├─ BIOS: %a (%a)\n", prof->BiosVendor, prof->BiosVersion);
    Print(L"  ├─ Processador: %a\n", prof->ProcessorVersion);
    Print(L"  └─ Storage: %a\n", prof->Nvme.ModelNumber);
    Print(L"\n");
    
    sleep_ms(2000);
    
    /* ── Aplicação dos Spoofs ── */
    Print(L"  ───────────────────────────────────────────────────────────────\n");
    Print(L"  Aplicando modificacoes...\n");
    Print(L"  ───────────────────────────────────────────────────────────────\n");
    Print(L"\n");
    
    Print(L"  [*] SMBIOS...");
    spoof_smbios(SystemTable);
    Print(L" OK\n");
    
    Print(L"  [*] ACPI...");
    spoof_acpi(ImageHandle, SystemTable);
    Print(L" OK\n");

    Print(L"  [*] PCI...");
    spoof_pci(ImageHandle, SystemTable);
    Print(L" OK\n");
    
    Print(L"  [*] NIC...");
    spoof_nic(ImageHandle, SystemTable);
    Print(L" OK\n");
    
    Print(L"  [*] Disk...");
    spoof_disk(ImageHandle, SystemTable);
    Print(L" OK\n");

    Print(L"  [*] EDID...");
    spoof_edid(ImageHandle, SystemTable);
    Print(L" OK\n");

    Print(L"  [*] TPM...");
    spoof_tpm(ImageHandle, SystemTable);
    Print(L" OK\n");

    Print(L"  [*] CPUID...");
    spoof_cpuid(ImageHandle, SystemTable);
    Print(L" OK\n");

    Print(L"  [*] Memory Map...");
    install_memmap_hooks(ImageHandle, SystemTable);
    Print(L" OK\n");

    Print(L"  [*] UEFI Var...");
    install_variable_protection(ImageHandle, SystemTable);
    Print(L" OK\n");
    
    Print(L"\n");
    Print(L"  ═══════════════════════════════════════════════════════════════\n");
    Print(L"  Spoof concluido com sucesso!\n");
    Print(L"  Hardware ID: PROTEGIDO\n");
    Print(L"  ═══════════════════════════════════════════════════════════════\n");
    Print(L"\n");
    Print(L"  Iniciando boot automatico em 3 segundos...\n");
    
    /* Delay de 3 segundos */
    uefi_call_wrapper(SystemTable->BootServices->Stall, 1, 3000000);
    
    /* ── CLEANUP ANTES DE CHAINLOAD ── */
    Print(L"\n  [*] Limpando evidencias de hooks...\n");
    cleanup_memmap_hooks(SystemTable);
    restore_boot_services_table(SystemTable);
    Print(L"  [✓] Boot Services Table restaurado\n\n");
    
    /* Tenta carregar o próximo bootloader */
    EFI_STATUS boot_status = chainload_next(ImageHandle, SystemTable);
    
    /* Se falhar, congela o sistema com segurança */
    if (EFI_ERROR(boot_status)) {
        Print(L"\n  [!] ERRO: Nenhum bootloader encontrado.\n");
        Print(L"  [!] Sistema congelado para proteger hooks.\n");
        while(1) { 
            __asm__ __volatile__("hlt"); 
        }
    }
    
    return EFI_SUCCESS;
}