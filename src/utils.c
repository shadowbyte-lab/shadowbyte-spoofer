#include "utils.h"
#include "prng.h"
#include <efilib.h>

/**
 * Persistent Configuration Implementation
 * 
 * Manages hardware spoof configuration stored in UEFI NVRAM variables.
 * Ensures consistent hardware identity across boots.
 */

SPOOF_CONFIG g_Config = {0};

/* GUID for NOCTURNAL variables */
static EFI_GUID NOCT_VAR_GUID = { 
    0x49405d26, 0x0570, 0x4660, 
    { 0x93, 0x66, 0x07, 0x92, 0x01, 0x55, 0xa2, 0x53 } 
};

#define VAR_NAME L"NoctConfig"

/* ══════════════════════════════════════════════════════════════
 * Internal Helpers
 * ══════════════════════════════════════════════════════════════ */

static BOOLEAN _read_config_from_nvram(EFI_SYSTEM_TABLE *ST) {
    UINTN size = sizeof(SPOOF_CONFIG);
    UINT32 attr = 0;
    
    EFI_STATUS status = uefi_call_wrapper(
        ST->RuntimeServices->GetVariable,
        5,
        VAR_NAME,
        &NOCT_VAR_GUID,
        &attr,
        &size,
        &g_Config
    );
    
    if (EFI_ERROR(status)) {
        return FALSE;
    }
    
    /* Validate magic number */
    if (g_Config.Magic != NOCT_CONFIG_MAGIC) {
        return FALSE;
    }
    
    /* Validate version */
    if (g_Config.Version != NOCT_CONFIG_VERSION) {
        return FALSE;
    }
    
    return TRUE;
}

static BOOLEAN _write_config_to_nvram(EFI_SYSTEM_TABLE *ST) {
    g_Config.Magic = NOCT_CONFIG_MAGIC;
    g_Config.Version = NOCT_CONFIG_VERSION;
    
    EFI_STATUS status = uefi_call_wrapper(
        ST->RuntimeServices->SetVariable,
        5,
        VAR_NAME,
        &NOCT_VAR_GUID,
        EFI_VARIABLE_NON_VOLATILE | 
        EFI_VARIABLE_BOOTSERVICE_ACCESS | 
        EFI_VARIABLE_RUNTIME_ACCESS,
        sizeof(SPOOF_CONFIG),
        &g_Config
    );
    
    return !EFI_ERROR(status);
}

static void _generate_new_config(EFI_SYSTEM_TABLE *ST) {
    prng_seed(ST);
    
    g_Config.Seed = prng_next();
    g_Config.ProfileIndex = prng_range(0, NUM_HW_PROFILES - 1);
    g_Config.IsInitialized = TRUE;
    g_Config.BootCount = 0;
    g_Config.LastUpdate = 0;
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

BOOLEAN config_load(EFI_SYSTEM_TABLE *ST) {
    return _read_config_from_nvram(ST);
}

BOOLEAN config_save(EFI_SYSTEM_TABLE *ST) {
    g_Config.BootCount++;
    return _write_config_to_nvram(ST);
}

void config_generate_new(EFI_SYSTEM_TABLE *ST) {
    _generate_new_config(ST);
}

void config_init_prng(void) {
    if (g_Config.IsInitialized) {
        prng_set_seed(g_Config.Seed);
    }
}

const HW_PROFILE *config_get_profile(void) {
    if (!g_Config.IsInitialized || g_Config.ProfileIndex >= NUM_HW_PROFILES) {
        return &g_hw_profiles[0]; /* Fallback */
    }
    return &g_hw_profiles[g_Config.ProfileIndex];
}

void config_reset(EFI_SYSTEM_TABLE *ST) {
    /* Delete NVRAM variable */
    uefi_call_wrapper(
        ST->RuntimeServices->SetVariable,
        5,
        VAR_NAME,
        &NOCT_VAR_GUID,
        0,  /* attr = 0 deletes variable */
        0,
        NULL
    );
    
    /* Clear structure */
    uefi_call_wrapper(ST->BootServices->SetMem, 3, &g_Config, sizeof(SPOOF_CONFIG), 0);
}

SPOOF_MODE config_ask_mode(void) {
    const CHAR16 *options[] = {
        L"Gerar Novos IDs (Novo Hardware)",
        L"Manter IDs Atuais (Hardware Persistente)",
        L"Resetar e Gerar Novos IDs"
    };
    
    UINTN choice = show_simple_menu(options, 3);
    
    switch (choice) {
        case 0:  return MODE_GENERATE_NEW;
        case 1:  return MODE_KEEP_CURRENT;
        case 2:  return MODE_RESET;
        default: return MODE_GENERATE_NEW;
    }
}

/**
 * chainload_next - Search and execute next bootloader
 * @ImageHandle: Current image handle
 * @ST: EFI System Table
 *
 * Enhanced bootloader detection with comprehensive path coverage.
 * Now prevents boot loops by ignoring the device it was loaded from.
 */
EFI_STATUS chainload_next(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *ST) {
    EFI_STATUS status;
    UINTN handle_count = 0;
    EFI_HANDLE *handles = NULL;
    
    extern void uninstall_variable_protection(EFI_SYSTEM_TABLE *SystemTable);
    uninstall_variable_protection(ST);
    
    EFI_LOADED_IMAGE *LoadedImage = NULL;
    EFI_HANDLE MyDeviceHandle = NULL;

    /* Obtém o protocolo LoadedImage do nosso próprio aplicativo */
    status = uefi_call_wrapper(ST->BootServices->HandleProtocol, 3,
                               ImageHandle, &LoadedImageProtocol, (VOID **)&LoadedImage);
    
    if (!EFI_ERROR(status) && LoadedImage != NULL) {
        MyDeviceHandle = LoadedImage->DeviceHandle;
    }
    
    /* Comprehensive bootloader paths - priority ordered */
    CHAR16 *targets[] = {
        /* ── Linux Distributions (Most Common) ── */
        L"\\EFI\\ubuntu\\grubx64.efi",          /* Ubuntu/Kubuntu/Xubuntu */
        L"\\EFI\\ubuntu\\shimx64.efi",          /* Ubuntu with Secure Boot */
        L"\\EFI\\zorin\\grubx64.efi",           /* Zorin OS */
        L"\\EFI\\pop\\grubx64.efi",             /* Pop!_OS */
        L"\\EFI\\linuxmint\\grubx64.efi",       /* Linux Mint */
        L"\\EFI\\fedora\\grubx64.efi",          /* Fedora */
        L"\\EFI\\fedora\\shimx64.efi",          /* Fedora with Secure Boot */
        L"\\EFI\\redhat\\grubx64.efi",          /* Red Hat Enterprise Linux */
        L"\\EFI\\centos\\grubx64.efi",          /* CentOS */
        L"\\EFI\\rocky\\grubx64.efi",           /* Rocky Linux */
        L"\\EFI\\alma\\grubx64.efi",            /* AlmaLinux */
        L"\\EFI\\debian\\grubx64.efi",          /* Debian */
        L"\\EFI\\arch\\grubx64.efi",            /* Arch Linux */
        L"\\EFI\\manjaro\\grubx64.efi",         /* Manjaro */
        L"\\EFI\\endeavouros\\grubx64.efi",     /* EndeavourOS */
        L"\\EFI\\opensuse\\grubx64.efi",        /* openSUSE */
        L"\\EFI\\suse\\grubx64.efi",            /* SUSE Enterprise */
        L"\\EFI\\gentoo\\grubx64.efi",          /* Gentoo */
        L"\\EFI\\kali\\grubx64.efi",            /* Kali Linux */
        L"\\EFI\\parrot\\grubx64.efi",          /* Parrot OS */
        L"\\EFI\\elementary\\grubx64.efi",      /* elementary OS */
        L"\\EFI\\solus\\grubx64.efi",           /* Solus */
        L"\\EFI\\void\\grubx64.efi",            /* Void Linux */
        L"\\EFI\\nixos\\grubx64.efi",           /* NixOS */
        
        /* ── systemd-boot (Modern Linux) ── */
        L"\\EFI\\systemd\\systemd-bootx64.efi", /* systemd-boot */
        L"\\EFI\\boot\\systemd-bootx64.efi",    /* systemd-boot alt */
        
        /* ── Windows Boot Manager ── */
        L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi",     /* Windows 10/11 */
        L"\\EFI\\Microsoft\\Boot\\bootmgr.efi",      /* Windows 8/8.1 */
        
        /* ── macOS Boot Loaders ── */
        L"\\EFI\\Apple\\Boot\\boot.efi",             /* macOS */
        L"\\System\\Library\\CoreServices\\boot.efi", /* macOS alt */
        
        /* ── Generic/Fallback Bootloaders ── */
        L"\\EFI\\BOOT\\BOOTX64.EFI",            /* Generic x64 bootloader */
        L"\\EFI\\BOOT\\grubx64.efi",            /* Generic GRUB */
        L"\\EFI\\grub\\grubx64.efi",            /* GRUB fallback */
        
        /* ── rEFInd Boot Manager ── */
        L"\\EFI\\refind\\refind_x64.efi",       /* rEFInd */
        
        /* ── Clover Boot Loader ── */
        L"\\EFI\\CLOVER\\CLOVERX64.efi",        /* Clover */
        
        /* ── EFI Shell (Testing/Fallback) ── */
        L"\\shellx64.efi",                      /* EFI Shell */
        L"\\EFI\\tools\\shellx64.efi",          /* Shell in tools */
        L"\\shell.efi",                         /* Shell alt name */
    };
    
    UINTN target_count = sizeof(targets) / sizeof(CHAR16*);

    /* Locate all filesystem handles */
    status = uefi_call_wrapper(ST->BootServices->LocateHandleBuffer, 5,
                               ByProtocol, &FileSystemProtocol, NULL, 
                               &handle_count, &handles);
    if (EFI_ERROR(status)) {
        Print(L"  [!] Erro: LocateHandleBuffer falhou (Status: %r)\n", status);
        return status;
    }

    Print(L"\n  [*] Buscando bootloaders em %d volume(s)...\n", handle_count);

    /* Search each filesystem for bootloaders */
    for (UINTN i = 0; i < handle_count; i++) {
        
        /* Pula o volume se for o nosso próprio pendrive/disco de origem */
        if (MyDeviceHandle != NULL && handles[i] == MyDeviceHandle) {
            Print(L"  [*] Ignorando volume de origem (Pendrive) para evitar boot loop...\n");
            continue;
        }

        EFI_FILE_IO_INTERFACE *fs = NULL;
        EFI_FILE_HANDLE root = NULL;

        status = uefi_call_wrapper(ST->BootServices->HandleProtocol, 3, 
                                   handles[i], &FileSystemProtocol, (VOID**)&fs);
        if (EFI_ERROR(status)) continue;

        status = uefi_call_wrapper(fs->OpenVolume, 2, fs, &root);
        if (EFI_ERROR(status)) continue;

        /* Try each bootloader path in priority order */
        for (UINTN j = 0; j < target_count; j++) {
            EFI_FILE_HANDLE file = NULL;
            status = uefi_call_wrapper(root->Open, 5, root, &file, 
                                       targets[j], EFI_FILE_MODE_READ, 0);
            
            if (!EFI_ERROR(status)) {
                uefi_call_wrapper(file->Close, 1, file);
                EFI_DEVICE_PATH *device_path = FileDevicePath(handles[i], targets[j]);
                
                if (device_path) {
                    EFI_HANDLE next_image = NULL;
                    Print(L"  [✓] Encontrado: %s\n", targets[j]);
                    Print(L"  [*] Carregando bootloader...\n");

                    status = uefi_call_wrapper(ST->BootServices->LoadImage, 6, 
                                               FALSE, ImageHandle, device_path, 
                                               NULL, 0, &next_image);

                    if (!EFI_ERROR(status)) {
                        Print(L"  [✓] Bootloader carregado com sucesso!\n");
                        Print(L"  [!] Transferindo controle. Hooks ATIVOS.\n\n");
                        
                        /* Small delay for user to read */
                        uefi_call_wrapper(ST->BootServices->Stall, 1, 1000000); /* 1 sec */
                        
                        /* StartImage takes control - never returns on success */
                        status = uefi_call_wrapper(ST->BootServices->StartImage, 3, 
                                                   next_image, NULL, NULL);
                        
                        /* If we get here, StartImage failed */
                        Print(L"  [!] ERRO: StartImage falhou (Status: %r)\n", status);
                        
                        /* Descarrega a imagem da memória já que ela falhou, mantendo a limpeza */
                        uefi_call_wrapper(ST->BootServices->UnloadImage, 1, next_image);
                        
                    } else {
                        Print(L"  [!] ERRO: LoadImage falhou (Status: %r)\n", status);
                    }
                }
            }
        }
        uefi_call_wrapper(root->Close, 1, root);
    }
    
    if (handles) uefi_call_wrapper(ST->BootServices->FreePool, 1, handles);
    
    Print(L"\n  [!] Nenhum bootloader encontrado em %d path(s) testado(s).\n", target_count);
    return EFI_NOT_FOUND;
}