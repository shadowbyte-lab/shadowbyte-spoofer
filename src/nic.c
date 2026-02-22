#include "nic.h"
#include "display.h"
#include "prng.h"
#include "hwprofiles.h"
#include <efi.h>
#include <efilib.h>

/**
 * Implementação do Spoofing de MAC Address
 * * Utiliza o EFI_SIMPLE_NETWORK_PROTOCOL para localizar as interfaces
 * de rede ativas durante o boot. Altera diretamente as estruturas de
 * CurrentAddress e PermanentAddress na memória alocada pelo UEFI.
 */

/* GUID do Simple Network Protocol (Evitando conflitos com definições do gnu-efi) */
static EFI_GUID LocalSnpGuid = EFI_SIMPLE_NETWORK_PROTOCOL_GUID;

/* ══════════════════════════════════════════════════════════════
 * Implementação da API Pública
 * ══════════════════════════════════════════════════════════════ */

/**
 * spoof_nic - Localiza interfaces de rede e falsifica o endereço MAC
 * @ImageHandle: Handle do aplicativo UEFI
 * @SystemTable: Tabela de sistema UEFI
 */
void spoof_nic(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"NIC SPOOF");
    
    EFI_STATUS Status;
    UINTN HandleCount = 0;
    EFI_HANDLE *HandleBuffer = NULL;
    
    /* 1. Encontrar todas as interfaces que suportam SNP */
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateHandleBuffer, 5,
                               ByProtocol,
                               &LocalSnpGuid,
                               NULL,
                               &HandleCount,
                               &HandleBuffer);
                               
    if (EFI_ERROR(Status) || HandleCount == 0) {
        print_fail(L"Nenhuma interface de rede (SNP) encontrada.");
        if (HandleBuffer) uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
        return;
    }

    const HW_PROFILE *prof = hwprofile_select();
    UINTN SpoofedCount = 0;

    for (UINTN i = 0; i < HandleCount; i++) {
        EFI_SIMPLE_NETWORK_PROTOCOL *Snp = NULL;
        
        /* Abre o protocolo para acesso/modificação */
        Status = uefi_call_wrapper(SystemTable->BootServices->OpenProtocol, 6,
                                   HandleBuffer[i],
                                   &LocalSnpGuid,
                                   (VOID **)&Snp,
                                   ImageHandle,
                                   NULL,
                                   EFI_OPEN_PROTOCOL_GET_PROTOCOL);
                                   
        if (!EFI_ERROR(Status) && Snp && Snp->Mode) {
            
            /* 2. Verifica se é Ethernet (Type 1) e o tamanho do MAC é 6 bytes */
            if (Snp->Mode->IfType == 1 && Snp->Mode->HwAddressSize == 6) {
                
                /* 3. Gera o novo MAC Address mantendo o OUI (Fabricante) do perfil */
                UINT8 new_mac[6];
                new_mac[0] = prof->Nic.MacOui[0];
                new_mac[1] = prof->Nic.MacOui[1];
                new_mac[2] = prof->Nic.MacOui[2];
                new_mac[3] = prng_byte();
                new_mac[4] = prng_byte();
                new_mac[5] = prng_byte();
                
                /* Opcional: Garantir que o MAC gerado seja Locally Administered (LAA) 
                 * para evitar colisões reais, ajustando o bit 1 do primeiro byte:
                 * new_mac[0] = (new_mac[0] & 0xFC) | 0x02; 
                 */

                /* 4. Modifica os endereços diretamente na estrutura do protocolo */
                for (int j = 0; j < 6; j++) {
                    Snp->Mode->CurrentAddress.Addr[j] = new_mac[j];
                    Snp->Mode->PermanentAddress.Addr[j] = new_mac[j];
                }
                
                SpoofedCount++;
            }
        }
    }
    
    if (HandleBuffer) {
        uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
    }

    if (SpoofedCount > 0) {
        Print(L"  │  Status       : SUCESSO\n");
        Print(L"  │  Modificacoes : %d interface(s) alterada(s)\n", SpoofedCount);
    } else {
        print_fail(L"Nenhuma interface Ethernet valida para spoofing.");
    }
}

/**
 * collect_nic - Ferramenta de diagnóstico para listar os MACs atuais
 * @ImageHandle: Handle do aplicativo UEFI
 * @SystemTable: Tabela de sistema UEFI
 */
void collect_nic(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"NIC DUMP");
    
    EFI_STATUS Status;
    UINTN HandleCount = 0;
    EFI_HANDLE *HandleBuffer = NULL;
    
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateHandleBuffer, 5,
                               ByProtocol,
                               &LocalSnpGuid,
                               NULL,
                               &HandleCount,
                               &HandleBuffer);
                               
    if (EFI_ERROR(Status) || HandleCount == 0) {
        print_fail(L"Nenhuma interface de rede (SNP) encontrada.");
        if (HandleBuffer) uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
        return;
    }

    for (UINTN i = 0; i < HandleCount; i++) {
        EFI_SIMPLE_NETWORK_PROTOCOL *Snp = NULL;
        
        Status = uefi_call_wrapper(SystemTable->BootServices->OpenProtocol, 6,
                                   HandleBuffer[i],
                                   &LocalSnpGuid,
                                   (VOID **)&Snp,
                                   ImageHandle,
                                   NULL,
                                   EFI_OPEN_PROTOCOL_GET_PROTOCOL);
                                   
        if (!EFI_ERROR(Status) && Snp && Snp->Mode) {
            if (Snp->Mode->IfType == 1 && Snp->Mode->HwAddressSize == 6) {
                UINT8 *mac = Snp->Mode->CurrentAddress.Addr;
                UINT8 *pmac = Snp->Mode->PermanentAddress.Addr;
                
                Print(L"  │\n  ├─ [NIC %d] Ethernet\n", i);
                Print(L"  │  Current MAC  : %02x:%02x:%02x:%02x:%02x:%02x\n",
                      mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                Print(L"  │  Perm MAC     : %02x:%02x:%02x:%02x:%02x:%02x\n",
                      pmac[0], pmac[1], pmac[2], pmac[3], pmac[4], pmac[5]);
            }
        }
    }
    
    if (HandleBuffer) {
        uefi_call_wrapper(SystemTable->BootServices->FreePool, 1, HandleBuffer);
    }
    
    Print(L"  │\n  └─ fim\n");
}