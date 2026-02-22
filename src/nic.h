#ifndef NIC_H
#define NIC_H

#include <efi.h>
#include <efilib.h>

/**
 * Spoofing de NIC (Network Interface Card) via Simple Network Protocol (SNP).
 * * Modifica o endereço MAC em nível UEFI antes da inicialização do SO.
 * O objetivo é fazer com que o Boot Manager e certas pilhas de rede herdem
 * o MAC falsificado diretamente da estrutura "PermanentAddress" do protocolo.
 */

void spoof_nic(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);
void collect_nic(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

#endif