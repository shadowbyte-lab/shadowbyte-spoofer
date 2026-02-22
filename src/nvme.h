#ifndef NVME_H
#define NVME_H

#include <efi.h>
#include <efilib.h>

/**
 * Spoofing de NVMe via Interceptação de Protocolo (PassThru)
 * * Modifica as estruturas de dados do comando "Identify Controller" na memória
 * para alterar o Número de Série (Serial Number), Modelo (Model Number) e 
 * Revisão de Firmware (Firmware Revision).
 *
 * Esta é uma abordagem de baixo nível que intercepta a comunicação entre o
 * UEFI e o controlador NVMe, modificando os dados de identificação antes 
 * que o Boot Manager do Windows/SO os registre.
 */

void spoof_nvme(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);
void collect_nvme(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

#endif