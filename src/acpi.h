#ifndef ACPI_H
#define ACPI_H

#include <efi.h>
#include <efilib.h>

/**
 * Spoofing de Tabelas ACPI (Advanced Configuration and Power Interface)
 * * O ACPI contém informações profundas sobre o hardware físico, desde o 
 * OEM original até seriais embarcados em tabelas dinâmicas (DSDT/SSDT).
 * Este módulo realiza tanto o "in-place patching" (modificando as tabelas 
 * originais na memória) quanto a clonagem profunda (deep cloning) para 
 * reescrever assinaturas e ocultar a identidade real da placa-mãe.
 */

void spoof_acpi(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);
void collect_acpi(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

#endif