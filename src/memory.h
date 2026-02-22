#ifndef MEMORY_H
#define MEMORY_H

#include <efi.h>
#include <efilib.h>

void collect_memory_map(EFI_SYSTEM_TABLE *SystemTable);

#endif