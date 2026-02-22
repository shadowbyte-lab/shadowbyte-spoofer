#ifndef MEMMAP_H
#define MEMMAP_H

#include <efi.h>
#include <efilib.h>

/**
 * Memory Map Normalization Module
 * 
 * Hooks GetMemoryMap() to hide suspicious memory allocations from
 * anti-cheat detection. Critical for preventing Vanguard from finding
 * our spoofed SMBIOS/ACPI tables and hook code.
 *
 * Why this matters for Vanguard:
 *  - Vanguard calls GetMemoryMap() to enumerate all memory
 *  - Our spoofed tables appear as EfiRuntimeServicesData
 *  - Unusual allocation patterns = detection
 *  - Memory map fingerprinting reveals modifications
 *
 * Our approach:
 *  - Hook Boot Services GetMemoryMap()
 *  - Filter out our allocations from results
 *  - Normalize memory types to common patterns
 *  - Merge adjacent regions to hide fragmentation
 *  - Make memory map look "clean"
 *
 * What gets hidden:
 *  - SMBIOS table clones
 *  - ACPI table clones
 *  - Hook trampoline code
 *  - Configuration storage
 *  - Any EfiRuntimeServicesData we allocated
 */

/**
 * install_memmap_hooks - Hook GetMemoryMap function
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Installs hook on Boot Services GetMemoryMap to filter suspicious
 * memory allocations before returning to caller.
 */
void install_memmap_hooks(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

/**
 * cleanup_memmap_hooks - Remove memory map hooks before chainload
 * @SystemTable: EFI System Table
 *
 * Restores original GetMemoryMap function pointer to hide evidence
 * of hooking before OS loader executes.
 */
void cleanup_memmap_hooks(EFI_SYSTEM_TABLE *SystemTable);

#endif /* MEMMAP_H */