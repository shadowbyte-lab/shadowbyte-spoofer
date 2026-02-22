#ifndef PCI_H
#define PCI_H

#include <efi.h>
#include <efilib.h>

/**
 * PCI Device Spoofing Module
 * 
 * Intercepts PCI configuration space reads to spoof device identifiers.
 * Targets Subsystem IDs (offset 0x2C) and Revision IDs (offset 0x08)
 * which can be modified without breaking device drivers.
 *
 * Critical implementation details:
 *  - Uses MS_ABI calling convention for Windows compatibility
 *  - Hooks Pci.Read function in EFI_PCI_IO_PROTOCOL
 *  - Maintains hook cache to prevent double-hooking
 *  - Randomizes IDs while preserving device functionality
 *
 * Why not spoof Vendor/Device IDs (0x00)?
 *  Changing primary VID/DID causes driver load failures and BSODs.
 *  Subsystem IDs provide sufficient fingerprint variation safely.
 */

/**
 * spoof_pci - Install hooks on PCI device read functions
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Locates all PCI devices, installs read interceptors, and generates
 * spoofed subsystem IDs. Hooks remain active throughout boot process.
 */
void spoof_pci(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

/**
 * collect_pci - Enumerate and display PCI devices
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Debug tool to list all PCI devices with their IDs.
 * Useful for verifying spoofing effectiveness.
 */
void collect_pci(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

#endif