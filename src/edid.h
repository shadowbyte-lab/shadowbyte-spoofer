#ifndef EDID_H
#define EDID_H

#include <efi.h>
#include <efilib.h>

/**
 * EDID (Extended Display Identification Data) Spoofing Module
 * 
 * Monitors have unique serial numbers embedded in EDID data that
 * can be read by GPUs and anti-cheat systems. This module intercepts
 * EDID reads via the EFI_EDID_ACTIVE_PROTOCOL and randomizes:
 *  - Serial Number (bytes 12-15 in base EDID)
 *  - Product Code (bytes 10-11)
 *  - Week/Year of Manufacture (bytes 16-17)
 *
 * Critical for preventing monitor-based hardware fingerprinting.
 */

/**
 * spoof_edid - Install EDID interceptors on all displays
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Locates all active displays and randomizes their EDID data.
 * Hooks remain active throughout boot process.
 */
void spoof_edid(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

/**
 * collect_edid - Debug tool to dump EDID data
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Lists all detected displays with their EDID information.
 */
void collect_edid(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

#endif