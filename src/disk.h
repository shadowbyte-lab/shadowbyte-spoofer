#ifndef DISK_H
#define DISK_H

#include <efi.h>
#include <efilib.h>

/**
 * Unified Disk Serial Spoofing Module
 * 
 * Intercepts storage device identification across multiple protocols:
 *  - NVMe (via NVM Express PassThru Protocol)
 *  - SATA/PATA (via ATA PassThru Protocol)
 *  - SCSI/SAS (via SCSI PassThru Protocol / EXT_SCSI PassThru)
 *  - USB Storage (via Block I/O Protocol with INQUIRY)
 *
 * Critical for Vanguard bypass: even with SMBIOS spoofed, disk
 * controllers can directly query hardware serial numbers via
 * low-level commands (IDENTIFY DEVICE, INQUIRY, etc).
 *
 * This module hooks ALL pathways to disk identification.
 */

/**
 * spoof_disk - Install hooks on all disk protocols
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Installs interceptors on:
 *  1. NVMe PassThru (IDENTIFY Controller/Namespace)
 *  2. ATA PassThru (IDENTIFY DEVICE command)
 *  3. SCSI PassThru (INQUIRY command)
 *
 * Hooks remain active throughout boot and OS handoff.
 */
void spoof_disk(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

/**
 * collect_disk - Debug tool to display disk information
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Lists all detected storage devices with their protocols.
 */
void collect_disk(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

#endif