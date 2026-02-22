#ifndef BSTABLE_H
#define BSTABLE_H

#include <efi.h>
#include <efilib.h>

/**
 * Boot Services Table Integrity Module
 * 
 * Ensures Boot Services Table appears unmodified to anti-cheat detection.
 * Critical for hiding evidence of function hooking.
 *
 * Why this matters for Vanguard:
 *  - Vanguard can calculate CRC32/hash of Boot Services Table
 *  - Our hooks modify function pointers (visible as corruption)
 *  - Boot Services Table signature mismatch = detection
 *  - Header CRC32 verification fails with modified table
 *
 * Our approach:
 *  - Store original Boot Services Table
 *  - Restore table before chainloading to OS
 *  - Recalculate CRC32 to match expected value
 *  - Make table appear pristine to anti-cheat
 *  - Keep hooks active only during UEFI phase
 *
 * What gets restored:
 *  - All hooked function pointers
 *  - Boot Services Table header
 *  - CRC32 checksum
 *  - Table signature
 */

/**
 * backup_boot_services_table - Save original Boot Services Table
 * @SystemTable: EFI System Table
 *
 * Creates backup of Boot Services Table before any hooks are installed.
 * Must be called BEFORE any spoof modules that hook BS functions.
 */
void backup_boot_services_table(EFI_SYSTEM_TABLE *SystemTable);

/**
 * restore_boot_services_table - Restore original Boot Services Table
 * @SystemTable: EFI System Table
 *
 * Restores Boot Services Table to original state before chainloading.
 * Removes all evidence of hooking.
 */
void restore_boot_services_table(EFI_SYSTEM_TABLE *SystemTable);

/**
 * recalculate_bs_crc32 - Update Boot Services CRC32
 * @SystemTable: EFI System Table
 *
 * Recalculates CRC32 checksum after modifying Boot Services Table.
 * Ensures table header remains valid after hook installation.
 */
void recalculate_bs_crc32(EFI_SYSTEM_TABLE *SystemTable);

#endif /* BSTABLE_H */