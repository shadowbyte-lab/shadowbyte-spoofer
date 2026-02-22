#ifndef TPM_H
#define TPM_H

#include <efi.h>
#include <efilib.h>

/**
 * TPM 2.0 PCR Spoofing Module
 * 
 * Intercepts TPM (Trusted Platform Module) commands to spoof Platform
 * Configuration Registers (PCRs) and event logs. Critical for bypassing
 * Vanguard's boot integrity checks.
 *
 * TPM PCRs store cryptographic measurements of:
 *  - PCR 0-7: BIOS/UEFI firmware and boot components
 *  - PCR 8-15: OS loader and drivers
 *  - PCR 16-23: Application-specific usage
 *
 * Why this matters for Vanguard:
 *  - Reads PCRs to detect bootloader modifications
 *  - Compares measurements against known-good values
 *  - Detects presence of UEFI spoofers/cheats
 *  - Uses attestation to verify boot chain integrity
 *
 * Our approach:
 *  - Hook TPM2 Protocol commands
 *  - Intercept PCR_Extend and PCR_Read operations
 *  - Replace spoofed measurements with "clean" values
 *  - Sanitize event logs to remove suspicious entries
 */

/**
 * spoof_tpm - Install TPM command interceptors
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Locates TPM2 protocol, installs hooks on SubmitCommand function,
 * and prepares clean PCR values for spoofing.
 */
void spoof_tpm(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

/**
 * collect_tpm - Debug tool to dump TPM status
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Displays TPM presence, version, and current PCR values.
 * Useful for verifying spoofing effectiveness.
 */
void collect_tpm(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

#endif /* TPM_H */