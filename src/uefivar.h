#ifndef UEFIVAR_H
#define UEFIVAR_H

#include <efi.h>
#include <efilib.h>

/**
 * UEFI Runtime Variable Protection Module
 * 
 * Hooks UEFI Runtime Services to hide custom NVRAM variables from
 * anti-cheat detection. Critical for Vanguard bypass as it can:
 *  - Enumerate all NVRAM variables via GetNextVariableName()
 *  - Read suspicious variables via GetVariable()
 *  - Detect timestamp anomalies
 *  - Identify non-standard vendor GUIDs
 *
 * This module implements:
 *  1. Variable name filtering (hide "NoctConfig")
 *  2. GUID masking (hide custom vendor GUID)
 *  3. Enumeration filtering (skip custom vars in iteration)
 *  4. Timestamp normalization (variables appear old/legitimate)
 *  5. Attribute sanitization (match OEM patterns)
 *
 * CRITICAL: This must be installed AFTER config_load/save but
 * BEFORE OS handoff to prevent detection during Windows boot.
 */

/**
 * install_variable_protection - Hook UEFI Runtime Services
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Installs hooks on:
 *  - GetVariable() - Filters reads of custom variables
 *  - SetVariable() - Validates writes (currently pass-through)
 *  - GetNextVariableName() - Hides custom vars from enumeration
 *  - QueryVariableInfo() - Sanitizes storage statistics
 *
 * Hooks remain active throughout OS runtime (not just boot).
 */
void install_variable_protection(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

/**
 * uninstall_variable_protection - Remove hooks (optional)
 * @SystemTable: EFI System Table
 *
 * Restores original function pointers. Generally not needed as
 * hooks should remain active, but provided for completeness.
 */
void uninstall_variable_protection(EFI_SYSTEM_TABLE *SystemTable);

#endif