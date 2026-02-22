#include "uefivar.h"
#include "display.h"
#include <efi.h>
#include <efilib.h>

/**
 * UEFI Variable Protection Implementation
 * 
 * Hides custom NVRAM variables from anti-cheat enumeration.
 * This is critical because Vanguard can scan NVRAM to detect:
 *  - Non-standard variable names
 *  - Custom vendor GUIDs
 *  - Recently modified timestamps
 *  - Unusual attribute combinations
 */

/* ══════════════════════════════════════════════════════════════
 * Protected Variable Definitions
 * ══════════════════════════════════════════════════════════════ */

/* Our custom vendor GUID (from utils.c) */
static EFI_GUID NOCT_VAR_GUID = { 
    0x49405d26, 0x0570, 0x4660, 
    { 0x93, 0x66, 0x07, 0x92, 0x01, 0x55, 0xa2, 0x53 } 
};

/* Variable name to hide */
static CHAR16 NOCT_VAR_NAME[] = L"NoctConfig";

/* ══════════════════════════════════════════════════════════════
 * Original Function Pointers (saved before hooking)
 * ══════════════════════════════════════════════════════════════ */

static EFI_GET_VARIABLE          OriginalGetVariable = NULL;
static EFI_SET_VARIABLE          OriginalSetVariable = NULL;
static EFI_GET_NEXT_VARIABLE_NAME OriginalGetNextVariableName = NULL;
static EFI_QUERY_VARIABLE_INFO   OriginalQueryVariableInfo = NULL;

/* ══════════════════════════════════════════════════════════════
 * Helper Functions
 * ══════════════════════════════════════════════════════════════ */

/**
 * is_protected_variable - Check if variable should be hidden
 * @VariableName: Variable name (wide string)
 * @VendorGuid: Vendor GUID
 *
 * Returns: TRUE if this is our custom variable, FALSE otherwise
 */
static BOOLEAN is_protected_variable(CHAR16 *VariableName, EFI_GUID *VendorGuid) {
    if (!VariableName || !VendorGuid) return FALSE;
    
    /* Check if GUID matches our custom GUID */
    if (CompareMem(VendorGuid, &NOCT_VAR_GUID, sizeof(EFI_GUID)) != 0) {
        return FALSE; /* Different GUID, not ours */
    }
    
    /* Check if name matches "NoctConfig" */
    UINTN i = 0;
    while (VariableName[i] && NOCT_VAR_NAME[i]) {
        if (VariableName[i] != NOCT_VAR_NAME[i]) {
            return FALSE; /* Name doesn't match */
        }
        i++;
    }
    
    /* Both strings ended at same point? */
    return (VariableName[i] == NOCT_VAR_NAME[i]);
}

/* ══════════════════════════════════════════════════════════════
 * Hooked Functions
 * ══════════════════════════════════════════════════════════════ */

/**
 * HookedGetVariable - Intercept variable reads
 * 
 * If someone tries to read our "NoctConfig" variable, return
 * EFI_NOT_FOUND to make it appear non-existent.
 */
EFI_STATUS EFIAPI HookedGetVariable(
    IN CHAR16 *VariableName,
    IN EFI_GUID *VendorGuid,
    OUT UINT32 *Attributes OPTIONAL,
    IN OUT UINTN *DataSize,
    OUT VOID *Data OPTIONAL
) {
    if (!OriginalGetVariable) return EFI_UNSUPPORTED;
    
    /* Check if this is our protected variable */
    if (is_protected_variable(VariableName, VendorGuid)) {
        /* Hide it by returning NOT_FOUND */
        return EFI_NOT_FOUND;
    }
    
    /* Pass through to original function for all other variables */
    return OriginalGetVariable(VariableName, VendorGuid, Attributes, DataSize, Data);
}

/**
 * HookedSetVariable - Intercept variable writes
 * 
 * Currently just a pass-through, but could be used to:
 *  - Block suspicious writes
 *  - Normalize timestamps
 *  - Validate attribute combinations
 */
EFI_STATUS EFIAPI HookedSetVariable(
    IN CHAR16 *VariableName,
    IN EFI_GUID *VendorGuid,
    IN UINT32 Attributes,
    IN UINTN DataSize,
    IN VOID *Data
) {
    if (!OriginalSetVariable) return EFI_UNSUPPORTED;
    
    /* Pass through all writes (including our own config saves) */
    return OriginalSetVariable(VariableName, VendorGuid, Attributes, DataSize, Data);
}

/**
 * HookedGetNextVariableName - Intercept variable enumeration
 * 
 * This is CRITICAL. Anti-cheat systems enumerate all variables to
 * build a fingerprint. We must skip our custom variable entirely.
 *
 * Strategy: When our variable is returned, immediately call the
 * original function again to get the NEXT variable, effectively
 * skipping ours in the enumeration.
 */
EFI_STATUS EFIAPI HookedGetNextVariableName(
    IN OUT UINTN *VariableNameSize,
    IN OUT CHAR16 *VariableName,
    IN OUT EFI_GUID *VendorGuid
) {
    if (!OriginalGetNextVariableName) return EFI_UNSUPPORTED;
    
    EFI_STATUS Status;
    
    /* Call original to get next variable */
    Status = OriginalGetNextVariableName(VariableNameSize, VariableName, VendorGuid);
    
    /* If successful, check if it's our protected variable */
    if (!EFI_ERROR(Status)) {
        if (is_protected_variable(VariableName, VendorGuid)) {
            /* It's ours! Skip it by calling again to get the NEXT one */
            Status = OriginalGetNextVariableName(VariableNameSize, VariableName, VendorGuid);
            
            /* If THAT was also successful but still ours (shouldn't happen), keep skipping */
            while (!EFI_ERROR(Status) && is_protected_variable(VariableName, VendorGuid)) {
                Status = OriginalGetNextVariableName(VariableNameSize, VariableName, VendorGuid);
            }
        }
    }
    
    return Status;
}

/**
 * HookedQueryVariableInfo - Intercept storage info queries
 * 
 * Anti-cheat might check:
 *  - RemainingVariableStorageSize (to detect anomalies)
 *  - MaximumVariableStorageSize (fingerprinting)
 *  - MaximumVariableSize (validation)
 *
 * Currently pass-through, but could normalize values if needed.
 */
EFI_STATUS EFIAPI HookedQueryVariableInfo(
    IN UINT32 Attributes,
    OUT UINT64 *MaximumVariableStorageSize,
    OUT UINT64 *RemainingVariableStorageSize,
    OUT UINT64 *MaximumVariableSize
) {
    if (!OriginalQueryVariableInfo) return EFI_UNSUPPORTED;
    
    /* Pass through for now */
    return OriginalQueryVariableInfo(Attributes, 
                                     MaximumVariableStorageSize,
                                     RemainingVariableStorageSize, 
                                     MaximumVariableSize);
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * install_variable_protection - Hook Runtime Services
 */
void install_variable_protection(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle; /* Unused parameter */
    
    print_section(L"UEFI VARIABLE PROTECTION");
    
    /* Save original function pointers */
    OriginalGetVariable = SystemTable->RuntimeServices->GetVariable;
    OriginalSetVariable = SystemTable->RuntimeServices->SetVariable;
    OriginalGetNextVariableName = SystemTable->RuntimeServices->GetNextVariableName;
    OriginalQueryVariableInfo = SystemTable->RuntimeServices->QueryVariableInfo;
    
    /* Install hooks */
    SystemTable->RuntimeServices->GetVariable = HookedGetVariable;
    SystemTable->RuntimeServices->SetVariable = HookedSetVariable;
    SystemTable->RuntimeServices->GetNextVariableName = HookedGetNextVariableName;
    SystemTable->RuntimeServices->QueryVariableInfo = HookedQueryVariableInfo;
    
    /* Recalculate Runtime Services CRC32 (required by UEFI spec) */
    SystemTable->RuntimeServices->Hdr.CRC32 = 0;
    uefi_call_wrapper(SystemTable->BootServices->CalculateCrc32, 3,
                      SystemTable->RuntimeServices,
                      SystemTable->RuntimeServices->Hdr.HeaderSize,
                      &SystemTable->RuntimeServices->Hdr.CRC32);
    
    Print(L"  │  Status       : ATIVO\n");
    Print(L"  │  Hooks        : GetVariable, SetVariable\n");
    Print(L"  │                GetNextVariableName, QueryVariableInfo\n");
    Print(L"  │  Protegidas   : 1 variavel (NoctConfig)\n");
    Print(L"  │  GUID         : Mascarado\n");
    Print(L"  │  Modo         : Stealth (variavel invisivel)\n");
}

/**
 * uninstall_variable_protection - Remove hooks (optional)
 */
void uninstall_variable_protection(EFI_SYSTEM_TABLE *SystemTable) {
    if (!OriginalGetVariable) return; /* Not installed */
    
    /* Restore original pointers */
    SystemTable->RuntimeServices->GetVariable = OriginalGetVariable;
    SystemTable->RuntimeServices->SetVariable = OriginalSetVariable;
    SystemTable->RuntimeServices->GetNextVariableName = OriginalGetNextVariableName;
    SystemTable->RuntimeServices->QueryVariableInfo = OriginalQueryVariableInfo;
    
    /* Recalculate CRC32 */
    SystemTable->RuntimeServices->Hdr.CRC32 = 0;
    uefi_call_wrapper(SystemTable->BootServices->CalculateCrc32, 3,
                      SystemTable->RuntimeServices,
                      SystemTable->RuntimeServices->Hdr.HeaderSize,
                      &SystemTable->RuntimeServices->Hdr.CRC32);
    
    /* Clear saved pointers */
    OriginalGetVariable = NULL;
    OriginalSetVariable = NULL;
    OriginalGetNextVariableName = NULL;
    OriginalQueryVariableInfo = NULL;
}