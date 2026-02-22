#ifndef UTILS_H
#define UTILS_H

#include <efi.h>
#include <efilib.h>
#include "hwprofiles.h"
#include "display.h"

/**
 * Persistent Configuration System
 * 
 * Stores hardware spoof configuration across boots using UEFI NVRAM variables.
 * Configuration includes:
 *  - PRNG seed for reproducible hardware IDs
 *  - Selected hardware profile index
 *  - Boot counter
 *  - Initialization status
 */

/* Configuration structure stored in NVRAM */
#define NOCT_CONFIG_MAGIC   0x4E4F4354  /* "NOCT" */
#define NOCT_CONFIG_VERSION 0x00000201  /* v2.1 */

typedef struct {
    UINT32  Magic;              /* Magic number for validation */
    UINT32  Version;            /* Config structure version */
    UINT32  Seed;               /* PRNG seed */
    UINT32  ProfileIndex;       /* Selected HW_PROFILE index */
    BOOLEAN IsInitialized;      /* Validity flag */
    UINT32  BootCount;          /* Number of boots with this config */
    UINT64  LastUpdate;         /* Timestamp placeholder */
    UINT8   Reserved[32];       /* Future expansion */
} SPOOF_CONFIG;

/* Operating modes */
typedef enum {
    MODE_GENERATE_NEW,          /* Generate fresh hardware IDs */
    MODE_KEEP_CURRENT,          /* Maintain existing IDs */
    MODE_RESET                  /* Delete config and regenerate */
} SPOOF_MODE;

/* Global configuration instance */
extern SPOOF_CONFIG g_Config;

/**
 * config_load - Load configuration from NVRAM
 * @ST: EFI System Table
 *
 * Returns: TRUE if valid config found, FALSE otherwise
 */
BOOLEAN config_load(EFI_SYSTEM_TABLE *ST);

/**
 * config_save - Save configuration to NVRAM
 * @ST: EFI System Table
 *
 * Increments boot counter and writes to NVRAM.
 * Returns: TRUE on success
 */
BOOLEAN config_save(EFI_SYSTEM_TABLE *ST);

/**
 * config_generate_new - Create fresh configuration
 * @ST: EFI System Table
 *
 * Generates new random seed and selects random hardware profile.
 */
void config_generate_new(EFI_SYSTEM_TABLE *ST);

/**
 * config_init_prng - Initialize PRNG with saved seed
 *
 * Must be called after config_load() or config_generate_new()
 * to ensure reproducible hardware IDs.
 */
void config_init_prng(void);

/**
 * config_get_profile - Get selected hardware profile
 *
 * Returns: Pointer to selected HW_PROFILE
 */
const HW_PROFILE *config_get_profile(void);

/**
 * config_reset - Delete NVRAM configuration
 * @ST: EFI System Table
 *
 * Removes stored configuration from NVRAM and clears memory.
 */
void config_reset(EFI_SYSTEM_TABLE *ST);

/**
 * config_ask_mode - Interactive mode selection (DEPRECATED)
 *
 * Legacy function - now using show_simple_menu() directly in main.
 * Returns: Selected SPOOF_MODE
 */
SPOOF_MODE config_ask_mode(void);

/**
 * chainload_next - Load and execute next bootloader
 * @ImageHandle: Current image handle
 * @ST: EFI System Table
 *
 * Searches for bootloaders in common locations:
 *  - \EFI\zorin\grubx64.efi
 *  - \EFI\ubuntu\grubx64.efi
 *  - \EFI\Microsoft\Boot\bootmgfw.efi
 *  - \EFI\BOOT\bootx64.efi
 *  - \shellx64.efi
 *
 * Returns: EFI_SUCCESS if bootloader started (does not return),
 *          EFI_NOT_FOUND if no bootloader found
 */
EFI_STATUS chainload_next(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *ST);

#endif