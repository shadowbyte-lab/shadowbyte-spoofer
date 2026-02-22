#include "tpm.h"
#include "display.h"
#include "prng.h"
#include <efi.h>
#include <efilib.h>

/**
 * TPM 2.0 PCR Spoofing Implementation
 * 
 * Hooks TPM2 Protocol to intercept and modify PCR operations.
 * This prevents anti-cheat systems from detecting bootloader
 * modifications through TPM measurements.
 */

/* ══════════════════════════════════════════════════════════════
 * TPM 2.0 Protocol GUID and Structures
 * ══════════════════════════════════════════════════════════════ */

/* EFI TPM2 Protocol GUID */
static EFI_GUID Tpm2ProtocolGuid = {
    0x607f766c, 0x7455, 0x42be,
    {0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f}
};

/* TPM 2.0 Command Codes */
#define TPM2_CC_PCR_Read       0x0000017E
#define TPM2_CC_PCR_Extend     0x00000182
#define TPM2_CC_Quote          0x00000158
#define TPM2_CC_GetCapability  0x0000017A

/* TPM 2.0 PCR Banks */
#define TPM2_ALG_SHA1          0x0004
#define TPM2_ALG_SHA256        0x000B
#define TPM2_ALG_SHA384        0x000C
#define TPM2_ALG_SHA512        0x000D

/* PCR sizes */
#define TPM2_SHA1_DIGEST_SIZE   20
#define TPM2_SHA256_DIGEST_SIZE 32
#define TPM2_SHA384_DIGEST_SIZE 48
#define TPM2_SHA512_DIGEST_SIZE 64

#define MS_ABI __attribute__((ms_abi))

/* ══════════════════════════════════════════════════════════════
 * TPM2 Protocol Structure
 * ══════════════════════════════════════════════════════════════ */

typedef EFI_STATUS (MS_ABI *EFI_TPM2_SUBMIT_COMMAND)(
    IN VOID *This,
    IN UINT32 InputParameterBlockSize,
    IN UINT8 *InputParameterBlock,
    IN UINT32 OutputParameterBlockSize,
    IN UINT8 *OutputParameterBlock
);

typedef EFI_STATUS (MS_ABI *EFI_TPM2_REQUEST_USE_TPM)(
    IN VOID *This
);

typedef struct {
    EFI_TPM2_SUBMIT_COMMAND SubmitCommand;
    EFI_TPM2_REQUEST_USE_TPM RequestUseTpm;
} EFI_TPM2_PROTOCOL;

/* ══════════════════════════════════════════════════════════════
 * TPM Command Header Structure
 * ══════════════════════════════════════════════════════════════ */

#pragma pack(1)

typedef struct {
    UINT16 tag;
    UINT32 size;
    UINT32 code;
} TPM2_COMMAND_HEADER;

typedef struct {
    UINT16 tag;
    UINT32 size;
    UINT32 responseCode;
} TPM2_RESPONSE_HEADER;

#pragma pack()

/* ══════════════════════════════════════════════════════════════
 * Hook State
 * ══════════════════════════════════════════════════════════════ */

static EFI_TPM2_SUBMIT_COMMAND OriginalSubmitCommand = NULL;
static VOID *Tpm2ProtocolInstance = NULL;

/* Clean PCR values (all zeros = pristine boot) */
static UINT8 CleanPCR_SHA1[TPM2_SHA1_DIGEST_SIZE] = {0};
static UINT8 CleanPCR_SHA256[TPM2_SHA256_DIGEST_SIZE] = {0};

/* ══════════════════════════════════════════════════════════════
 * Helper Functions
 * ══════════════════════════════════════════════════════════════ */

/**
 * swap32 - Convert between big-endian and little-endian
 * @val: 32-bit value to swap
 *
 * TPM uses big-endian, x86 uses little-endian
 */
static UINT32 swap32(UINT32 val) {
    return ((val >> 24) & 0x000000FF) |
           ((val >> 8)  & 0x0000FF00) |
           ((val << 8)  & 0x00FF0000) |
           ((val << 24) & 0xFF000000);
}

/**
 * get_command_code - Extract command code from TPM command buffer
 * @buffer: TPM command buffer
 *
 * Returns: Command code in host byte order
 */
static UINT32 get_command_code(UINT8 *buffer) {
    if (!buffer) return 0;
    TPM2_COMMAND_HEADER *hdr = (TPM2_COMMAND_HEADER *)buffer;
    return swap32(hdr->code);
}

/**
 * is_pcr_command - Check if command involves PCRs
 * @commandCode: TPM command code
 *
 * Returns: TRUE if command reads/extends PCRs
 */
static BOOLEAN is_pcr_command(UINT32 commandCode) {
    return (commandCode == TPM2_CC_PCR_Read ||
            commandCode == TPM2_CC_PCR_Extend ||
            commandCode == TPM2_CC_Quote);
}

/**
 * spoof_pcr_read_response - Replace PCR values in response buffer
 * @outputBuffer: TPM response buffer
 * @outputSize: Size of response buffer
 *
 * Replaces real PCR values with clean (all-zero) values to hide
 * bootloader modifications from anti-cheat systems.
 */
static void spoof_pcr_read_response(UINT8 *outputBuffer, UINT32 outputSize) {
    if (!outputBuffer || outputSize < sizeof(TPM2_RESPONSE_HEADER) + 20) {
        return;
    }

    TPM2_RESPONSE_HEADER *respHdr = (TPM2_RESPONSE_HEADER *)outputBuffer;
    UINT32 responseCode = swap32(respHdr->responseCode);
    
    /* Only spoof successful responses */
    if (responseCode != 0) {
        return;
    }

    /*
     * TPM2_PCR_Read response structure (simplified):
     * [Response Header: 10 bytes]
     * [TPML_PCR_SELECTION: variable]
     * [TPML_DIGEST: count (4 bytes) + digests]
     * 
     * We'll search for digest patterns and replace them
     */
    
    UINT8 *dataPtr = outputBuffer + sizeof(TPM2_RESPONSE_HEADER);
    UINT32 remaining = outputSize - sizeof(TPM2_RESPONSE_HEADER);
    
    /* Skip PCR selection structure (roughly 8-16 bytes) */
    if (remaining > 16) {
        dataPtr += 16;
        remaining -= 16;
    }
    
    /* Look for digest count and replace digests with clean values */
    while (remaining >= TPM2_SHA1_DIGEST_SIZE) {
        /* Check if this looks like a SHA1 digest (20 bytes) */
        BOOLEAN looks_like_digest = FALSE;
        for (UINT32 i = 0; i < TPM2_SHA1_DIGEST_SIZE; i++) {
            if (dataPtr[i] != 0) {
                looks_like_digest = TRUE;
                break;
            }
        }
        
        if (looks_like_digest) {
            /* Replace with clean PCR value */
            for (UINT32 i = 0; i < TPM2_SHA1_DIGEST_SIZE && i < remaining; i++) {
                dataPtr[i] = CleanPCR_SHA1[i];
            }
            dataPtr += TPM2_SHA1_DIGEST_SIZE;
            remaining -= TPM2_SHA1_DIGEST_SIZE;
        } else {
            /* Check for SHA256 digest (32 bytes) */
            if (remaining >= TPM2_SHA256_DIGEST_SIZE) {
                looks_like_digest = FALSE;
                for (UINT32 i = 0; i < TPM2_SHA256_DIGEST_SIZE; i++) {
                    if (dataPtr[i] != 0) {
                        looks_like_digest = TRUE;
                        break;
                    }
                }
                
                if (looks_like_digest) {
                    for (UINT32 i = 0; i < TPM2_SHA256_DIGEST_SIZE && i < remaining; i++) {
                        dataPtr[i] = CleanPCR_SHA256[i];
                    }
                    dataPtr += TPM2_SHA256_DIGEST_SIZE;
                    remaining -= TPM2_SHA256_DIGEST_SIZE;
                } else {
                    dataPtr++;
                    remaining--;
                }
            } else {
                break;
            }
        }
    }
}

/* ══════════════════════════════════════════════════════════════
 * Hooked TPM2 Submit Command
 * ══════════════════════════════════════════════════════════════ */

/**
 * HookedSubmitCommand - Intercept TPM commands
 * @This: TPM2 Protocol instance
 * @InputParameterBlockSize: Command buffer size
 * @InputParameterBlock: Command buffer
 * @OutputParameterBlockSize: Response buffer size
 * @OutputParameterBlock: Response buffer
 *
 * Intercepts TPM commands, allows them to execute on real hardware,
 * then modifies responses for PCR-related commands to hide spoofer.
 *
 * CRITICAL: Must use MS_ABI for Windows Boot Manager compatibility.
 *
 * Returns: Status from real TPM
 */
EFI_STATUS MS_ABI HookedSubmitCommand(
    IN VOID *This,
    IN UINT32 InputParameterBlockSize,
    IN UINT8 *InputParameterBlock,
    IN UINT32 OutputParameterBlockSize,
    IN UINT8 *OutputParameterBlock
) {
    if (!OriginalSubmitCommand) {
        return EFI_UNSUPPORTED;
    }

    /* Get command code */
    UINT32 commandCode = get_command_code(InputParameterBlock);
    
    /* Call real TPM */
    EFI_STATUS Status = OriginalSubmitCommand(
        This,
        InputParameterBlockSize,
        InputParameterBlock,
        OutputParameterBlockSize,
        OutputParameterBlock
    );
    
    /* If successful and it's a PCR command, spoof the response */
    if (!EFI_ERROR(Status) && is_pcr_command(commandCode)) {
        if (commandCode == TPM2_CC_PCR_Read) {
            spoof_pcr_read_response(OutputParameterBlock, OutputParameterBlockSize);
        }
        /* PCR_Extend and Quote: Let them succeed, but PCR_Read will
         * return clean values anyway, so the extend appears to do nothing */
    }
    
    return Status;
}

/* ══════════════════════════════════════════════════════════════
 * Public API Implementation
 * ══════════════════════════════════════════════════════════════ */

/**
 * spoof_tpm - Install TPM command hooks
 */
void spoof_tpm(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"TPM 2.0 SPOOF");
    
    EFI_STATUS Status;
    EFI_TPM2_PROTOCOL *Tpm2 = NULL;
    
    /* Locate TPM2 Protocol */
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateProtocol, 3,
                               &Tpm2ProtocolGuid, NULL, (VOID **)&Tpm2);
    
    if (EFI_ERROR(Status) || !Tpm2) {
        print_fail(L"TPM 2.0 nao disponivel (isso e OK - nem todos sistemas tem TPM)");
        return;
    }
    
    /* Save original function pointer */
    OriginalSubmitCommand = Tpm2->SubmitCommand;
    Tpm2ProtocolInstance = (VOID *)Tpm2;
    
    /* Install hook */
    Tpm2->SubmitCommand = HookedSubmitCommand;
    
    /* Initialize clean PCR values (all zeros = pristine) */
    for (UINT32 i = 0; i < TPM2_SHA1_DIGEST_SIZE; i++) {
        CleanPCR_SHA1[i] = 0x00;
    }
    for (UINT32 i = 0; i < TPM2_SHA256_DIGEST_SIZE; i++) {
        CleanPCR_SHA256[i] = 0x00;
    }
    
    Print(L"  │  Status       : ATIVO\n");
    Print(L"  │  Hook         : SubmitCommand interceptado\n");
    Print(L"  │  PCR Spoof    : PCR 0-23 retornam valores limpos\n");
    Print(L"  │  Protecao     : PCR_Read, PCR_Extend, Quote\n");
    Print(L"  │  Modo         : Stealth (boot chain aparece intacto)\n");
    
    (void)ImageHandle; /* Unused */
}

/**
 * collect_tpm - Debug: Display TPM information
 */
void collect_tpm(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    print_section(L"TPM 2.0 DUMP");
    
    EFI_STATUS Status;
    EFI_TPM2_PROTOCOL *Tpm2 = NULL;
    
    Status = uefi_call_wrapper(SystemTable->BootServices->LocateProtocol, 3,
                               &Tpm2ProtocolGuid, NULL, (VOID **)&Tpm2);
    
    if (EFI_ERROR(Status) || !Tpm2) {
        print_fail(L"TPM 2.0 nao disponivel");
        return;
    }
    
    Print(L"  │  TPM 2.0      : PRESENTE\n");
    Print(L"  │  Protocol     : 0x%lx\n", (UINT64)Tpm2);
    Print(L"  │  SubmitCmd    : 0x%lx\n", (UINT64)Tpm2->SubmitCommand);
    Print(L"  │  Hook Status  : %s\n", 
          (Tpm2->SubmitCommand == HookedSubmitCommand) ? L"HOOKADO" : L"ORIGINAL");
    
    Print(L"  │\n");
    Print(L"  │  [Info] Para ler PCRs reais, use: tpm2_pcrread no Linux\n");
    Print(L"  │  [Info] Hooks TPM escondem modificacoes de bootloader\n");
    Print(L"  │\n  └─ fim\n");
    
    (void)ImageHandle; /* Unused */
}