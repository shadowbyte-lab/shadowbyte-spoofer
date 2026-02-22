#include "display.h"
#include "prng.h"

static EFI_SYSTEM_TABLE *g_ST = NULL;

/* ══════════════════════════════════════════════════════════════
 * Internal Helpers
 * ══════════════════════════════════════════════════════════════ */

static void _sleep_ms(UINTN milliseconds) {
    if (g_ST && g_ST->BootServices)
        uefi_call_wrapper(g_ST->BootServices->Stall, 1, milliseconds * 1000);
}

static void _set_color(UINTN color) {
    if (g_ST && g_ST->ConOut)
        uefi_call_wrapper(g_ST->ConOut->SetAttribute, 2, g_ST->ConOut, color);
}

static void _set_cursor(UINTN col, UINTN row) {
    if (g_ST && g_ST->ConOut)
        uefi_call_wrapper(g_ST->ConOut->SetCursorPosition, 3, g_ST->ConOut, col, row);
}

void sleep_ms(UINTN milliseconds) {
    _sleep_ms(milliseconds);
}

/* ══════════════════════════════════════════════════════════════
 * Core Display Functions
 * ══════════════════════════════════════════════════════════════ */

void display_init(EFI_SYSTEM_TABLE *SystemTable) {
    g_ST = SystemTable;
    uefi_call_wrapper(SystemTable->ConOut->EnableCursor, 2, SystemTable->ConOut, FALSE);
    display_clear();
    _set_color(COLOR_MATRIX_NORMAL);
}

void display_clear(void) {
    if (g_ST && g_ST->ConOut)
        uefi_call_wrapper(g_ST->ConOut->ClearScreen, 1, g_ST->ConOut);
}

void display_reset_colors(void) {
    _set_color(COLOR_MATRIX_NORMAL);
}

/* ══════════════════════════════════════════════════════════════
 * Header & Logo
 * ══════════════════════════════════════════════════════════════ */

void print_noct_logo(void) {
    _set_color(COLOR_MATRIX_BRIGHT);
    Print(L"\n");
    Print(L" ███████╗██╗  ██╗ █████╗ ██████╗  ██████╗ ██╗    ██╗██████╗ ██╗   ██╗████████╗███████╗\n");
    Print(L" ██╔════╝██║  ██║██╔══██╗██╔══██╗██╔═══██╗██║    ██║██╔══██╗╚██╗ ██╔╝╚══██╔══╝██╔════╝\n");
    Print(L" ███████╗███████║███████║██║  ██║██║   ██║██║ █╗ ██║██████╔╝ ╚████╔╝    ██║   █████╗  \n");
    Print(L" ╚════██║██╔══██║██╔══██║██║  ██║██║   ██║██║███╗██║██╔══██╗  ╚██╔╝     ██║   ██╔══╝  \n");
    Print(L" ███████║██║  ██║██║  ██║██████╔╝╚██████╔╝╚███╔███╔╝██████╔╝   ██║      ██║   ███████╗\n");
    Print(L" ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝  ╚═════╝  ╚══╝╚══╝ ╚═════╝    ╚═╝      ╚═╝   ╚══════╝\n");
    _set_color(COLOR_MATRIX_DIM);
    Print(L"            Hardware Spoofer              \n");
    _set_color(COLOR_MATRIX_DARK);
    Print(L"  ────────────────────────────────────    \n");
    _set_color(COLOR_MATRIX_NORMAL);
}

void print_header_full(void) {
    matrix_fade_in();
    display_clear();
    print_noct_logo();
    Print(L"\n");
}

/* ══════════════════════════════════════════════════════════════
 * Separators
 * ══════════════════════════════════════════════════════════════ */

void print_separator_thin(void) {
    _set_color(COLOR_MATRIX_DARK);
    Print(L"  ────────────────────────────────────────────────────────────────────────────────\n");
    _set_color(COLOR_MATRIX_NORMAL);
}

void print_separator_thick(void) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  ════════════════════════════════════════════════════════════════════════════════\n");
    _set_color(COLOR_MATRIX_NORMAL);
}

void print_separator_double(void) {
    _set_color(COLOR_MATRIX_DARK);
    Print(L"  ╔══════════════════════════════════════════════════════════════════════════════╗\n");
    _set_color(COLOR_MATRIX_NORMAL);
}

/* ══════════════════════════════════════════════════════════════
 * Sections
 * ══════════════════════════════════════════════════════════════ */

void print_section_header(const CHAR16 *title) {
    Print(L"\n");
    _set_color(COLOR_MATRIX_BRIGHT);
    Print(L"  ┌─ %s ", title);
    
    UINTN len = 0;
    while (title[len] != 0) len++;
    
    UINTN dashes = (len < 73) ? (73 - len) : 0;
    for (UINTN i = 0; i < dashes; i++) Print(L"─");
    
    Print(L"┐\n");
    _set_color(COLOR_MATRIX_NORMAL);
}

void print_subsection(const CHAR16 *title) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  ├─ %s\n", title);
    _set_color(COLOR_MATRIX_NORMAL);
}

/* ══════════════════════════════════════════════════════════════
 * Info Display
 * ══════════════════════════════════════════════════════════════ */

void print_info(const CHAR16 *key, const CHAR16 *value) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_INFO);
    Print(L"%-18s", key);
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L" : %s\n", value);
}

void print_info_ascii(const CHAR16 *key, const char *value) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_INFO);
    Print(L"%-18s", key);
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L" : %a\n", value);
}

void print_info_hex(const CHAR16 *key, UINT64 value) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_INFO);
    Print(L"%-18s", key);
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L" : 0x%lx\n", value);
}

void print_status(const CHAR16 *label, BOOLEAN success) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    Print(L"%-60s", label);
    if (success) {
        _set_color(COLOR_SUCCESS);
        Print(L" [✓]\n");
    } else {
        _set_color(COLOR_ERROR);
        Print(L" [✗]\n");
    }
    _set_color(COLOR_MATRIX_NORMAL);
}

/* ══════════════════════════════════════════════════════════════
 * Messages
 * ══════════════════════════════════════════════════════════════ */

void print_success(const CHAR16 *msg) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_SUCCESS);
    Print(L"[✓] ");
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L"%s\n", msg);
}

void print_warning(const CHAR16 *msg) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_WARNING);
    Print(L"[!] ");
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L"%s\n", msg);
}

void print_error(const CHAR16 *msg) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_ERROR);
    Print(L"[✗] ");
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L"%s\n", msg);
}

void print_step(const CHAR16 *msg) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_MATRIX_BRIGHT);
    Print(L"[*] ");
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L"%s\n", msg);
}

void print_fail(const CHAR16 *msg) {
    print_error(msg); 
}

/* ══════════════════════════════════════════════════════════════
 * Animations
 * ══════════════════════════════════════════════════════════════ */

void matrix_rain(UINTN duration_ms) {
    UINTN frames = duration_ms / 30;
    for (UINTN i = 0; i < frames; i++) {
        UINTN col = prng_range(0, 78);
        UINTN row = prng_range(0, 24);
        _set_cursor(col, row);
        
        if (prng_range(0, 10) == 0)
            _set_color(COLOR_MATRIX_BRIGHT);
        else
            _set_color(COLOR_MATRIX_DIM);
        
        CHAR16 ch = (prng_range(0, 1) == 0) ? 
                    (CHAR16)(0x30A0 + prng_range(0, 60)) : 
                    (CHAR16)prng_range(33, 126);
        Print(L"%c", ch);
        _sleep_ms(1);
    }
    _set_color(COLOR_MATRIX_NORMAL);
}

void matrix_fade_in(void) {
    matrix_rain(500);
}

void hex_dump_animated(UINTN lines) {
    UINT64 addr = 0x00400000;
    for (UINTN i = 0; i < lines; i++) {
        _set_color(COLOR_MATRIX_DARK);
        Print(L"  │  %08lx: ", addr);
        for (UINTN j = 0; j < 16; j++) {
            if (prng_range(0, 5) == 0)
                _set_color(COLOR_MATRIX_BRIGHT);
            else
                _set_color(COLOR_MATRIX_DIM);
            Print(L"%02x ", prng_byte());
        }
        Print(L"\n");
        addr += 0x10;
        _sleep_ms(30);
    }
    _set_color(COLOR_MATRIX_NORMAL);
}

void scan_animation(const CHAR16 *target, UINTN steps) {
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_INFO);
    Print(L"[→] ");
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L"Scanning %s", target);
    for (UINTN i = 0; i < steps; i++) {
        _sleep_ms(100);
        Print(L".");
    }
    _set_color(COLOR_SUCCESS);
    Print(L" [OK]\n");
    _set_color(COLOR_MATRIX_NORMAL);
}

void progress_bar(const CHAR16 *label, UINTN percent) {
    if (percent > 100) percent = 100;
    
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_INFO);
    Print(L"%-30s", label);
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L" [");
    
    UINTN filled = percent / 2;
    for (UINTN i = 0; i < 50; i++) {
        if (i < filled) {
            _set_color(COLOR_SUCCESS);
            Print(L"█");
        } else {
            _set_color(COLOR_MATRIX_DARK);
            Print(L"░");
        }
    }
    
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L"] ");
    _set_color(COLOR_SUCCESS);
    Print(L"%3d%%\n", percent);
    _set_color(COLOR_MATRIX_NORMAL);
}

void typing_effect(const CHAR16 *text, UINTN delay_ms) {
    UINTN len = StrLen(text);
    for (UINTN i = 0; i < len; i++) {
        Print(L"%c", text[i]);
        _sleep_ms(delay_ms);
    }
}

/* ══════════════════════════════════════════════════════════════
 * Interactive Functions
 * ══════════════════════════════════════════════════════════════ */

BOOLEAN prompt_yes_no(const CHAR16 *question) {
    Print(L"\n");
    _set_color(COLOR_INFO);
    Print(L"  │  %s ", question);
    _set_color(COLOR_MATRIX_BRIGHT);
    Print(L"[Y/N]: ");
    _set_color(COLOR_MATRIX_NORMAL);
    
    EFI_INPUT_KEY key;
    while (1) {
        EFI_STATUS status = uefi_call_wrapper(g_ST->ConIn->ReadKeyStroke, 2, g_ST->ConIn, &key);
        if (status != EFI_SUCCESS) {
            _sleep_ms(50);
            continue;
        }
        
        if (key.UnicodeChar == L'y' || key.UnicodeChar == L'Y') {
            _set_color(COLOR_SUCCESS);
            Print(L"Y\n");
            _set_color(COLOR_MATRIX_NORMAL);
            return TRUE;
        }
        if (key.UnicodeChar == L'n' || key.UnicodeChar == L'N') {
            _set_color(COLOR_WARNING);
            Print(L"N\n");
            _set_color(COLOR_MATRIX_NORMAL);
            return FALSE;
        }
    }
}

UINTN show_menu(const CHAR16 *title, const CHAR16 **options, UINTN count) {
    UINTN selected = 0;
    
    while (1) {
        display_clear();
        print_noct_logo();
        
        Print(L"\n");
        _set_color(COLOR_MATRIX_BRIGHT);
        Print(L"  %s\n", title);
        print_separator_thin();
        
        for (UINTN i = 0; i < count; i++) {
            if (i == selected) {
                _set_color(COLOR_MATRIX_BRIGHT);
                Print(L"  > ");
            } else {
                _set_color(COLOR_MATRIX_DIM);
                Print(L"    ");
            }
            _set_color(COLOR_MATRIX_NORMAL);
            Print(L"%s\n", options[i]);
        }
        
        print_separator_thin();
        _set_color(COLOR_MATRIX_DIM);
        Print(L"  Use as setas para navegar, Enter para selecionar\n");
        _set_color(COLOR_MATRIX_NORMAL);
        
        /* Aguarda entrada do teclado */
        EFI_INPUT_KEY key;
        EFI_STATUS status;
        
        /* Limpa buffer de entrada primeiro */
        while (1) {
            status = uefi_call_wrapper(g_ST->ConIn->ReadKeyStroke, 2, g_ST->ConIn, &key);
            if (status != EFI_SUCCESS) break;
        }
        
        /* Aguarda nova tecla */
        do {
            status = uefi_call_wrapper(g_ST->ConIn->ReadKeyStroke, 2, g_ST->ConIn, &key);
            if (status == EFI_SUCCESS) {
                if (key.ScanCode == SCAN_UP) {
                    if (selected > 0) selected--;
                    break;
                } else if (key.ScanCode == SCAN_DOWN) {
                    if (selected < count - 1) selected++;
                    break;
                } else if (key.UnicodeChar == CHAR_CARRIAGE_RETURN) {
                    return selected;
                }
            }
            _sleep_ms(50);
        } while (1);
    }
}

void wait_for_key(const CHAR16 *prompt) {
    Print(L"\n");
    _set_color(COLOR_MATRIX_DIM);
    Print(L"  │  ");
    _set_color(COLOR_INFO);
    
    if (prompt) {
        Print(L"%s", prompt);
    } else {
        Print(L"Pressione qualquer tecla para continuar...");
    }
    
    _set_color(COLOR_MATRIX_NORMAL);
    
    while (1) {
        EFI_INPUT_KEY key;
        EFI_STATUS status = uefi_call_wrapper(g_ST->ConIn->ReadKeyStroke, 2, g_ST->ConIn, &key);
        if (status == EFI_SUCCESS) break;
        _sleep_ms(50);
    }
    Print(L"\n");
}

void show_completion_screen(BOOLEAN success) {
    _sleep_ms(500);
    display_clear();
    
    if (success) {
        _set_color(COLOR_SUCCESS);
        Print(L"\n\n");
        Print(L"      ╔══════════════════════════════════════════╗\n");
        Print(L"      ║   SPOOF CONCLUÍDO COM SUCESSO            ║\n");
        Print(L"      ║   HWID: PROTEGIDO                        ║\n");
        Print(L"      ╚══════════════════════════════════════════╝\n");
    } else {
        _set_color(COLOR_ERROR);
        Print(L"\n\n");
        Print(L"      ╔══════════════════════════════════════════╗\n");
        Print(L"      ║   ERRO NO PROCESSO DE SPOOF              ║\n");
        Print(L"      ║   Verifique os logs                      ║\n");
        Print(L"      ╚══════════════════════════════════════════╝\n");
    }
    
    _set_color(COLOR_MATRIX_NORMAL);
    Print(L"\n");
    
    while (1) {
        EFI_INPUT_KEY key;
        EFI_STATUS status = uefi_call_wrapper(g_ST->ConIn->ReadKeyStroke, 2, g_ST->ConIn, &key);
        
        if (status == EFI_SUCCESS) break;
        
        _set_cursor(5, 10);
        _set_color(COLOR_MATRIX_BRIGHT);
        Print(L" [ PRESSIONE QUALQUER TECLA PARA INICIAR O BOOT ] ");
        _sleep_ms(400);
        
        if (uefi_call_wrapper(g_ST->ConIn->ReadKeyStroke, 2, g_ST->ConIn, &key) == EFI_SUCCESS) break;

        _set_cursor(5, 10);
        _set_color(COLOR_MATRIX_DIM);
        Print(L" [ PRESSIONE QUALQUER TECLA PARA INICIAR O BOOT ] ");
        _sleep_ms(400);
    }
}


/* ══════════════════════════════════════════════════════════════
 * Simple Menu System (Safe for UEFI)
 * ══════════════════════════════════════════════════════════════ */

CHAR16 wait_for_keypress(void) {
    EFI_INPUT_KEY key;
    
    /* Limpa buffer primeiro */
    while (1) {
        EFI_STATUS status = uefi_call_wrapper(g_ST->ConIn->ReadKeyStroke, 2, g_ST->ConIn, &key);
        if (status != EFI_SUCCESS) break;
    }
    
    /* Aguarda tecla */
    while (1) {
        EFI_STATUS status = uefi_call_wrapper(g_ST->ConIn->ReadKeyStroke, 2, g_ST->ConIn, &key);
        if (status == EFI_SUCCESS && key.UnicodeChar != 0) {
            return key.UnicodeChar;
        }
        _sleep_ms(50);
    }
}

UINTN show_simple_menu(const CHAR16 **options, UINTN count) {
    Print(L"  ───────────────────────────────────────────────────────────────\n");
    Print(L"  Escolha uma opcao:\n");
    Print(L"  ───────────────────────────────────────────────────────────────\n");
    Print(L"\n");
    
    for (UINTN i = 0; i < count; i++) {
        _set_color(COLOR_MATRIX_NORMAL);
        Print(L"  [%d] ", (int)(i + 1));
        _set_color(COLOR_INFO);
        Print(L"%s\n", options[i]);
    }
    
    Print(L"\n");
    _set_color(COLOR_MATRIX_BRIGHT);
    Print(L"  Pressione ");
    
    for (UINTN i = 0; i < count; i++) {
        Print(L"%d", (int)(i + 1));
        if (i < count - 1) Print(L", ");
    }
    Print(L": ");
    _set_color(COLOR_MATRIX_NORMAL);
    
    while (1) {
        CHAR16 key = wait_for_keypress();
        
        /* Valida entrada */
        if (key >= L'1' && key <= L'9') {
            UINTN choice = (UINTN)(key - L'1');
            if (choice < count) {
                _set_color(COLOR_SUCCESS);
                Print(L"%c\n", key);
                _set_color(COLOR_MATRIX_NORMAL);
                return choice;
            }
        }
        
        /* Tecla inválida - toca beep e continua */
        Print(L"\r  Pressione ");
        for (UINTN i = 0; i < count; i++) {
            Print(L"%d", (int)(i + 1));
            if (i < count - 1) Print(L", ");
        }
        Print(L": ");
    }
}

/* ══════════════════════════════════════════════════════════════
 * Logo Alias for Compatibility
 * ══════════════════════════════════════════════════════════════ */

void print_nocturnal_logo(void) {
    print_noct_logo();  /* Alias para compatibilidade */
}