#ifndef DISPLAY_H
#define DISPLAY_H

#include <efi.h>
#include <efilib.h>

/* ══════════════════════════════════════════════════════════════
 * Noct Display System v2.0
 * Professional UEFI Interface with Matrix-inspired aesthetics
 * ══════════════════════════════════════════════════════════════ */

/* ── Color Palette ── */
#define COLOR_MATRIX_BRIGHT  (EFI_WHITE | EFI_BACKGROUND_BLACK)
#define COLOR_MATRIX_NORMAL  (EFI_LIGHTGREEN | EFI_BACKGROUND_BLACK)
#define COLOR_MATRIX_DIM     (EFI_GREEN | EFI_BACKGROUND_BLACK)
#define COLOR_MATRIX_DARK    (EFI_DARKGRAY | EFI_BACKGROUND_BLACK)
#define COLOR_SUCCESS        (EFI_LIGHTGREEN | EFI_BACKGROUND_BLACK)
#define COLOR_WARNING        (EFI_YELLOW | EFI_BACKGROUND_BLACK)
#define COLOR_ERROR          (EFI_LIGHTRED | EFI_BACKGROUND_BLACK)
#define COLOR_INFO           (EFI_LIGHTCYAN | EFI_BACKGROUND_BLACK)

/* ── Core Display Functions ── */
void display_init(EFI_SYSTEM_TABLE *SystemTable);
void display_clear(void);
void display_reset_colors(void);

/* ── Header & Layout ── */
void print_noct_logo(void);
void print_noct_logo(void);  /* ADICIONADO - Alias para print_noct_logo */
void print_header_full(void);
void print_separator_thin(void);
void print_separator_thick(void);
void print_separator_double(void);

/* ── Menu System ── */
CHAR16 wait_for_keypress(void);
UINTN show_simple_menu(const CHAR16 **options, UINTN count);

/* ── Sectioning ── */
void print_section_header(const CHAR16 *title);
void print_subsection(const CHAR16 *title);

/* COMPATIBILIDADE COM CÓDIGO ANTIGO */
#define print_section print_section_header
#define print_separator print_separator_thin

/* ── Info Display ── */
void print_info(const CHAR16 *key, const CHAR16 *value);
void print_info_ascii(const CHAR16 *key, const char *value);
void print_info_hex(const CHAR16 *key, UINT64 value);
void print_status(const CHAR16 *label, BOOLEAN success);

/* ── Messages ── */
void print_success(const CHAR16 *msg);
void print_warning(const CHAR16 *msg);
void print_error(const CHAR16 *msg);
void print_step(const CHAR16 *msg);
void print_fail(const CHAR16 *msg);

/* ── Animations ── */
void matrix_rain(UINTN duration_ms);
void matrix_fade_in(void);
void hex_dump_animated(UINTN lines);
void scan_animation(const CHAR16 *target, UINTN steps);
void progress_bar(const CHAR16 *label, UINTN percent);
void typing_effect(const CHAR16 *text, UINTN delay_ms);

void sleep_ms(UINTN milliseconds);

/* ── Interactive ── */
BOOLEAN prompt_yes_no(const CHAR16 *question);
UINTN show_menu(const CHAR16 *title, const CHAR16 **options, UINTN count);
void wait_for_key(const CHAR16 *prompt);

/* ── Status Screen ── */
void show_completion_screen(BOOLEAN success);
void show_boot_menu(void);

#endif