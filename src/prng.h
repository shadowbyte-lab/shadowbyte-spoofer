#ifndef PRNG_H
#define PRNG_H

#include <efi.h>
#include <efilib.h>

/**
 * Módulo de Geração de Números Pseudo-Aleatórios (PRNG)
 * * Implementa o algoritmo Xorshift32, que é extremamente rápido,
 * leve e perfeitamente adequado para o ambiente de pré-boot (UEFI).
 * * Utilizado para gerar seriais, UUIDs e randomizar IDs de hardware.
 */

void   prng_seed(EFI_SYSTEM_TABLE *ST);
void   prng_set_seed(UINT32 seed);  
UINT32 prng_next(void);
UINT32 prng_dword(void);
UINT32 prng_range(UINT32 min, UINT32 max);
UINT8  prng_byte(void);
void   prng_fill(UINT8 *buf, UINTN len);

#endif